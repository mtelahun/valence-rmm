//! A Console Takeover: an Operator sees and controls the screen of the person signed in at it.
//!
//! The Agent's service cannot see or touch a desktop, so a helper process does, running as that
//! person (`desktop_helper`). Here is the service's side: it asks, tells, starts the helper and
//! passes the picture and the input between it and a gRPC call on a connection of its own. The
//! takeover ends when that call does. Nothing seen or typed is read or stored.

use std::future::Future;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{interval, sleep, timeout, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::remote_desktop_from_agent::{
    ended::Reason, state::Pause, Asking, Attach, Ended, Message as FromAgent, Started, State,
};
use valencermm_proto::agent::v1::remote_desktop_request::Mode;
use valencermm_proto::agent::v1::remote_desktop_to_agent::Message as ToAgent;
use valencermm_proto::agent::v1::{
    RemoteDesktopFromAgent, RemoteDesktopRequest, RemoteDesktopToAgent,
};

use crate::notices::{Answer, Notices, Person};
use crate::remote_shell::{notify_end, notify_new, now, shown_name, NEW_PEOPLE_EVERY};
use crate::session;
use crate::state::Paired;

/// The most content in one message to or from the helper, and so of output to the Server.
pub const FRAME: usize = 64 * 1024;
/// How long the last message to the Server may take.
const END_GRACE: Duration = Duration::from_secs(2);
/// How long the helper may take to show its banner.
const BANNER_WITHIN: Duration = Duration::from_secs(10);
/// The helper reports every second that it is alive.
const SILENCE: Duration = Duration::from_secs(5);
/// How often to check that the same person is still at the screen.
const PERSON_EVERY: Duration = Duration::from_secs(1);

/// What the helper's exit code means; any other is a failure of the helper.
pub mod exit {
    pub const STOPPED: u32 = 40;
    pub const IDLE: u32 = 41;
    pub const NO_BANNER: u32 = 42;
    pub const NO_CAPTURE: u32 = 43;
}

/// Whether this OS can do a Console Takeover.
pub fn supported() -> bool {
    cfg!(windows)
}

/// What the helper says. Someone can tamper with it, since it runs as them.
#[derive(Debug, PartialEq)]
pub enum FromHelper {
    /// The banner is on screen.
    Shown,
    Alive,
    State(State),
    /// RFB, passed on unread.
    Output(Vec<u8>),
}

#[derive(Debug, PartialEq)]
pub enum ToHelper {
    /// The Operator's name for the banner; the first message.
    Name(String),
    Input(Vec<u8>),
    Monitor(u32),
    ByCharacter(bool),
    /// The question of a Prompt; as the first message, the helper only asks it.
    Prompt(String),
}

/// A type, a length and the content.
fn write_frame(to: &mut impl Write, kind: u8, content: &[u8]) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(5 + content.len());
    frame.push(kind);
    frame.extend((content.len() as u32).to_be_bytes());
    frame.extend(content);
    to.write_all(&frame)?;
    to.flush()
}

fn read_frame(from: &mut impl Read) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    from.read_exact(&mut head)?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if length > FRAME {
        return Err(invalid("a message is too long"));
    }
    let mut content = vec![0; length];
    from.read_exact(&mut content)?;
    Ok((head[0], content))
}

fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

impl FromHelper {
    pub fn write(&self, to: &mut impl Write) -> std::io::Result<()> {
        match self {
            Self::Shown => write_frame(to, b'B', &[]),
            Self::Alive => write_frame(to, b'A', &[]),
            Self::State(s) => {
                let content = [
                    s.monitors as u8,
                    s.monitor as u8,
                    s.pause as u8,
                    s.admin_window as u8,
                ];
                write_frame(to, b'S', &content)
            }
            Self::Output(bytes) => bytes
                .chunks(FRAME)
                .try_for_each(|part| write_frame(to, b'O', part)),
        }
    }

    pub fn read(from: &mut impl Read) -> std::io::Result<Self> {
        let (kind, content) = read_frame(from)?;
        match (kind, &content[..]) {
            (b'B', []) => Ok(Self::Shown),
            (b'A', []) => Ok(Self::Alive),
            (b'O', [_, ..]) => Ok(Self::Output(content)),
            (b'S', &[monitors, monitor, pause, admin_window @ (0 | 1)])
                if Pause::try_from(i32::from(pause)).is_ok() =>
            {
                Ok(Self::State(State {
                    monitors: monitors.into(),
                    monitor: monitor.into(),
                    pause: pause.into(),
                    admin_window: admin_window == 1,
                }))
            }
            _ => Err(invalid("an unknown message")),
        }
    }
}

impl ToHelper {
    pub fn write(&self, to: &mut impl Write) -> std::io::Result<()> {
        match self {
            Self::Name(name) => write_frame(to, b'N', name.as_bytes()),
            Self::Input(bytes) => bytes
                .chunks(FRAME)
                .try_for_each(|part| write_frame(to, b'I', part)),
            Self::Monitor(index) => write_frame(to, b'M', &index.to_be_bytes()),
            Self::ByCharacter(on) => write_frame(to, b'C', &[u8::from(*on)]),
            Self::Prompt(question) => write_frame(to, b'P', question.as_bytes()),
        }
    }

    pub fn read(from: &mut impl Read) -> std::io::Result<Self> {
        let (kind, content) = read_frame(from)?;
        match (kind, &content[..]) {
            (b'N', _) => String::from_utf8(content)
                .map(Self::Name)
                .map_err(|_| invalid("a name that is not text")),
            (b'I', _) => Ok(Self::Input(content)),
            (b'M', &[a, b, c, d]) => Ok(Self::Monitor(u32::from_be_bytes([a, b, c, d]))),
            (b'C', &[on]) => Ok(Self::ByCharacter(on != 0)),
            (b'P', _) => String::from_utf8(content)
                .map(Self::Prompt)
                .map_err(|_| invalid("a question that is not text")),
            _ => Err(invalid("an unknown message")),
        }
    }
}

/// The helper's process.
pub trait Process: Send + 'static {
    /// Waits a moment for it to exit by itself, then ends it. Its exit code, if it had one of its
    /// own.
    fn end(self) -> Option<u32>;
}

/// A running helper. Its pipes block, so each has a thread.
pub struct Helper<P> {
    pub to: mpsc::Sender<ToHelper>,
    /// Bounded: while it is full nothing is read, and the helper sends fewer pictures. Closed once
    /// the helper is gone or has broken the rules.
    pub from: mpsc::Receiver<FromHelper>,
    process: P,
}

impl<P: Process> Helper<P> {
    pub fn new(
        mut from: impl Read + Send + 'static,
        mut to: impl Write + Send + 'static,
        process: P,
    ) -> Self {
        let (from_tx, from_rx) = mpsc::channel(1);
        let (to_tx, mut to_rx) = mpsc::channel::<ToHelper>(1);
        std::thread::spawn(move || loop {
            match FromHelper::read(&mut from) {
                Ok(message) => {
                    if from_tx.blocking_send(message).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::InvalidData {
                        eprintln!("ending a Console Takeover: its helper sent {e}");
                    }
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            while let Some(message) = to_rx.blocking_recv() {
                if message.write(&mut to).is_err() {
                    break;
                }
            }
        });
        Self {
            to: to_tx,
            from: from_rx,
            process,
        }
    }

    pub fn process(&self) -> &P {
        &self.process
    }

    /// Closes its input, on which it lets go of all keys and exits, and makes sure that it did.
    pub async fn end(self) -> Option<u32> {
        let Self { to, from, process } = self;
        drop((to, from));
        tokio::task::spawn_blocking(move || process.end())
            .await
            .ok()
            .flatten()
    }
}

/// The OS calls behind a takeover, so that the rules can be tested without a real desktop.
pub trait Desktop: Send + Sync + 'static {
    type Process: Process;
    /// Who is signed in at the computer's own screen, locked or not.
    fn at_screen(
        &self,
        people: Vec<Person>,
    ) -> impl Future<Output = anyhow::Result<Option<Person>>> + Send;
    /// Starts the helper on `person`'s desktop.
    fn start(
        &self,
        person: &Person,
    ) -> impl Future<Output = anyhow::Result<Helper<Self::Process>>> + Send;
}

/// This computer's own screen.
pub struct System;

#[cfg(not(windows))]
impl Desktop for System {
    type Process = std::convert::Infallible;
    async fn at_screen(&self, _: Vec<Person>) -> anyhow::Result<Option<Person>> {
        anyhow::bail!("Console Takeover works on Windows only")
    }
    async fn start(&self, _: &Person) -> anyhow::Result<Helper<Self::Process>> {
        anyhow::bail!("Console Takeover works on Windows only")
    }
}

#[cfg(not(windows))]
impl Process for std::convert::Infallible {
    fn end(self) -> Option<u32> {
        match self {}
    }
}

/// Opens the call for the takeover the Server asked for and runs it to its end.
pub async fn run(
    state_dir: PathBuf,
    req: RemoteDesktopRequest,
    notices: impl Notices,
    desktop: impl Desktop,
) {
    if let Err(e) = attach_and_serve(state_dir, req, notices, desktop).await {
        eprintln!("Console Takeover failed: {e:#}");
    }
}

async fn attach_and_serve(
    state_dir: PathBuf,
    req: RemoteDesktopRequest,
    notices: impl Notices,
    desktop: impl Desktop,
) -> anyhow::Result<()> {
    let channel = session::connect_apart(&Paired::load(&state_dir)?).await?;
    let (tx, rx) = mpsc::channel(1);
    let attach = Attach { id: req.id.clone() };
    tx.send(message(FromAgent::Attach(attach))).await?;
    let inbound = AgentServiceClient::new(channel)
        .remote_desktop(ReceiverStream::new(rx))
        .await?
        .into_inner();
    serve(&req, inbound, tx, &notices, &desktop).await;
    Ok(())
}

/// Asks the person at the screen if it must, tells everyone else, runs the helper until either
/// side ends it, and tells them all again.
pub async fn serve(
    req: &RemoteDesktopRequest,
    inbound: impl Stream<Item = Result<RemoteDesktopToAgent, Status>> + Unpin,
    tx: mpsc::Sender<RemoteDesktopFromAgent>,
    notices: &impl Notices,
    desktop: &impl Desktop,
) {
    let operator = shown_name(&req.operator_username);
    // A later kind of remote desktop must not become a takeover here.
    let ready = if req.mode() == Mode::ConsoleTakeover {
        tokio::select! {
            ready = agreed(req, &operator, &tx, notices, desktop) => ready,
            // The Operator gave up meanwhile.
            _ = tx.closed() => return,
        }
    } else {
        Err(Reason::StartFailed)
    };
    let person = match ready {
        Ok(person) => person,
        Err(reason) => return send_end(&tx, reason).await,
    };

    let began = now().to_string();
    let user = shown_name(&person.user);
    let opened = format!(
        "{operator} is viewing and controlling {user}'s screen on this computer through \
         ValenceRMM since {began}."
    );
    // The person at the screen has the banner instead.
    let mut told = vec![person.clone()];
    let mut started = false;
    let ended = match notify_new(notices, &mut told, &opened).await {
        Err(e) => {
            eprintln!("Console Takeover refused: {e:#}");
            Some(Reason::NoticeFailed)
        }
        Ok(()) if tx.is_closed() => None,
        Ok(()) => match desktop.start(&person).await {
            Err(e) => {
                eprintln!("Console Takeover could not start: {e:#}");
                Some(Reason::StartFailed)
            }
            Ok(mut helper) => {
                let takeover = Takeover {
                    tx: &tx,
                    notices,
                    desktop,
                    person: &person,
                    opened: &opened,
                };
                let end = takeover
                    .relay(&mut helper, inbound, &operator, &mut told, &mut started)
                    .await;
                // Before anyone is told that it ended: the Operator could dismiss the notice.
                let code = helper.end().await;
                match end {
                    End::Reason(reason) => Some(reason),
                    End::CallOver => None,
                    End::HelperGone => Some(match code {
                        Some(exit::STOPPED) => Reason::Stopped,
                        Some(exit::IDLE) => Reason::Idle,
                        Some(exit::NO_BANNER) => Reason::NoticeFailed,
                        Some(exit::NO_CAPTURE) => Reason::StartFailed,
                        // Signing out ends it too.
                        _ if !still_there(notices, desktop, &person).await => Reason::PersonLeft,
                        _ if !started => Reason::StartFailed,
                        _ => Reason::Unspecified,
                    }),
                }
            }
        },
    };
    if let Some(reason) = ended {
        send_end(&tx, reason).await;
    }
    drop(tx);
    let text = if started {
        format!(
            "{operator} viewed and controlled {user}'s screen on this computer through \
             ValenceRMM from {began} to {}.",
            now()
        )
    } else {
        told.retain(|p| *p != person);
        format!("{operator} did not get to see {user}'s screen: it could not be started.")
    };
    if let Err(e) = notify_end(notices, &told, &text).await {
        eprintln!("cannot tell that a Console Takeover ended: {e:#}");
    }
}

/// The person at the screen, once they agreed if they must.
async fn agreed(
    req: &RemoteDesktopRequest,
    operator: &str,
    tx: &mpsc::Sender<RemoteDesktopFromAgent>,
    notices: &impl Notices,
    desktop: &impl Desktop,
) -> Result<Person, Reason> {
    let person = match at_screen(notices, desktop).await {
        Ok(person) => person.ok_or(Reason::NobodyAtScreen)?,
        Err(e) => {
            eprintln!("Console Takeover refused: {e:#}");
            return Err(Reason::NoticeFailed);
        }
    };
    if req.prompt {
        let _ = tx.send(message(FromAgent::Asking(Asking {}))).await;
        let question = format!(
            "Allow {operator} to see and control this screen?\n\n\
             They will see everything on it. You can stop them at any time."
        );
        match notices.ask(std::slice::from_ref(&person), &question).await {
            Ok(Answer::Yes) => {}
            Ok(Answer::No) => return Err(Reason::Refused),
            Ok(Answer::None) => return Err(Reason::NoAnswer),
            Err(e) => {
                eprintln!("Console Takeover refused: {e:#}");
                return Err(Reason::NoticeFailed);
            }
        }
    }
    Ok(person)
}

async fn at_screen(
    notices: &impl Notices,
    desktop: &impl Desktop,
) -> anyhow::Result<Option<Person>> {
    desktop.at_screen(notices.signed_in().await?).await
}

/// Whether `person` is still at the screen; not when that cannot be told.
async fn still_there(notices: &impl Notices, desktop: &impl Desktop, person: &Person) -> bool {
    match at_screen(notices, desktop).await {
        Ok(now) => now.as_ref() == Some(person),
        Err(e) => {
            eprintln!("ending a Console Takeover: {e:#}");
            false
        }
    }
}

enum End {
    Reason(Reason),
    /// The Server or the Operator ended the call.
    CallOver,
    HelperGone,
}

struct Takeover<'a, N, D> {
    tx: &'a mpsc::Sender<RemoteDesktopFromAgent>,
    notices: &'a N,
    desktop: &'a D,
    person: &'a Person,
    opened: &'a str,
}

impl<N: Notices, D: Desktop> Takeover<'_, N, D> {
    /// Relays until something ends it. No branch waits for another: input must get through while
    /// output is held back.
    async fn relay(
        &self,
        helper: &mut Helper<D::Process>,
        mut inbound: impl Stream<Item = Result<RemoteDesktopToAgent, Status>> + Unpin,
        operator: &str,
        told: &mut Vec<Person>,
        started: &mut bool,
    ) -> End {
        let name = ToHelper::Name(operator.to_owned());
        if helper.to.send(name).await.is_err() {
            return End::HelperGone;
        }
        let banner = tokio::select! {
            first = timeout(BANNER_WITHIN, helper.from.recv()) => first,
            _ = self.tx.closed() => return End::CallOver,
        };
        match banner {
            Ok(Some(FromHelper::Shown)) => {}
            Ok(None) => return End::HelperGone,
            Ok(Some(_)) | Err(_) => return End::Reason(Reason::NoticeFailed),
        }
        // Someone else may have sat down since the Prompt.
        if !still_there(self.notices, self.desktop, self.person).await {
            return End::Reason(Reason::PersonLeft);
        }
        let mut users: Vec<_> = told.iter().map(|p| &p.user).collect();
        users.sort_unstable();
        users.dedup();
        let start = Started {
            people_notified: users.len() as u32,
            user: self.person.user.clone(),
        };
        // From here on they can see the banner of a takeover that may be running.
        *started = true;
        if self
            .tx
            .send(message(FromAgent::Started(start)))
            .await
            .is_err()
        {
            return End::CallOver;
        }

        let new_people = async {
            loop {
                sleep(NEW_PEOPLE_EVERY).await;
                if let Err(e) = notify_new(self.notices, told, self.opened).await {
                    eprintln!("ending a Console Takeover: {e:#}");
                    return;
                }
            }
        };
        let person_left = async {
            loop {
                sleep(PERSON_EVERY).await;
                if !still_there(self.notices, self.desktop, self.person).await {
                    return;
                }
            }
        };
        tokio::pin!(new_people, person_left);
        let mut tick = interval(Duration::from_secs(1));
        let (mut output, mut input) = (None, None);
        let mut heard = Instant::now();
        loop {
            tokio::select! {
                said = helper.from.recv(), if output.is_none() => {
                    heard = Instant::now();
                    match said {
                        Some(FromHelper::Output(bytes)) => output = Some(FromAgent::Output(bytes)),
                        Some(FromHelper::State(state)) => output = Some(FromAgent::State(state)),
                        Some(FromHelper::Alive) => {}
                        Some(FromHelper::Shown) | None => return End::HelperGone,
                    }
                },
                permit = self.tx.reserve(), if output.is_some() => match permit {
                    Ok(permit) => {
                        permit.send(message(output.take().expect("some")));
                        heard = Instant::now(); // It was not listened to until now.
                    }
                    Err(_) => return End::CallOver,
                },
                msg = inbound.next(), if input.is_none() => match msg.and_then(Result::ok) {
                    Some(msg) => input = msg.message.and_then(|m| match m {
                        ToAgent::Input(bytes) => Some(ToHelper::Input(bytes)),
                        ToAgent::Monitor(index) => Some(ToHelper::Monitor(index)),
                        ToAgent::ByCharacter(on) => Some(ToHelper::ByCharacter(on)),
                        // A Private Desktop's.
                        ToAgent::End(_) => None,
                    }),
                    None => return End::CallOver,
                },
                permit = helper.to.reserve(), if input.is_some() => match permit {
                    Ok(permit) => permit.send(input.take().expect("some")),
                    Err(_) => return End::HelperGone,
                },
                _ = self.tx.closed() => return End::CallOver,
                _ = tick.tick() => {
                    if output.is_none() && heard.elapsed() > SILENCE {
                        eprintln!("ending a Console Takeover: its helper stopped answering");
                        return End::HelperGone;
                    }
                }
                () = &mut new_people => return End::Reason(Reason::NoticeFailed),
                () = &mut person_left => return End::Reason(Reason::PersonLeft),
            }
        }
    }
}

async fn send_end(tx: &mpsc::Sender<RemoteDesktopFromAgent>, reason: Reason) {
    let ended = Ended {
        reason: reason.into(),
        signed_out: false,
    };
    let _ = timeout(END_GRACE, tx.send(message(FromAgent::Ended(ended)))).await;
}

fn message(m: FromAgent) -> RemoteDesktopFromAgent {
    RemoteDesktopFromAgent { message: Some(m) }
}

#[cfg(test)]
mod tests {
    use std::io::{pipe, PipeReader, PipeWriter};
    use std::sync::{Arc, Mutex};

    use tokio::task::JoinHandle;

    use super::*;

    #[derive(Default)]
    struct Fake {
        people: Mutex<Vec<Person>>,
        /// The session at the screen.
        screen: Mutex<Option<String>>,
        answer: Mutex<Option<Answer>>,
        notice_fails: bool,
        shown: Mutex<Vec<(Vec<String>, String)>>,
        asked: Mutex<Vec<Vec<String>>>,
        /// The helper's ends of the pipes, once started.
        helper: Mutex<Option<(PipeReader, PipeWriter)>>,
        exit_code: Arc<Mutex<Option<u32>>>,
        ended: Arc<Mutex<bool>>,
    }

    fn sessions(people: &[Person]) -> Vec<String> {
        people.iter().map(|p| p.session.clone()).collect()
    }

    impl Notices for Arc<Fake> {
        async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
            Ok(self.people.lock().unwrap().clone())
        }
        async fn notify(&self, people: &[Person], text: &str) -> anyhow::Result<()> {
            anyhow::ensure!(!self.notice_fails, "broken");
            let entry = (sessions(people), text.into());
            self.shown.lock().unwrap().push(entry);
            Ok(())
        }
        async fn ask(&self, people: &[Person], _: &str) -> anyhow::Result<Answer> {
            self.asked.lock().unwrap().push(sessions(people));
            self.answer
                .lock()
                .unwrap()
                .ok_or_else(|| anyhow::anyhow!("cannot ask"))
        }
    }

    struct FakeProcess(Arc<Mutex<Option<u32>>>, Arc<Mutex<bool>>);

    impl Process for FakeProcess {
        fn end(self) -> Option<u32> {
            *self.1.lock().unwrap() = true;
            *self.0.lock().unwrap()
        }
    }

    impl Desktop for Arc<Fake> {
        type Process = FakeProcess;
        async fn at_screen(&self, people: Vec<Person>) -> anyhow::Result<Option<Person>> {
            let screen = self.screen.lock().unwrap().clone();
            Ok(people
                .into_iter()
                .find(|p| Some(&p.session) == screen.as_ref()))
        }
        async fn start(&self, _: &Person) -> anyhow::Result<Helper<FakeProcess>> {
            let (from, helper_out) = pipe()?;
            let (helper_in, to) = pipe()?;
            *self.helper.lock().unwrap() = Some((helper_in, helper_out));
            let process = FakeProcess(self.exit_code.clone(), self.ended.clone());
            Ok(Helper::new(from, to, process))
        }
    }

    struct Test {
        fake: Arc<Fake>,
        to: Option<mpsc::Sender<Result<RemoteDesktopToAgent, Status>>>,
        from: mpsc::Receiver<RemoteDesktopFromAgent>,
        serving: JoinHandle<()>,
    }

    /// Ann's takeover of a computer with bob at the screen and carol connected.
    fn start(prompt: bool, change: impl FnOnce(&mut Fake)) -> Test {
        let person = |session: &str, user: &str| Person {
            session: session.into(),
            user: user.into(),
            desktop: true,
        };
        let mut fake = Fake {
            people: Mutex::new(vec![person("1", "bob"), person("2", "carol")]),
            screen: Mutex::new(Some("1".into())),
            ..Default::default()
        };
        change(&mut fake);
        let fake = Arc::new(fake);
        let (to, inbound) = mpsc::channel(4);
        let (tx, from) = mpsc::channel(1);
        let shared = fake.clone();
        let serving = tokio::spawn(async move {
            let req = RemoteDesktopRequest {
                id: "1".into(),
                operator_username: "ann".into(),
                prompt,
                mode: Mode::ConsoleTakeover.into(),
                ..Default::default()
            };
            serve(&req, ReceiverStream::new(inbound), tx, &shared, &shared).await;
        });
        Test {
            fake,
            to: Some(to),
            from,
            serving,
        }
    }

    impl Test {
        async fn next(&mut self) -> Option<FromAgent> {
            let next = timeout(Duration::from_secs(20), self.from.recv()).await;
            next.expect("in time").map(|m| m.message.expect("one"))
        }

        async fn ends(&mut self, reason: Reason) {
            match self.next().await {
                Some(FromAgent::Ended(e)) => assert_eq!(e.reason(), reason),
                other => panic!("{reason:?} expected, not {other:?}"),
            }
        }

        /// Takes the helper's part once it was started.
        async fn helper(&self) -> (PipeReader, PipeWriter) {
            for _ in 0..200 {
                if let Some(ends) = self.fake.helper.lock().unwrap().take() {
                    return ends;
                }
                sleep(Duration::from_millis(20)).await;
            }
            panic!("no helper was started");
        }

        /// Up to a takeover that has started.
        async fn started(&mut self) -> (PipeReader, PipeWriter) {
            let (mut input, mut output) = self.helper().await;
            assert_eq!(
                ToHelper::read(&mut input).unwrap(),
                ToHelper::Name("ann".into())
            );
            FromHelper::Shown.write(&mut output).unwrap();
            let Some(FromAgent::Started(s)) = self.next().await else {
                panic!("not started")
            };
            assert_eq!((s.people_notified, s.user.as_str()), (2, "bob"));
            (input, output)
        }

        async fn told(self) -> Vec<(Vec<String>, String)> {
            let Self { fake, serving, .. } = self;
            serving.await.unwrap();
            let shown = fake.shown.lock().unwrap().clone();
            shown
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relays_both_ways_and_tells_everyone() {
        let mut test = start(true, |f| f.answer = Mutex::new(Some(Answer::Yes)));
        assert!(matches!(test.next().await, Some(FromAgent::Asking(_))));
        let (mut input, mut output) = test.started().await;
        // Only the person at the screen is asked.
        assert_eq!(*test.fake.asked.lock().unwrap(), [["1"]]);

        FromHelper::Output(vec![7; FRAME + 1])
            .write(&mut output)
            .unwrap();
        for length in [FRAME, 1] {
            let next = test.next().await;
            assert_eq!(next, Some(FromAgent::Output(vec![7; length])));
        }
        let state = State {
            monitors: 2,
            monitor: 1,
            pause: Pause::Locked.into(),
            admin_window: true,
        };
        FromHelper::State(state).write(&mut output).unwrap();
        assert_eq!(test.next().await, Some(FromAgent::State(state)));

        let to = test.to.as_ref().unwrap();
        for (sent, arrives) in [
            (ToAgent::Input(vec![1, 2]), ToHelper::Input(vec![1, 2])),
            (ToAgent::Monitor(3), ToHelper::Monitor(3)),
            (ToAgent::ByCharacter(true), ToHelper::ByCharacter(true)),
        ] {
            let sent = RemoteDesktopToAgent {
                message: Some(sent),
            };
            to.send(Ok(sent)).await.unwrap();
            assert_eq!(ToHelper::read(&mut input).unwrap(), arrives);
        }

        *test.fake.exit_code.lock().unwrap() = Some(exit::STOPPED);
        drop((input, output));
        test.ends(Reason::Stopped).await;
        assert!(*test.fake.ended.lock().unwrap());
        let told = test.told().await;
        assert_eq!(told[0].0, ["2"]);
        assert!(told[0]
            .1
            .starts_with("ann is viewing and controlling bob's screen"));
        assert_eq!(told[1].0, ["1", "2"]);
        assert!(told[1]
            .1
            .starts_with("ann viewed and controlled bob's screen"));
        assert_eq!(told.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_starts_without_a_yes() {
        for (answer, reason) in [
            (Some(Answer::No), Reason::Refused),
            (Some(Answer::None), Reason::NoAnswer),
            (None, Reason::NoticeFailed),
        ] {
            let mut test = start(true, |f| f.answer = Mutex::new(answer));
            assert!(matches!(test.next().await, Some(FromAgent::Asking(_))));
            test.ends(reason).await;
            assert!(test.fake.helper.lock().unwrap().is_none());
            assert!(test.told().await.is_empty());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_starts_without_someone_at_the_screen_or_when_someone_cannot_be_told() {
        let mut test = start(true, |f| f.screen = Mutex::new(None));
        test.ends(Reason::NobodyAtScreen).await;
        assert!(test.fake.asked.lock().unwrap().is_empty());
        assert!(test.told().await.is_empty());

        let mut test = start(false, |f| f.notice_fails = true);
        test.ends(Reason::NoticeFailed).await;
        assert!(test.fake.helper.lock().unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_ends_when_the_person_changes() {
        // Before the banner is up.
        let mut test = start(false, |_| {});
        let (_input, mut output) = test.helper().await;
        *test.fake.screen.lock().unwrap() = Some("2".into());
        FromHelper::Shown.write(&mut output).unwrap();
        test.ends(Reason::PersonLeft).await;
        assert!(*test.fake.ended.lock().unwrap());
        // Bob saw no takeover; carol was told of one.
        let told = test.told().await;
        assert_eq!(told[1].0, ["2"]);
        assert!(told[1].1.starts_with("ann did not get to see bob's screen"));

        let mut test = start(false, |_| {});
        let (_input, _output) = test.started().await;
        *test.fake.screen.lock().unwrap() = None;
        test.ends(Reason::PersonLeft).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_ends_when_the_helper_breaks_the_rules_dies_or_hangs() {
        let too_long = [&b"O"[..], &(FRAME as u32 + 1).to_be_bytes()].concat();
        for bytes in [&too_long[..], b"X    ", b"S    	 ", b"B    "] {
            let mut test = start(false, |_| {});
            let (_input, mut output) = test.started().await;
            output.write_all(bytes).unwrap();
            test.ends(Reason::Unspecified).await;
            assert!(*test.fake.ended.lock().unwrap());
        }

        let mut test = start(false, |_| {});
        let ends = test.started().await;
        drop(ends);
        test.ends(Reason::Unspecified).await;

        let mut test = start(false, |_| {});
        let _silent = test.started().await;
        test.ends(Reason::Unspecified).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_helper_ends_with_the_call() {
        let mut test = start(false, |_| {});
        let (mut input, _output) = test.started().await;
        test.to = None;
        assert_eq!(test.next().await, None);
        assert!(*test.fake.ended.lock().unwrap());
        // Its input closes, on which it lets go of all keys.
        assert!(ToHelper::read(&mut input).is_err());
        assert_eq!(test.told().await.len(), 2);
    }

    #[test]
    fn any_bytes_are_read_or_refused() {
        for seed in 0..20_000 {
            let mut bytes: Vec<u8> = (0..rand::random_range(0..24))
                .map(|_| rand::random())
                .collect();
            // Half of them with a length that fits.
            if seed % 2 == 0 && bytes.len() >= 5 {
                let length = bytes.len() as u32 - 5;
                bytes[1..5].copy_from_slice(&length.to_be_bytes());
                bytes[0] = b"BASONIMC"[seed / 2 % 8];
            }
            let _ = FromHelper::read(&mut &bytes[..]);
            let _ = ToHelper::read(&mut &bytes[..]);
        }
    }
}
