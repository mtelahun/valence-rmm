//! A Remote Shell: an interactive shell in a pseudo-terminal, relayed over a gRPC call on a
//! connection of its own. It ends when the call does. Nothing typed or shown is stored.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::remote_shell_from_agent::{
    ended::Reason, Asking, Attach, Ended, Message as FromAgent, Started,
};
use valencermm_proto::agent::v1::remote_shell_to_agent::Message as ToAgent;
use valencermm_proto::agent::v1::{RemoteShellFromAgent, RemoteShellRequest, RemoteShellToAgent};

use crate::notices::{Answer, Notices, Person};
use crate::session;
use crate::state::Paired;
use crate::system_tool::system_tool;

/// The most output in one message.
const CHUNK: usize = 16 * 1024;
/// How often to look for people who signed in since the start.
const NEW_PEOPLE_EVERY: Duration = Duration::from_secs(10);
/// How long a shell that must end gets before it is killed.
const END_GRACE: Duration = Duration::from_secs(2);
/// How long what the shell wrote last may take to send after it exited.
const LAST_OUTPUT: Duration = Duration::from_secs(10);

/// Whether this OS has what a Remote Shell needs. Windows has ConPTY since version 1809 and
/// Server 2019; portable-pty panics without it.
pub fn supported() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
        // SAFETY: both names are NUL-terminated, and kernel32 is always loaded.
        unsafe {
            let kernel32 = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
            GetProcAddress(kernel32, windows_sys::s!("CreatePseudoConsole")).is_some()
        }
    }
    #[cfg(not(windows))]
    true
}

/// Lets this process load DLLs by name from the system directory only. portable-pty looks for a
/// `conpty.dll` by name, so one planted in a PATH folder would run as SYSTEM.
pub fn restrict_dll_search() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::*;
        // SAFETY: takes flags only.
        let ok = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
        anyhow::ensure!(ok != 0, std::io::Error::last_os_error());
    }
    Ok(())
}

/// Opens the call for the shell the Server asked for and runs the shell to its end.
pub async fn run(state_dir: PathBuf, req: RemoteShellRequest, notices: impl Notices) {
    if let Err(e) = attach_and_serve(state_dir, req, notices).await {
        eprintln!("Remote Shell failed: {e:#}");
    }
}

async fn attach_and_serve(
    state_dir: PathBuf,
    req: RemoteShellRequest,
    notices: impl Notices,
) -> anyhow::Result<()> {
    let paired = Paired::load(&state_dir)?;
    // Not the Session's connection: a stalled shell there could hold up its heartbeats.
    // Keep-alives, so that a shell also ends when the Server is gone without a word.
    let channel = session::endpoint(&paired)?
        .connect_timeout(Duration::from_secs(15))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .connect()
        .await?;
    let (tx, rx) = mpsc::channel(4);
    let attach = Attach { id: req.id.clone() };
    tx.send(message(FromAgent::Attach(attach))).await?;
    let inbound = AgentServiceClient::new(channel)
        .remote_shell(ReceiverStream::new(rx))
        .await?
        .into_inner();
    serve(&req, inbound, tx, &notices).await;
    Ok(())
}

/// Asks the people signed in if it must, tells them, runs the shell until either side ends it,
/// and tells them again.
pub async fn serve(
    req: &RemoteShellRequest,
    inbound: impl Stream<Item = Result<RemoteShellToAgent, Status>> + Unpin,
    tx: mpsc::Sender<RemoteShellFromAgent>,
    notices: &impl Notices,
) {
    let user = shown_name(&req.operator_username);
    let opened = format!(
        "{user} opened a remote shell on this computer through ValenceRMM at {}.",
        now()
    );
    if req.prompt {
        let refusal = tokio::select! {
            refusal = refusal(notices, &user, &tx) => refusal,
            // The Operator gave up meanwhile.
            _ = tx.closed() => return,
        };
        if let Some(reason) = refusal {
            let _ = timeout(END_GRACE, tx.send(message(FromAgent::Ended(ended(reason))))).await;
            return;
        }
    }
    let mut told = Vec::new();
    let ended = match notify_new(notices, &mut told, &opened).await {
        Err(e) => {
            eprintln!("Remote Shell refused: {e:#}");
            Some(ended(Reason::NoticeFailed))
        }
        // The Operator gave up meanwhile.
        Ok(()) if tx.is_closed() => None,
        Ok(()) => match Shell::start(req.cols, req.rows).await {
            Err(e) => {
                eprintln!("Remote Shell could not start: {e:#}");
                Some(ended(Reason::StartFailed))
            }
            Ok(shell) => relay(shell, inbound, &tx, notices, &mut told, &opened).await,
        },
    };
    if let Some(ended) = ended {
        let _ = timeout(END_GRACE, tx.send(message(FromAgent::Ended(ended)))).await;
    }
    drop(tx);
    if let Err(e) = notify_end(notices, &told, &user).await {
        eprintln!("cannot tell that a Remote Shell ended: {e:#}");
    }
}

/// Asks the people signed in. `None` when one agrees or nobody is signed in.
async fn refusal(
    notices: &impl Notices,
    user: &str,
    tx: &mpsc::Sender<RemoteShellFromAgent>,
) -> Option<Reason> {
    let mut people = match notices.signed_in().await {
        Ok(people) if people.is_empty() => return None,
        Ok(people) => people,
        Err(e) => {
            eprintln!("Remote Shell refused: {e:#}");
            return Some(Reason::NoticeFailed);
        }
    };
    people.retain(|p| p.desktop);
    if people.is_empty() {
        return Some(Reason::CannotAsk);
    }
    let _ = tx.send(message(FromAgent::Asking(Asking {}))).await;
    let question = format!(
        "Allow {user} to open a remote shell on this computer? They can run commands and read files on it."
    );
    match notices.ask(&people, &question).await {
        Ok(Answer::Yes) => None,
        Ok(Answer::No) => Some(Reason::Refused),
        Ok(Answer::None) => Some(Reason::NoAnswer),
        Err(e) => {
            eprintln!("Remote Shell refused: {e:#}");
            Some(Reason::CannotAsk)
        }
    }
}

/// Relays until the shell ends (then what to report) or the Server ends the call (`None`).
/// No branch waits for another: input must get through while output is held back, or Ctrl+C
/// would not stop a flood.
async fn relay(
    mut shell: Shell,
    mut inbound: impl Stream<Item = Result<RemoteShellToAgent, Status>> + Unpin,
    tx: &mpsc::Sender<RemoteShellFromAgent>,
    notices: &impl Notices,
    told: &mut Vec<Person>,
    opened: &str,
) -> Option<Ended> {
    let mut users: Vec<_> = told.iter().map(|p| &p.user).collect();
    users.sort_unstable();
    users.dedup();
    let started = Started {
        people_notified: users.len() as u32,
    };
    if tx.send(message(FromAgent::Started(started))).await.is_err() {
        shell.end().await;
        return None;
    }

    let new_people = async {
        loop {
            sleep(NEW_PEOPLE_EVERY).await;
            if let Err(e) = notify_new(notices, told, opened).await {
                return e;
            }
        }
    };
    tokio::pin!(new_people);
    let (mut output, mut input) = (None, None);
    let shell_input = shell.input.clone();
    let result = loop {
        tokio::select! {
            chunk = shell.output.recv(), if output.is_none() => match chunk {
                Some(chunk) => output = Some(chunk),
                // The terminal is gone; the exit code follows.
                None => match timeout(END_GRACE, &mut shell.exited).await {
                    Ok(code) => return Some(exited(code.ok())),
                    Err(_) => break Some(exited(None)),
                },
            },
            permit = tx.reserve(), if output.is_some() => match permit {
                Ok(permit) => permit.send(message(FromAgent::Output(output.take().expect("some")))),
                Err(_) => break None,
            },
            msg = inbound.next(), if input.is_none() => match msg.and_then(Result::ok) {
                Some(msg) => match msg.message {
                    Some(ToAgent::Input(bytes)) => input = Some(bytes),
                    Some(ToAgent::Resize(r)) => shell.resize(r.cols, r.rows),
                    None => {}
                },
                None => break None,
            },
            permit = shell_input.reserve(), if input.is_some() => match permit {
                Ok(permit) => permit.send(input.take().expect("some")),
                Err(_) => input = None, // The shell is exiting.
            },
            _ = tx.closed() => break None,
            code = &mut shell.exited => {
                shell.close_terminal();
                // What it wrote last. Something it left running can keep the terminal open, and
                // print for ever.
                let last = async {
                    let mut last = output.take();
                    loop {
                        if let Some(chunk) = last {
                            if tx.send(message(FromAgent::Output(chunk))).await.is_err() {
                                break;
                            }
                        }
                        last = timeout(END_GRACE, shell.output.recv()).await.ok().flatten();
                        if last.is_none() {
                            break;
                        }
                    }
                };
                let _ = timeout(LAST_OUTPUT, last).await;
                return Some(exited(code.ok()));
            }
            e = &mut new_people => {
                eprintln!("ending a Remote Shell: {e:#}");
                break Some(ended(Reason::NoticeFailed));
            }
        }
    };
    shell.end().await;
    result
}

/// Tells those of the people signed in who are not in `told`, which becomes everyone signed in.
async fn notify_new(
    notices: &impl Notices,
    told: &mut Vec<Person>,
    text: &str,
) -> anyhow::Result<()> {
    let people = notices.signed_in().await?;
    let new: Vec<Person> = people
        .iter()
        .filter(|p| !told.contains(p))
        .cloned()
        .collect();
    if !new.is_empty() {
        notices.notify(&new, text).await?;
    }
    *told = people;
    Ok(())
}

async fn notify_end(notices: &impl Notices, told: &[Person], user: &str) -> anyhow::Result<()> {
    if told.is_empty() {
        return Ok(());
    }
    let mut people = notices.signed_in().await?;
    people.retain(|p| told.contains(p));
    if !people.is_empty() {
        let text = format!("The remote shell opened by {user} ended at {}.", now());
        notices.notify(&people, &text).await?;
    }
    Ok(())
}

fn now() -> impl std::fmt::Display {
    chrono::Local::now().format("%Y-%m-%d %H:%M")
}

/// The Operator's name as a notice shows it. Someone chose it freely, so nothing that could
/// rearrange or hide the rest of the text stays.
fn shown_name(username: &str) -> String {
    let hidden = |c: &char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let name: String = username.chars().filter(|c| !hidden(c)).take(64).collect();
    match name.trim() {
        "" => "An Operator".into(),
        name => name.into(),
    }
}

fn message(m: FromAgent) -> RemoteShellFromAgent {
    RemoteShellFromAgent { message: Some(m) }
}

fn ended(reason: Reason) -> Ended {
    Ended {
        reason: reason.into(),
        exit_code: None,
    }
}

fn exited(code: Option<u32>) -> Ended {
    Ended {
        reason: Reason::Exited.into(),
        exit_code: code.map(|c| c as i32),
    }
}

fn size(cols: u32, rows: u32) -> PtySize {
    PtySize {
        cols: cols.clamp(1, 500) as u16,
        rows: rows.clamp(1, 200) as u16,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// A running shell. Terminal reads and writes block, so each has a thread.
struct Shell {
    terminal: Option<Box<dyn MasterPty + Send>>,
    pid: Option<u32>,
    input: mpsc::Sender<Vec<u8>>,
    /// Bounded: while it is full nothing is read, and the program in the shell waits.
    output: mpsc::Receiver<Vec<u8>>,
    exited: oneshot::Receiver<u32>,
}

impl Shell {
    async fn start(cols: u32, rows: u32) -> anyhow::Result<Self> {
        tokio::task::spawn_blocking(move || Self::spawn(cols, rows)).await?
    }

    fn spawn(cols: u32, rows: u32) -> anyhow::Result<Self> {
        let pair = native_pty_system().openpty(size(cols, rows))?;
        let mut child = pair.slave.spawn_command(shell_command())?;
        drop(pair.slave); // Or the terminal would never report its end.
        let pid = child.process_id();
        let reader = pair.master.try_clone_reader()?;
        let mut writer = pair.master.take_writer()?;
        let (output_tx, output) = mpsc::channel(4);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(4);
        let (exited_tx, exited) = oneshot::channel();
        #[cfg(unix)]
        let fd = pair
            .master
            .as_raw_fd()
            .ok_or_else(|| anyhow::anyhow!("the terminal has no fd"))?;
        #[cfg(unix)]
        // SAFETY: `fd` is open; the reader thread owns and closes the duplicate.
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        std::thread::spawn(move || {
            #[cfg(unix)]
            read_output(reader, output_tx, &fd);
            #[cfg(windows)]
            read_output(reader, output_tx);
        });
        std::thread::spawn(move || {
            while let Some(bytes) = input_rx.blocking_recv() {
                if writer
                    .write_all(&bytes)
                    .and_then(|()| writer.flush())
                    .is_err()
                {
                    break;
                }
            }
        });
        std::thread::spawn(move || {
            if let Ok(status) = child.wait() {
                let _ = exited_tx.send(status.exit_code());
            }
        });
        Ok(Self {
            terminal: Some(pair.master),
            pid,
            input,
            output,
            exited,
        })
    }

    fn resize(&self, cols: u32, rows: u32) {
        if let Some(terminal) = &self.terminal {
            let _ = terminal.resize(size(cols, rows));
        }
    }

    /// On Windows this ends every program in the terminal, and only then does its output end.
    /// Before Windows 11 24H2 it waits until the output is read, so not on this thread.
    fn close_terminal(&mut self) {
        if let Some(terminal) = self.terminal.take() {
            std::thread::spawn(move || drop(terminal));
        }
    }

    /// Ends the shell and what it runs: asked first, killed after END_GRACE.
    async fn end(mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.pid {
            // The shell passes it on to its jobs. SIGCONT, for stopped ones.
            signal(-(pid as i32), libc::SIGHUP);
            signal(-(pid as i32), libc::SIGCONT);
        }
        self.close_terminal();
        drop((self.input, self.output)); // The reader thread stops passing output on.
        let exited = timeout(END_GRACE, self.exited).await.is_ok();
        let Some(pid) = self.pid else { return };
        #[cfg(windows)]
        if !exited {
            crate::commands::kill_tree(pid).await;
        }
        #[cfg(unix)]
        {
            if exited && session_members(pid).is_empty() {
                return;
            }
            if exited {
                sleep(END_GRACE).await;
            }
            for member in session_members(pid) {
                signal(member, libc::SIGKILL);
            }
        }
    }
}

/// What sets the character encoding.
#[cfg(any(unix, test))]
const LOCALE: [&str; 3] = ["LC_ALL", "LC_CTYPE", "LANG"];

fn shell_command() -> CommandBuilder {
    #[cfg(windows)]
    {
        let mut command = CommandBuilder::new(system_tool("powershell"));
        command.arg("-NoLogo");
        command
    }
    #[cfg(unix)]
    {
        let name = if cfg!(target_os = "macos") {
            "zsh"
        } else if system_tool("bash").exists() {
            "bash"
        } else {
            "sh"
        };
        let mut command = CommandBuilder::new(system_tool(name));
        command.arg("-l");
        command.env("TERM", "xterm-256color");
        // A system service has none.
        if command.get_env("HOME").is_none() {
            let home = if cfg!(target_os = "macos") {
                "/var/root"
            } else {
                "/root"
            };
            command.env("HOME", home);
        }
        // Nor, often, a locale; without one the shell takes only ASCII.
        if LOCALE.iter().all(|name| command.get_env(name).is_none()) {
            let utf8 = if cfg!(target_os = "macos") {
                "en_US.UTF-8"
            } else {
                "C.UTF-8"
            };
            command.env("LANG", utf8);
        }
        command
    }
}

/// Reads until the terminal closes. Once nobody wants the output, it must still be read on
/// Windows, where closing the terminal waits for that.
fn read_output(
    mut reader: Box<dyn Read + Send>,
    output: mpsc::Sender<Vec<u8>>,
    #[cfg(unix)] fd: &std::os::fd::OwnedFd,
) {
    let mut buf = vec![0; CHUNK];
    loop {
        // A process that outlives the shell can hold the terminal open, silent, for good.
        #[cfg(unix)]
        if !readable(fd) {
            if output.is_closed() {
                return;
            }
            continue;
        }
        match reader.read(&mut buf) {
            Ok(n @ 1..) => {
                let sent = output.blocking_send(buf[..n].to_vec()).is_ok();
                if cfg!(unix) && !sent {
                    return;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// Waits up to half a second for output, or for the terminal's end.
#[cfg(unix)]
fn readable(fd: &std::os::fd::OwnedFd) -> bool {
    use std::os::fd::AsRawFd;
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut poll, 1, 500) > 0 }
}

#[cfg(unix)]
fn signal(pid: i32, signal: i32) {
    // SAFETY: kill() has no memory effects; the pid is our child's group or in its session.
    unsafe { libc::kill(pid, signal) };
}

/// The processes still in the shell's session, which it leads. Jobs have groups of their own,
/// so the shell's group is not enough.
#[cfg(unix)]
fn session_members(shell: u32) -> Vec<i32> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let Ok(mut system) = System::new() else {
        return Vec::new();
    };
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    system
        .processes()
        .keys()
        .map(|pid| pid.as_u32() as i32)
        // SAFETY: getsid() has no memory effects.
        .filter(|pid| unsafe { libc::getsid(*pid) } == shell as i32)
        .collect()
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, Once};
    use tokio::task::JoinHandle;
    use tokio::time::Instant;
    use valencermm_proto::agent::v1::remote_shell_to_agent::Resize;

    use super::*;

    #[derive(Default)]
    struct Fake {
        people: Mutex<Vec<Person>>,
        broken: AtomicBool,
        unknown: AtomicBool,
        shown: Mutex<Vec<(Vec<String>, String)>>,
        /// `None`: nobody can be asked.
        answer: Option<Answer>,
        never_answers: bool,
        asked: Mutex<Vec<(Vec<String>, String)>>,
    }

    impl Notices for std::sync::Arc<Fake> {
        async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
            anyhow::ensure!(!self.unknown.load(Ordering::Relaxed), "unknown");
            Ok(self.people.lock().unwrap().clone())
        }
        async fn notify(&self, people: &[Person], text: &str) -> anyhow::Result<()> {
            anyhow::ensure!(!self.broken.load(Ordering::Relaxed), "broken");
            let sessions = people.iter().map(|p| p.session.clone()).collect();
            self.shown.lock().unwrap().push((sessions, text.into()));
            Ok(())
        }
        async fn ask(&self, people: &[Person], question: &str) -> anyhow::Result<Answer> {
            let sessions = people.iter().map(|p| p.session.clone()).collect();
            self.asked.lock().unwrap().push((sessions, question.into()));
            if self.never_answers {
                std::future::pending::<()>().await;
            }
            self.answer.context("cannot ask")
        }
    }

    fn person(session: &str, user: &str) -> Person {
        Person {
            session: session.into(),
            user: user.into(),
            desktop: true,
        }
    }

    /// The Server's side of a shell.
    struct Test {
        to: Option<mpsc::Sender<Result<RemoteShellToAgent, Status>>>,
        from: mpsc::Receiver<RemoteShellFromAgent>,
        serving: JoinHandle<()>,
        notices: std::sync::Arc<Fake>,
        seen: String,
    }

    fn start(notices: Fake) -> Test {
        start_with(notices, false)
    }

    fn start_with(notices: Fake, prompt: bool) -> Test {
        // As in a system service, and not with the shell history and start-up files of whoever
        // runs the tests.
        static ENVIRONMENT: Once = Once::new();
        ENVIRONMENT.call_once(|| {
            std::env::set_var("HOME", tempfile::tempdir().unwrap().keep());
            for name in LOCALE {
                std::env::remove_var(name);
            }
        });
        let notices = std::sync::Arc::new(notices);
        let (to, inbound) = mpsc::channel(4);
        let (tx, from) = mpsc::channel(4);
        let shown = notices.clone();
        let serving = tokio::spawn(async move {
            let req = RemoteShellRequest {
                id: "1".into(),
                operator_username: "ann".into(),
                cols: 80,
                rows: 24,
                prompt,
            };
            serve(&req, ReceiverStream::new(inbound), tx, &shown).await;
        });
        Test {
            to: Some(to),
            from,
            serving,
            notices,
            seen: String::new(),
        }
    }

    impl Test {
        async fn send(&self, m: ToAgent) {
            let msg = RemoteShellToAgent { message: Some(m) };
            let to = self.to.as_ref().unwrap();
            timeout(Duration::from_secs(10), to.send(Ok(msg)))
                .await
                .expect("input is taken")
                .unwrap();
        }

        async fn type_line(&self, line: &str) {
            self.send(ToAgent::Input(format!("{line}\r").into_bytes()))
                .await;
        }

        /// The next message that isn't output. Answers the terminal's question for the cursor
        /// position, as xterm.js does; ConPTY waits for that.
        async fn next(&mut self) -> Option<FromAgent> {
            self.read_until(|_| false).await
        }

        async fn see(&mut self, text: &str) {
            let got = self.read_until(|seen| seen.contains(text)).await;
            assert!(got.is_none(), "{got:?} before {text:?} in {:?}", self.seen);
            self.seen.clear();
        }

        async fn read_until(&mut self, found: impl Fn(&str) -> bool) -> Option<FromAgent> {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !found(&self.seen) {
                let msg = tokio::time::timeout_at(deadline, self.from.recv())
                    .await
                    .unwrap_or_else(|_| panic!("timed out; saw {:?}", self.seen));
                match msg?.message? {
                    FromAgent::Output(bytes) => {
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        if text.contains("\x1b[6n") {
                            self.send(ToAgent::Input(b"\x1b[1;1R".to_vec())).await;
                        }
                        self.seen.push_str(&text);
                    }
                    other => return Some(other),
                }
            }
            None
        }

        async fn started(&mut self) -> u32 {
            match self.next().await {
                Some(FromAgent::Started(s)) => s.people_notified,
                other => panic!("{other:?}"),
            }
        }

        async fn done(self) {
            timeout(Duration::from_secs(20), self.serving)
                .await
                .expect("the shell ended")
                .unwrap();
        }
    }

    fn is_running(pid: u32) -> bool {
        use sysinfo::{Pid, ProcessesToUpdate, System};
        let mut system = System::new().unwrap();
        let pid = Pid::from_u32(pid);
        system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
        system
            .process(pid)
            .is_some_and(|p| p.status() != sysinfo::ProcessStatus::Zombie)
    }

    #[tokio::test]
    async fn runs_a_shell_of_the_given_size_and_reports_its_exit_code() {
        let mut t = start(Fake::default());
        assert_eq!(t.started().await, 0);
        let (echo, width) = if cfg!(windows) {
            ("echo \"mérk-$(40+2)\"", "echo w=$([Console]::WindowWidth)")
        } else {
            ("echo mérk-$((40+2))", "echo w=$(stty size | cut -d' ' -f2)")
        };
        #[cfg(unix)]
        assert!(shell_command().get_env("LANG").is_some());
        t.type_line(echo).await;
        t.see("mérk-42").await;
        t.send(ToAgent::Resize(Resize {
            cols: 123,
            rows: 45,
        }))
        .await;
        t.type_line(width).await;
        t.see("w=123").await;
        t.type_line("exit 7").await;
        let Some(FromAgent::Ended(ended)) = t.next().await else {
            panic!("no Ended; saw {:?}", t.seen);
        };
        assert_eq!(ended.reason(), Reason::Exited);
        assert_eq!(ended.exit_code, Some(7));
        assert!(t.notices.shown.lock().unwrap().is_empty());
        t.done().await;
    }

    #[tokio::test]
    async fn ends_with_the_call_and_leaves_nothing_running() {
        let mut t = start(Fake::default());
        t.started().await;
        // On Unix, one that ignores the hangup.
        t.type_line(if cfg!(windows) {
            "echo \"pid=$((Start-Process ping '-t 127.0.0.1' -NoNewWindow -PassThru).Id);\""
        } else {
            "(trap '' HUP; exec sleep 1000) & echo \"pid=$!;\""
        })
        .await;
        let mut pid = None;
        while pid.is_none() {
            let len = t.seen.len();
            t.read_until(|seen| seen.len() > len).await;
            pid = t
                .seen
                .split("pid=")
                .filter_map(|s| s.split(';').next()?.parse().ok())
                .next();
        }
        let pid = pid.unwrap();
        assert!(is_running(pid));
        t.to = None;
        while t.from.recv().await.is_some() {}
        t.done().await;
        let deadline = Instant::now() + Duration::from_secs(10);
        while is_running(pid) {
            assert!(Instant::now() < deadline, "still running");
            sleep(Duration::from_millis(100)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ctrl_c_gets_through_a_flood_nobody_reads() {
        let mut t = start(Fake::default());
        t.started().await;
        t.type_line("yes").await;
        sleep(Duration::from_secs(1)).await; // Every buffer is full by now.
        t.send(ToAgent::Input(vec![3])).await;
        t.type_line("exit 3").await;
        match t.next().await {
            Some(FromAgent::Ended(ended)) => assert_eq!(ended.exit_code, Some(3)),
            other => panic!("{other:?}"),
        }
        t.done().await;
    }

    /// What it left behind may print for ever, and nobody can type any more.
    #[cfg(unix)]
    #[tokio::test]
    async fn exit_ends_the_shell_while_a_leftover_program_prints() {
        let mut t = start(Fake::default());
        assert!(matches!(t.next().await, Some(FromAgent::Started(_))));
        t.type_line("(while echo x; do sleep 0.2; done &); exit 4")
            .await;
        let ended = timeout(Duration::from_secs(20), t.next()).await;
        let Ok(Some(FromAgent::Ended(ended))) = ended else {
            panic!("{ended:?}");
        };
        assert_eq!(ended.exit_code, Some(4));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ends_while_the_shell_takes_no_input() {
        let mut t = start(Fake::default());
        t.started().await;
        t.type_line("stty raw -echo; echo ready-$((1+1)); sleep 1000")
            .await;
        t.see("ready-2").await;
        let to = t.to.take().unwrap();
        let input = || RemoteShellToAgent {
            message: Some(ToAgent::Input(vec![b'x'; CHUNK])),
        };
        // Until it takes no more.
        while let Ok(sent) = timeout(Duration::from_secs(1), to.send(Ok(input()))).await {
            sent.unwrap();
        }
        // What the Agent sees of a call that the Server ended.
        drop(t.from);
        timeout(Duration::from_secs(20), t.serving)
            .await
            .expect("the shell ended")
            .unwrap();
    }

    #[tokio::test]
    async fn everyone_signed_in_is_told_at_the_start_and_the_end() {
        let fake = Fake::default();
        *fake.people.lock().unwrap() = vec![person("1", "bob"), person("2", "bob")];
        let mut t = start(fake);
        assert_eq!(t.started().await, 1, "people, not sessions");
        // One leaves, and another comes, who is told as well.
        *t.notices.people.lock().unwrap() = vec![person("2", "bob"), person("3", "eve")];
        // Longer than NEW_PEOPLE_EVERY.
        let _ = timeout(Duration::from_secs(12), t.read_until(|_| false)).await;
        t.to = None;
        while t.from.recv().await.is_some() {}
        let notices = t.notices.clone();
        t.done().await;
        let shown = notices.shown.lock().unwrap();
        let sessions: Vec<_> = shown.iter().map(|(s, _)| s.join(",")).collect();
        assert_eq!(sessions, ["1,2", "3", "2,3"]);
        assert!(shown[0]
            .1
            .starts_with("ann opened a remote shell on this computer"));
        assert_eq!(shown[0].1, shown[1].1);
        assert!(shown[2]
            .1
            .starts_with("The remote shell opened by ann ended"));
    }

    #[tokio::test]
    async fn no_shell_runs_when_someone_cannot_be_told() {
        let broken = Fake::default();
        *broken.people.lock().unwrap() = vec![person("1", "bob")];
        broken.broken.store(true, Ordering::Relaxed);
        // Nobody may be signed in, but that isn't known.
        let unknown = Fake::default();
        unknown.unknown.store(true, Ordering::Relaxed);
        for fake in [broken, unknown] {
            let mut t = start(fake);
            match t.next().await {
                Some(FromAgent::Ended(ended)) => assert_eq!(ended.reason(), Reason::NoticeFailed),
                other => panic!("{other:?}"),
            }
            t.done().await;
        }
    }

    #[tokio::test]
    async fn a_required_prompt_needs_a_yes() {
        let bob = || Fake {
            people: Mutex::new(vec![
                person("1", "bob"),
                Person {
                    desktop: false,
                    ..person("2", "eve")
                },
            ]),
            ..Default::default()
        };
        for (answer, reason) in [
            (Some(Answer::No), Reason::Refused),
            (Some(Answer::None), Reason::NoAnswer),
            (None, Reason::CannotAsk),
        ] {
            let mut t = start_with(Fake { answer, ..bob() }, true);
            assert!(matches!(t.next().await, Some(FromAgent::Asking(_))));
            match t.next().await {
                Some(FromAgent::Ended(ended)) => assert_eq!(ended.reason(), reason),
                other => panic!("{other:?}"),
            }
            assert!(t.notices.shown.lock().unwrap().is_empty(), "nothing opened");
            t.done().await;
        }

        let mut t = start_with(
            Fake {
                answer: Some(Answer::Yes),
                ..bob()
            },
            true,
        );
        assert!(matches!(t.next().await, Some(FromAgent::Asking(_))));
        assert_eq!(t.started().await, 2, "all are still told");
        let asked = t.notices.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].0, ["1"], "only at a desktop");
        assert!(asked[0].1.starts_with("Allow ann to open a remote shell"));
        t.to = None;
        while t.from.recv().await.is_some() {}
        t.done().await;
    }

    #[tokio::test]
    async fn nothing_starts_when_the_operator_gives_up_on_a_prompt() {
        let mut t = start_with(
            Fake {
                people: Mutex::new(vec![person("1", "bob")]),
                never_answers: true,
                ..Default::default()
            },
            true,
        );
        assert!(matches!(t.next().await, Some(FromAgent::Asking(_))));
        drop(t.from);
        timeout(Duration::from_secs(5), t.serving)
            .await
            .expect("stops waiting")
            .unwrap();
        assert!(t.notices.shown.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_prompt_needs_someone_to_ask() {
        // Nobody signed in: nobody to protect.
        let mut t = start_with(Fake::default(), true);
        assert_eq!(t.started().await, 0);
        t.to = None;
        while t.from.recv().await.is_some() {}
        t.done().await;

        let at_a_terminal = Person {
            desktop: false,
            ..person("1", "bob")
        };
        let unknown = Fake::default();
        unknown.unknown.store(true, Ordering::Relaxed);
        let terminal = Fake {
            people: Mutex::new(vec![at_a_terminal]),
            ..Default::default()
        };
        for (fake, reason) in [
            (terminal, Reason::CannotAsk),
            (unknown, Reason::NoticeFailed),
        ] {
            let mut t = start_with(fake, true);
            match t.next().await {
                Some(FromAgent::Ended(ended)) => assert_eq!(ended.reason(), reason),
                other => panic!("{other:?}"),
            }
            t.done().await;
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_dll_planted_in_a_path_folder_is_not_loaded() {
        use windows_sys::Win32::Foundation::{ERROR_BAD_EXE_FORMAT, ERROR_MOD_NOT_FOUND};
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        let load = || {
            // SAFETY: the name is NUL-terminated.
            let dll = unsafe { LoadLibraryW(windows_sys::w!("valencermm-planted.dll")) };
            assert!(dll.is_null());
            std::io::Error::last_os_error().raw_os_error().unwrap() as u32
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("valencermm-planted.dll"), "not a DLL").unwrap();
        let mut path = std::env::var_os("PATH").unwrap();
        path.push(";");
        path.push(dir.path());
        std::env::set_var("PATH", path);
        assert_eq!(
            load(),
            ERROR_BAD_EXE_FORMAT,
            "found, without the protection"
        );
        restrict_dll_search().unwrap();
        assert_eq!(load(), ERROR_MOD_NOT_FOUND);
    }

    #[test]
    fn a_name_cannot_disguise_the_notice() {
        assert_eq!(shown_name("a\"$(id)`x`"), "a\"$(id)`x`"); // Never in a shell or script.
        assert_eq!(shown_name("a\nb\x1b[2J\u{202e}c\u{200b}"), "ab[2Jc");
        assert_eq!(shown_name(&"é".repeat(200)).chars().count(), 64);
        assert_eq!(shown_name(" \u{7}"), "An Operator");
    }

    #[test]
    fn sizes_stay_within_limits() {
        assert_eq!((size(0, 0).cols, size(0, 0).rows), (1, 1));
        let huge = size(u32::MAX, u32::MAX);
        assert_eq!((huge.cols, huge.rows), (500, 200));
    }
}
