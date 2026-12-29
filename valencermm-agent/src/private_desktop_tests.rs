use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::SystemTime;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::TlsAcceptor;

use super::*;

const X224: &[u8] = b"\x03\0\0\x0bconnect";
const HYBRID: [u8; 19] = [
    3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 2, 0, 0, 0,
];
const MARKER: &str = "secret-marker";

/// Accounts by name: `bob` and `carol`, in several spellings, and a group.
fn account(name: &str) -> Option<Account> {
    let (sid, user) = match name {
        "bob" => ("S-bob", true),
        "carol" | r".\carol" | r"DOMAIN\carol" | "carol@domain" => ("S-carol", true),
        "admins" => ("S-admins", false),
        _ => return None,
    };
    Some(Account {
        sid: sid.into(),
        user,
    })
}

#[derive(Clone, Copy, Default, PartialEq)]
enum SignOut {
    #[default]
    Works,
    Fails,
    Hangs,
}

#[derive(Default)]
struct Fake {
    deny: Mutex<(Option<u32>, Option<u32>)>,
    deny_fails: bool,
    sessions: Mutex<Vec<Session>>,
    host: bool,
    port: u16,
    disconnected: Mutex<Vec<u32>>,
    disconnect_fails: bool,
    signed_out: Mutex<Vec<u32>>,
    sign_out: Mutex<SignOut>,
    /// While set, a list of the sessions does not return, and `listing` counts those waiting.
    held: AtomicBool,
    listing: AtomicUsize,
    /// A list was held for longer than `HELD_AT_MOST`.
    overdue: AtomicBool,
    /// The sessions become these at the next list that is not held.
    then: Mutex<Option<Vec<Session>>>,
}

/// In real time, so that a relay that waits for the list fails the test instead of hanging it.
const HELD_AT_MOST: Duration = Duration::from_secs(5);

impl Fake {
    /// Holds the lists from now on, and returns once `count` of them wait.
    async fn hold(&self, count: usize) {
        self.held.store(true, Ordering::SeqCst);
        self.waiting(count).await;
    }

    async fn waiting(&self, count: usize) {
        while self.listing.load(Ordering::SeqCst) < count {
            assert!(!self.overdue.load(Ordering::SeqCst), "the list held all up");
            sleep(Duration::from_millis(10)).await;
        }
    }

    /// Lets the lists return. None may have been waited for until now.
    fn release(&self) {
        let overdue = self.overdue.load(Ordering::SeqCst);
        self.held.store(false, Ordering::SeqCst);
        assert!(!overdue, "the list held all up");
    }
}

impl Windows for Arc<Fake> {
    fn deny_connections(&self) -> anyhow::Result<(Option<u32>, Option<u32>)> {
        anyhow::ensure!(!self.deny_fails, "broken");
        Ok(*self.deny.lock().unwrap())
    }
    fn lookup(&self, name: &str) -> anyhow::Result<Option<Account>> {
        Ok(account(name))
    }
    fn sessions(&self) -> anyhow::Result<Vec<Session>> {
        if !self.held.load(Ordering::SeqCst) {
            if let Some(next) = self.then.lock().unwrap().take() {
                *self.sessions.lock().unwrap() = next;
            }
        } else {
            self.listing.fetch_add(1, Ordering::SeqCst);
            let from = std::time::Instant::now();
            while self.held.load(Ordering::SeqCst) {
                if from.elapsed() > HELD_AT_MOST {
                    self.overdue.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(self.sessions.lock().unwrap().clone())
    }
    fn session_host(&self) -> anyhow::Result<bool> {
        Ok(self.host)
    }
    fn rdp_port(&self) -> anyhow::Result<u16> {
        Ok(self.port)
    }
    fn disconnect(&self, session: u32) -> anyhow::Result<()> {
        anyhow::ensure!(!self.disconnect_fails, "broken");
        self.disconnected.lock().unwrap().push(session);
        Ok(())
    }
    fn sign_out(&self, session: u32) -> anyhow::Result<()> {
        match *self.sign_out.lock().unwrap() {
            SignOut::Works => {}
            SignOut::Fails => anyhow::bail!("broken"),
            // Longer than it is waited for, in the paused time of the test.
            SignOut::Hangs => std::thread::sleep(Duration::from_millis(300)),
        }
        self.signed_out.lock().unwrap().push(session);
        self.sessions.lock().unwrap().retain(|s| s.id != session);
        Ok(())
    }
}

#[derive(Default)]
struct People {
    signed_in: Mutex<Vec<Person>>,
    answer: Option<Answer>,
    notice_fails: bool,
    shown: Mutex<Vec<(Vec<String>, String)>>,
    asked: Mutex<Vec<Vec<String>>>,
    /// While set, listing the people or telling them does not return, and `waiting` counts it.
    hold_list: AtomicBool,
    hold_notify: AtomicBool,
    waiting: AtomicUsize,
}

impl People {
    async fn pause(&self, held: &AtomicBool) {
        if held.load(Ordering::SeqCst) {
            self.waiting.fetch_add(1, Ordering::SeqCst);
            while held.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(5)).await;
            }
        }
    }

    async fn waits(&self) {
        while self.waiting.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    }
}

fn ids(people: &[Person]) -> Vec<String> {
    people.iter().map(|p| p.session.clone()).collect()
}

impl Notices for Arc<People> {
    async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
        self.pause(&self.hold_list).await;
        Ok(self.signed_in.lock().unwrap().clone())
    }
    async fn notify(&self, people: &[Person], text: &str) -> anyhow::Result<()> {
        self.pause(&self.hold_notify).await;
        anyhow::ensure!(!self.notice_fails, "broken");
        self.shown.lock().unwrap().push((ids(people), text.into()));
        Ok(())
    }
    async fn ask(&self, people: &[Person], _: &str) -> anyhow::Result<Answer> {
        self.asked.lock().unwrap().push(ids(people));
        self.answer.context("cannot ask")
    }
}

fn person(id: u32) -> Person {
    Person {
        session: id.to_string(),
        user: format!("user{id}"),
        desktop: true,
    }
}

/// A connected session of `sid`, not at the screen.
fn windows_session(id: u32, sid: &str) -> Session {
    Session {
        id,
        signed_in: 100 + i64::from(id),
        connected_at: 1000,
        sid: Some(sid.into()),
        console: false,
        connected: true,
        disconnected_for: None,
        idle_for: None,
    }
}

/// A Remote Desktop service on loopback that answers `confirm`, does TLS and echoes. Also counts
/// the connections it got.
async fn service(confirm: [u8; 19]) -> (u16, Arc<AtomicUsize>) {
    let cert = rcgen::generate_simple_self_signed(vec!["rdp".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        loop {
            let (mut tcp, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut request = [0; X224.len()];
                tcp.read_exact(&mut request).await.unwrap();
                assert_eq!(request, X224);
                tcp.write_all(&confirm).await.unwrap();
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buffer = [0; 1024];
                while let Ok(n @ 1..) = tls.read(&mut buffer).await {
                    if &buffer[..n] == b"close" {
                        return;
                    }
                    tls.write_all(&buffer[..n]).await.unwrap();
                    tls.flush().await.unwrap();
                }
            });
        }
    });
    (port, count)
}

struct Rig {
    windows: Arc<Fake>,
    people: Arc<People>,
    desktops: Arc<Desktops<Arc<Fake>>>,
    connections: Arc<AtomicUsize>,
    dir: tempfile::TempDir,
}

async fn rig(change: impl FnOnce(&mut Fake, &mut People)) -> Rig {
    rig_answering(HYBRID, change).await
}

async fn rig_answering(confirm: [u8; 19], change: impl FnOnce(&mut Fake, &mut People)) -> Rig {
    let (port, connections) = service(confirm).await;
    let mut windows = Fake {
        deny: Mutex::new((None, Some(0))),
        port,
        ..Default::default()
    };
    let mut people = People::default();
    change(&mut windows, &mut people);
    let (windows, people) = (Arc::new(windows), Arc::new(people));
    let dir = tempfile::tempdir().unwrap();
    let desktops = Desktops::new(dir.path(), windows.clone());
    Rig {
        windows,
        people,
        desktops,
        connections,
        dir,
    }
}

struct Call {
    to: Option<mpsc::Sender<Result<RemoteDesktopToAgent, Status>>>,
    from: mpsc::Receiver<RemoteDesktopFromAgent>,
    serving: JoinHandle<()>,
}

fn request_for(account: &str) -> RemoteDesktopRequest {
    RemoteDesktopRequest {
        id: "1".into(),
        operator_username: "ann".into(),
        operator_id: "ann-id".into(),
        account: account.into(),
        ..Default::default()
    }
}

/// The client's first request, naming somewhere else.
fn first_request() -> Vec<u8> {
    let pdu = RDCleanPathPdu::new_request(
        X224.to_vec(),
        "192.0.2.1:9".into(),
        MARKER.into(),
        Some(MARKER.into()),
    );
    pdu.unwrap().to_der().unwrap()
}

impl Rig {
    fn open(&self, req: RemoteDesktopRequest) -> Call {
        let (to, inbound) = mpsc::channel(8);
        let (tx, from) = mpsc::channel(1);
        let (desktops, people) = (self.desktops.clone(), self.people.clone());
        let serving = tokio::spawn(async move {
            desktops
                .serve(&req, ReceiverStream::new(inbound), tx, people, true)
                .await;
        });
        Call {
            to: Some(to),
            from,
            serving,
        }
    }

    fn add(&self, session: Session) {
        self.windows.sessions.lock().unwrap().push(session);
    }

    fn change(&self, id: u32, change: impl FnOnce(&mut Session)) {
        let mut sessions = self.windows.sessions.lock().unwrap();
        change(sessions.iter_mut().find(|s| s.id == id).unwrap());
    }

    /// Carol's desktop, up to a relay whose session has been identified as `id`.
    async fn relaying(&self, id: u32) -> Call {
        let mut call = self.open(request_for("carol"));
        call.answered().await;
        self.add(windows_session(id, "S-carol"));
        self.identified(id).await;
        call
    }

    /// The lines of `private-desktops.log`, each without its time.
    fn recorded(&self) -> Vec<String> {
        let log = std::fs::read_to_string(self.dir.path().join("private-desktops.log"));
        let line = |line: &str| {
            let (time, what) = line.split_once(' ').expect("a time");
            assert!(time.len() == 20 && time.ends_with('Z'), "{time}");
            what.to_string()
        };
        log.unwrap_or_default().lines().map(line).collect()
    }

    async fn identified(&self, id: u32) {
        for _ in 0..200 {
            if self.desktops.load().iter().any(|e| e.session == id)
                && self.desktops.connecting.try_lock().is_ok()
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
        panic!("session {id} was not identified");
    }
}

impl Call {
    async fn next(&mut self) -> Option<FromAgent> {
        // Long, for the tests that pause the time.
        let next = timeout(Duration::from_secs(3 * 60 * 60), self.from.recv()).await;
        next.expect("in time").map(|m| m.message.expect("one"))
    }

    async fn started(&mut self) {
        assert!(matches!(self.next().await, Some(FromAgent::Started(_))));
    }

    async fn ends(&mut self, reason: Reason) -> bool {
        match self.next().await {
            Some(FromAgent::Ended(e)) => {
                assert_eq!(e.reason(), reason);
                e.signed_out
            }
            other => panic!("{reason:?} expected, not {other:?}"),
        }
    }

    /// Its end while Windows does not answer, and after how many seconds. Pauses the time, which
    /// does not advance by itself during a blocking call.
    async fn ends_unanswered(&mut self) -> (Ended, u64) {
        tokio::time::pause();
        let began = Instant::now();
        loop {
            match self.from.try_recv().map(|m| m.message) {
                Ok(Some(FromAgent::Ended(ended))) => return (ended, began.elapsed().as_secs()),
                Ok(other) => panic!("an end expected, not {other:?}"),
                Err(_) => tokio::time::advance(Duration::from_secs(1)).await,
            }
            assert!(began.elapsed().as_secs() < 300, "it does not end");
        }
    }

    async fn send(&self, message: ToAgent) {
        let message = RemoteDesktopToAgent {
            message: Some(message),
        };
        self.to.as_ref().unwrap().send(Ok(message)).await.unwrap();
    }

    async fn input(&self, bytes: &[u8]) {
        self.send(ToAgent::Input(bytes.to_vec())).await;
    }

    async fn output(&mut self) -> Vec<u8> {
        match self.next().await {
            Some(FromAgent::Output(bytes)) => bytes,
            other => panic!("output expected, not {other:?}"),
        }
    }

    /// Sends the request and takes the answer.
    async fn answered(&mut self) -> RDCleanPathPdu {
        self.started().await;
        let request = first_request();
        let (head, tail) = request.split_at(3);
        self.input(head).await;
        self.input(tail).await;
        RDCleanPathPdu::from_der(&self.output().await).unwrap()
    }
}

#[test]
fn only_server_2022_and_2025_offer_it() {
    for (windows, server, build, expected) in [
        (true, true, 20348, true),
        (true, true, 26100, true),
        (true, false, 26100, false),
        (true, false, 19045, false),
        (true, false, 22631, false),
        (true, true, 14393, false),
        (true, true, 17763, false),
        // Linux and macOS.
        (false, true, 20348, false),
        (false, false, 26100, false),
    ] {
        assert_eq!(
            offered(windows, server, build),
            expected,
            "{windows} {server} {build}"
        );
    }
}

#[tokio::test]
async fn it_does_not_start_where_it_is_not_offered() {
    let rig = rig(|_, _| {}).await;
    let (to, inbound) = mpsc::channel(1);
    let (tx, mut from) = mpsc::channel(1);
    let req = request_for("carol");
    let people = rig.people.clone();
    rig.desktops
        .serve(&req, ReceiverStream::new(inbound), tx, people, false)
        .await;
    drop(to);
    let ended = Ended {
        reason: Reason::StartFailed.into(),
        signed_out: false,
    };
    assert_eq!(from.recv().await, Some(message(FromAgent::Ended(ended))));
}

#[tokio::test]
async fn every_refusal_ends_with_its_reason_and_connects_nowhere() {
    type Change = fn(&mut Fake, &mut People);
    fn someone(w: &mut Fake, p: &mut People) {
        w.sessions = Mutex::new(vec![windows_session(3, "S-bob")]);
        p.signed_in = Mutex::new(vec![person(3)]);
    }
    let long = "a".repeat(257);
    let off = Reason::RemoteDesktopOff;
    let cases: Vec<(&str, bool, Reason, Change)> = vec![
        ("carol", false, off, |w, _| {
            w.deny = Mutex::new((None, Some(1)))
        }),
        ("carol", false, off, |w, _| {
            w.deny = Mutex::new((Some(1), Some(0)))
        }),
        ("carol", false, off, |w, _| {
            w.deny = Mutex::new((None, None))
        }),
        ("carol", false, off, |w, _| w.deny_fails = true),
        ("", false, Reason::UnknownAccount, |_, _| {}),
        (&long, false, Reason::UnknownAccount, |_, _| {}),
        ("car\nol", false, Reason::UnknownAccount, |_, _| {}),
        ("car\u{200b}ol", false, Reason::UnknownAccount, |_, _| {}),
        ("car\u{202e}ol", false, Reason::UnknownAccount, |_, _| {}),
        ("car\u{3164}ol", false, Reason::UnknownAccount, |_, _| {}),
        ("nobody", false, Reason::UnknownAccount, |_, _| {}),
        ("admins", false, Reason::UnknownAccount, |_, _| {}),
        ("bob", false, Reason::AccountInUse, someone),
        ("carol", false, Reason::AccountInUse, |w, _| {
            let unknown = Session {
                sid: None,
                ..windows_session(3, "")
            };
            w.sessions = Mutex::new(vec![unknown]);
        }),
        ("carol", false, Reason::NoFreeSession, |w, _| {
            let sessions = vec![windows_session(3, "S-bob"), windows_session(4, "S-dan")];
            w.sessions = Mutex::new(sessions);
        }),
        ("carol", true, Reason::Refused, |w, p| {
            someone(w, p);
            p.answer = Some(Answer::No);
        }),
        ("carol", true, Reason::NoAnswer, |w, p| {
            someone(w, p);
            p.answer = Some(Answer::None);
        }),
        ("carol", true, Reason::NoticeFailed, someone),
        ("carol", false, Reason::NoticeFailed, |w, p| {
            someone(w, p);
            p.notice_fails = true;
        }),
    ];
    for (account, prompt, reason, change) in cases {
        let rig = rig(change).await;
        let mut call = rig.open(RemoteDesktopRequest {
            prompt,
            ..request_for(account)
        });
        if prompt {
            assert!(matches!(call.next().await, Some(FromAgent::Asking(_))));
        }
        assert!(!call.ends(reason).await);
        assert_eq!(rig.connections.load(Ordering::SeqCst), 0, "{account:?}");
    }
}

/// Bob's session at the computer's screen.
fn at_screen() -> Session {
    Session {
        console: true,
        ..windows_session(1, "S-bob")
    }
}

fn disconnected(session: Session) -> Session {
    Session {
        connected: false,
        disconnected_for: Some(Duration::from_secs(60)),
        ..session
    }
}

#[tokio::test]
async fn two_connected_sessions_leave_no_place_without_the_session_host_role() {
    let dan = || windows_session(3, "S-dan");
    for (host, sessions, free) in [
        (false, vec![at_screen(), dan()], false),
        (false, vec![dan(), windows_session(4, "S-eve")], false),
        (false, vec![at_screen(), disconnected(dan())], true),
        (false, vec![disconnected(at_screen()), dan()], true),
        (true, vec![at_screen(), dan()], true),
    ] {
        let rig = rig(|w, _| {
            w.host = host;
            w.sessions = Mutex::new(sessions);
        })
        .await;
        let mut call = rig.open(request_for("carol"));
        if free {
            call.started().await;
        } else {
            call.ends(Reason::NoFreeSession).await;
            assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn going_back_to_the_own_session_needs_a_place_only_if_it_is_disconnected() {
    for connected in [true, false] {
        let rig = rig(|w, _| {
            let own = windows_session(5, "S-carol");
            let own = if connected { own } else { disconnected(own) };
            let mut sessions = vec![at_screen(), own];
            if !connected {
                sessions.push(windows_session(3, "S-dan"));
            }
            w.sessions = Mutex::new(sessions);
        })
        .await;
        rig.desktops.update(|e| e.push(remembered()));
        let mut call = rig.open(request_for("carol"));
        if connected {
            call.started().await;
        } else {
            call.ends(Reason::NoFreeSession).await;
        }
    }
}

#[tokio::test]
async fn the_last_place_taken_after_started_is_seen_before_connecting() {
    let rig = rig(|w, _| w.sessions = Mutex::new(vec![at_screen()])).await;
    let mut call = rig.open(request_for("carol"));
    call.started().await;
    rig.add(windows_session(3, "S-dan"));
    call.input(&first_request()).await;
    call.ends(Reason::NoFreeSession).await;
    assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn every_spelling_of_a_signed_in_account_is_refused() {
    for name in ["carol", r".\carol", r"DOMAIN\carol", "carol@domain"] {
        let rig = rig(|w, _| {
            w.sessions = Mutex::new(vec![windows_session(3, "S-carol")]);
        })
        .await;
        let mut call = rig.open(request_for(name));
        call.ends(Reason::AccountInUse).await;
    }
}

#[tokio::test]
async fn only_the_operators_own_session_is_accepted() {
    for (operator, accepted) in [("ann-id", true), ("zed-id", false)] {
        let rig = rig(|w, p| {
            w.sessions = Mutex::new(vec![windows_session(3, "S-carol")]);
            p.signed_in = Mutex::new(vec![person(3)]);
            p.answer = Some(Answer::No);
        })
        .await;
        rig.desktops.update(|e| {
            e.push(Entry {
                session: 3,
                signed_in: 103,
                connected_at: 1000,
                sid: "S-carol".into(),
                operator: operator.into(),
            })
        });
        // Not asked either: nobody else is signed in.
        let mut call = rig.open(RemoteDesktopRequest {
            prompt: true,
            ..request_for("carol")
        });
        if accepted {
            call.started().await;
            assert!(rig.people.asked.lock().unwrap().is_empty());
            assert!(rig.people.shown.lock().unwrap().is_empty());
        } else {
            call.ends(Reason::AccountInUse).await;
        }
    }
}

#[tokio::test]
async fn a_locked_person_is_told_at_both_ends_and_asked_if_need_be() {
    let locked = |w: &mut Fake, p: &mut People| {
        w.sessions = Mutex::new(vec![windows_session(3, "S-bob")]);
        p.signed_in = Mutex::new(vec![person(3)]);
        // Nobody answers on a locked screen.
        p.answer = Some(Answer::None);
    };
    let first = rig(locked).await;
    let mut call = first.open(request_for("carol"));
    match call.next().await {
        Some(FromAgent::Started(s)) => assert_eq!(s.people_notified, 1),
        other => panic!("{other:?}"),
    }
    call.to = None;
    assert_eq!(call.next().await, None);
    call.serving.await.unwrap();
    let shown = first.people.shown.lock().unwrap().clone();
    let texts: Vec<_> = shown.iter().map(|(_, text)| text.as_str()).collect();
    let (start, end) = (texts[0], texts[1]);
    assert!(
        start.starts_with("ann opened a separate desktop on this computer through ValenceRMM at ")
    );
    assert!(start.ends_with(". They cannot see your screen."), "{start}");
    assert!(end.starts_with("The separate desktop opened by ann ended at "));
    assert_eq!(texts.len(), 2);

    let second = rig(locked).await;
    let mut call = second.open(RemoteDesktopRequest {
        prompt: true,
        ..request_for("carol")
    });
    assert!(matches!(call.next().await, Some(FromAgent::Asking(_))));
    call.ends(Reason::NoAnswer).await;

    let third = rig(|_, _| {}).await;
    let mut call = third.open(RemoteDesktopRequest {
        prompt: true,
        ..request_for("carol")
    });
    call.started().await;
    assert!(third.people.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn it_relays_to_the_loopback_port_whatever_the_request_names() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    let response = call.answered().await;
    assert_eq!(rig.connections.load(Ordering::SeqCst), 1);
    assert_eq!(response.server_addr.as_deref(), Some("127.0.0.1"));
    let confirm = response.x224_connection_pdu.unwrap();
    assert_eq!(confirm.as_bytes(), HYBRID);
    assert_eq!(response.server_cert_chain.unwrap().len(), 1);
    call.input(MARKER.as_bytes()).await;
    assert_eq!(call.output().await, MARKER.as_bytes());
}

#[tokio::test]
async fn a_bad_request_never_connects() {
    let mut extra = first_request();
    extra.push(0);
    let mut huge = vec![0x30, 0x82, 0xff, 0xff];
    huge.resize(REQUEST_LIMIT + 1, 0);
    let malformed = format!("nonsense {MARKER}").into_bytes();
    for bytes in [malformed, huge, extra] {
        assert_eq!(request(&bytes), Err(()));
        let rig = rig(|_, _| {}).await;
        let mut call = rig.open(request_for("carol"));
        call.started().await;
        call.input(&bytes).await;
        call.ends(Reason::SignInFailed).await;
        assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn no_request_in_thirty_seconds_fails_the_sign_in() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.started().await;
    let began = Instant::now();
    call.ends(Reason::SignInFailed).await;
    assert_eq!(began.elapsed().as_secs(), 30);
}

#[tokio::test]
async fn network_level_authentication_is_required() {
    // Standard RDP security, plain TLS and a refusal of the negotiation.
    for (kind, protocol) in [(2, 0), (2, 1), (3, 5)] {
        let mut confirm = HYBRID;
        (confirm[11], confirm[15]) = (kind, protocol);
        assert!(!selects_nla(&confirm));
        let rig = rig_answering(confirm, |_, _| {}).await;
        let mut call = rig.open(request_for("carol"));
        call.started().await;
        call.input(&first_request()).await;
        // Nothing is relayed first.
        call.ends(Reason::SignInFailed).await;
        let error = connect(rig.windows.port, X224).await.unwrap_err();
        assert!(!format!("{error:#}").contains(MARKER));
    }
    let mut early = HYBRID;
    early[15] = 8;
    assert!(selects_nla(&early) && selects_nla(&HYBRID));
}

#[tokio::test]
async fn no_session_in_a_minute_fails_the_sign_in() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    tokio::time::pause();
    let began = Instant::now();
    call.ends(Reason::SignInFailed).await;
    assert!((55..=65).contains(&began.elapsed().as_secs()));
}

#[tokio::test]
async fn windows_closing_means_a_failed_sign_in_or_a_person_who_left() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.relaying(5).await;
    call.input(b"close").await;
    call.ends(Reason::PersonLeft).await;

    let mut call = rig.open(request_for("bob"));
    call.answered().await;
    call.input(b"close").await;
    call.ends(Reason::SignInFailed).await;
}

#[tokio::test]
async fn the_second_desktop_waits_for_the_first_session() {
    let rig = rig(|w, _| w.host = true).await;
    let mut first = rig.open(request_for("carol"));
    first.answered().await;
    let mut second = rig.open(request_for("bob"));
    second.started().await;
    second.input(&first_request()).await;
    sleep(Duration::from_secs(1)).await;
    assert_eq!(rig.connections.load(Ordering::SeqCst), 1);
    rig.add(windows_session(5, "S-carol"));
    second.output().await;
    assert_eq!(rig.connections.load(Ordering::SeqCst), 2);
    rig.add(windows_session(6, "S-bob"));
    rig.identified(6).await;
    assert!(rig.windows.disconnected.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_goes_on_while_windows_does_not_list_its_sessions() {
    let rig = rig(|w, _| w.host = true).await;
    let mut running = rig.relaying(5).await;
    let mut signing_in = rig.open(request_for("bob"));
    signing_in.answered().await;
    rig.windows.hold(2).await;
    // Windows lists nothing until it has the client's answer.
    for call in [&mut signing_in, &mut running] {
        call.input(b"answer").await;
        assert_eq!(call.output().await, b"answer");
    }
    rig.add(windows_session(6, "S-bob"));
    rig.windows.release();
    rig.identified(6).await;
}

#[tokio::test]
async fn the_sign_in_limit_holds_when_windows_never_lists_its_sessions() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.hold(1).await;
    let (ended, after) = call.ends_unanswered().await;
    assert_eq!(ended.reason(), Reason::SignInFailed);
    assert!((55..=70).contains(&after), "{after}");
    call.serving.await.unwrap();
    assert!(rig.desktops.live.lock().unwrap().1.is_empty());
    // What it opened is still remembered, and is no claim.
    rig.add(windows_session(5, "S-carol"));
    rig.windows.release();
    rig.identified(5).await;
    assert!(rig.desktops.live.lock().unwrap().1.is_empty());
}

#[tokio::test]
async fn a_disconnect_after_a_late_answer_is_recorded() {
    let rig = rig(|_, _| {}).await;
    let log = rig.dir.path().join("private-desktops.log");
    // Of an earlier run of the Agent.
    std::fs::write(&log, "2026-01-01T00:00:00Z earlier\n").unwrap();
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.hold(1).await;
    let (ended, _) = call.ends_unanswered().await;
    assert_eq!(ended.reason(), Reason::SignInFailed);
    assert!(rig.windows.disconnected.lock().unwrap().is_empty());
    rig.add(windows_session(5, "S-bob"));
    rig.windows.release();
    for _ in 0..200 {
        if rig.recorded().len() > 1 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(*rig.windows.disconnected.lock().unwrap(), [5]);
    assert_eq!(rig.recorded(), ["earlier", "disconnected session 5"]);
}

#[tokio::test]
async fn a_failed_last_check_is_recorded() {
    let rig = rig(|w, _| w.disconnect_fails = true).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.add(windows_session(4, "S-bob"));
    call.ends(Reason::SignInFailed).await;
    assert_eq!(
        rig.recorded(),
        ["session check failed: cannot disconnect session 4: broken"]
    );
}

#[tokio::test]
async fn an_unwritable_log_does_not_stop_a_disconnect() {
    let rig = rig(|_, _| {}).await;
    std::fs::create_dir(rig.dir.path().join("private-desktops.log")).unwrap();
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.add(windows_session(4, "S-bob"));
    call.ends(Reason::AccountInUse).await;
    assert_eq!(*rig.windows.disconnected.lock().unwrap(), [4]);
}

#[tokio::test]
async fn end_is_answered_when_windows_never_lists_its_sessions() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.relaying(5).await;
    rig.windows.hold(1).await;
    call.send(ToAgent::End(true)).await;
    let (ended, after) = call.ends_unanswered().await;
    assert!(!ended.signed_out);
    // The Server waits 40 seconds.
    assert!(after < 40, "{after}");
    rig.windows.release();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_given_up_during_its_checks_leaves_no_claim() {
    // At the first checks, and at those before connecting.
    for started in [false, true] {
        let rig = rig(|_, _| {}).await;
        let mut call;
        if started {
            call = rig.open(request_for("carol"));
            call.started().await;
            rig.windows.held.store(true, Ordering::SeqCst);
            call.input(&first_request()).await;
        } else {
            rig.windows.held.store(true, Ordering::SeqCst);
            call = rig.open(request_for("carol"));
        }
        rig.windows.waiting(1).await;
        drop(call.from);
        call.serving.await.unwrap();
        assert!(rig.desktops.live.lock().unwrap().1.is_empty());
        rig.windows.release();
        // The list returns to nobody.
        sleep(Duration::from_millis(100)).await;
        assert!(rig.desktops.live.lock().unwrap().1.is_empty());
        assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn a_second_desktop_takes_over_the_operators_own_session() {
    let rig = rig(|w, _| w.host = true).await;
    let _first = rig.relaying(5).await;
    let mut second = rig.open(request_for("carol"));
    second.answered().await;
    // Windows hands the session over.
    rig.windows.sessions.lock().unwrap()[0].connected_at = 2000;
    for _ in 0..100 {
        if rig.desktops.load()[0].connected_at == 2000 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rig.desktops.load()[0].connected_at, 2000);
    assert!(rig.windows.disconnected.lock().unwrap().is_empty());
}

#[tokio::test]
async fn another_desktops_session_is_disconnected_when_this_one_reaches_it() {
    let rig = rig(|w, _| w.host = true).await;
    let _theirs = rig.relaying(5).await;
    // Zed signs in as Carol, though he asked for Bob, and Windows hands him her desktop.
    let mut call = rig.open(RemoteDesktopRequest {
        operator_id: "zed-id".into(),
        ..request_for("bob")
    });
    call.answered().await;
    rig.windows.sessions.lock().unwrap()[0].connected_at = 2000;
    call.ends(Reason::AccountInUse).await;
    assert_eq!(*rig.windows.disconnected.lock().unwrap(), [5]);
}

#[tokio::test]
async fn a_session_that_was_not_approved_is_disconnected() {
    // A pre-existing session that reconnects, and a new one of someone else.
    for reconnects in [true, false] {
        for ends_first in [true, false] {
            let rig = rig(|w, _| {
                w.host = true;
                let away = Session {
                    connected: false,
                    ..windows_session(3, "S-bob")
                };
                w.sessions = Mutex::new(vec![away]);
            })
            .await;
            let mut call = rig.open(request_for("carol"));
            call.answered().await;
            if reconnects {
                let mut sessions = rig.windows.sessions.lock().unwrap();
                (sessions[0].connected, sessions[0].connected_at) = (true, 2000);
            } else {
                rig.add(windows_session(4, "S-bob"));
            }
            if ends_first {
                // Before the next look.
                call.send(ToAgent::Input(b"close".to_vec())).await;
            }
            call.ends(Reason::AccountInUse).await;
            let id = if reconnects { 3 } else { 4 };
            assert_eq!(*rig.windows.disconnected.lock().unwrap(), [id]);
            assert_eq!(rig.recorded(), [format!("disconnected session {id}")]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let log = std::fs::metadata(rig.dir.path().join("private-desktops.log")).unwrap();
                assert_eq!(log.permissions().mode() & 0o777, 0o600);
            }
            assert!(rig.desktops.load().is_empty());
        }
    }
}

#[tokio::test]
async fn a_dropped_call_still_remembers_the_session_it_opened() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    call.to = None;
    rig.add(windows_session(5, "S-carol"));
    call.serving.await.unwrap();
    assert_eq!(rig.desktops.load()[0].session, 5);
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn end_signs_out_and_says_whether_windows_confirmed() {
    for (how, confirmed) in [(SignOut::Works, true), (SignOut::Fails, false)] {
        let rig = rig(|_, _| {}).await;
        *rig.windows.sign_out.lock().unwrap() = how;
        let mut call = rig.relaying(5).await;
        call.send(ToAgent::End(true)).await;
        assert_eq!(call.ends(Reason::Unspecified).await, confirmed);
        assert_eq!(rig.desktops.load().is_empty(), confirmed);
    }

    let rig = rig(|_, _| {}).await;
    *rig.windows.sign_out.lock().unwrap() = SignOut::Hangs;
    rig.add(Session {
        disconnected_for: Some(DISCONNECTED),
        connected: false,
        ..windows_session(5, "S-carol")
    });
    let entry = remembered();
    rig.desktops.update(|e| e.push(entry.clone()));
    tokio::time::pause();
    let desktops = rig.desktops.clone();
    let signing = tokio::spawn(async move { desktops.sign_out(&entry, false, None).await });
    tokio::task::yield_now().await;
    tokio::time::advance(SIGN_OUT_WITHIN + Duration::from_secs(1)).await;
    assert!(!signing.await.unwrap());
}

#[tokio::test]
async fn end_before_any_session_signs_nothing_out() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.started().await;
    call.send(ToAgent::End(true)).await;
    assert!(!call.ends(Reason::Unspecified).await);
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn thirty_minutes_without_input_only_disconnects() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.relaying(5).await;
    tokio::time::pause();
    let began = Instant::now();
    call.ends(Reason::Idle).await;
    assert!((29 * 60..=31 * 60).contains(&began.elapsed().as_secs()));
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    assert_eq!(rig.desktops.load().len(), 1);
}

#[tokio::test]
async fn a_session_that_disappears_is_a_person_who_left() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.relaying(5).await;
    rig.windows.sessions.lock().unwrap().clear();
    call.ends(Reason::PersonLeft).await;
}

/// The entry of `windows_session(5, "S-carol")`.
fn remembered() -> Entry {
    Entry {
        session: 5,
        signed_in: 105,
        connected_at: 1000,
        sid: "S-carol".into(),
        operator: "ann-id".into(),
    }
}

#[tokio::test]
async fn a_disconnected_session_is_signed_out_after_an_hour() {
    let rig = rig(|_, _| {}).await;
    let away = |for_: u64| Session {
        connected: false,
        disconnected_for: Some(Duration::from_secs(for_)),
        ..windows_session(5, "S-carol")
    };
    rig.add(away(60 * 60 - 1));
    rig.desktops.update(|e| e.push(remembered()));
    // As after a restart: from the file alone.
    let restarted = Desktops::new(rig.dir.path(), rig.windows.clone());
    restarted.sweep().await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    *rig.windows.sessions.lock().unwrap() = vec![away(60 * 60)];
    restarted.sweep().await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(restarted.load().is_empty());
}

#[tokio::test]
async fn a_session_that_is_no_longer_the_remembered_one_is_left_alone() {
    let away = Session {
        connected: false,
        disconnected_for: Some(DISCONNECTED),
        ..windows_session(5, "S-carol")
    };
    // The id was used again, or someone else connected to it since.
    for changed in [
        Session {
            signed_in: 999,
            ..away.clone()
        },
        Session {
            sid: Some("S-bob".into()),
            ..away.clone()
        },
        Session {
            connected_at: 2000,
            ..away.clone()
        },
    ] {
        let rig = rig(|_, _| {}).await;
        rig.add(changed);
        rig.desktops.update(|e| e.push(remembered()));
        assert!(!rig.desktops.sign_out(&remembered(), false, None).await);
        rig.desktops.update(|e| e.push(remembered()));
        rig.desktops.sweep().await;
        assert!(rig.windows.signed_out.lock().unwrap().is_empty());
        assert!(rig.desktops.load().is_empty());
    }
}

#[tokio::test]
async fn an_unreadable_memory_signs_nothing_out() {
    let rig = rig(|_, _| {}).await;
    std::fs::write(rig.dir.path().join(FILE), "not json").unwrap();
    rig.add(Session {
        connected: false,
        disconnected_for: Some(DISCONNECTED),
        ..windows_session(5, "S-carol")
    });
    rig.desktops.sweep().await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    rig.open(request_for("carol"))
        .ends(Reason::AccountInUse)
        .await;
}

/// A desktop ended by **End** while the session list is held, so that only the late look can
/// find its session, 5.
async fn ended_before_identified(rig: &Rig) {
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.held.store(true, Ordering::SeqCst);
    rig.add(windows_session(5, "S-carol"));
    rig.windows.waiting(1).await;
    call.send(ToAgent::End(true)).await;
    let (ended, after) = call.ends_unanswered().await;
    assert!(!ended.signed_out);
    // The Server waits 40 seconds.
    assert!(after < 40, "{after}");
    tokio::time::resume();
    // The abandoned watch's list and the late look's.
    rig.windows.waiting(2).await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    // Windows shows the Agent's own disconnect.
    rig.change(5, |s| s.connected = false);
}

/// Releases the held list and waits for the late look and what follows it.
async fn late_look(rig: &Rig) {
    rig.windows.release();
    let done = rig.desktops.connecting.lock();
    drop(timeout(Duration::from_secs(5), done).await.expect("done"));
    assert!(!rig.windows.overdue.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_session_found_after_end_was_answered_is_signed_out() {
    let rig = rig(|_, _| {}).await;
    ended_before_identified(&rig).await;
    late_look(&rig).await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn a_late_look_that_then_fails_still_signs_out() {
    let rig = rig(|w, _| w.disconnect_fails = true).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.held.store(true, Ordering::SeqCst);
    rig.add(windows_session(5, "S-carol"));
    rig.add(windows_session(6, "S-bob"));
    rig.windows.waiting(1).await;
    call.send(ToAgent::End(true)).await;
    assert!(!call.ends_unanswered().await.0.signed_out);
    tokio::time::resume();
    rig.windows.waiting(2).await;
    rig.change(5, |s| s.connected = false);
    late_look(&rig).await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
}

#[tokio::test]
async fn a_session_connected_to_since_the_late_look_is_left_alone() {
    let rig = rig(|_, _| {}).await;
    ended_before_identified(&rig).await;
    // Somebody connected and left again.
    let since = Session {
        connected: false,
        connected_at: windows_session(5, "S-carol").connected_at + 1,
        ..windows_session(5, "S-carol")
    };
    // The late look's list is held already, so the change shows first to the sign-out's.
    *rig.windows.then.lock().unwrap() = Some(vec![since]);
    late_look(&rig).await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn a_session_connected_to_before_the_late_look_is_left_alone() {
    let rig = rig(|_, _| {}).await;
    ended_before_identified(&rig).await;
    let since = windows_session(5, "S-carol").connected_at + 1;
    rig.change(5, |s| (s.connected, s.connected_at) = (true, since));
    late_look(&rig).await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    assert_eq!(rig.desktops.load()[0].connected_at, since);
}

/// The real clock as Windows stamps a connection: 100 ns units since 1601.
fn clock_as_filetime() -> i64 {
    let unix = SystemTime::UNIX_EPOCH.elapsed().unwrap();
    (unix.as_secs() as i64 + 11_644_473_600) * 10_000_000 + i64::from(unix.subsec_nanos() / 100)
}

#[tokio::test]
async fn a_session_connected_to_after_the_close_and_left_is_not_signed_out_by_a_late_end() {
    let rig = rig(|_, _| {}).await;
    ended_before_identified(&rig).await;
    let after = clock_as_filetime();
    rig.change(5, |s| s.connected_at = after);
    late_look(&rig).await;
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    assert_eq!(rig.desktops.load().len(), 1);

    rig.change(5, |s| s.disconnected_for = Some(DISCONNECTED));
    rig.desktops.sweep().await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn a_session_connected_before_the_close_is_signed_out_by_a_late_end() {
    let rig = rig(|_, _| {}).await;
    // A second back, so that a coarse clock cannot make it the moment of the close.
    let before = clock_as_filetime() - 10_000_000;
    ended_before_identified(&rig).await;
    rig.change(5, |s| s.connected_at = before);
    late_look(&rig).await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn a_session_connected_to_after_the_close_is_not_signed_out_by_an_end_answered_in_time() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.held.store(true, Ordering::SeqCst);
    rig.add(windows_session(5, "S-carol"));
    rig.windows.waiting(1).await;
    call.send(ToAgent::End(true)).await;
    // The abandoned watch's list and the last look's: the connection is closed by now.
    rig.windows.waiting(2).await;
    let after = clock_as_filetime();
    rig.change(5, |s| (s.connected, s.connected_at) = (false, after));
    rig.windows.release();
    assert!(!call.ends(Reason::Unspecified).await);
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    assert_eq!(rig.desktops.load().len(), 1);
}

#[tokio::test]
async fn a_later_desktop_connects_only_after_the_late_sign_out() {
    let rig = rig(|_, _| {}).await;
    let mut second = rig.open(request_for("carol"));
    second.started().await;
    ended_before_identified(&rig).await;
    // Slow, so that a gate released too early shows.
    *rig.windows.sign_out.lock().unwrap() = SignOut::Hangs;
    second.input(&first_request()).await;
    sleep(Duration::from_millis(100)).await;
    assert_eq!(rig.connections.load(Ordering::SeqCst), 1);
    rig.windows.release();
    second.output().await;
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
}

#[tokio::test]
async fn a_session_found_late_by_a_dropped_call_is_not_signed_out() {
    let rig = rig(|_, _| {}).await;
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.windows.held.store(true, Ordering::SeqCst);
    rig.add(windows_session(5, "S-carol"));
    rig.windows.waiting(1).await;
    call.to = None;
    tokio::time::pause();
    while !call.serving.is_finished() {
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    tokio::time::resume();
    assert!(rig.desktops.load().is_empty());
    rig.windows.waiting(2).await;
    rig.change(5, |s| s.connected = false);
    late_look(&rig).await;
    assert_eq!(rig.desktops.load()[0].session, 5);
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_call_over_before_the_people_are_told_tells_nobody() {
    let rig = rig(|_, p| {
        p.signed_in = Mutex::new(vec![person(3)]);
        p.hold_list = AtomicBool::new(true);
    })
    .await;
    let call = rig.open(request_for("carol"));
    rig.people.waits().await;
    drop(call.from);
    rig.people.hold_list.store(false, Ordering::SeqCst);
    call.serving.await.unwrap();
    assert!(rig.people.shown.lock().unwrap().is_empty());
    assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_call_over_while_the_people_are_told_says_nothing_was_opened() {
    let rig = rig(|_, p| {
        p.signed_in = Mutex::new(vec![person(3)]);
        p.hold_notify = AtomicBool::new(true);
    })
    .await;
    let call = rig.open(request_for("carol"));
    rig.people.waits().await;
    drop(call.from);
    rig.people.hold_notify.store(false, Ordering::SeqCst);
    call.serving.await.unwrap();
    let shown = rig.people.shown.lock().unwrap().clone();
    assert_eq!(shown.len(), 2, "{shown:?}");
    assert!(shown[0].1.starts_with("ann opened a separate desktop "));
    let not_opened = "The separate desktop that ann was about to open was not opened. \
                      Nobody connected.";
    assert_eq!(shown[1], (vec!["3".to_string()], not_opened.to_string()));
    assert_eq!(rig.connections.load(Ordering::SeqCst), 0);
}

/// `windows_session` as Windows can first list a new one: its sign-in time not set yet.
fn untimed(id: u32, sid: &str) -> Session {
    Session {
        signed_in: 0,
        ..windows_session(id, sid)
    }
}

/// `remembered`, as noted while its sign-in time was 0.
fn remembered_untimed() -> Entry {
    Entry {
        signed_in: 0,
        ..remembered()
    }
}

/// `Rig::relaying`, for a session listed with sign-in time 0.
async fn relaying_untimed(rig: &Rig) -> Call {
    let mut call = rig.open(request_for("carol"));
    call.answered().await;
    rig.add(untimed(5, "S-carol"));
    rig.identified(5).await;
    assert_eq!(rig.desktops.load(), [remembered_untimed()]);
    call
}

/// Longer than two looks, with no end.
async fn goes_on(call: &mut Call) {
    sleep(LOOK_EVERY * 3).await;
    assert!(call.from.try_recv().is_err(), "it goes on");
}

#[tokio::test]
async fn a_sign_in_time_set_later_is_followed_and_end_signs_out() {
    let rig = rig(|_, _| {}).await;
    let mut call = relaying_untimed(&rig).await;
    rig.change(5, |s| s.signed_in = 105);
    goes_on(&mut call).await;
    assert_eq!(rig.desktops.load(), [remembered()]);
    call.send(ToAgent::End(true)).await;
    assert!(call.ends(Reason::Unspecified).await);
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
}

#[tokio::test]
async fn end_signs_out_a_session_whose_time_is_set_just_before() {
    let rig = rig(|_, _| {}).await;
    rig.add(windows_session(5, "S-carol"));
    rig.desktops.update(|e| e.push(remembered_untimed()));
    let entry = remembered_untimed();
    assert!(rig.desktops.sign_out(&entry, false, None).await);
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn end_signs_out_a_session_whose_time_stays_unset() {
    let rig = rig(|_, _| {}).await;
    let mut call = relaying_untimed(&rig).await;
    goes_on(&mut call).await;
    call.send(ToAgent::End(true)).await;
    assert!(call.ends(Reason::Unspecified).await);
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
    assert!(rig.desktops.load().is_empty());
}

#[tokio::test]
async fn an_untimed_session_is_signed_out_after_an_hour_and_a_restart() {
    for listed in [windows_session(5, "S-carol"), untimed(5, "S-carol")] {
        let rig = rig(|_, _| {}).await;
        let away = |for_: u64| Session {
            connected: false,
            disconnected_for: Some(Duration::from_secs(for_)),
            ..listed.clone()
        };
        rig.add(away(60 * 60 - 1));
        rig.desktops.update(|e| e.push(remembered_untimed()));

        let restarted = Desktops::new(rig.dir.path(), rig.windows.clone());
        restarted.sweep().await;
        assert!(rig.windows.signed_out.lock().unwrap().is_empty());
        let kept = Entry {
            signed_in: listed.signed_in,
            ..remembered()
        };
        assert_eq!(restarted.load(), [kept]);
        *rig.windows.sessions.lock().unwrap() = vec![away(60 * 60)];
        restarted.sweep().await;
        assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
        assert!(restarted.load().is_empty());
    }
}

/// Sessions that reuse the id of `remembered_untimed`, and are not it.
fn reusing_the_id() -> Vec<Session> {
    let mut reused = vec![];
    for listed in [windows_session(5, "S-carol"), untimed(5, "S-carol")] {
        reused.push(Session {
            sid: Some("S-bob".into()),
            ..listed.clone()
        });
        reused.push(Session {
            connected_at: 2000,
            ..listed
        });
    }
    reused
}

#[tokio::test]
async fn a_reused_id_ends_a_running_desktop_and_is_left_alone() {
    for reused in reusing_the_id() {
        let rig = rig(|_, _| {}).await;
        let mut call = relaying_untimed(&rig).await;
        rig.change(5, |s| *s = reused);
        assert!(!call.ends(Reason::PersonLeft).await);
        assert!(rig.windows.signed_out.lock().unwrap().is_empty());
        assert_eq!(rig.desktops.load(), [remembered_untimed()]);
    }
}

#[tokio::test]
async fn a_reused_id_is_neither_signed_out_nor_remembered() {
    for reused in reusing_the_id() {
        let rig = rig(|_, _| {}).await;
        rig.add(Session {
            connected: false,
            disconnected_for: Some(DISCONNECTED * 2),
            ..reused
        });
        rig.desktops.update(|e| e.push(remembered_untimed()));
        let entry = remembered_untimed();
        assert!(!rig.desktops.sign_out(&entry, false, None).await);
        assert!(rig.desktops.load().is_empty());
        rig.desktops.update(|e| e.push(entry));
        rig.desktops.sweep().await;
        assert!(rig.desktops.load().is_empty());
        assert!(rig.windows.signed_out.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_time_of_0_listed_for_a_recorded_time_is_another_session() {
    let rig = rig(|_, _| {}).await;
    rig.add(Session {
        connected: false,
        disconnected_for: Some(DISCONNECTED),
        ..untimed(5, "S-carol")
    });
    rig.desktops.update(|e| e.push(remembered()));
    assert!(!rig.desktops.sign_out(&remembered(), false, None).await);
    rig.desktops.update(|e| e.push(remembered()));
    rig.desktops.sweep().await;
    assert!(rig.desktops.load().is_empty());
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn coming_back_to_an_untimed_session_tells_nobody() {
    // Windows sets the time before the start checks, or between their list and the one that says
    // whom to ask.
    for between in [false, true] {
        let rig = rig(|_, p| {
            p.signed_in = Mutex::new(vec![person(5)]);
            p.answer = Some(Answer::No);
        })
        .await;
        rig.add(if between {
            untimed(5, "S-carol")
        } else {
            windows_session(5, "S-carol")
        });
        rig.desktops.update(|e| e.push(remembered_untimed()));
        rig.people.hold_list.store(between, Ordering::SeqCst);
        let mut call = rig.open(RemoteDesktopRequest {
            prompt: true,
            ..request_for("carol")
        });
        if between {
            rig.people.waits().await;
            rig.change(5, |s| s.signed_in = 105);
            rig.people.hold_list.store(false, Ordering::SeqCst);
        }
        call.answered().await;
        rig.change(5, |s| s.connected_at = 2000);
        for _ in 0..100 {
            if rig.desktops.load()[0].connected_at == 2000 {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(rig.desktops.load()[0].connected_at, 2000);
        goes_on(&mut call).await;
        call.send(ToAgent::End(true)).await;
        assert!(call.ends(Reason::Unspecified).await);
        assert!(rig.people.asked.lock().unwrap().is_empty());
        assert!(rig.people.shown.lock().unwrap().is_empty());
        assert!(rig.windows.disconnected.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn another_operators_untimed_session_is_in_use() {
    let rig = rig(|_, _| {}).await;
    rig.add(windows_session(5, "S-carol"));
    let others = Entry {
        operator: "ben-id".into(),
        ..remembered_untimed()
    };
    rig.desktops.update(|e| e.push(others));
    let mut call = rig.open(request_for("carol"));
    call.ends(Reason::AccountInUse).await;
}

#[tokio::test]
async fn another_persons_session_whose_time_is_set_is_not_disconnected() {
    for reconnected in [false, true] {
        let rig = rig(|w, _| {
            w.host = true;
            w.sessions = Mutex::new(vec![untimed(3, "S-bob")]);
        })
        .await;
        let mut call = rig.open(request_for("carol"));
        call.answered().await;
        rig.change(3, |s| {
            s.signed_in = 103;
            if reconnected {
                s.connected_at = 2000;
            }
        });
        rig.add(windows_session(5, "S-carol"));
        if reconnected {
            call.ends(Reason::AccountInUse).await;
            assert_eq!(*rig.windows.disconnected.lock().unwrap(), [3]);
        } else {
            rig.identified(5).await;
            goes_on(&mut call).await;
            assert!(rig.windows.disconnected.lock().unwrap().is_empty());
        }
    }
}

#[tokio::test]
async fn an_unknown_account_neither_ends_nor_moves_an_untimed_session() {
    let rig = rig(|_, _| {}).await;
    let mut call = relaying_untimed(&rig).await;
    rig.change(5, |s| (s.signed_in, s.sid) = (105, None));
    goes_on(&mut call).await;
    assert_eq!(rig.desktops.load(), [remembered_untimed()]);
    call.to = None;
    call.serving.await.unwrap();

    rig.change(5, |s| {
        (s.connected, s.disconnected_for) = (false, Some(DISCONNECTED));
    });
    rig.desktops.sweep().await;
    assert_eq!(rig.desktops.load(), [remembered_untimed()]);
    assert!(rig.windows.signed_out.lock().unwrap().is_empty());
}

#[tokio::test]
async fn end_leaves_another_operators_session_that_reused_the_id() {
    for signed_in in [105, 0] {
        let rig = rig(|_, _| {}).await;
        let mut call = relaying_untimed(&rig).await;
        // Held, so that **End** arrives before the desktop's next look.
        rig.windows.held.store(true, Ordering::SeqCst);
        rig.change(5, |s| {
            (s.signed_in, s.connected_at, s.sid) = (signed_in, 2000, Some("S-bob".into()));
        });
        let bens = Entry {
            connected_at: 2000,
            sid: "S-bob".into(),
            operator: "ben-id".into(),
            ..remembered_untimed()
        };
        rig.desktops.update(|e| *e = vec![bens.clone()]);
        call.send(ToAgent::End(true)).await;
        sleep(Duration::from_millis(200)).await;
        rig.windows.release();
        assert!(!call.ends(Reason::Unspecified).await);
        assert!(rig.windows.signed_out.lock().unwrap().is_empty());
        assert_eq!(rig.desktops.load(), [bens]);
    }
}

#[tokio::test]
async fn end_signs_out_when_the_new_time_could_not_be_written() {
    let rig = rig(|_, _| {}).await;
    let mut call = relaying_untimed(&rig).await;
    // Nothing can be written where the new file is put together.
    std::fs::create_dir(rig.dir.path().join("private-desktops.tmp")).unwrap();
    rig.change(5, |s| s.signed_in = 105);
    goes_on(&mut call).await;
    assert_eq!(rig.desktops.load(), [remembered_untimed()]);
    call.send(ToAgent::End(true)).await;
    assert!(call.ends(Reason::Unspecified).await);
    assert_eq!(*rig.windows.signed_out.lock().unwrap(), [5]);
}

#[tokio::test]
async fn an_unknown_account_leaves_the_file_unwritten_until_it_is_known() {
    let rig = rig(|_, _| {}).await;
    let mut call = relaying_untimed(&rig).await;
    // Laid out as the Agent never writes it, so that any write shows.
    let file = rig.dir.path().join(FILE);
    let untouched = serde_json::to_vec_pretty(&rig.desktops.load()).unwrap();
    std::fs::write(&file, &untouched).unwrap();
    rig.change(5, |s| (s.signed_in, s.sid) = (105, None));
    goes_on(&mut call).await;
    assert_eq!(std::fs::read(&file).unwrap(), untouched);
    rig.change(5, |s| s.sid = Some("S-carol".into()));
    goes_on(&mut call).await;
    assert_eq!(rig.desktops.load(), [remembered()]);
}
