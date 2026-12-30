//! A Private Desktop: an Operator signs in to a Windows Server with a Windows account and gets a
//! desktop of their own, which the screen of the computer never shows.
//!
//! The Agent relays the Operator's Remote Desktop client to the computer's own Remote Desktop
//! service on loopback. It reads no more of the traffic than the first request and Windows' answer
//! to it, and neither logs nor stores any of it. All rules are here; the `Windows` trait only
//! reports facts and acts on sessions.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathPdu};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, OwnedMutexGuard};
use tokio::time::{sleep, sleep_until, timeout, Instant};
use tokio_rustls::client::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::remote_desktop_from_agent::{
    ended::Reason, Asking, Attach, Ended, Message as FromAgent, Started,
};
use valencermm_proto::agent::v1::remote_desktop_to_agent::Message as ToAgent;
use valencermm_proto::agent::v1::{
    RemoteDesktopFromAgent, RemoteDesktopRequest, RemoteDesktopToAgent,
};
use valencermm_proto::is_invisible;

use crate::notices::{Answer, Notices, Person};
use crate::remote_desktop::FRAME;
use crate::remote_shell::{notify_end, notify_new, now, shown_name, NEW_PEOPLE_EVERY};
use crate::session;
use crate::state::{write_private, Paired};

/// The sessions this Agent opened, in the state directory.
const FILE: &str = "private-desktops.json";
/// The most a first request may take.
const REQUEST_LIMIT: usize = 16 * 1024;
/// How long the client may take to send its request, and to have a session, after `Started`.
const REQUEST_WITHIN: Duration = Duration::from_secs(30);
const SESSION_WITHIN: Duration = Duration::from_secs(60);
/// How often to look at the sessions while a desktop is open.
const LOOK_EVERY: Duration = Duration::from_millis(500);
/// Before the last look for the session: Windows may still be signing in.
const SETTLE: Duration = Duration::from_secs(2);
/// How long the end waits for that last look. With `SETTLE` and `SIGN_OUT_WITHIN` it stays below
/// the 40 seconds the Server waits.
const LAST_LOOK_WITHIN: Duration = Duration::from_secs(5);
/// How long Windows may take to list its sessions. It gives up on a sign-in after 60 seconds.
const LIST_WITHIN: Duration = Duration::from_secs(90);
const IDLE: Duration = Duration::from_secs(30 * 60);
/// A disconnected session is signed out after this.
const DISCONNECTED: Duration = Duration::from_secs(60 * 60);
const SWEEP_EVERY: Duration = Duration::from_secs(60);
/// How long Windows may take to confirm a sign-out.
const SIGN_OUT_WITHIN: Duration = Duration::from_secs(30);
/// How long the last message to the Server may take.
const END_GRACE: Duration = Duration::from_secs(2);

/// A Windows session with someone signed in.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: u32,
    /// When they signed in; with `id` and `sid` this tells a session from a later one, as Windows
    /// uses an id again. Windows can give a new session 0 first and set it later.
    pub signed_in: i64,
    /// When it was last connected to. Stands in for `signed_in` while that is 0.
    pub connected_at: i64,
    /// `None` when Windows cannot tell whose it is.
    pub sid: Option<String>,
    /// The session at the computer's own screen.
    pub console: bool,
    pub connected: bool,
    /// For how long it has been disconnected.
    pub disconnected_for: Option<Duration>,
    /// Since its last input.
    pub idle_for: Option<Duration>,
}

impl Session {
    /// Whether `later` may be this session, listed again.
    fn may_be(&self, later: &Session) -> bool {
        may_be(
            self.id,
            self.signed_in,
            self.connected_at,
            self.sid.as_deref(),
            later,
        )
    }
}

/// Whether `s` may be the session noted earlier with these. A sign-in time of 0 is one Windows had
/// not set yet: then the connection time and the account must be the same, though an account
/// Windows cannot tell is not a different one.
fn may_be(id: u32, signed_in: i64, connected_at: i64, sid: Option<&str>, s: &Session) -> bool {
    s.id == id
        && if signed_in == 0 {
            s.connected_at == connected_at && s.sid.as_deref().is_none_or(|x| Some(x) == sid)
        } else {
            s.signed_in == signed_in
        }
}

/// What a name resolves to.
pub struct Account {
    pub sid: String,
    /// Not a group, a computer or anything else that nobody signs in as.
    pub user: bool,
}

/// The OS facts and calls, so that the rules can be tested without Windows.
pub trait Windows: Send + Sync + 'static {
    /// `fDenyTSConnections` as the policy and as the system set it, `None` where it is not set.
    fn deny_connections(&self) -> anyhow::Result<(Option<u32>, Option<u32>)>;
    /// `None` for a name that does not resolve.
    fn lookup(&self, name: &str) -> anyhow::Result<Option<Account>>;
    fn sessions(&self) -> anyhow::Result<Vec<Session>>;
    /// Whether the RD Session Host role is installed.
    fn session_host(&self) -> anyhow::Result<bool>;
    /// The port of the Remote Desktop service.
    fn rdp_port(&self) -> anyhow::Result<u16>;
    fn disconnect(&self, session: u32) -> anyhow::Result<()>;
    /// Blocks until Windows confirms it.
    fn sign_out(&self, session: u32) -> anyhow::Result<()>;
}

pub struct System;

#[cfg(not(windows))]
impl Windows for System {
    fn deny_connections(&self) -> anyhow::Result<(Option<u32>, Option<u32>)> {
        unsupported()
    }
    fn lookup(&self, _: &str) -> anyhow::Result<Option<Account>> {
        unsupported()
    }
    fn sessions(&self) -> anyhow::Result<Vec<Session>> {
        unsupported()
    }
    fn session_host(&self) -> anyhow::Result<bool> {
        unsupported()
    }
    fn rdp_port(&self) -> anyhow::Result<u16> {
        unsupported()
    }
    fn disconnect(&self, _: u32) -> anyhow::Result<()> {
        unsupported()
    }
    fn sign_out(&self, _: u32) -> anyhow::Result<()> {
        unsupported()
    }
}

#[cfg(not(windows))]
fn unsupported<T>() -> anyhow::Result<T> {
    anyhow::bail!("Private Desktop works on Windows Server only")
}

/// Windows Server 2022 and 2025 only. Windows 11 24H2 has build 26100 too, so the build alone
/// never decides.
pub fn offered(windows: bool, server: bool, build: u32) -> bool {
    windows && server && matches!(build, 20348 | 26100)
}

/// Whether this computer offers a Private Desktop.
pub fn supported() -> bool {
    #[cfg(windows)]
    let (server, build) = crate::private_desktop_windows::version().unwrap_or_else(|e| {
        eprintln!("cannot tell which Windows this is: {e:#}");
        (false, 0)
    });
    #[cfg(not(windows))]
    let (server, build) = (false, 0);
    offered(cfg!(windows), server, build)
}

/// A session this Agent's Private Desktop opened and still looks after. A `signed_in` of 0 is not
/// known yet, and is replaced once Windows gives it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Entry {
    session: u32,
    signed_in: i64,
    /// As the Agent's own connection left it: a later one is someone else's.
    connected_at: i64,
    sid: String,
    operator: String,
}

/// The system clock now, in the units of `Session::connected_at`: a FILETIME.
fn filetime_now() -> i64 {
    // A clock before 1970 gives 0: every session counts as connected since, and is left.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |unix| {
            (unix.as_nanos() / 100) as i64 + 116_444_736_000_000_000
        })
}

impl Entry {
    /// Whether `s` may be this session: its account can still be unknown, or not this one.
    fn may_be(&self, s: &Session) -> bool {
        may_be(
            self.session,
            self.signed_in,
            self.connected_at,
            Some(&self.sid),
            s,
        )
    }

    /// The same sign-in of the same account.
    fn same(&self, s: &Session) -> bool {
        self.may_be(s) && s.sid.as_deref() == Some(&self.sid)
    }
}

/// A Private Desktop that is running.
struct Claim {
    sid: String,
    operator: String,
    session: Option<Entry>,
}

/// Every Private Desktop of this Agent.
pub struct Desktops<W> {
    windows: Arc<W>,
    file: PathBuf,
    /// Held while the file is read and written.
    memory: Mutex<()>,
    live: Mutex<(u64, HashMap<u64, Claim>)>,
    /// Held from connecting until the session is identified, one desktop at a time.
    connecting: Arc<tokio::sync::Mutex<()>>,
}

/// One desktop's place in `Desktops::live`.
struct Place<'a, W> {
    desktops: &'a Desktops<W>,
    key: u64,
}

impl<W> Drop for Place<'_, W> {
    fn drop(&mut self) {
        self.desktops.live.lock().unwrap().1.remove(&self.key);
    }
}

/// Everyone signed in but the Operator in their own sessions.
struct Others<W, N> {
    notices: N,
    desktops: Arc<Desktops<W>>,
    key: u64,
    own: Vec<Session>,
}

impl<W: Windows, N: Notices> Notices for Others<W, N> {
    async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
        let mut people = timeout(LIST_WITHIN, self.notices.signed_in()).await??;
        let sessions = self.desktops.sessions().await?;
        let live = self.desktops.live.lock().unwrap();
        let opened = live.1.get(&self.key).and_then(|c| c.session.as_ref());
        let theirs: Vec<String> = sessions
            .iter()
            .filter(|s| self.own.iter().any(|o| o.may_be(s)) || opened.is_some_and(|e| e.may_be(s)))
            .map(|s| s.id.to_string())
            .collect();
        people.retain(|p| !theirs.contains(&p.session));
        Ok(people)
    }

    async fn notify(&self, people: &[Person], text: &str) -> anyhow::Result<()> {
        self.notices.notify(people, text).await
    }

    async fn ask(&self, people: &[Person], question: &str) -> anyhow::Result<Answer> {
        self.notices.ask(people, question).await
    }
}

/// How a started desktop ends.
#[derive(Clone, Copy, PartialEq)]
enum End {
    Reason(Reason),
    /// The Server or the Operator ended the call.
    CallOver,
    /// The page's `end`: sign the session out.
    SignOut,
}

/// What an `inbound` message means where no input may come.
fn not_input(message: Option<Result<RemoteDesktopToAgent, Status>>) -> Option<End> {
    match message.and_then(Result::ok) {
        None => Some(End::CallOver),
        Some(m) => match m.message {
            Some(ToAgent::Input(_)) => Some(End::Reason(Reason::SignInFailed)),
            Some(ToAgent::End(true)) => Some(End::SignOut),
            _ => None,
        },
    }
}

/// The X.224 Connection Request in an RDCleanPath request, once `bytes` holds all of it. The
/// destination and everything else in it are ignored. The error carries nothing of the request.
fn request(bytes: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    // A DER sequence, or it never becomes a request.
    if bytes.first().is_some_and(|&tag| tag != 0x30) {
        return Err(());
    }
    let complete = match RDCleanPathPdu::detect(bytes) {
        DetectionResult::Detected { total_length, .. } if total_length <= REQUEST_LIMIT => {
            total_length
        }
        DetectionResult::NotEnoughBytes if bytes.len() <= REQUEST_LIMIT => return Ok(None),
        _ => return Err(()),
    };
    if bytes.len() < complete {
        return Ok(None);
    }
    // Anything behind it would be a second request.
    if bytes.len() > complete {
        return Err(());
    }
    let pdu = RDCleanPathPdu::from_der(bytes).map_err(|_| ())?;
    let x224 = pdu.x224_connection_pdu.ok_or(())?;
    Ok(Some(x224.as_bytes().to_vec()))
}

/// Whether Windows' X.224 Connection Confirm is a negotiation response that selects Network Level
/// Authentication (`HYBRID` or `HYBRID_EX`).
fn selects_nla(confirm: &[u8]) -> bool {
    matches!(
        confirm,
        [
            3,
            0,
            0,
            19,
            14,
            0xd0,
            _,
            _,
            _,
            _,
            _,
            2,
            _,
            8,
            0,
            2 | 8,
            0,
            0,
            0
        ]
    )
}

/// Accepts the self-signed certificate of this computer's own Remote Desktop service. Only ever
/// for the loopback connection.
#[derive(Debug)]
struct Loopback(CryptoProvider);

impl ServerCertVerifier for Loopback {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, signed, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, signed, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Connects to the Remote Desktop service and does TLS with it. Also returns the RDCleanPath
/// response.
async fn connect(port: u16, x224: &[u8]) -> anyhow::Result<(TlsStream<TcpStream>, Vec<u8>)> {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    tcp.write_all(x224).await?;
    let mut confirm = vec![0; 4];
    tcp.read_exact(&mut confirm).await?;
    let length = usize::from(u16::from_be_bytes([confirm[2], confirm[3]]));
    anyhow::ensure!((4..=512).contains(&length), "not an X.224 answer");
    confirm.resize(length, 0);
    tcp.read_exact(&mut confirm[4..]).await?;
    anyhow::ensure!(
        selects_nla(&confirm),
        "Windows did not ask for Network Level Authentication"
    );
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Loopback(provider)))
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?;
    let chain = tls
        .get_ref()
        .1
        .peer_certificates()
        .context("no certificate")?;
    let chain: Vec<Vec<u8>> = chain.iter().map(|c| c.to_vec()).collect();
    let response = RDCleanPathPdu::new_response("127.0.0.1".into(), confirm, chain)
        .and_then(|r| r.to_der())
        .map_err(|_| anyhow::anyhow!("cannot write the response"))?;
    Ok((tls, response))
}

fn message(m: FromAgent) -> RemoteDesktopFromAgent {
    RemoteDesktopFromAgent { message: Some(m) }
}

async fn send_end(tx: &mpsc::Sender<RemoteDesktopFromAgent>, reason: Reason, signed_out: bool) {
    let ended = Ended {
        reason: reason.into(),
        signed_out,
    };
    let _ = timeout(END_GRACE, tx.send(message(FromAgent::Ended(ended)))).await;
}

/// What looking for the desktop's session found.
#[derive(PartialEq)]
enum Found {
    Nothing,
    Ours,
    /// A session that was not to be connected to, now disconnected.
    Another,
}

/// What was there just before connecting.
struct Before {
    sessions: Vec<Session>,
    /// The Operator's own remembered ones.
    own: Vec<Session>,
    sid: String,
    operator: String,
}

impl<W: Windows> Desktops<W> {
    pub fn new(state_dir: &std::path::Path, windows: W) -> Arc<Self> {
        Arc::new(Self {
            windows: Arc::new(windows),
            file: state_dir.join(FILE),
            memory: Mutex::default(),
            live: Mutex::default(),
            connecting: Arc::default(),
        })
    }

    /// Asks Windows outside the relay's task: it may not answer before the client has, and only
    /// the relay brings the client's answer. The call goes on when nobody waits for it any more,
    /// so it must change nothing of the Agent's.
    async fn aside<T: Send + 'static>(
        &self,
        call: impl FnOnce(&W) -> anyhow::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let windows = self.windows.clone();
        tokio::task::spawn_blocking(move || call(&windows)).await?
    }

    async fn sessions(&self) -> anyhow::Result<Vec<Session>> {
        timeout(LIST_WITHIN, self.aside(|w| w.sessions()))
            .await
            .context("Windows did not list its sessions")?
    }

    /// Opens the call for the desktop the Server asked for and runs it to its end.
    pub async fn run(
        self: Arc<Self>,
        state_dir: PathBuf,
        req: RemoteDesktopRequest,
        notices: impl Notices,
    ) {
        if let Err(e) = self.attach_and_serve(state_dir, req, notices).await {
            eprintln!("Private Desktop failed: {e:#}");
        }
    }

    async fn attach_and_serve(
        self: &Arc<Self>,
        state_dir: PathBuf,
        req: RemoteDesktopRequest,
        notices: impl Notices,
    ) -> anyhow::Result<()> {
        let channel = session::connect_apart(&Paired::load(&state_dir)?).await?;
        let (tx, rx) = mpsc::channel(1);
        let attach = Attach { id: req.id.clone() };
        tx.send(message(FromAgent::Attach(attach))).await?;
        let mut inbound = AgentServiceClient::new(channel)
            .remote_desktop(ReceiverStream::new(rx))
            .await?
            .into_inner();
        self.serve(&req, &mut inbound, tx, notices, supported())
            .await;
        session::until_ended(inbound).await;
        Ok(())
    }

    /// Checks, asks and tells, relays until something ends it, and tells them all again.
    async fn serve(
        self: &Arc<Self>,
        req: &RemoteDesktopRequest,
        mut inbound: impl Stream<Item = Result<RemoteDesktopToAgent, Status>> + Unpin,
        tx: mpsc::Sender<RemoteDesktopFromAgent>,
        notices: impl Notices,
        offered: bool,
    ) {
        if !offered {
            return send_end(&tx, Reason::StartFailed, false).await;
        }
        let key = {
            let mut live = self.live.lock().unwrap();
            live.0 += 1;
            live.0
        };
        let place = Place {
            desktops: self,
            key,
        };
        let operator = shown_name(&req.operator_username);
        let others = tokio::select! {
            others = self.agreed(req, &operator, &tx, notices, key) => others,
            // The Operator gave up meanwhile.
            _ = tx.closed() => return,
        };
        let others = match others {
            Ok(others) => others,
            Err(reason) => return send_end(&tx, reason, false).await,
        };

        let opened = format!(
            "{operator} opened a separate desktop on this computer through ValenceRMM at {}. \
             They cannot see your screen.",
            now()
        );
        // Not `notify_new`: nobody is told of a call that was over while they were being listed.
        let telling = async {
            let people = others.signed_in().await?;
            if tx.is_closed() {
                return Ok(None);
            }
            if !people.is_empty() {
                others.notify(&people, &opened).await?;
            }
            anyhow::Ok(Some(people))
        };
        let mut told = match telling.await {
            Ok(Some(told)) => told,
            Ok(None) => return,
            Err(e) => {
                eprintln!("Private Desktop refused: {e:#}");
                return send_end(&tx, Reason::NoticeFailed, false).await;
            }
        };
        let mut users: Vec<_> = told.iter().map(|p| &p.user).collect();
        users.sort_unstable();
        users.dedup();
        let start = Started {
            people_notified: users.len() as u32,
            user: req.account.clone(),
        };
        let started = tx.send(message(FromAgent::Started(start))).await.is_ok();
        if started {
            let new_people = async {
                loop {
                    sleep(NEW_PEOPLE_EVERY).await;
                    // Not while a desktop's session is not yet known: it is not to be told.
                    if self.connecting.try_lock().is_err() {
                        continue;
                    }
                    if let Err(e) = notify_new(&others, &mut told, &opened).await {
                        eprintln!("ending a Private Desktop: {e:#}");
                        return;
                    }
                }
            };
            let (end, signed_out) = self.relay(req, &mut inbound, &tx, &place, new_people).await;
            match end {
                End::Reason(reason) => send_end(&tx, reason, false).await,
                End::SignOut => send_end(&tx, Reason::Unspecified, signed_out).await,
                End::CallOver => {}
            }
        }
        drop(tx);
        let text = if started {
            format!(
                "The separate desktop opened by {operator} ended at {}.",
                now()
            )
        } else {
            format!(
                "The separate desktop that {operator} was about to open was not opened. \
                 Nobody connected."
            )
        };
        if let Err(e) = notify_end(&others, &told, &text).await {
            eprintln!("cannot tell that a Private Desktop ended: {e:#}");
        }
    }

    /// Checks that it may start, and asks first if it must.
    async fn agreed<N: Notices>(
        self: &Arc<Self>,
        req: &RemoteDesktopRequest,
        operator: &str,
        tx: &mpsc::Sender<RemoteDesktopFromAgent>,
        notices: N,
        key: u64,
    ) -> Result<Others<W, N>, Reason> {
        let before = self.check(req, key).await?;
        let others = Others {
            notices,
            desktops: self.clone(),
            key,
            own: before.own,
        };
        if req.prompt {
            let people = match others.signed_in().await {
                Ok(people) => people,
                Err(e) => {
                    eprintln!("Private Desktop refused: {e:#}");
                    return Err(Reason::NoticeFailed);
                }
            };
            if !people.is_empty() {
                let _ = tx.send(message(FromAgent::Asking(Asking {}))).await;
                let question = format!(
                    "Allow {operator} to open a separate desktop on this computer?\n\n\
                     They will not see your screen."
                );
                let people: Vec<Person> = people.into_iter().filter(|p| p.desktop).collect();
                match others.ask(&people, &question).await {
                    Ok(Answer::Yes) => {}
                    Ok(Answer::No) => return Err(Reason::Refused),
                    Ok(Answer::None) => return Err(Reason::NoAnswer),
                    Err(e) => {
                        eprintln!("Private Desktop refused: {e:#}");
                        return Err(Reason::NoticeFailed);
                    }
                }
            }
        }
        Ok(others)
    }

    /// The start checks, in their order. What cannot be told never passes. Takes the account for
    /// this desktop, and returns what is there now.
    async fn check(&self, req: &RemoteDesktopRequest, key: u64) -> Result<Before, Reason> {
        let refused = |reason: Reason| {
            move |e: anyhow::Error| {
                eprintln!("Private Desktop refused: {e:#}");
                reason
            }
        };
        let (policy, system) = self
            .windows
            .deny_connections()
            .map_err(refused(Reason::RemoteDesktopOff))?;
        if policy.or(system) != Some(0) {
            return Err(Reason::RemoteDesktopOff);
        }

        let name = &req.account;
        if name.is_empty() || name.chars().count() > 256 || name.chars().any(is_invisible) {
            return Err(Reason::UnknownAccount);
        }
        let account = name.clone();
        let sid = match self.aside(move |w| w.lookup(&account)).await {
            Ok(Some(Account { sid, user: true })) => sid,
            Ok(_) => return Err(Reason::UnknownAccount),
            Err(e) => return Err(refused(Reason::UnknownAccount)(e)),
        };

        let sessions = self
            .sessions()
            .await
            .map_err(refused(Reason::AccountInUse))?;
        let entries = self.load();
        let mut live = self.live.lock().unwrap();
        let claimed = |s: &Session| {
            live.1.values().any(|c| {
                c.session.as_ref().is_some_and(|e| e.may_be(s)) && c.operator == req.operator_id
            })
        };
        // While this Agent is connected to one, the connection time is its own.
        let own: Vec<Session> = sessions
            .iter()
            .filter(|s| {
                entries.iter().any(|e| {
                    e.operator == req.operator_id
                        && e.same(s)
                        && (e.connected_at == s.connected_at || claimed(s))
                })
            })
            .cloned()
            .collect();
        let is_own = |s: &Session| own.iter().any(|o| o.id == s.id);
        let taken = |s: &Session| s.sid.is_none() || (s.sid.as_deref() == Some(&sid) && !is_own(s));
        let others_desktop = live
            .1
            .iter()
            .any(|(k, c)| *k != key && c.sid == sid && c.operator != req.operator_id);
        if sessions.iter().any(taken) || others_desktop {
            return Err(Reason::AccountInUse);
        }

        let host = self
            .windows
            .session_host()
            .map_err(refused(Reason::NoFreeSession))?;
        // Windows lets two signed-in sessions be connected, the one at the screen included. Going
        // back to a connected one needs no further place.
        let connected = || sessions.iter().filter(|s| s.connected);
        let mine = connected().any(|s| is_own(s) && s.sid.as_deref() == Some(&sid));
        if !host && !mine && connected().count() >= 2 {
            return Err(Reason::NoFreeSession);
        }

        live.1.insert(
            key,
            Claim {
                sid: sid.clone(),
                operator: req.operator_id.clone(),
                session: None,
            },
        );
        Ok(Before {
            sessions,
            own,
            sid,
            operator: req.operator_id.clone(),
        })
    }

    /// Everything after `Started`. Also whether the session was signed out.
    async fn relay(
        self: &Arc<Self>,
        req: &RemoteDesktopRequest,
        inbound: &mut (impl Stream<Item = Result<RemoteDesktopToAgent, Status>> + Unpin),
        tx: &mpsc::Sender<RemoteDesktopFromAgent>,
        place: &Place<'_, W>,
        new_people: impl std::future::Future<Output = ()>,
    ) -> (End, bool) {
        let started = Instant::now();
        tokio::pin!(new_people);
        let notice_failed = End::Reason(Reason::NoticeFailed);
        let failed = End::Reason(Reason::SignInFailed);

        let by = started + REQUEST_WITHIN;
        let mut bytes = Vec::new();
        let x224 = loop {
            let said = tokio::select! {
                said = inbound.next() => said,
                _ = sleep_until(by) => return (failed, false),
                _ = tx.closed() => return (End::CallOver, false),
                () = &mut new_people => return (notice_failed, false),
            };
            match said {
                Some(Ok(RemoteDesktopToAgent {
                    message: Some(ToAgent::Input(input)),
                })) => {
                    bytes.extend(input);
                    match request(&bytes) {
                        Ok(Some(x224)) => break x224,
                        Ok(None) => {}
                        Err(()) => return (failed, false),
                    }
                }
                said => {
                    if let Some(end) = not_input(said) {
                        return (end, false);
                    }
                }
            }
        };

        // One at a time from here until the session is identified.
        let (mut gate, waited) = match self.connecting.clone().try_lock_owned() {
            Ok(gate) => (Some(gate), false),
            Err(_) => loop {
                tokio::select! {
                    gate = self.connecting.clone().lock_owned() => break (Some(gate), true),
                    said = inbound.next() => {
                        if let Some(end) = not_input(said) {
                            return (end, false);
                        }
                    }
                    _ = tx.closed() => return (End::CallOver, false),
                    () = &mut new_people => return (notice_failed, false),
                }
            },
        };
        let by = if waited { Instant::now() } else { started } + SESSION_WITHIN;

        let connected = {
            let connecting = async {
                let before = self.check(req, place.key).await.map_err(End::Reason)?;
                let connected = match self.windows.rdp_port() {
                    Ok(port) => connect(port, &x224).await,
                    Err(e) => Err(e),
                };
                let (tls, response) = connected.map_err(|e| {
                    eprintln!("Private Desktop could not connect: {e:#}");
                    failed
                })?;
                Ok((before, tls, response))
            };
            tokio::pin!(connecting);
            loop {
                tokio::select! {
                    connected = &mut connecting => break connected,
                    said = inbound.next() => {
                        if let Some(end) = not_input(said) {
                            return (end, false);
                        }
                    }
                    _ = sleep_until(by) => return (failed, false),
                    _ = tx.closed() => return (End::CallOver, false),
                    () = &mut new_people => return (notice_failed, false),
                }
            }
        };
        let (before, tls, response) = match connected {
            Ok(connected) => connected,
            Err(end) => return (end, false),
        };

        let (mut from_windows, mut to_windows) = tokio::io::split(tls);
        let up = async {
            loop {
                match inbound.next().await.and_then(Result::ok) {
                    None => return End::CallOver,
                    Some(m) => match m.message {
                        Some(ToAgent::Input(input)) => {
                            if to_windows.write_all(&input).await.is_err()
                                || to_windows.flush().await.is_err()
                            {
                                return End::Reason(Reason::PersonLeft);
                            }
                        }
                        Some(ToAgent::End(true)) => return End::SignOut,
                        _ => {}
                    },
                }
            }
        };
        let down = async {
            for part in response.chunks(FRAME) {
                let part = FromAgent::Output(part.to_vec());
                if tx.send(message(part)).await.is_err() {
                    return End::CallOver;
                }
            }
            let mut buffer = vec![0; FRAME];
            loop {
                // Nothing is read while the Server is not taking it.
                match from_windows.read(&mut buffer).await {
                    Ok(0) | Err(_) => return End::Reason(Reason::PersonLeft),
                    Ok(n) => {
                        let part = FromAgent::Output(buffer[..n].to_vec());
                        if tx.send(message(part)).await.is_err() {
                            return End::CallOver;
                        }
                    }
                }
            }
        };
        let watch = self.watch(&before, place, &mut gate, by);
        let mut end = tokio::select! {
            end = up => end,
            end = down => end,
            end = watch => end,
            _ = tx.closed() => End::CallOver,
            () = &mut new_people => notice_failed,
        };
        // Noted before the close, so that any doubt leaves the session.
        let closed = filetime_now();
        // Closed before the last look, so that Windows signs nothing more in.
        drop((from_windows, to_windows));

        let mut late = false;
        if let Some(gate) = gate {
            (end, late) = self.last_look(before, place.key, end, closed, gate).await;
        }
        let mut signed_out = false;
        // A late last look signs out itself.
        if end == End::SignOut && !late {
            let noted = self.live.lock().unwrap().1[&place.key].session.clone();
            if let Some(entry) = noted.and_then(|noted| self.to_end(noted)) {
                signed_out = self.sign_out(&entry, false, Some(closed)).await;
            }
        }
        (end, signed_out)
    }

    /// Looks for the session that appears, then watches it.
    async fn watch(
        &self,
        before: &Before,
        place: &Place<'_, W>,
        gate: &mut Option<OwnedMutexGuard<()>>,
        by: Instant,
    ) -> End {
        let mut since = Instant::now();
        loop {
            sleep(LOOK_EVERY).await;
            if gate.is_some() {
                let mut own = None;
                let found = tokio::select! {
                    found = self.look(before, place.key, &mut own) => found,
                    // Also when Windows does not answer.
                    _ = sleep_until(by) => return End::Reason(Reason::SignInFailed),
                };
                match found {
                    Ok(Found::Nothing) => {}
                    Ok(Found::Ours) => {
                        *gate = None;
                        since = Instant::now();
                    }
                    Ok(Found::Another) => return End::Reason(Reason::AccountInUse),
                    Err(e) => {
                        eprintln!("ending a Private Desktop: {e:#}");
                        // Not `AccountInUse`: the last look tries again.
                        return End::Reason(Reason::SignInFailed);
                    }
                }
                continue;
            }
            let noted = self.live.lock().unwrap().1[&place.key].session.clone();
            let sessions = match self.sessions().await {
                Ok(sessions) => sessions,
                Err(e) => {
                    eprintln!("ending a Private Desktop: {e:#}");
                    return End::Reason(Reason::PersonLeft);
                }
            };
            let followed = noted.and_then(|noted| {
                let session = sessions.iter().find(|s| noted.may_be(s))?;
                Some((noted, session))
            });
            let Some((noted, session)) = followed else {
                return End::Reason(Reason::PersonLeft);
            };
            if noted.signed_in != session.signed_in {
                self.timed(session);
            }
            let idle = session
                .idle_for
                .map_or(since.elapsed(), |idle| idle.min(since.elapsed()));
            if idle >= IDLE {
                return End::Reason(Reason::Idle);
            }
        }
    }

    /// The desktop ends before its session was identified: whatever it opened is still checked
    /// and remembered, after the end if Windows takes longer to answer. The second value returned
    /// is true then, and an **End** is carried out here.
    async fn last_look(
        self: &Arc<Self>,
        before: Before,
        key: u64,
        end: End,
        closed: i64,
        gate: OwnedMutexGuard<()>,
    ) -> (End, bool) {
        // Found already, and it was not to be.
        if end == End::Reason(Reason::AccountInUse) {
            return (end, false);
        }
        let desktops = self.clone();
        let (looked, mut looking) = oneshot::channel();
        tokio::spawn(async move {
            // Held through a late sign-out, so that no later desktop takes the session first.
            let _gate = gate;
            sleep(SETTLE).await;
            let mut own = None;
            let found = desktops
                .look(&before, key, &mut own)
                .await
                .inspect_err(|e| {
                    eprintln!("cannot check the session of a Private Desktop: {e:#}");
                    desktops.record(&format!("session check failed: {e:#}"));
                });
            // Refused once the wait is over: exactly then the sign-out is this task's.
            if looked.send(found).is_err() && end == End::SignOut {
                if let Some(entry) = own {
                    desktops.sign_out(&entry, true, Some(closed)).await;
                }
            }
        });
        let found = match timeout(SETTLE + LAST_LOOK_WITHIN, &mut looking).await {
            Ok(found) => found.ok(),
            // An answer sent as the wait ran out is still taken.
            Err(_) => {
                looking.close();
                looking.try_recv().ok()
            }
        };
        let late = found.is_none();
        let end = match found {
            // **End** still signs out what is the Operator's.
            Some(Ok(Found::Another)) if end != End::SignOut => End::Reason(Reason::AccountInUse),
            // Windows closed the connection before any session appeared.
            Some(Ok(Found::Nothing)) if end == End::Reason(Reason::PersonLeft) => {
                End::Reason(Reason::SignInFailed)
            }
            _ => end,
        };
        (end, late)
    }

    /// Judges every session connected to since `before`: the desktop's own is remembered, any
    /// other disconnected. Only the list is waited for, so the judgement is never cut short.
    async fn look(
        &self,
        before: &Before,
        key: u64,
        own: &mut Option<Entry>,
    ) -> anyhow::Result<Found> {
        let mut found = Found::Nothing;
        for s in self.sessions().await? {
            let was = before.sessions.iter().find(|b| b.may_be(&s));
            let reached = was
                .is_none_or(|b| b.connected_at != s.connected_at || (!b.connected && s.connected));
            if s.console || !reached {
                continue;
            }
            // The Operator's own may be another of their desktops' too: Windows hands it over.
            let allowed = s.sid.as_deref() == Some(&before.sid)
                && was.is_none_or(|b| before.own.iter().any(|o| o.id == b.id));
            // Also another live desktop's: only this one connects now, so this one reached it.
            if !allowed {
                self.windows
                    .disconnect(s.id)
                    .with_context(|| format!("cannot disconnect session {}", s.id))?;
                self.record(&format!("disconnected session {}", s.id));
                found = Found::Another;
                continue;
            }
            let entry = Entry {
                session: s.id,
                signed_in: s.signed_in,
                connected_at: s.connected_at,
                sid: before.sid.clone(),
                operator: before.operator.clone(),
            };
            // None once the desktop has ended.
            if let Some(claim) = self.live.lock().unwrap().1.get_mut(&key) {
                claim.session = Some(entry.clone());
            }
            *own = Some(entry.clone());
            self.update(|entries| {
                entries.retain(|e| e.session != entry.session);
                entries.push(entry);
            });
            if found == Found::Nothing {
                found = Found::Ours;
            }
        }
        Ok(found)
    }

    /// Appends a line to the trace an Admin can find: the service's output is kept nowhere.
    fn record(&self, what: &str) {
        let path = self.file.with_extension("log");
        let time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let line = format!("{time} {what}\n");
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()));
        if let Err(e) = written {
            eprintln!("cannot write {}: {e}", path.display());
        }
    }

    fn load(&self) -> Vec<Entry> {
        let _memory = self.memory.lock().unwrap();
        self.read()
    }

    /// Without the lock. A file that cannot be read names no session.
    fn read(&self) -> Vec<Entry> {
        let read = match std::fs::read(&self.file) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(anyhow::Error::from),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return vec![],
            Err(e) => Err(e.into()),
        };
        read.unwrap_or_else(|e| {
            eprintln!("cannot read {}: {e:#}", self.file.display());
            vec![]
        })
    }

    fn update(&self, change: impl FnOnce(&mut Vec<Entry>)) {
        let _memory = self.memory.lock().unwrap();
        let mut entries = self.read();
        let before = entries.clone();
        change(&mut entries);
        if entries == before {
            return;
        }
        let temporary = self.file.with_extension("tmp");
        let written = serde_json::to_vec(&entries)
            .map_err(std::io::Error::from)
            .and_then(|bytes| write_private(&temporary, &bytes))
            .and_then(|()| std::fs::rename(&temporary, &self.file));
        if let Err(e) = written {
            eprintln!("cannot write {}: {e}", self.file.display());
        }
    }

    /// Moves what was noted with 0 for `s` to the time Windows now gives it: the running desktops
    /// that follow it, and the file.
    fn timed(&self, s: &Session) {
        let set = |e: &mut Entry| {
            if e.signed_in == 0 && e.same(s) {
                e.signed_in = s.signed_in;
            }
        };
        let mut live = self.live.lock().unwrap();
        live.1
            .values_mut()
            .filter_map(|c| c.session.as_mut())
            .for_each(set);
        drop(live);
        self.update(|entries| entries.iter_mut().for_each(set));
    }

    /// What **End** signs out for a desktop that noted `noted`: `None` once it is forgotten.
    fn to_end(&self, noted: Entry) -> Option<Entry> {
        // Not yet timed: the file can name a later session that reused the id, also with 0.
        if noted.signed_in == 0 {
            return Some(noted);
        }
        // `timed` moves the desktop first, and its write of the file can fail.
        let behind = Entry {
            signed_in: 0,
            ..noted.clone()
        };
        let one = |e: &Entry| (e.session, e.signed_in, e.sid.clone(), e.operator.clone());
        self.load().into_iter().find_map(|e| {
            if e == behind {
                Some(noted.clone())
            } else {
                // The file's: another of the Operator's desktops may have connected since.
                (one(&e) == one(&noted)).then_some(e)
            }
        })
    }

    fn forget(&self, entry: &Entry) {
        self.update(|entries| entries.retain(|e| e != entry));
    }

    /// Signs the remembered session out, if it is still the one remembered and nobody else has
    /// connected to it. Whether Windows confirmed it. `late`: the Agent closed its own connection
    /// some time ago, so a session still connected may be somebody's and stays remembered.
    /// `closed`: when an **End** closed that connection; a session connected to since is somebody's
    /// too, connected or not. It stays remembered only if `entry` holds that connection's time.
    async fn sign_out(&self, entry: &Entry, late: bool, closed: Option<i64>) -> bool {
        let signing = async {
            let sessions = self.sessions().await?;
            let Some(session) = sessions
                .iter()
                .find(|s| entry.same(s) && s.connected_at == entry.connected_at)
            else {
                self.forget(entry);
                return Ok(false);
            };
            if late && session.connected || closed.is_some_and(|c| session.connected_at >= c) {
                return Ok(false);
            }
            let id = entry.session;
            self.aside(move |w| w.sign_out(id)).await?;
            self.forget(entry);
            anyhow::Ok(true)
        };
        match timeout(SIGN_OUT_WITHIN, signing).await {
            Ok(Ok(signed_out)) => signed_out,
            Ok(Err(e)) => {
                eprintln!("cannot sign a Private Desktop out: {e:#}");
                false
            }
            Err(_) => {
                eprintln!("Windows did not confirm a Private Desktop's sign-out");
                false
            }
        }
    }

    /// Drops what no longer names a session of the Operator's, and signs out what has been
    /// disconnected too long.
    async fn sweep(&self) {
        // A connection being made changes connection times before its session is identified.
        let Ok(_gate) = self.connecting.try_lock() else {
            return;
        };
        let entries = self.load();
        if entries.is_empty() {
            return;
        }
        let sessions = match self.sessions().await {
            Ok(sessions) => sessions,
            Err(e) => {
                eprintln!("cannot look after Private Desktops: {e:#}");
                return;
            }
        };
        for mut entry in entries {
            let session = sessions.iter().find(|s| entry.may_be(s));
            let Some(s) = session else {
                self.forget(&entry);
                continue;
            };
            // Unknown whose it is: neither signed out nor forgotten.
            if s.sid.is_none() {
                continue;
            }
            let live = |c: &Claim| c.session.as_ref().is_some_and(|e| e.may_be(s));
            if self.live.lock().unwrap().1.values().any(live) {
                continue;
            }
            if !entry.same(s) || s.connected_at != entry.connected_at {
                self.forget(&entry);
                continue;
            }
            if entry.signed_in != s.signed_in {
                self.timed(s);
                entry.signed_in = s.signed_in;
            }
            if s.disconnected_for.is_some_and(|d| d >= DISCONNECTED) {
                self.sign_out(&entry, false, None).await;
            }
        }
    }

    /// Needs no Server: it runs while the Endpoint is Offline or Revoked too.
    pub async fn sweep_forever(self: Arc<Self>) {
        loop {
            self.sweep().await;
            sleep(SWEEP_EVERY).await;
        }
    }
}

#[cfg(test)]
#[path = "private_desktop_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "private_desktop_real_windows.rs"]
mod real_windows;
