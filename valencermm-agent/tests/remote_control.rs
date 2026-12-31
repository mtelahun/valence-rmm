//! A Remote Shell, Console Takeover or Private Desktop from the browser's WebSocket through the real Server to the
//! real Agent.
#![cfg(unix)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use anyhow::Context;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, Message};
use tokio_tungstenite::WebSocketStream;
use uuid::Uuid;
use valencermm_agent::notices::{Answer, Notices, Person};
use valencermm_agent::remote_desktop::{self, Desktop, FromHelper, Helper, ToHelper};
use valencermm_agent::{pairing, remote_shell, session, state::Paired};
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::agent_service_server::AgentServiceServer;
use valencermm_proto::agent::v1::remote_shell_from_agent::{
    Asking, Attach, Message as FromAgent, Started,
};
use valencermm_proto::agent::v1::{
    agent_message, remote_desktop_from_agent as desktop, remote_desktop_to_agent,
    remote_shell_from_agent, server_message, AgentMessage, Hello, RemoteDesktopFromAgent,
    RemoteDesktopRequest, RemoteDesktopToAgent, RemoteShellFromAgent, RemoteShellRequest,
};
use valencermm_proto::operator::v1::{
    operator_service_client::OperatorServiceClient, CancelConsoleTakeoverRequest,
    CancelConsoleTakeoverResponse, CancelPrivateDesktopRequest, CancelPrivateDesktopResponse,
    ConsoleTakeoverState, Endpoint, Environment, GetEndpointRequest, LoginRequest, LoginResponse,
    LogoutRequest, PrivateDesktopState, RemoteShellState, RevokeEndpointRequest,
    SetEndpointAlwaysPromptRequest, SetEnvironmentPromptsRequest, StartConsoleTakeoverRequest,
    StartConsoleTakeoverResponse, StartPrivateDesktopRequest, StartPrivateDesktopResponse,
    StartRemoteShellRequest, StartRemoteShellResponse,
};
use valencermm_server::agent_updates::Releases;
use valencermm_server::ca::Ca;
use valencermm_server::sessions::{Sessions, Settings};
use valencermm_server::{agent_service, operator_service, operators, webhooks};

const PASSWORD: &str = "correct horse battery";
type Tls = tokio_rustls::client::TlsStream<TcpStream>;
type Socket = WebSocketStream<Tls>;

#[derive(Clone, Default)]
struct Fake(
    Arc<AtomicBool>,
    Arc<Mutex<Option<Answer>>>,
    /// How often it was called.
    Arc<AtomicUsize>,
);

impl Notices for Fake {
    async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
        self.2.fetch_add(1, Ordering::Relaxed);
        Ok(vec![Person {
            session: "1".into(),
            user: "bob".into(),
            desktop: true,
        }])
    }
    async fn notify(&self, _: &[Person], _: &str) -> anyhow::Result<()> {
        self.2.fetch_add(1, Ordering::Relaxed);
        anyhow::ensure!(!self.0.load(Ordering::Relaxed), "broken");
        Ok(())
    }
    async fn ask(&self, _: &[Person], _: &str) -> anyhow::Result<Answer> {
        self.2.fetch_add(1, Ordering::Relaxed);
        self.1.lock().unwrap().context("cannot ask")
    }
}

/// The helper's ends of its pipes, once it was started.
type HelperEnds = (std::io::PipeReader, std::io::PipeWriter);

#[derive(Clone, Default)]
struct FakeDesktop(Arc<Mutex<Option<HelperEnds>>>);

/// The helper's next message, without holding up the runtime that has to send it.
async fn helper_reads(input: &std::io::PipeReader) -> ToHelper {
    let mut input = input.try_clone().unwrap();
    let read = tokio::task::spawn_blocking(move || ToHelper::read(&mut input));
    let read = timeout(Duration::from_secs(20), read).await;
    read.expect("in time").unwrap().unwrap()
}

struct NoProcess;

impl remote_desktop::Process for NoProcess {
    fn end(self) -> Option<u32> {
        Some(remote_desktop::exit::STOPPED)
    }
}

impl Desktop for FakeDesktop {
    type Process = NoProcess;
    async fn at_screen(&self, people: Vec<Person>) -> anyhow::Result<Option<Person>> {
        Ok(people.into_iter().next())
    }
    async fn start(&self, _: &Person) -> anyhow::Result<Helper<NoProcess>> {
        let (from, helper_out) = std::io::pipe()?;
        let (helper_in, to) = std::io::pipe()?;
        *self.0.lock().unwrap() = Some((helper_in, helper_out));
        Ok(Helper::new(from, to, NoProcess))
    }
}

struct Rig {
    pool: PgPool,
    sessions: Arc<Sessions>,
    agent_addr: SocketAddr,
    operator_addr: SocketAddr,
    roots: rustls::RootCertStore,
    /// The operator port's certificate.
    cert: String,
    fingerprint: String,
    environment_id: Uuid,
    _dir: tempfile::TempDir,
}

/// An Endpoint whose Agent only does remote control.
struct Agent {
    id: Uuid,
    dir: Arc<tempfile::TempDir>,
    /// Shell requests that nothing answers, when `answer` is off.
    requests: mpsc::Receiver<RemoteShellRequest>,
    takeovers: mpsc::Receiver<RemoteDesktopRequest>,
    desktop: FakeDesktop,
    session: JoinHandle<()>,
    notices: Fake,
}

async fn start(pool: PgPool) -> Rig {
    // Not the shell history and start-up files of whoever runs the tests.
    static HOME: Once = Once::new();
    HOME.call_once(|| std::env::set_var("HOME", tempfile::tempdir().unwrap().keep()));
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(Ca::load_or_create(dir.path()).unwrap());
    let sessions = Arc::new(Sessions::default());
    let releases = Releases::new(dir.path().join("agent-releases"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_addr = listener.local_addr().unwrap();
    let fingerprint = ca.fingerprint_sha256();
    tokio::spawn(
        tonic::transport::Server::builder()
            .tls_config(agent_service::tls_config(&ca, vec!["127.0.0.1".into()]).unwrap())
            .unwrap()
            .add_service(AgentServiceServer::new(agent_service::AgentApi {
                pool: pool.clone(),
                ca,
                sessions: sessions.clone(),
                settings: Settings::default(),
                state_dir: "/nonexistent".into(),
                releases: releases.clone(),
            }))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
    );
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let operator_addr = listener.local_addr().unwrap();
    tokio::spawn(operator_service::serve(
        operator_service::OperatorApi {
            pool: pool.clone(),
            sessions: sessions.clone(),
            agent_address: String::new(),
            ca_fingerprint: String::new(),
            email_enabled: false,
            webhook_allow_private: false,
            public_url: None,
            webhook_tls: webhooks::client_config(),
            state_dir: "/nonexistent".into(),
            releases,
            login_limiter: Default::default(),
        },
        operator_service::tls_config(&cert.pem(), &key.serialize_pem()).unwrap(),
        listener,
    ));
    operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
        .await
        .unwrap();
    let environment_id = Uuid::now_v7();
    sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'test')")
        .bind(environment_id)
        .execute(&pool)
        .await
        .unwrap();
    Rig {
        pool,
        sessions,
        agent_addr,
        operator_addr,
        roots,
        cert: cert.pem(),
        fingerprint,
        environment_id,
        _dir: dir,
    }
}

impl Rig {
    async fn agent(&self) -> Agent {
        self.agent_that(11, true, true).await
    }

    async fn agent_that(&self, protocol_version: u32, supported: bool, answer: bool) -> Agent {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let token = valencermm_server::pairing::create_token(
            &self.pool,
            self.environment_id,
            chrono::Duration::days(7),
        )
        .await
        .unwrap()
        .1;
        let server = self.agent_addr.to_string();
        let id = pairing::pair(dir.path(), &server, &token, &self.fingerprint)
            .await
            .unwrap()
            .parse()
            .unwrap();
        let paired = Paired::load(dir.path()).unwrap();
        let mut client = AgentServiceClient::new(session::connect(&paired).await.unwrap());
        let (tx, rx) = mpsc::channel(4);
        let hello = agent_message::Message::Hello(Hello {
            protocol_version,
            remote_shell: supported,
            console_takeover: supported,
            private_desktop: supported && protocol_version >= 12,
            ..Default::default()
        });
        tx.send(AgentMessage {
            message: Some(hello),
        })
        .await
        .unwrap();
        let mut inbound = client
            .open_session(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        inbound.message().await.unwrap().unwrap(); // HelloAck
        let notices = Fake::default();
        let (requests_tx, requests) = mpsc::channel(8);
        let (takeovers_tx, takeovers) = mpsc::channel(8);
        let desktop = FakeDesktop::default();
        let (home, fake, screen) = (dir.clone(), notices.clone(), desktop.clone());
        let session = tokio::spawn(async move {
            let _session = tx;
            while let Ok(Some(msg)) = inbound.message().await {
                if let Some(server_message::Message::RemoteShell(req)) = msg.message {
                    if answer {
                        let dir = home.path().to_owned();
                        tokio::spawn(remote_shell::run(dir, req, fake.clone()));
                    } else {
                        requests_tx.send(req).await.unwrap();
                    }
                } else if let Some(server_message::Message::RemoteDesktop(req)) = msg.message {
                    if answer {
                        let dir = home.path().to_owned();
                        let run = remote_desktop::run(dir, req, fake.clone(), screen.clone());
                        tokio::spawn(run);
                    } else {
                        takeovers_tx.send(req).await.unwrap();
                    }
                }
            }
        });
        Agent {
            id,
            dir,
            requests,
            takeovers,
            desktop,
            session,
            notices,
        }
    }

    async fn tls(&self) -> Tls {
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        let tcp = TcpStream::connect(self.operator_addr).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }

    /// One call as the web UI makes it. Returns the cookie the response sets and the message, or
    /// the gRPC status code.
    async fn call<T: prost::Message + Default>(
        &self,
        method: &str,
        auth: &str,
        msg: impl prost::Message,
    ) -> Result<(String, T), i32> {
        let msg = msg.encode_to_vec();
        let mut body = vec![0];
        body.extend((msg.len() as u32).to_be_bytes());
        body.extend(msg);
        let req = hyper::Request::post(format!("/valencermm.operator.v1.OperatorService/{method}"))
            .header("host", "localhost")
            .header("content-type", "application/grpc-web+proto")
            .header("cookie", auth)
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let io = TokioIo::new(self.tls().await);
        let (mut client, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        let resp = client.send_request(req).await.unwrap();
        if let Some(status) = resp.headers().get("grpc-status") {
            return Err(status.to_str().unwrap().parse().unwrap());
        }
        let cookie = resp.headers().get("set-cookie").map(|c| {
            let c = c.to_str().unwrap();
            c.split(';').next().unwrap().to_owned()
        });
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body[0], 0, "a message comes first");
        let len = u32::from_be_bytes(body[1..5].try_into().unwrap()) as usize;
        let msg = T::decode(&body[5..5 + len]).unwrap();
        Ok((cookie.unwrap_or_default(), msg))
    }

    async fn login(&self, username: &str) -> String {
        let msg = LoginRequest {
            username: username.into(),
            password: PASSWORD.into(),
        };
        let (cookie, _) = self.call::<LoginResponse>("Login", "", msg).await.unwrap();
        cookie
    }

    /// An Operator who is a member of the Environment but no Admin; returns their login.
    async fn member(&self, username: &str) -> (Uuid, String) {
        let email = format!("{username}@example.com");
        let id = operators::add_operator(&self.pool, username, PASSWORD, &email)
            .await
            .unwrap();
        self.sql("UPDATE operators SET is_admin = false WHERE id = $1", id)
            .await;
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(self.environment_id)
        .bind(id)
        .execute(&self.pool)
        .await
        .unwrap();
        (id, self.login(username).await)
    }

    async fn sql(&self, sql: &'static str, id: Uuid) {
        let done = sqlx::query(sql).bind(id).execute(&self.pool).await.unwrap();
        assert_eq!(done.rows_affected(), 1);
    }

    async fn ticket(&self, cookie: &str, endpoint_id: Uuid) -> Result<String, i32> {
        let msg = StartRemoteShellRequest {
            endpoint_id: endpoint_id.to_string(),
        };
        self.call::<StartRemoteShellResponse>("StartRemoteShell", cookie, msg)
            .await
            .map(|(_, r)| r.ticket)
    }

    /// Opens the WebSocket; `Err` is the HTTP status of a refusal.
    async fn open(&self, ticket: &str, cookie: &str, origin: Option<&str>) -> Result<Socket, u16> {
        self.open_at("remote-shell", ticket, cookie, origin).await
    }

    async fn open_at(
        &self,
        kind: &str,
        ticket: &str,
        cookie: &str,
        origin: Option<&str>,
    ) -> Result<Socket, u16> {
        self.open_path(&format!("{kind}/ws/{ticket}"), cookie, origin)
            .await
    }

    async fn open_path(
        &self,
        path: &str,
        cookie: &str,
        origin: Option<&str>,
    ) -> Result<Socket, u16> {
        let mut req = format!("wss://localhost:8443/{path}")
            .into_client_request()
            .unwrap();
        if !cookie.is_empty() {
            req.headers_mut().insert("cookie", cookie.parse().unwrap());
        }
        if let Some(origin) = origin {
            req.headers_mut().insert("origin", origin.parse().unwrap());
        }
        match tokio_tungstenite::client_async(req, self.tls().await).await {
            Ok((socket, _)) => Ok(socket),
            Err(tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
            Err(e) => panic!("{e}"),
        }
    }

    /// A shell that has started.
    async fn shell(&self, cookie: &str, endpoint_id: Uuid) -> Browser {
        let mut browser = self.opened(cookie, endpoint_id).await;
        assert_eq!(browser.next().await, json!({"type": "started"}));
        browser
    }

    async fn opened(&self, cookie: &str, endpoint_id: Uuid) -> Browser {
        let ticket = self.ticket(cookie, endpoint_id).await.unwrap();
        let socket = self.open(&ticket, cookie, ORIGIN).await.unwrap();
        let mut browser = Browser {
            socket,
            seen: String::new(),
            bytes: 0,
        };
        browser
            .send(json!({"type": "resize", "cols": 80, "rows": 24}))
            .await;
        browser
    }

    async fn takeover_ticket(&self, cookie: &str, endpoint_id: Uuid) -> Result<String, i32> {
        let msg = StartConsoleTakeoverRequest {
            endpoint_id: endpoint_id.to_string(),
        };
        self.call::<StartConsoleTakeoverResponse>("StartConsoleTakeover", cookie, msg)
            .await
            .map(|(_, r)| r.ticket)
    }

    async fn takeover(&self, cookie: &str, endpoint_id: Uuid) -> Browser {
        let ticket = self.takeover_ticket(cookie, endpoint_id).await.unwrap();
        let socket = self
            .open_at("remote-desktop", &ticket, cookie, ORIGIN)
            .await
            .unwrap();
        Browser {
            socket,
            seen: String::new(),
            bytes: 0,
        }
    }

    /// (action, detail) of the audit entries about Remote Shells, once there are `count`.
    async fn audit(&self, count: usize) -> Vec<(String, Value)> {
        self.audit_of("%remote_shell", count).await
    }

    async fn audit_of(&self, actions: &str, count: usize) -> Vec<(String, Value)> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let rows: Vec<(String, Value)> = sqlx::query_as(
                "SELECT action, detail FROM audit_log WHERE action LIKE $1 ORDER BY id",
            )
            .bind(actions)
            .fetch_all(&self.pool)
            .await
            .unwrap();
            if rows.len() == count {
                return rows;
            }
            assert!(Instant::now() < deadline, "{count} entries, not {rows:?}");
            sleep(Duration::from_millis(50)).await;
        }
    }

    fn limits(&self, change: impl Fn(&mut valencermm_server::remote_control::Limits)) {
        change(&mut self.sessions.remote_control.limits.lock().unwrap());
    }
}

const ORIGIN: Option<&str> = Some("https://localhost:8443");

/// The Agent's end of a takeover's call, played by hand.
struct Call {
    tx: mpsc::Sender<RemoteDesktopFromAgent>,
    from_server: tonic::Streaming<RemoteDesktopToAgent>,
}

impl Agent {
    async fn attach(&self, id: String) -> Result<Call, tonic::Code> {
        let paired = Paired::load(self.dir.path()).unwrap();
        let mut client = AgentServiceClient::new(session::connect(&paired).await.unwrap());
        let (tx, rx) = mpsc::channel(1);
        let attach = desktop::Message::Attach(desktop::Attach { id });
        tx.send(from_agent(attach)).await.unwrap();
        let from_server = client.remote_desktop(ReceiverStream::new(rx)).await;
        let from_server = from_server.map_err(|e| e.code())?.into_inner();
        Ok(Call { tx, from_server })
    }

    /// Answers the takeover that a browser has just opened.
    async fn started(&mut self) -> Call {
        let id = self.takeovers.recv().await.unwrap().id;
        let call = self.attach(id).await.unwrap();
        call.send(desktop::Message::Started(desktop::Started {
            people_notified: 1,
            user: "bob".into(),
        }))
        .await;
        call
    }
}

fn from_agent(message: desktop::Message) -> RemoteDesktopFromAgent {
    RemoteDesktopFromAgent {
        message: Some(message),
    }
}

impl Call {
    async fn send(&self, message: desktop::Message) {
        self.tx.send(from_agent(message)).await.unwrap();
    }
}

struct Browser {
    socket: Socket,
    seen: String,
    bytes: usize,
}

impl Browser {
    async fn send(&mut self, v: Value) {
        self.socket
            .send(Message::Text(v.to_string().into()))
            .await
            .unwrap();
    }

    async fn type_line(&mut self, line: &str) {
        let bytes = format!("{line}\r").into_bytes();
        self.socket
            .send(Message::Binary(bytes.into()))
            .await
            .unwrap();
    }

    /// The Server's next text message; acknowledges the output on the way.
    async fn next(&mut self) -> Value {
        self.read_until("\0").await.expect("a message")
    }

    async fn see(&mut self, text: &str) {
        assert_eq!(self.read_until(text).await, None, "before {text:?}");
        self.seen.clear();
    }

    async fn read_until(&mut self, text: &str) -> Option<Value> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.seen.contains(text) {
            let msg = tokio::time::timeout_at(deadline, self.socket.next()).await;
            let msg = msg.unwrap_or_else(|_| panic!("timed out; saw {:?}", self.seen));
            match msg.expect("the socket is open").expect("a message") {
                Message::Binary(bytes) => {
                    self.bytes += bytes.len();
                    self.seen.push_str(&String::from_utf8_lossy(&bytes));
                    self.send(json!({"type": "ack", "bytes": bytes.len()}))
                        .await;
                }
                Message::Text(text) => return Some(serde_json::from_str(&text).unwrap()),
                _ => {}
            }
        }
        None
    }

    async fn ended(&mut self, reason: &str) {
        let last = self.next().await;
        assert_eq!(last["type"], "ended");
        assert_eq!(last["reason"], reason);
    }
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn runs_a_shell_and_audits_its_start_and_end(pool: PgPool) {
    let rig = start(pool).await;
    let agent = rig.agent().await;
    let cookie = rig.login("admin").await;
    let id = GetEndpointRequest {
        id: agent.id.to_string(),
    };
    let (_, endpoint) = rig
        .call::<Endpoint>("GetEndpoint", &cookie, id)
        .await
        .unwrap();
    assert_eq!(endpoint.remote_shell(), RemoteShellState::Available);

    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.type_line("echo mark-$((40+2))").await;
    browser.see("mark-42").await;
    browser
        .send(json!({"type": "resize", "cols": 132, "rows": 50}))
        .await;
    browser.type_line("echo size=$(stty size)").await;
    browser.see("size=50 132").await;
    // Larger than one message to the Agent.
    browser.type_line("stty -echo; cat | wc -c").await;
    let paste = format!("{}\n", "x".repeat(1000)).repeat(40);
    browser
        .socket
        .send(Message::Binary(paste.into_bytes().into()))
        .await
        .unwrap();
    browser
        .socket
        .send(Message::Binary(vec![4].into()))
        .await
        .unwrap();
    browser.see("40040").await;
    browser.type_line("exit 7").await;
    let last = browser.next().await;
    assert_eq!(
        last,
        json!({"type": "ended", "reason": "exited", "exit_code": 7})
    );

    let audit = rig.audit(2).await;
    assert_eq!(audit[0].0, "start_remote_shell");
    assert_eq!(audit[0].1["client_ip"], "127.0.0.1");
    assert_eq!(audit[1].0, "end_remote_shell");
    let end = &audit[1].1;
    assert_eq!(end["shell_id"], audit[0].1["shell_id"]);
    assert_eq!(end["reason"], "exited");
    assert_eq!(end["exit_code"], 7);
    assert_eq!(end["people_notified"], 1);
    assert_eq!(end["bytes_out"], browser.bytes);
    assert!(end["bytes_in"].as_u64().unwrap() > 40_040);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn the_websocket_needs_our_origin_the_login_and_a_fresh_ticket(pool: PgPool) {
    let rig = start(pool).await;
    let agent = rig.agent().await;
    let cookie = rig.login("admin").await;
    let ticket = rig.ticket(&cookie, agent.id).await.unwrap();
    for origin in [
        None,
        Some("https://evil.example"),
        Some("https://localhost"),
        Some("http://localhost:8443"),
        Some("https://a.localhost:8443"),
    ] {
        let status = rig.open(&ticket, &cookie, origin).await.err();
        assert_eq!(status, Some(403), "{origin:?}");
    }
    assert_eq!(rig.open(&ticket, "", ORIGIN).await.err(), Some(401));
    let unknown = "0".repeat(64);
    assert_eq!(rig.open(&unknown, &cookie, ORIGIN).await.err(), Some(404));
    // None of those used it up. It works once.
    let socket = rig.open(&ticket, &cookie, ORIGIN).await.unwrap();
    assert_eq!(rig.open(&ticket, &cookie, ORIGIN).await.err(), Some(404));
    drop(socket);

    // Another login's ticket, also the same Operator's, doesn't work and is used up.
    let ticket = rig.ticket(&cookie, agent.id).await.unwrap();
    let other = rig.login("admin").await;
    assert_eq!(rig.open(&ticket, &other, ORIGIN).await.err(), Some(404));
    assert_eq!(rig.open(&ticket, &cookie, ORIGIN).await.err(), Some(404));

    // Access lost since the start.
    let (member, member_cookie) = rig.member("ann").await;
    let ticket = rig.ticket(&member_cookie, agent.id).await.unwrap();
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        member,
    )
    .await;
    assert_eq!(
        rig.open(&ticket, &member_cookie, ORIGIN).await.err(),
        Some(403)
    );

    rig.limits(|l| l.ticket = Duration::from_millis(200));
    let ticket = rig.ticket(&cookie, agent.id).await.unwrap();
    sleep(Duration::from_millis(400)).await;
    assert_eq!(rig.open(&ticket, &cookie, ORIGIN).await.err(), Some(404));

    let audit = rig.audit(8).await;
    let reasons: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "end_remote_shell")
        .map(|(_, detail)| detail["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["start_failed", "not_opened", "not_opened", "not_opened"]
    );
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_refused_start_leaves_no_trace(pool: PgPool) {
    const PERMISSION_DENIED: i32 = 7;
    const RESOURCE_EXHAUSTED: i32 = 8;
    const FAILED_PRECONDITION: i32 = 9;
    const UNAVAILABLE: i32 = 14;
    let rig = start(pool).await;
    let cookie = rig.login("admin").await;
    let agent = rig.agent().await;
    let old = rig.agent_that(9, false, true).await;
    let old_windows = rig.agent_that(10, false, true).await;
    let offline = rig.agent().await;
    offline.session.abort();
    while rig.sessions.is_online(offline.id) {
        sleep(Duration::from_millis(20)).await;
    }
    let refused = |cookie, id| rig.ticket(cookie, id);
    assert_eq!(
        refused(&cookie, old.id).await.err(),
        Some(FAILED_PRECONDITION)
    );
    assert_eq!(
        refused(&cookie, old_windows.id).await.err(),
        Some(FAILED_PRECONDITION)
    );
    assert_eq!(refused(&cookie, offline.id).await.err(), Some(UNAVAILABLE));

    let revoked = rig.agent().await;
    let revoke = RevokeEndpointRequest {
        id: revoked.id.to_string(),
    };
    rig.call::<valencermm_proto::operator::v1::RevokeEndpointResponse>(
        "RevokeEndpoint",
        &cookie,
        revoke,
    )
    .await
    .unwrap();
    assert!(refused(&cookie, revoked.id).await.is_err());

    let (id, member) = rig.member("ann").await;
    rig.sql("DELETE FROM environment_members WHERE operator_id = $1", id)
        .await;
    assert_eq!(
        refused(&member, agent.id).await.err(),
        Some(PERMISSION_DENIED)
    );
    rig.audit(0).await;

    for _ in 0..5 {
        rig.ticket(&cookie, agent.id).await.unwrap();
    }
    assert_eq!(
        refused(&cookie, agent.id).await.err(),
        Some(RESOURCE_EXHAUSTED)
    );
    // Another Endpoint has its own five.
    let another = rig.agent().await;
    rig.ticket(&cookie, another.id).await.unwrap();
    rig.audit(6).await;
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn an_agent_can_only_attach_its_own_shell_and_once(pool: PgPool) {
    let rig = start(pool).await;
    let mut agent = rig.agent_that(10, true, false).await;
    let other = rig.agent().await;
    let cookie = rig.login("admin").await;
    let mut browser = rig.opened(&cookie, agent.id).await;
    let id = agent.requests.recv().await.unwrap().id;

    let attach = |dir: Arc<tempfile::TempDir>, id: String| async move {
        let paired = Paired::load(dir.path()).unwrap();
        let channel = session::connect(&paired).await.unwrap();
        let (tx, rx) = mpsc::channel(4);
        let attach = remote_shell_from_agent::Attach { id };
        tx.send(RemoteShellFromAgent {
            message: Some(remote_shell_from_agent::Message::Attach(attach)),
        })
        .await
        .unwrap();
        AgentServiceClient::new(channel)
            .remote_shell(ReceiverStream::new(rx))
            .await
            .map(|r| (r, tx))
            .map_err(|e| e.code())
    };
    let not_found = Some(tonic::Code::NotFound);
    assert_eq!(attach(other.dir, id.clone()).await.err(), not_found);
    let nonsense = attach(agent.dir.clone(), "nonsense".into()).await;
    assert_eq!(nonsense.err(), not_found);
    let attached = attach(agent.dir.clone(), id.clone()).await.unwrap();
    assert_eq!(attach(agent.dir.clone(), id).await.err(), not_found);
    // The one attached goes away before it started anything.
    drop(attached);
    browser.ended("start_failed").await;
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_shell_ends_with_the_access_that_opened_it(pool: PgPool) {
    let rig = start(pool).await;
    rig.limits(|l| l.recheck = Duration::from_millis(300));
    let agent = rig.agent().await;
    let admin = rig.login("admin").await;

    let (_, cookie) = rig.member("ann").await;
    let mut browser = rig.shell(&cookie, agent.id).await;
    let mut others = rig.shell(&admin, agent.id).await;
    rig.call::<valencermm_proto::operator::v1::LogoutResponse>(
        "Logout",
        &cookie,
        LogoutRequest::default(),
    )
    .await
    .unwrap();
    browser.ended("access_lost").await;

    let (id, cookie) = rig.member("eve").await;
    let mut browser = rig.shell(&cookie, agent.id).await;
    rig.sql("DELETE FROM environment_members WHERE operator_id = $1", id)
        .await;
    browser.ended("access_lost").await;

    let (id, cookie) = rig.member("bob").await;
    let mut browser = rig.shell(&cookie, agent.id).await;
    rig.sql("UPDATE operators SET disabled_at = now() WHERE id = $1", id)
        .await;
    browser.ended("access_lost").await;

    // The Admin's is untouched, until the Endpoint is Revoked: at once, without a recheck.
    others.type_line("echo mark-$((40+2))").await;
    others.see("mark-42").await;
    rig.limits(|l| l.recheck = Duration::from_secs(3600));
    let mut browser = rig.shell(&admin, agent.id).await;
    let revoke = RevokeEndpointRequest {
        id: agent.id.to_string(),
    };
    rig.call::<valencermm_proto::operator::v1::RevokeEndpointResponse>(
        "RevokeEndpoint",
        &admin,
        revoke,
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(5), browser.ended("access_lost"))
        .await
        .expect("at once");
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn every_other_end_has_its_reason(pool: PgPool) {
    let rig = start(pool).await;
    let agent = rig.agent().await;
    let cookie = rig.login("admin").await;
    let mut expected = Vec::new();

    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;
    expected.push("closed");
    rig.audit(2).await;

    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.socket.close(None).await.unwrap();
    expected.push("closed");
    rig.audit(4).await;

    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.send(json!({"type": "what"})).await;
    browser.ended("bad_message").await;
    expected.push("bad_message");
    rig.audit(6).await;

    let mut browser = rig.shell(&cookie, agent.id).await;
    let huge = Message::Binary(vec![b'x'; 65 * 1024].into());
    browser.socket.send(huge).await.unwrap();
    expected.push("bad_message");
    rig.audit(8).await;

    agent.notices.0.store(true, Ordering::Relaxed);
    let mut browser = rig.opened(&cookie, agent.id).await;
    browser.ended("notice_failed").await;
    agent.notices.0.store(false, Ordering::Relaxed);
    expected.push("notice_failed");
    rig.audit(10).await;

    // Silent: the client answers pings only while it is read.
    rig.limits(|l| l.silence = Duration::from_millis(600));
    let browser = rig.shell(&cookie, agent.id).await;
    expected.push("connection_lost");
    rig.audit(12).await;
    drop(browser);
    rig.limits(|l| *l = Default::default());

    rig.limits(|l| {
        l.recheck = Duration::from_millis(100);
        l.idle = Duration::from_millis(500);
    });
    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.ended("idle").await;
    expected.push("idle");
    rig.audit(14).await;
    rig.limits(|l| l.idle = Duration::from_secs(60));

    // The Endpoint goes Offline and stays so.
    let mut browser = rig.shell(&cookie, agent.id).await;
    agent.session.abort();
    browser.ended("endpoint_lost").await;
    expected.push("endpoint_lost");
    rig.audit(16).await;

    // More than an Agent that takes nothing may leave waiting, as input or as resizes.
    let silent = rig.agent_that(10, true, false).await;
    for (count, message) in [
        (17, Message::Binary(vec![b'x'; 64 * 1024].into())),
        (
            17_000,
            Message::Text(r#"{"type":"resize","cols":80,"rows":24}"#.into()),
        ),
    ] {
        let mut browser = rig.opened(&cookie, silent.id).await;
        for _ in 0..count {
            browser.socket.feed(message.clone()).await.unwrap();
        }
        browser.socket.flush().await.unwrap();
        browser.ended("input_overflow").await;
        expected.push("input_overflow");
    }
    rig.audit(20).await;

    // No answer from the Agent.
    rig.limits(|l| l.start = Duration::from_millis(300));
    let mut browser = rig.opened(&cookie, silent.id).await;
    browser.ended("start_failed").await;
    expected.push("start_failed");

    let audit = rig.audit(22).await;
    let reasons: Vec<_> = audit
        .iter()
        .filter(|(action, _)| action == "end_remote_shell")
        .map(|(_, detail)| detail["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, expected);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn output_waits_for_the_browser_and_input_does_not(pool: PgPool) {
    let rig = start(pool).await;
    let agent = rig.agent().await;
    let cookie = rig.login("admin").await;
    let mut browser = rig.shell(&cookie, agent.id).await;
    browser.type_line("yes").await;
    // Reads everything and acknowledges nothing.
    let mut got = 0;
    while let Ok(msg) = timeout(Duration::from_secs(2), browser.socket.next()).await {
        if let Message::Binary(bytes) = msg.unwrap().unwrap() {
            got += bytes.len();
        }
    }
    assert!((256 * 1024..256 * 1024 + 16 * 1024).contains(&got), "{got}");
    // Ctrl+C passes the held back output, which then runs out.
    browser
        .socket
        .send(Message::Binary(vec![3].into()))
        .await
        .unwrap();
    browser.type_line("exit 3").await;
    browser.send(json!({"type": "ack", "bytes": got})).await;
    let last = browser.next().await;
    assert_eq!(last["exit_code"], 3, "{last}");
    assert!(browser.bytes < 1024 * 1024, "{}", browser.bytes);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_shell_asks_first_when_a_setting_says_so(pool: PgPool) {
    const PERMISSION_DENIED: i32 = 7;
    const FAILED_PRECONDITION: i32 = 9;
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let (_, member) = rig.member("ann").await;
    let agent = rig.agent().await;
    let environment = |remote_shell| SetEnvironmentPromptsRequest {
        environment_id: rig.environment_id.to_string(),
        remote_shell: Some(remote_shell),
        console_takeover: None,
        private_desktop: None,
    };
    let always = |always_prompt| SetEndpointAlwaysPromptRequest {
        endpoint_id: agent.id.to_string(),
        always_prompt,
    };
    let set = |cookie, msg| rig.call::<Environment>("SetEnvironmentPrompts", cookie, msg);
    let set_always = |cookie, msg| rig.call::<Endpoint>("SetEndpointAlwaysPrompt", cookie, msg);

    // Only an Admin changes the Environment or turns an Endpoint's own setting off.
    assert_eq!(
        set(&member, environment(true)).await.err(),
        Some(PERMISSION_DENIED)
    );
    let (_, endpoint) = set_always(&member, always(true)).await.unwrap();
    assert!(endpoint.always_prompt && endpoint.remote_shell_prompts);
    assert_eq!(
        set_always(&member, always(false)).await.err(),
        Some(PERMISSION_DENIED)
    );

    let answer = |a| *agent.notices.1.lock().unwrap() = a;
    for (given, reason) in [
        (Some(Answer::No), "refused"),
        (Some(Answer::None), "no_answer"),
        (None, "cannot_ask"),
    ] {
        answer(given);
        let mut browser = rig.opened(&admin, agent.id).await;
        assert_eq!(browser.next().await, json!({"type": "asking"}));
        browser.ended(reason).await;
    }

    // Either setting is enough.
    let (_, environment_now) = set(&admin, environment(true)).await.unwrap();
    assert!(environment_now.prompt_remote_shell);
    let (_, endpoint) = set_always(&admin, always(false)).await.unwrap();
    assert!(!endpoint.always_prompt && endpoint.remote_shell_prompts);
    answer(Some(Answer::Yes));
    let mut browser = rig.opened(&admin, agent.id).await;
    assert_eq!(browser.next().await, json!({"type": "asking"}));
    assert_eq!(browser.next().await, json!({"type": "started"}));
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;

    // An Agent that would ignore the question gets no shell.
    let old = rig.agent_that(10, true, true).await;
    assert_eq!(
        rig.ticket(&admin, old.id).await.err(),
        Some(FAILED_PRECONDITION)
    );

    set(&admin, environment(false)).await.unwrap();
    let mut browser = rig.shell(&admin, old.id).await;
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;

    let entries = rig.audit(10).await;
    let details = |action: &str, key: &str| -> Vec<Value> {
        let of = entries.iter().filter(|(a, _)| a == action);
        of.map(|(_, d)| d[key].clone()).collect()
    };
    let asked = json!([true, true, true, true, false]);
    assert_eq!(json!(details("start_remote_shell", "prompt")), asked);
    let mut answers = details("end_remote_shell", "prompt_answer");
    answers.sort_by_key(|a| a.to_string());
    assert_eq!(json!(answers), json!(["no", "none", "yes", null, null]));
    let settings: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, detail FROM audit_log WHERE action LIKE 'set_%_prompt%' ORDER BY id",
    )
    .fetch_all(&rig.pool)
    .await
    .unwrap();
    let changes: Vec<_> = settings
        .iter()
        .map(|(a, d)| (a.as_str(), d.clone()))
        .collect();
    let environment = |old, new| {
        json!({
            "old_remote_shell": old, "new_remote_shell": new,
            "old_console_takeover": true, "new_console_takeover": true,
            "old_private_desktop": false, "new_private_desktop": false,
        })
    };
    assert_eq!(
        changes,
        [
            (
                "set_endpoint_always_prompt",
                json!({"old": false, "new": true})
            ),
            ("set_environment_prompts", environment(false, true)),
            (
                "set_endpoint_always_prompt",
                json!({"old": true, "new": false})
            ),
            ("set_environment_prompts", environment(true, false)),
        ]
    );
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn an_agent_that_asks_gets_longer_to_start(pool: PgPool) {
    let rig = start(pool).await;
    rig.limits(|l| {
        l.start = Duration::from_secs(2);
        l.answer = Duration::from_secs(10);
    });
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(11, true, false).await;
    for ask in [true, false] {
        let mut browser = rig.opened(&admin, agent.id).await;
        let shell = agent.requests.recv().await.unwrap().id;
        let paired = Paired::load(agent.dir.path()).unwrap();
        let mut client = AgentServiceClient::new(session::connect(&paired).await.unwrap());
        let (tx, rx) = mpsc::channel(4);
        let send = |m| tx.send(RemoteShellFromAgent { message: Some(m) });
        send(FromAgent::Attach(Attach { id: shell })).await.unwrap();
        if ask {
            send(FromAgent::Asking(Asking {})).await.unwrap();
        }
        let _call = client.remote_shell(ReceiverStream::new(rx)).await.unwrap();
        if ask {
            assert_eq!(browser.next().await, json!({"type": "asking"}));
            sleep(Duration::from_millis(2500)).await;
            send(FromAgent::Started(Started { people_notified: 1 }))
                .await
                .unwrap();
            assert_eq!(browser.next().await, json!({"type": "started"}));
        } else {
            browser.ended("start_failed").await;
        }
    }
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_takeover_asks_relays_and_is_audited(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let agent = rig.agent().await;
    let get = GetEndpointRequest {
        id: agent.id.to_string(),
    };
    let (_, endpoint) = rig
        .call::<Endpoint>("GetEndpoint", &admin, get)
        .await
        .unwrap();
    assert_eq!(endpoint.console_takeover(), ConsoleTakeoverState::Available);
    // Without anyone having set it.
    assert!(endpoint.console_takeover_prompts && !endpoint.remote_shell_prompts);

    *agent.notices.1.lock().unwrap() = Some(Answer::No);
    let mut browser = rig.takeover(&admin, agent.id).await;
    assert_eq!(browser.next().await, json!({"type": "asking"}));
    browser.ended("refused").await;
    assert!(agent.desktop.0.lock().unwrap().is_none());

    *agent.notices.1.lock().unwrap() = Some(Answer::Yes);
    let mut browser = rig.takeover(&admin, agent.id).await;
    assert_eq!(browser.next().await, json!({"type": "asking"}));
    let (input, mut output) = loop {
        if let Some(ends) = agent.desktop.0.lock().unwrap().take() {
            break ends;
        }
        sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(helper_reads(&input).await, ToHelper::Name("admin".into()));
    FromHelper::Shown.write(&mut output).unwrap();
    assert_eq!(
        browser.next().await,
        json!({"type": "started", "user": "bob"})
    );
    let state = desktop::State {
        monitors: 2,
        monitor: 0,
        pause: desktop::state::Pause::SecureScreen.into(),
        admin_window: false,
    };
    FromHelper::State(state).write(&mut output).unwrap();
    assert_eq!(
        browser.next().await,
        json!({
            "type": "state", "monitors": 2, "monitor": 0, "pause": "secure_screen",
            "admin_window": false,
        })
    );
    FromHelper::Output(b"RFB".to_vec())
        .write(&mut output)
        .unwrap();
    let picture = browser.socket.next().await.unwrap().unwrap();
    assert_eq!(picture, Message::Binary(b"RFB".to_vec().into()));

    browser.type_line("key").await;
    browser.send(json!({"type": "monitor", "index": 1})).await;
    for by in ["character", "position"] {
        browser.send(json!({"type": "keyboard", "by": by})).await;
    }
    for arrives in [
        ToHelper::Input(b"key\r".to_vec()),
        ToHelper::Monitor(1),
        ToHelper::ByCharacter(true),
        ToHelper::ByCharacter(false),
    ] {
        assert_eq!(helper_reads(&input).await, arrives);
    }
    // The person presses Stop.
    drop((input, output));
    browser.ended("stopped").await;

    let entries = rig.audit_of("%console_takeover", 4).await;
    let (action, detail) = &entries[2];
    assert_eq!(action, "start_console_takeover");
    assert_eq!(detail["client_ip"], "127.0.0.1");
    assert_eq!(detail["prompt"], true);
    let (action, end) = &entries[3];
    assert_eq!(action, "end_console_takeover");
    assert_eq!(end["takeover_id"], detail["takeover_id"]);
    let kept = [
        "reason",
        "user",
        "prompt_answer",
        "people_notified",
        "bytes_in",
        "bytes_out",
    ];
    assert_eq!(
        json!(kept.map(|k| end[k].clone())),
        json!(["stopped", "bob", "yes", 1, 4, 3])
    );
    assert_eq!(entries[1].1["prompt_answer"], "no");
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_refused_takeover_leaves_no_trace(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let agent = rig.agent_that(11, true, false).await;
    let old = rig.agent_that(10, true, false).await;
    let other_os = rig.agent_that(11, false, false).await;
    let offline = rig.agent().await;
    offline.session.abort();
    while rig.sessions.is_online(offline.id) {
        sleep(Duration::from_millis(20)).await;
    }
    let (ann, member) = rig.member("ann").await;
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        ann,
    )
    .await;
    for (cookie, id, code) in [
        (&admin, old.id, 9),
        (&admin, other_os.id, 9),
        (&admin, offline.id, 14),
        (&member, agent.id, 7),
    ] {
        let refused = rig.takeover_ticket(cookie, id).await;
        assert_eq!(refused.err(), Some(code));
    }
    assert!(rig.audit_of("%console_takeover", 0).await.is_empty());

    // One at a time, apart from the Remote Shells.
    let ticket = rig.takeover_ticket(&admin, agent.id).await.unwrap();
    let second = rig.takeover_ticket(&admin, agent.id).await;
    assert_eq!(second.err(), Some(8));
    let shell = rig.ticket(&admin, agent.id).await.unwrap();
    // A ticket opens its own kind only, and is used up by the attempt.
    let wrong = rig.open(&ticket, &admin, ORIGIN).await;
    assert_eq!(wrong.err(), Some(404));
    let at = "remote-desktop";
    for (ticket, origin, status) in [
        (&shell, ORIGIN, 404),
        (&ticket, ORIGIN, 404),
        (&ticket, Some("https://evil.example"), 403),
    ] {
        let refused = rig.open_at(at, ticket, &admin, origin).await;
        assert_eq!(refused.err(), Some(status));
    }
    let ticket = rig.takeover_ticket(&admin, agent.id).await.unwrap();
    assert_eq!(rig.open_at(at, &ticket, "", ORIGIN).await.err(), Some(401));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn every_end_of_a_takeover_has_its_reason(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(11, true, false).await;
    let mut ends = vec![];
    let state = |browser: Value| assert_eq!(browser["type"], "started");

    use desktop::ended::Reason;
    for (reason, word) in [
        (Reason::Stopped, "stopped"),
        (Reason::NoAnswer, "no_answer"),
        (Reason::NobodyAtScreen, "nobody_at_screen"),
        (Reason::NoticeFailed, "notice_failed"),
        (Reason::StartFailed, "start_failed"),
        (Reason::PersonLeft, "person_left"),
        (Reason::Idle, "idle"),
        (Reason::Unspecified, "endpoint_lost"),
    ] {
        let mut browser = rig.takeover(&admin, agent.id).await;
        let id = agent.takeovers.recv().await.unwrap().id;
        let call = agent.attach(id).await.unwrap();
        let ended = desktop::Ended {
            reason: reason.into(),
            signed_out: false,
        };
        call.send(desktop::Message::Ended(ended)).await;
        browser.ended(word).await;
        ends.push(word);
    }

    // RFB before the person has the banner.
    let mut browser = rig.takeover(&admin, agent.id).await;
    browser.type_line("early").await;
    browser.ended("bad_message").await;
    ends.push("bad_message");
    agent.takeovers.recv().await.unwrap();

    // A shell's messages mean nothing here.
    let mut browser = rig.takeover(&admin, agent.id).await;
    let _call = agent.started().await;
    state(browser.next().await);
    browser.send(json!({"type": "ack", "bytes": 1})).await;
    browser.ended("bad_message").await;
    ends.push("bad_message");

    // An Agent that takes no input.
    let mut browser = rig.takeover(&admin, agent.id).await;
    let _call = agent.started().await;
    state(browser.next().await);
    let flood = Message::Binary(vec![0; 60 * 1024].into());
    // The call's own buffers take some first.
    for _ in 0..40 {
        if browser.socket.send(flood.clone()).await.is_err() {
            break;
        }
    }
    browser.ended("input_overflow").await;
    ends.push("input_overflow");

    let mut browser = rig.takeover(&admin, agent.id).await;
    let mut call = agent.started().await;
    state(browser.next().await);
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;
    assert!(call.from_server.message().await.unwrap().is_none());
    ends.push("closed");

    // It stays open without traffic for longer than a shell may, but not without access.
    rig.limits(|l| {
        l.idle = Duration::from_millis(100);
        l.recheck = Duration::from_millis(200);
    });
    let (ann, member) = rig.member("ann").await;
    let mut browser = rig.takeover(&member, agent.id).await;
    let _call = agent.started().await;
    state(browser.next().await);
    assert!(timeout(Duration::from_secs(1), browser.next())
        .await
        .is_err());
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        ann,
    )
    .await;
    browser.ended("access_lost").await;
    ends.push("access_lost");

    rig.limits(|l| l.recheck = Duration::from_secs(60));
    let mut browser = rig.takeover(&admin, agent.id).await;
    let _call = agent.started().await;
    state(browser.next().await);
    let revoke = RevokeEndpointRequest {
        id: agent.id.to_string(),
    };
    rig.call::<valencermm_proto::operator::v1::RevokeEndpointResponse>(
        "RevokeEndpoint",
        &admin,
        revoke,
    )
    .await
    .unwrap();
    browser.ended("access_lost").await;
    ends.push("access_lost");

    let entries = rig.audit_of("end_console_takeover", ends.len()).await;
    let reasons: Vec<_> = entries.iter().map(|(_, d)| d["reason"].clone()).collect();
    assert_eq!(json!(reasons), json!(ends));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_browser_that_stops_reading_holds_the_pictures_back(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(11, true, false).await;
    let mut browser = rig.takeover(&admin, agent.id).await;
    let mut call = agent.started().await;
    assert_eq!(browser.next().await["type"], "started");
    let mut sent = 0;
    loop {
        let picture = desktop::Message::Output(vec![0; 64 * 1024]);
        match timeout(Duration::from_secs(1), call.tx.send(from_agent(picture))).await {
            Ok(result) => result.unwrap(),
            Err(_) => break,
        }
        sent += 1;
        assert!(sent < 512, "32 MiB are waiting somewhere");
    }
    // Input still gets through.
    browser.type_line("x").await;
    let input = timeout(Duration::from_secs(5), call.from_server.message()).await;
    assert_eq!(
        input.unwrap().unwrap().unwrap().message,
        Some(remote_desktop_to_agent::Message::Input(b"x\r".to_vec()))
    );
    // Nothing was lost.
    for _ in 0..sent {
        loop {
            if let Message::Binary(b) = browser.socket.next().await.unwrap().unwrap() {
                assert_eq!(b.len(), 64 * 1024);
                break;
            }
        }
    }
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn only_what_is_named_changes_in_the_prompt_settings(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(11, true, false).await;
    for (shell, takeover, expected) in [
        (Some(true), None, (true, true)),
        (None, Some(false), (true, false)),
        (Some(false), None, (false, false)),
    ] {
        let msg = SetEnvironmentPromptsRequest {
            environment_id: rig.environment_id.to_string(),
            remote_shell: shell,
            console_takeover: takeover,
            private_desktop: None,
        };
        let (_, e) = rig
            .call::<Environment>("SetEnvironmentPrompts", &admin, msg)
            .await
            .unwrap();
        assert_eq!((e.prompt_remote_shell, e.prompt_console_takeover), expected);
    }
    // The Endpoint's own setting is enough.
    for always in [false, true] {
        let msg = SetEndpointAlwaysPromptRequest {
            endpoint_id: agent.id.to_string(),
            always_prompt: always,
        };
        let (_, e) = rig
            .call::<Endpoint>("SetEndpointAlwaysPrompt", &admin, msg)
            .await
            .unwrap();
        assert_eq!(e.console_takeover_prompts, always);
        let mut browser = rig.takeover(&admin, agent.id).await;
        assert_eq!(agent.takeovers.recv().await.unwrap().prompt, always);
        browser.send(json!({"type": "end"})).await;
        browser.ended("closed").await;
    }
}

impl Rig {
    async fn private_ticket(
        &self,
        cookie: &str,
        endpoint_id: Uuid,
        account: &str,
    ) -> Result<String, i32> {
        let msg = StartPrivateDesktopRequest {
            endpoint_id: endpoint_id.to_string(),
            account: account.into(),
        };
        self.call::<StartPrivateDesktopResponse>("StartPrivateDesktop", cookie, msg)
            .await
            .map(|(_, r)| r.ticket)
    }

    /// The JSON socket of a new Private Desktop.
    async fn private(&self, cookie: &str, endpoint_id: Uuid) -> Browser {
        let ticket = self.private_ticket(cookie, endpoint_id, "carol").await;
        let socket = self
            .open_at("remote-desktop", &ticket.unwrap(), cookie, ORIGIN)
            .await
            .unwrap();
        Browser {
            socket,
            seen: String::new(),
            bytes: 0,
        }
    }

    /// A started Private Desktop: its JSON socket, the Agent's call and the picture ticket.
    async fn private_started(&self, cookie: &str, agent: &mut Agent) -> (Browser, Call, String) {
        let mut browser = self.private(cookie, agent.id).await;
        let call = agent.started().await;
        let started = browser.next().await;
        assert_eq!(started["type"], "started");
        let ticket = started["ticket"].as_str().unwrap().to_owned();
        (browser, call, ticket)
    }

    async fn picture(
        &self,
        ticket: &str,
        cookie: &str,
        origin: Option<&str>,
    ) -> Result<Socket, u16> {
        let path = format!("remote-desktop/rdp/{ticket}");
        self.open_path(&path, cookie, origin).await
    }

    async fn private_state(&self, cookie: &str, endpoint_id: Uuid) -> Endpoint {
        let get = GetEndpointRequest {
            id: endpoint_id.to_string(),
        };
        let (_, endpoint) = self
            .call::<Endpoint>("GetEndpoint", cookie, get)
            .await
            .unwrap();
        endpoint
    }
}

/// The next binary message on a picture socket.
async fn picture_bytes(socket: &mut Socket) -> Vec<u8> {
    loop {
        match timeout(Duration::from_secs(20), socket.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => return bytes.to_vec(),
            Ok(Some(Ok(Message::Ping(_)))) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// Waits for the Server to close a picture socket, which gets nothing but that.
async fn picture_closed(socket: &mut Socket) {
    loop {
        match timeout(Duration::from_secs(20), socket.next()).await {
            Ok(Some(Ok(Message::Close(_))) | None) => return,
            Ok(Some(Ok(Message::Ping(_)))) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// The Agent's part of the page's `end`: it is told, and answers whether Windows signed out.
async fn sign_out(call: &mut Call, signed_out: bool) {
    told_to_sign_out(call).await;
    call.send(desktop::Message::Ended(desktop::Ended {
        reason: desktop::ended::Reason::Unspecified.into(),
        signed_out,
    }))
    .await;
}

async fn told_to_sign_out(call: &mut Call) {
    loop {
        let next = timeout(Duration::from_secs(20), call.from_server.message()).await;
        match next.unwrap().unwrap().expect("open").message {
            Some(remote_desktop_to_agent::Message::Input(_)) => {}
            Some(remote_desktop_to_agent::Message::End(true)) => return,
            other => panic!("{other:?}"),
        }
    }
}

async fn call_over(call: &mut Call) {
    let next = timeout(Duration::from_secs(20), call.from_server.message()).await;
    assert!(next.unwrap().unwrap().is_none());
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_private_desktop_is_offered_and_refused_by_the_rules(pool: PgPool) {
    const INVALID_ARGUMENT: i32 = 3;
    const PERMISSION_DENIED: i32 = 7;
    const RESOURCE_EXHAUSTED: i32 = 8;
    const FAILED_PRECONDITION: i32 = 9;
    const UNAVAILABLE: i32 = 14;
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let agent = rig.agent_that(12, true, false).await;
    let old = rig.agent_that(11, true, false).await;
    let other_os = rig.agent_that(12, false, false).await;
    let offline = rig.agent_that(12, true, false).await;
    offline.session.abort();
    while rig.sessions.is_online(offline.id) {
        sleep(Duration::from_millis(20)).await;
    }
    for (id, state, code) in [
        (offline.id, PrivateDesktopState::Offline, Some(UNAVAILABLE)),
        (
            old.id,
            PrivateDesktopState::AgentTooOld,
            Some(FAILED_PRECONDITION),
        ),
        (
            other_os.id,
            PrivateDesktopState::OsUnsupported,
            Some(FAILED_PRECONDITION),
        ),
        (agent.id, PrivateDesktopState::Available, None),
    ] {
        assert_eq!(rig.private_state(&admin, id).await.private_desktop(), state);
        if code.is_some() {
            let refused = rig.private_ticket(&admin, id, "carol").await;
            assert_eq!(refused.err(), code, "{state:?}");
        }
    }

    let (ann, member) = rig.member("ann").await;
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        ann,
    )
    .await;
    let refused = rig.private_ticket(&member, agent.id, "carol").await;
    assert_eq!(refused.err(), Some(PERMISSION_DENIED));
    let long = "a".repeat(257);
    for account in ["", &long, "car\nol", "car\u{202E}ol"] {
        let refused = rig.private_ticket(&admin, agent.id, account).await;
        assert_eq!(refused.err(), Some(INVALID_ARGUMENT), "{account:?}");
    }

    // Not from a script or the CLI.
    let tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(&rig.cert))
        .domain_name("localhost");
    let channel = tonic::transport::Channel::from_shared(format!("https://{}", rig.operator_addr))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut request = tonic::Request::new(StartPrivateDesktopRequest {
        endpoint_id: agent.id.to_string(),
        account: "carol".into(),
    });
    let bearer = format!("Bearer {}", admin.split_once('=').unwrap().1);
    request
        .metadata_mut()
        .insert("authorization", bearer.parse().unwrap());
    let refused = OperatorServiceClient::new(channel)
        .start_private_desktop(request)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(rig.audit_of("%private_desktop", 0).await.is_empty());

    // Characters count, not bytes. Two per Endpoint.
    let account = "é".repeat(256);
    rig.private_ticket(&admin, agent.id, &account)
        .await
        .unwrap();
    rig.private_ticket(&admin, agent.id, "carol").await.unwrap();
    let third = rig.private_ticket(&admin, agent.id, "carol").await;
    assert_eq!(third.err(), Some(RESOURCE_EXHAUSTED));
    rig.takeover_ticket(&admin, agent.id).await.unwrap();
    rig.ticket(&admin, agent.id).await.unwrap();
    let entries = rig.audit_of("start_private_desktop", 2).await;
    assert_eq!(entries[0].1["account"], json!(account));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_cancelled_private_desktop_start_frees_its_place(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let endpoint_id = agent.id.to_string();
    let ask = || async {
        let msg = StartPrivateDesktopRequest {
            endpoint_id: endpoint_id.clone(),
            account: "carol".into(),
        };
        rig.call::<StartPrivateDesktopResponse>("StartPrivateDesktop", &admin, msg)
            .await
            .unwrap()
            .1
    };
    let first = ask().await;
    let _first_socket = rig
        .open_at("remote-desktop", &first.ticket, &admin, ORIGIN)
        .await
        .unwrap();
    assert_eq!(agent.takeovers.recv().await.unwrap().id, first.id);
    let cancelled = ask().await;
    let msg = CancelPrivateDesktopRequest {
        ticket: cancelled.ticket.clone(),
    };
    rig.call::<CancelPrivateDesktopResponse>("CancelPrivateDesktop", &admin, msg)
        .await
        .unwrap();
    let third = ask().await;

    let gone = rig
        .open_at("remote-desktop", &cancelled.ticket, &admin, ORIGIN)
        .await;
    assert_eq!(gone.err(), Some(404));
    let _third_socket = rig
        .open_at("remote-desktop", &third.ticket, &admin, ORIGIN)
        .await
        .unwrap();
    assert_eq!(agent.takeovers.recv().await.unwrap().id, third.id);
    let started = rig.audit_of("start_private_desktop", 3).await;
    assert_eq!(started[1].1["private_desktop_id"], json!(cancelled.id));
    let ended = rig.audit_of("end_private_desktop", 1).await;
    assert_eq!(ended[0].1["private_desktop_id"], json!(cancelled.id));
    assert_eq!(ended[0].1["reason"], json!("not_opened"));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_cancelled_takeover_start_frees_its_place_for_its_own_login(pool: PgPool) {
    const UNAUTHENTICATED: i32 = 16;
    const RESOURCE_EXHAUSTED: i32 = 8;
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let endpoint_id = agent.id;
    let other = rig.login("admin").await;
    let (_, member) = rig.member("ann").await;
    let ask = || async {
        let msg = StartConsoleTakeoverRequest {
            endpoint_id: endpoint_id.to_string(),
        };
        rig.call::<StartConsoleTakeoverResponse>("StartConsoleTakeover", &admin, msg)
            .await
            .map(|r| r.1)
    };
    let cancel = |cookie: String, ticket: String| {
        let rig = &rig;
        async move {
            let msg = CancelConsoleTakeoverRequest { ticket };
            rig.call::<CancelConsoleTakeoverResponse>("CancelConsoleTakeover", &cookie, msg)
                .await
                .map(|_| ())
        }
    };

    let first = ask().await.unwrap();
    let refused = cancel(String::new(), first.ticket.clone()).await;
    assert_eq!(refused.err(), Some(UNAUTHENTICATED));
    cancel(other, first.ticket.clone()).await.unwrap();
    cancel(member, first.ticket.clone()).await.unwrap();
    assert_eq!(ask().await.err(), Some(RESOURCE_EXHAUSTED));

    cancel(admin.clone(), first.ticket.clone()).await.unwrap();
    let second = ask().await.unwrap();
    let gone = rig
        .open_at("remote-desktop", &first.ticket, &admin, ORIGIN)
        .await;
    assert_eq!(gone.err(), Some(404));
    let _socket = rig
        .open_at("remote-desktop", &second.ticket, &admin, ORIGIN)
        .await
        .unwrap();
    // The first that the Agent hears of.
    assert_eq!(agent.takeovers.recv().await.unwrap().id, second.id);
    let ended = rig.audit_of("end_console_takeover", 1).await;
    assert_eq!(ended[0].1["takeover_id"], json!(first.id));
    assert_eq!(ended[0].1["reason"], json!("not_opened"));

    // Another kind's ticket stays.
    let desktop = rig.private_ticket(&admin, endpoint_id, "carol").await;
    let desktop = desktop.unwrap();
    cancel(admin.clone(), desktop.clone()).await.unwrap();
    rig.open_at("remote-desktop", &desktop, &admin, ORIGIN)
        .await
        .unwrap();
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn only_the_login_given_a_ticket_can_give_it_up(pool: PgPool) {
    const UNAUTHENTICATED: i32 = 16;
    const RESOURCE_EXHAUSTED: i32 = 8;
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let agent = rig.agent_that(12, true, false).await;
    let other = rig.login("admin").await;
    let (_, member) = rig.member("ann").await;
    let cancel = |cookie: String, ticket: String| {
        let rig = &rig;
        async move {
            let msg = CancelPrivateDesktopRequest { ticket };
            rig.call::<CancelPrivateDesktopResponse>("CancelPrivateDesktop", &cookie, msg)
                .await
                .map(|_| ())
        }
    };

    let ticket = rig.private_ticket(&admin, agent.id, "carol").await.unwrap();
    rig.private_ticket(&admin, agent.id, "carol").await.unwrap();
    let refused = cancel(String::new(), ticket.clone()).await;
    assert_eq!(refused.err(), Some(UNAUTHENTICATED));
    cancel(other, ticket.clone()).await.unwrap();
    cancel(member, ticket.clone()).await.unwrap();
    let third = rig.private_ticket(&admin, agent.id, "carol").await;
    assert_eq!(third.err(), Some(RESOURCE_EXHAUSTED));
    rig.open_at("remote-desktop", &ticket, &admin, ORIGIN)
        .await
        .unwrap();

    // Another kind's ticket stays.
    let takeover = rig.takeover_ticket(&admin, agent.id).await.unwrap();
    cancel(admin.clone(), takeover).await.unwrap();
    let second = rig.takeover_ticket(&admin, agent.id).await;
    assert_eq!(second.err(), Some(RESOURCE_EXHAUSTED));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_real_agent_refuses_a_private_desktop(pool: PgPool) {
    assert_eq!(session::PROTOCOL_VERSION, 14);
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let msg = SetEnvironmentPromptsRequest {
        environment_id: rig.environment_id.to_string(),
        remote_shell: None,
        console_takeover: None,
        private_desktop: Some(true),
    };
    rig.call::<Environment>("SetEnvironmentPrompts", &admin, msg)
        .await
        .unwrap();
    // Its Hello claims it can.
    let agent = rig.agent_that(12, true, true).await;
    *agent.notices.1.lock().unwrap() = Some(Answer::Yes);
    // So that only the Agent can be who says `start_failed`, not the Server giving up on it.
    rig.limits(|l| l.start = Duration::from_secs(300));
    let mut browser = rig.private(&admin, agent.id).await;
    browser.ended("start_failed").await;
    assert_eq!(agent.notices.2.load(Ordering::Relaxed), 0);
    assert!(agent.desktop.0.lock().unwrap().is_none());
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn the_private_desktop_prompt_setting_is_its_own(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let (_, member) = rig.member("ann").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let set = |on| SetEnvironmentPromptsRequest {
        environment_id: rig.environment_id.to_string(),
        remote_shell: None,
        console_takeover: None,
        private_desktop: on,
    };
    let refused = rig
        .call::<Environment>("SetEnvironmentPrompts", &member, set(Some(true)))
        .await;
    assert_eq!(refused.err(), Some(7));
    // Nothing named: nothing changes, and it is off unless someone turned it on.
    let (_, e) = rig
        .call::<Environment>("SetEnvironmentPrompts", &admin, set(None))
        .await
        .unwrap();
    assert!(!e.prompt_private_desktop);

    for (on, always, prompts) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
    ] {
        let (_, e) = rig
            .call::<Environment>("SetEnvironmentPrompts", &admin, set(Some(on)))
            .await
            .unwrap();
        assert_eq!(e.prompt_private_desktop, on);
        assert!(!e.prompt_remote_shell && e.prompt_console_takeover);
        let msg = SetEndpointAlwaysPromptRequest {
            endpoint_id: agent.id.to_string(),
            always_prompt: always,
        };
        let (_, endpoint) = rig
            .call::<Endpoint>("SetEndpointAlwaysPrompt", &admin, msg)
            .await
            .unwrap();
        assert_eq!(endpoint.private_desktop_prompts, prompts);
        let mut browser = rig.private(&admin, agent.id).await;
        assert_eq!(agent.takeovers.recv().await.unwrap().prompt, prompts);
        browser.send(json!({"type": "end"})).await;
        browser.ended("closed").await;
    }
    let entries = rig.audit_of("set_environment_prompts", 4).await;
    let changed = |i: usize| {
        let d = &entries[i].1;
        (
            d["old_private_desktop"].clone(),
            d["new_private_desktop"].clone(),
        )
    };
    assert_eq!(changed(2), (json!(false), json!(true)));
    assert_eq!(changed(3), (json!(true), json!(false)));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_private_desktop_relays_both_ways_and_records_none_of_it(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let mut browser = rig.private(&admin, agent.id).await;
    let request = agent.takeovers.recv().await.unwrap();
    let operator: Uuid = sqlx::query_scalar("SELECT id FROM operators WHERE username = 'admin'")
        .fetch_one(&rig.pool)
        .await
        .unwrap();
    assert_eq!(
        request.mode(),
        valencermm_proto::agent::v1::remote_desktop_request::Mode::PrivateDesktop
    );
    assert_eq!(
        (&*request.account, &*request.operator_username),
        ("carol", "admin")
    );
    assert_eq!(request.operator_id, operator.to_string());
    let mut call = agent.attach(request.id).await.unwrap();
    call.send(desktop::Message::Asking(desktop::Asking {}))
        .await;
    assert_eq!(browser.next().await, json!({"type": "asking"}));
    call.send(desktop::Message::Started(desktop::Started {
        people_notified: 1,
        user: "bob".into(),
    }))
    .await;
    let started = browser.next().await;
    assert_eq!(started["user"], "bob");
    let ticket = started["ticket"].as_str().unwrap();
    // Neither this nor output before the picture socket is open reaches the JSON socket.
    call.send(desktop::Message::State(desktop::State::default()))
        .await;
    let early = b"early \0\xff marker".to_vec();
    call.send(desktop::Message::Output(early)).await;
    let mut picture = rig.picture(ticket, &admin, ORIGIN).await.unwrap();
    // Time for the Server to read the early output before any input reaches it.
    assert!(timeout(Duration::from_millis(500), picture.next())
        .await
        .is_err());

    let mut output = b"output-marker".to_vec();
    output.extend((0..60_000u32).map(|i| (i % 251) as u8));
    let mut input = b"secret-marker".to_vec();
    input.extend(&output[..40_000]);
    picture
        .send(Message::Binary(input.clone().into()))
        .await
        .unwrap();
    let mut got = vec![];
    while got.len() < input.len() {
        match call.from_server.message().await.unwrap().unwrap().message {
            Some(remote_desktop_to_agent::Message::Input(bytes)) => {
                assert!(bytes.len() <= 16 * 1024);
                got.extend(bytes);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(got, input);
    call.send(desktop::Message::Output(output.clone())).await;
    assert_eq!(picture_bytes(&mut picture).await, output);
    assert!(timeout(Duration::from_millis(500), browser.next())
        .await
        .is_err());
    browser.send(json!({"type": "end"})).await;
    sign_out(&mut call, true).await;
    browser.ended("closed").await;
    picture_closed(&mut picture).await;

    let entries = rig.audit_of("%private_desktop", 2).await;
    let (start, end) = (&entries[0].1, &entries[1].1);
    assert_eq!(start["client_ip"], "127.0.0.1");
    assert_eq!(
        (&start["account"], &start["prompt"]),
        (&json!("carol"), &json!(false))
    );
    assert_eq!(end["private_desktop_id"], start["private_desktop_id"]);
    let kept = ["reason", "session", "user", "bytes_in", "bytes_out"];
    assert_eq!(
        json!(kept.map(|k| end[k].clone())),
        json!(["closed", "signed_out", "bob", input.len(), output.len()])
    );
    let all: String = sqlx::query_scalar("SELECT string_agg(a::text, ' ') FROM audit_log a")
        .fetch_one(&rig.pool)
        .await
        .unwrap();
    assert!(!all.contains("marker"), "{all}");
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn the_picture_socket_needs_its_own_ticket(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;

    let ticket = rig.private_ticket(&admin, agent.id, "carol").await.unwrap();
    // The first ticket opens no picture socket, and is still good afterwards.
    let refused = rig.picture(&ticket, &admin, ORIGIN).await;
    assert_eq!(refused.err(), Some(404));
    let socket = rig.open_at("remote-desktop", &ticket, &admin, ORIGIN);
    let mut browser = Browser {
        socket: socket.await.unwrap(),
        seen: String::new(),
        bytes: 0,
    };
    let _call = agent.started().await;
    let ticket = browser.next().await["ticket"].as_str().unwrap().to_owned();
    for origin in [None, Some("https://evil.example")] {
        let refused = rig.picture(&ticket, &admin, origin).await;
        assert_eq!(refused.err(), Some(403));
    }
    assert_eq!(rig.picture(&ticket, "", ORIGIN).await.err(), Some(401));
    let at_json = rig.open_at("remote-desktop", &ticket, &admin, ORIGIN);
    assert_eq!(at_json.await.err(), Some(404));
    let _picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    let reused = rig.picture(&ticket, &admin, ORIGIN).await;
    assert_eq!(reused.err(), Some(404));

    // Another login's, also the same Operator's, which uses it up.
    let (_browser, _call, ticket) = rig.private_started(&admin, &mut agent).await;
    let other = rig.login("admin").await;
    for cookie in [&other, &admin] {
        let refused = rig.picture(&ticket, cookie, ORIGIN).await;
        assert_eq!(refused.err(), Some(404));
    }
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;

    // Its desktop has ended.
    let (mut browser, _call, ticket) = rig.private_started(&admin, &mut agent).await;
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;
    let ended = rig.picture(&ticket, &admin, ORIGIN).await;
    assert_eq!(ended.err(), Some(404));

    // Too old. The desktop goes on without its picture.
    let mut browser = rig.private(&admin, agent.id).await;
    rig.limits(|l| l.ticket = Duration::from_millis(200));
    let _call = agent.started().await;
    let ticket = browser.next().await["ticket"].as_str().unwrap().to_owned();
    sleep(Duration::from_millis(400)).await;
    let late = rig.picture(&ticket, &admin, ORIGIN).await;
    assert_eq!(late.err(), Some(404));
    assert!(timeout(Duration::from_millis(500), browser.next())
        .await
        .is_err());
    rig.limits(|l| l.ticket = Duration::from_secs(30));

    // Access lost since the start.
    let (ann, member) = rig.member("ann").await;
    let other = rig.agent_that(12, true, false).await;
    let mut other = other;
    let (_browser, _call, ticket) = rig.private_started(&member, &mut other).await;
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        ann,
    )
    .await;
    let refused = rig.picture(&ticket, &member, ORIGIN).await;
    assert_eq!(refused.err(), Some(403));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn a_private_desktop_takes_only_its_own_messages(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    for message in [
        Message::Binary(b"x".to_vec().into()),
        Message::Text(r#"{"type":"monitor","index":1}"#.into()),
        Message::Text(r#"{"type":"keyboard","by":"character"}"#.into()),
        Message::Text(r#"{"type":"ack","bytes":1}"#.into()),
        Message::Text(r#"{"type":"resize","cols":80,"rows":24}"#.into()),
    ] {
        let (mut browser, mut call, _) = rig.private_started(&admin, &mut agent).await;
        browser.socket.send(message).await.unwrap();
        browser.ended("bad_message").await;
        call_over(&mut call).await;
    }
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    let end = Message::Text(r#"{"type":"end"}"#.into());
    picture.send(end).await.unwrap();
    browser.ended("bad_message").await;
    picture_closed(&mut picture).await;
    call_over(&mut call).await;
    let entries = rig.audit_of("end_private_desktop", 6).await;
    assert!(entries.iter().all(|(_, d)| d["session"] == "left"));
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn closing_either_socket_ends_a_private_desktop(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;

    // The page's `end`.
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    browser.send(json!({"type": "end"})).await;
    sign_out(&mut call, true).await;
    browser.ended("closed").await;
    picture_closed(&mut picture).await;
    call_over(&mut call).await;

    // The JSON socket closes.
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    browser.socket.close(None).await.unwrap();
    picture_closed(&mut picture).await;
    call_over(&mut call).await;
    rig.audit_of("end_private_desktop", 2).await;

    // The picture socket closes.
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    picture.close(None).await.unwrap();
    browser.ended("closed").await;
    call_over(&mut call).await;

    // The picture's connection drops.
    let (mut browser, _call, ticket) = rig.private_started(&admin, &mut agent).await;
    drop(rig.picture(&ticket, &admin, ORIGIN).await.unwrap());
    browser.ended("connection_lost").await;

    // The Agent ends it.
    let (mut browser, call, _) = rig.private_started(&admin, &mut agent).await;
    call.send(desktop::Message::Ended(desktop::Ended {
        reason: desktop::ended::Reason::Idle.into(),
        signed_out: true,
    }))
    .await;
    browser.ended("idle").await;

    // `end` before `started`.
    let mut browser = rig.private(&admin, agent.id).await;
    agent.takeovers.recv().await.unwrap();
    browser.send(json!({"type": "end"})).await;
    browser.ended("closed").await;

    // Access revoked.
    rig.limits(|l| l.recheck = Duration::from_millis(200));
    let (ann, member) = rig.member("ann").await;
    let (mut browser, mut call, ticket) = rig.private_started(&member, &mut agent).await;
    let mut picture = rig.picture(&ticket, &member, ORIGIN).await.unwrap();
    rig.sql(
        "DELETE FROM environment_members WHERE operator_id = $1",
        ann,
    )
    .await;
    browser.ended("access_lost").await;
    picture_closed(&mut picture).await;
    call_over(&mut call).await;

    let entries = rig.audit_of("%private_desktop", 14).await;
    let of = |action: &str| entries.iter().filter(|(a, _)| a == action).count();
    assert_eq!(of("start_private_desktop"), 7);
    let ends: Vec<_> = entries
        .iter()
        .filter(|(a, _)| a == "end_private_desktop")
        .map(|(_, d)| (d["reason"].as_str(), d["session"].as_str()))
        .collect();
    let expected = [
        ("closed", "signed_out"),
        ("closed", "left"),
        ("closed", "left"),
        ("connection_lost", "left"),
        ("idle", "left"),
        ("closed", "left"),
        ("access_lost", "left"),
    ]
    .map(|(reason, session)| (Some(reason), Some(session)));
    assert_eq!(ends, expected);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn the_audit_says_signed_out_only_if_the_agent_does(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let waiting = async |browser: &mut Browser| {
        let next = timeout(Duration::from_millis(500), browser.next()).await;
        assert!(next.is_err(), "ended before the Agent answered");
    };

    // Output nobody reads does not hide the answer.
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    // Output is taken only once the picture socket has had input.
    picture
        .send(Message::Binary(b"hello".to_vec().into()))
        .await
        .unwrap();
    let first = call.from_server.message().await.unwrap().unwrap().message;
    assert!(matches!(
        first,
        Some(remote_desktop_to_agent::Message::Input(_))
    ));
    for _ in 0..4 {
        call.send(desktop::Message::Output(vec![1; 1000])).await;
    }
    browser.send(json!({"type": "end"})).await;
    told_to_sign_out(&mut call).await;
    call.send(desktop::Message::Output(vec![2; 1000])).await;
    waiting(&mut browser).await;
    call.send(desktop::Message::Ended(desktop::Ended {
        reason: desktop::ended::Reason::Unspecified.into(),
        signed_out: true,
    }))
    .await;
    browser.ended("closed").await;

    // The picture socket closes right behind `end`, and so does the other.
    let (mut browser, mut call, ticket) = rig.private_started(&admin, &mut agent).await;
    let mut picture = rig.picture(&ticket, &admin, ORIGIN).await.unwrap();
    browser.send(json!({"type": "end"})).await;
    picture.close(None).await.unwrap();
    browser.socket.close(None).await.unwrap();
    sign_out(&mut call, true).await;
    rig.audit_of("end_private_desktop", 2).await;

    let (mut browser, mut call, _) = rig.private_started(&admin, &mut agent).await;
    browser.send(json!({"type": "end"})).await;
    sign_out(&mut call, false).await;
    browser.ended("closed").await;

    // No answer at all.
    rig.limits(|l| l.sign_out = Duration::from_secs(1));
    let (mut browser, mut call, _) = rig.private_started(&admin, &mut agent).await;
    browser.send(json!({"type": "end"})).await;
    told_to_sign_out(&mut call).await;
    browser.ended("closed").await;

    let entries = rig.audit_of("end_private_desktop", 4).await;
    let ends: Vec<_> = entries
        .iter()
        .map(|(_, d)| (d["reason"].as_str(), d["session"].as_str()))
        .collect();
    let expected =
        ["signed_out", "signed_out", "left", "left"].map(|session| (Some("closed"), Some(session)));
    assert_eq!(ends, expected);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn output_ahead_of_any_input_does_not_hide_the_end(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    let (mut browser, call, _) = rig.private_started(&admin, &mut agent).await;
    call.send(desktop::Message::Output(b"one".to_vec())).await;
    call.send(desktop::Message::Output(b"two".to_vec())).await;
    call.send(desktop::Message::Ended(desktop::Ended {
        reason: desktop::ended::Reason::SignInFailed.into(),
        signed_out: false,
    }))
    .await;
    browser.ended("sign_in_failed").await;
    let entries = rig.audit_of("end_private_desktop", 1).await;
    assert_eq!(entries[0].1["reason"], "sign_in_failed");
    assert_eq!(entries[0].1["bytes_out"], 0);
}

#[sqlx::test(migrations = "../valencermm-server/migrations")]
async fn every_private_desktop_reason_reaches_the_page_and_the_audit_log(pool: PgPool) {
    let rig = start(pool).await;
    let admin = rig.login("admin").await;
    let mut agent = rig.agent_that(12, true, false).await;
    use desktop::ended::Reason;
    let reasons = [
        (Reason::InUse, "in_use"),
        (Reason::InUseRemotely, "in_use_remotely"),
        (Reason::RemoteDesktopOff, "remote_desktop_off"),
        (Reason::AccountInUse, "account_in_use"),
        (Reason::UnknownAccount, "unknown_account"),
        (Reason::SignInFailed, "sign_in_failed"),
        (Reason::NoFreeSession, "no_free_session"),
        (Reason::PersonReturned, "person_returned"),
    ];
    for (reason, word) in reasons {
        let mut browser = rig.private(&admin, agent.id).await;
        let id = agent.takeovers.recv().await.unwrap().id;
        let call = agent.attach(id).await.unwrap();
        call.send(desktop::Message::Ended(desktop::Ended {
            reason: reason.into(),
            signed_out: false,
        }))
        .await;
        browser.ended(word).await;
    }
    let entries = rig.audit_of("end_private_desktop", reasons.len()).await;
    let recorded: Vec<_> = entries.iter().map(|(_, d)| d["reason"].clone()).collect();
    assert_eq!(json!(recorded), json!(reasons.map(|(_, word)| word)));
}
