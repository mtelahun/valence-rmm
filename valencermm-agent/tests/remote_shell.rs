//! A Remote Shell from the browser's WebSocket through the real Server to the real Agent.
#![cfg(unix)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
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
use valencermm_agent::{pairing, remote_shell, session, state::Paired};
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::agent_service_server::AgentServiceServer;
use valencermm_proto::agent::v1::remote_shell_from_agent::{
    Asking, Attach, Message as FromAgent, Started,
};
use valencermm_proto::agent::v1::{
    agent_message, remote_shell_from_agent, server_message, AgentMessage, Hello,
    RemoteShellFromAgent, RemoteShellRequest,
};
use valencermm_proto::operator::v1::{
    Endpoint, Environment, GetEndpointRequest, LoginRequest, LoginResponse, LogoutRequest,
    RemoteShellState, RevokeEndpointRequest, SetEndpointAlwaysPromptRequest,
    SetEnvironmentPromptsRequest, StartRemoteShellRequest, StartRemoteShellResponse,
};
use valencermm_server::agent_updates::Releases;
use valencermm_server::ca::Ca;
use valencermm_server::sessions::{Sessions, Settings};
use valencermm_server::{agent_service, operator_service, operators, webhooks};

const PASSWORD: &str = "correct horse battery";
type Tls = tokio_rustls::client::TlsStream<TcpStream>;
type Socket = WebSocketStream<Tls>;

#[derive(Clone, Default)]
struct Fake(Arc<AtomicBool>, Arc<Mutex<Option<Answer>>>);

impl Notices for Fake {
    async fn signed_in(&self) -> anyhow::Result<Vec<Person>> {
        Ok(vec![Person {
            session: "1".into(),
            user: "bob".into(),
            desktop: true,
        }])
    }
    async fn notify(&self, _: &[Person], _: &str) -> anyhow::Result<()> {
        anyhow::ensure!(!self.0.load(Ordering::Relaxed), "broken");
        Ok(())
    }
    async fn ask(&self, _: &[Person], _: &str) -> anyhow::Result<Answer> {
        self.1.lock().unwrap().context("cannot ask")
    }
}

struct Rig {
    pool: PgPool,
    sessions: Arc<Sessions>,
    agent_addr: SocketAddr,
    operator_addr: SocketAddr,
    roots: rustls::RootCertStore,
    fingerprint: String,
    environment_id: Uuid,
    _dir: tempfile::TempDir,
}

/// An Endpoint whose Agent only runs Remote Shells.
struct Agent {
    id: Uuid,
    dir: Arc<tempfile::TempDir>,
    /// Shell requests that nothing answers, when `answer` is off.
    requests: mpsc::Receiver<RemoteShellRequest>,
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
        let (home, fake) = (dir.clone(), notices.clone());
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
                }
            }
        });
        Agent {
            id,
            dir,
            requests,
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
        let mut req = format!("wss://localhost:8443/remote-shell/ws/{ticket}")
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

    /// (action, detail) of the audit entries about Remote Shells, once there are `count`.
    async fn audit(&self, count: usize) -> Vec<(String, Value)> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let rows: Vec<(String, Value)> = sqlx::query_as(
                "SELECT action, detail FROM audit_log WHERE action LIKE '%remote_shell' ORDER BY id",
            )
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

    fn limits(&self, change: impl Fn(&mut valencermm_server::remote_shells::Limits)) {
        change(&mut self.sessions.remote_shells.limits.lock().unwrap());
    }
}

const ORIGIN: Option<&str> = Some("https://localhost:8443");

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
        remote_shell,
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
    let environment = |old, new| json!({"old_remote_shell": old, "new_remote_shell": new});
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
