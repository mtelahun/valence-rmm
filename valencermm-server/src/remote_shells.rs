//! Remote Shells: the tickets that open them, and the relay between the browser's WebSocket and
//! the Agent's `RemoteShell` call. In memory only: a Server restart ends every shell.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Path;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::{interval_at, sleep, timeout, MissedTickBehavior};
use tonic::{Status, Streaming};
use uuid::Uuid;
use valencermm_proto::agent::v1::remote_shell_from_agent::{
    ended::Reason as AgentReason, Ended, Message as FromAgent,
};
use valencermm_proto::agent::v1::remote_shell_to_agent::{Message as ToAgent, Resize};
use valencermm_proto::agent::v1::{
    server_message, RemoteShellFromAgent, RemoteShellRequest, RemoteShellToAgent, ServerMessage,
};

use crate::audit;
use crate::auth;
use crate::pairing::hash_secret;
use crate::sessions::Sessions;

/// Most shells waiting or open on one Endpoint.
const PER_ENDPOINT: usize = 5;
/// Output the browser may have yet to acknowledge before the relay stops reading more.
const WINDOW: u64 = 256 * 1024;
/// Input the shell may have yet to take. Input must never hold up the browser's
/// acknowledgements: output would stop, and with it the program that should read the input.
const INPUT_LIMIT: usize = 1024 * 1024;
const MESSAGE_LIMIT: usize = 64 * 1024;
/// The most input in one message to the Agent.
const CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub struct Limits {
    /// How long a ticket works.
    pub ticket: Duration,
    /// How long the browser's first message, the Agent's call and the shell's start may each take.
    pub start: Duration,
    /// How long a Prompt and what follows it may take: 30 seconds to answer, 15 to start.
    pub answer: Duration,
    /// How often to check that the Operator still has access.
    pub recheck: Duration,
    /// How long a shell may go without input or output.
    pub idle: Duration,
    /// How long the browser may be silent; it is pinged three times as often.
    pub silence: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            ticket: Duration::from_secs(30),
            start: Duration::from_secs(15),
            answer: Duration::from_secs(45),
            recheck: Duration::from_secs(10),
            idle: Duration::from_secs(30 * 60),
            silence: Duration::from_secs(90),
        }
    }
}

type Outbound = mpsc::Sender<Result<RemoteShellToAgent, Status>>;

/// The Agent's side of a shell.
pub struct AgentCall {
    pub inbound: Streaming<RemoteShellFromAgent>,
    pub outbound: Outbound,
}

#[derive(Default)]
pub struct RemoteShells {
    live: Mutex<HashMap<Uuid, Live>>,
    /// By the ticket's hash.
    waiting: Mutex<HashMap<Vec<u8>, Shell>>,
    pub limits: Mutex<Limits>,
}

/// A shell that waits to be opened or is open.
struct Live {
    endpoint_id: Uuid,
    end: Arc<Notify>,
    /// Present while the Agent has been asked for its call and hasn't made it.
    agent: Option<oneshot::Sender<AgentCall>>,
}

/// Who started a shell and where.
#[derive(Clone)]
pub struct Start {
    pub operator: String,
    /// Of the login that started it: the shell ends with that login.
    pub token_hash: Vec<u8>,
    pub endpoint_id: Uuid,
    pub environment_id: Uuid,
    pub hostname: String,
    /// Whether someone signed in must agree first.
    pub prompt: bool,
}

/// One shell's place in the registry. However it ends, dropping this frees the place and writes
/// the end audit entry.
pub struct Shell {
    id: Uuid,
    start: Start,
    shells: Arc<RemoteShells>,
    pool: PgPool,
    end: Arc<Notify>,
    /// Set once the start is in the audit log.
    pub started: bool,
    outcome: Outcome,
}

struct Outcome {
    reason: &'static str,
    exit_code: Option<i32>,
    opened: Option<Instant>,
    /// Whether the Agent showed the Prompt.
    asked: bool,
    people_notified: Option<u32>,
    bytes_in: u64,
    bytes_out: u64,
}

impl RemoteShells {
    /// Takes a place for a new shell; `None` when the Endpoint has too many.
    pub fn reserve(self: &Arc<Self>, pool: &PgPool, start: Start) -> Option<Shell> {
        let id = Uuid::now_v7();
        let end = Arc::new(Notify::new());
        let mut live = self.live.lock().unwrap();
        let count = live
            .values()
            .filter(|l| l.endpoint_id == start.endpoint_id)
            .count();
        if count >= PER_ENDPOINT {
            return None;
        }
        live.insert(
            id,
            Live {
                endpoint_id: start.endpoint_id,
                end: end.clone(),
                agent: None,
            },
        );
        Some(Shell {
            id,
            start,
            shells: self.clone(),
            pool: pool.clone(),
            end,
            started: false,
            outcome: Outcome {
                reason: "not_opened",
                exit_code: None,
                opened: None,
                asked: false,
                people_notified: None,
                bytes_in: 0,
                bytes_out: 0,
            },
        })
    }

    /// Keeps the shell until its ticket, returned, is used or too old.
    pub fn issue(self: &Arc<Self>, shell: Shell) -> String {
        let ticket = hex::encode(rand::random::<[u8; 32]>());
        let hash = hash_secret(&ticket);
        self.waiting.lock().unwrap().insert(hash.clone(), shell);
        let (shells, life) = (self.clone(), self.limits.lock().unwrap().ticket);
        tokio::spawn(async move {
            sleep(life).await;
            let unused = shells.waiting.lock().unwrap().remove(&hash);
            drop(unused);
        });
        ticket
    }

    /// The shell of `ticket`, which then no longer works, also if it is another login's.
    fn redeem(&self, ticket: &str, token_hash: &[u8]) -> Option<Shell> {
        let hash = hash_secret(ticket);
        let shell = self.waiting.lock().unwrap().remove(&hash)?;
        (shell.start.token_hash == token_hash).then_some(shell)
    }

    /// Hands the Agent's call to the shell waiting for it on that Endpoint.
    pub fn attach(&self, endpoint_id: Uuid, id: Uuid, call: AgentCall) -> Result<(), Status> {
        let waiting = self
            .live
            .lock()
            .unwrap()
            .get_mut(&id)
            .filter(|l| l.endpoint_id == endpoint_id)
            .and_then(|l| l.agent.take());
        waiting
            .and_then(|w| w.send(call).ok())
            .ok_or_else(|| Status::not_found("no such Remote Shell is waiting"))
    }

    /// Ends every open shell on an Endpoint. One still waiting for its browser fails the access
    /// check when that comes.
    pub fn end_all(&self, endpoint_id: Uuid) {
        let live = self.live.lock().unwrap();
        for shell in live.values().filter(|l| l.endpoint_id == endpoint_id) {
            shell.end.notify_one();
        }
    }
}

impl Shell {
    pub fn id(&self) -> Uuid {
        self.id
    }

    fn expect_agent(&self) -> oneshot::Receiver<AgentCall> {
        let (tx, rx) = oneshot::channel();
        if let Some(live) = self.shells.live.lock().unwrap().get_mut(&self.id) {
            live.agent = Some(tx);
        }
        rx
    }

    /// Whether the login that started the shell still works and may use the Endpoint, and that
    /// is not Revoked.
    async fn has_access(&self) -> sqlx::Result<bool> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM operator_sessions s
                              JOIN operators o ON o.id = s.operator_id
                              JOIN endpoints e ON e.id = $2
                            WHERE s.token_hash = $1 AND s.revoked_at IS NULL
                              AND s.expires_at > now() AND o.disabled_at IS NULL
                              AND e.revoked_at IS NULL
                              AND (o.is_admin OR EXISTS (SELECT 1 FROM environment_members m
                                   WHERE m.environment_id = e.environment_id
                                     AND m.operator_id = o.id)))",
        )
        .bind(&self.start.token_hash)
        .bind(self.start.endpoint_id)
        .fetch_one(&self.pool)
        .await
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.shells.live.lock().unwrap().remove(&self.id);
        // No runtime: the Server is stopping.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.started {
            return;
        }
        let (pool, start, o) = (self.pool.clone(), self.start.clone(), &self.outcome);
        let mut detail = json!({
            "shell_id": self.id.to_string(),
            "reason": o.reason,
            "seconds": o.opened.map_or(0, |at| at.elapsed().as_secs()),
            "bytes_in": o.bytes_in,
            "bytes_out": o.bytes_out,
            "prompt": start.prompt,
        });
        let answer = match o.reason {
            "refused" => Some("no"),
            "no_answer" => Some("none"),
            _ if o.asked && o.opened.is_some() => Some("yes"),
            _ => None,
        };
        if let Some(answer) = answer {
            detail["prompt_answer"] = json!(answer);
        }
        if let Some(code) = o.exit_code {
            detail["exit_code"] = json!(code);
        }
        if let Some(people) = o.people_notified {
            detail["people_notified"] = json!(people);
        }
        runtime.spawn(async move {
            let entry = audit::Entry {
                actor: &start.operator,
                action: audit::END_REMOTE_SHELL,
                environment_id: Some(start.environment_id),
                target_id: Some(start.endpoint_id),
                target_name: &start.hostname,
                detail,
            };
            if let Err(e) = audit::record(&pool, entry).await {
                eprintln!("cannot record the end of a Remote Shell: {e}");
            }
        });
    }
}

/// The browser's side, on the Operator port.
pub fn routes(pool: PgPool, sessions: Arc<Sessions>) -> axum::Router {
    let open = move |Path(ticket): Path<String>, headers: HeaderMap, ws: WebSocketUpgrade| {
        open(pool.clone(), sessions.clone(), ticket, headers, ws)
    };
    axum::Router::new().route("/remote-shell/ws/{ticket}", axum::routing::get(open))
}

async fn open(
    pool: PgPool,
    sessions: Arc<Sessions>,
    ticket: String,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    // Browsers send the cookie with any site's WebSocket and ask no one first.
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let operator = match auth::authenticate_cookie(&pool, &headers).await {
        Ok(operator) => operator,
        Err(e) if e.code() == tonic::Code::Unauthenticated => {
            return StatusCode::UNAUTHORIZED.into_response()
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some(shell) = sessions.remote_shells.redeem(&ticket, &operator.token_hash) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match shell.has_access().await {
        Ok(true) => {}
        Ok(false) => return StatusCode::FORBIDDEN.into_response(),
        Err(e) => {
            auth::internal(e);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    ws.max_message_size(MESSAGE_LIMIT)
        .max_frame_size(MESSAGE_LIMIT)
        .on_upgrade(move |socket| relay(socket, shell, sessions))
}

/// Whether the page that opens the WebSocket is this Server's own, by scheme, host and port.
fn same_origin(headers: &HeaderMap) -> bool {
    let get = |name| headers.get(name).and_then(|v| v.to_str().ok());
    match (get(header::ORIGIN), get(header::HOST)) {
        (Some(origin), Some(host)) => origin
            .strip_prefix("https://")
            .is_some_and(|o| o.eq_ignore_ascii_case(host)),
        _ => false,
    }
}

/// Why a shell ended, for the browser and the audit log.
struct End {
    reason: &'static str,
    exit_code: Option<i32>,
}

impl From<&'static str> for End {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            exit_code: None,
        }
    }
}

/// What the parts of one relay share.
struct Relay {
    input: mpsc::UnboundedSender<ToAgent>,
    /// Input bytes the Agent's call has yet to take; see `cost`.
    queued: AtomicUsize,
    sent: AtomicU64,
    acknowledged: AtomicU64,
    acknowledgement: Notify,
    bytes_in: AtomicU64,
    people_notified: AtomicU32,
    asked: AtomicBool,
    /// When input or output last passed.
    active: Mutex<Instant>,
}

impl Relay {
    /// Queues a message for the Agent; `false` when too much waits already.
    fn queue(&self, message: ToAgent) -> bool {
        let size = cost(&message);
        let fits = self.queued.fetch_add(size, Ordering::Relaxed) + size <= INPUT_LIMIT;
        let _ = self.input.send(message);
        fits
    }
}

/// What a queued message counts for: a resize too takes memory while the Agent is stalled.
fn cost(message: &ToAgent) -> usize {
    match message {
        ToAgent::Input(bytes) => bytes.len(),
        ToAgent::Resize(_) => 64,
    }
}

async fn relay(mut socket: WebSocket, mut shell: Shell, sessions: Arc<Sessions>) {
    let limits = *sessions.remote_shells.limits.lock().unwrap();
    let end = match timeout(limits.start, first_size(&mut socket)).await {
        Ok(Some(size)) => run(&mut socket, &mut shell, &sessions, limits, size).await,
        _ => "start_failed".into(),
    };
    shell.outcome.reason = end.reason;
    shell.outcome.exit_code = end.exit_code;
    drop(shell); // The place is free before the browser can ask for another shell.
    let mut last = json!({"type": "ended", "reason": end.reason});
    if let Some(code) = end.exit_code {
        last["exit_code"] = json!(code);
    }
    let goodbye = async {
        let _ = socket.send(Message::Text(last.to_string().into())).await;
        let _ = socket.send(Message::Close(None)).await;
        // Until the browser closes too: dropping the connection while its acknowledgements still
        // arrive would reset it and lose what it has yet to read.
        while let Some(Ok(_)) = socket.recv().await {}
    };
    let _ = timeout(Duration::from_secs(5), goodbye).await;
}

async fn first_size(socket: &mut WebSocket) -> Option<Resize> {
    match socket.recv().await?.ok()? {
        Message::Text(text) => match browser_message(&text)? {
            Browser::Resize(size) => Some(size),
            _ => None,
        },
        _ => None,
    }
}

enum Browser {
    Resize(Resize),
    Ack(u64),
    End,
}

fn browser_message(text: &str) -> Option<Browser> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let number = |key: &str| v[key].as_u64();
    match v["type"].as_str()? {
        "resize" => Some(Browser::Resize(Resize {
            cols: number("cols")?.try_into().ok()?,
            rows: number("rows")?.try_into().ok()?,
        })),
        "ack" => Some(Browser::Ack(number("bytes")?)),
        "end" => Some(Browser::End),
        _ => None,
    }
}

async fn run(
    socket: &mut WebSocket,
    shell: &mut Shell,
    sessions: &Sessions,
    limits: Limits,
    size: Resize,
) -> End {
    let agent = shell.expect_agent();
    let request = ServerMessage {
        message: Some(server_message::Message::RemoteShell(RemoteShellRequest {
            id: shell.id.to_string(),
            operator_username: shell.start.operator.clone(),
            cols: size.cols,
            rows: size.rows,
            prompt: shell.start.prompt,
        })),
    };
    let asked = sessions
        .sender(shell.start.endpoint_id)
        .is_some_and(|s| s.try_send(Ok(request)).is_ok());
    if !asked {
        return "start_failed".into();
    }

    let (input, input_rx) = mpsc::unbounded_channel();
    let relay = Relay {
        input,
        queued: AtomicUsize::new(0),
        sent: AtomicU64::new(0),
        acknowledged: AtomicU64::new(0),
        acknowledgement: Notify::new(),
        bytes_in: AtomicU64::new(0),
        people_notified: AtomicU32::new(0),
        asked: AtomicBool::new(false),
        active: Mutex::new(Instant::now()),
    };
    let (outbound_tx, outbound_rx) = oneshot::channel();
    let started = Mutex::new(None);
    let (mut to_browser, mut from_browser) = socket.split();

    // Each part waits for one thing only, so none can hold up another.
    let end = tokio::select! {
        end = output(&relay, agent, outbound_tx, &mut to_browser, limits, &started) => end,
        end = browser(&relay, &mut from_browser, limits) => end,
        end = feed(&relay, outbound_rx, input_rx) => end,
        end = watch(&relay, shell, sessions, limits) => end,
        _ = shell.end.notified() => "access_lost".into(),
    };
    let started = *started.lock().unwrap();
    shell.outcome.opened = started;
    shell.outcome.asked = relay.asked.load(Ordering::Relaxed);
    shell.outcome.people_notified = started.map(|_| relay.people_notified.load(Ordering::Relaxed));
    shell.outcome.bytes_in = relay.bytes_in.load(Ordering::Relaxed);
    shell.outcome.bytes_out = relay.sent.load(Ordering::Relaxed);
    end
}

/// Waits for the Agent's call and the shell's start, then passes output to the browser.
async fn output(
    relay: &Relay,
    agent: oneshot::Receiver<AgentCall>,
    outbound: oneshot::Sender<Outbound>,
    to_browser: &mut (impl SinkExt<Message> + Unpin),
    limits: Limits,
    started: &Mutex<Option<Instant>>,
) -> End {
    let Ok(Ok(call)) = timeout(limits.start, agent).await else {
        return "start_failed".into();
    };
    let mut inbound = call.inbound;
    let _ = outbound.send(call.outbound);
    let mut first = timeout(limits.start, inbound.message()).await;
    if let Ok(Ok(Some(RemoteShellFromAgent {
        message: Some(FromAgent::Asking(_)),
    }))) = first
    {
        relay.asked.store(true, Ordering::Relaxed);
        let text = json!({"type": "asking"}).to_string();
        if to_browser.send(Message::Text(text.into())).await.is_err() {
            return "connection_lost".into();
        }
        first = timeout(limits.answer, inbound.message()).await;
    }
    match first {
        Ok(Ok(Some(RemoteShellFromAgent { message: Some(m) }))) => match m {
            FromAgent::Started(s) => relay
                .people_notified
                .store(s.people_notified, Ordering::Relaxed),
            FromAgent::Ended(ended) => return agent_end(ended),
            _ => return "start_failed".into(),
        },
        _ => return "start_failed".into(),
    }
    *started.lock().unwrap() = Some(Instant::now());
    let text = json!({"type": "started"}).to_string();
    if to_browser.send(Message::Text(text.into())).await.is_err() {
        return "connection_lost".into();
    }

    let every = limits.silence / 3;
    let mut ping = interval_at(tokio::time::Instant::now() + every, every);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let sent = relay.sent.load(Ordering::Relaxed);
        let open = sent.saturating_sub(relay.acknowledged.load(Ordering::Relaxed)) < WINDOW;
        let next = tokio::select! {
            msg = inbound.message(), if open => match msg.map(|m| m.and_then(|m| m.message)) {
                Ok(Some(FromAgent::Output(bytes))) => {
                    relay.sent.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    *relay.active.lock().unwrap() = Instant::now();
                    Message::Binary(bytes.into())
                }
                Ok(Some(FromAgent::Ended(ended))) => return agent_end(ended),
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => return "endpoint_lost".into(),
            },
            _ = relay.acknowledgement.notified() => continue,
            _ = ping.tick() => Message::Ping(Default::default()),
        };
        if to_browser.send(next).await.is_err() {
            return "connection_lost".into();
        }
    }
}

fn agent_end(ended: Ended) -> End {
    match ended.reason() {
        AgentReason::Exited => End {
            reason: "exited",
            exit_code: ended.exit_code,
        },
        AgentReason::NoticeFailed => "notice_failed".into(),
        AgentReason::StartFailed => "start_failed".into(),
        AgentReason::Refused => "refused".into(),
        AgentReason::NoAnswer => "no_answer".into(),
        AgentReason::CannotAsk => "cannot_ask".into(),
        AgentReason::Unspecified => "endpoint_lost".into(),
    }
}

/// Takes the browser's messages. Never waits for the Agent.
async fn browser(
    relay: &Relay,
    from_browser: &mut (impl StreamExt<Item = Result<Message, axum::Error>> + Unpin),
    limits: Limits,
) -> End {
    loop {
        let msg = match timeout(limits.silence, from_browser.next()).await {
            Err(_) => return "connection_lost".into(),
            Ok(None | Some(Ok(Message::Close(_)))) => return "closed".into(),
            Ok(Some(Err(e))) => return broken(e),
            Ok(Some(Ok(msg))) => msg,
        };
        match msg {
            Message::Binary(bytes) => {
                *relay.active.lock().unwrap() = Instant::now();
                relay
                    .bytes_in
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                for chunk in bytes.chunks(CHUNK) {
                    if !relay.queue(ToAgent::Input(chunk.to_vec())) {
                        return "input_overflow".into();
                    }
                }
            }
            Message::Text(text) => match browser_message(&text) {
                Some(Browser::Resize(size)) => {
                    if !relay.queue(ToAgent::Resize(size)) {
                        return "input_overflow".into();
                    }
                }
                Some(Browser::Ack(bytes)) => {
                    relay.acknowledged.fetch_add(bytes, Ordering::Relaxed);
                    relay.acknowledgement.notify_one();
                }
                Some(Browser::End) => return "closed".into(),
                None => return "bad_message".into(),
            },
            _ => {}
        }
    }
}

/// A connection that dropped, or a message over the limit.
fn broken(e: axum::Error) -> End {
    use std::error::Error;
    let too_long = std::iter::successors(e.source(), |e| (*e).source())
        .chain([&e as &dyn Error])
        .any(|e| e.to_string().contains("too long"));
    if too_long {
        "bad_message".into()
    } else {
        "connection_lost".into()
    }
}

/// Passes input on as fast as the Agent takes it.
async fn feed(
    relay: &Relay,
    outbound: oneshot::Receiver<Outbound>,
    mut input: mpsc::UnboundedReceiver<ToAgent>,
) -> End {
    if let Ok(outbound) = outbound.await {
        while let Some(message) = input.recv().await {
            let size = cost(&message);
            let message = RemoteShellToAgent {
                message: Some(message),
            };
            if outbound.send(Ok(message)).await.is_err() {
                break;
            }
            relay.queued.fetch_sub(size, Ordering::Relaxed);
        }
    }
    // The Agent's call is over: the output part says why.
    std::future::pending().await
}

/// Ends the shell once the Operator loses access, the Endpoint stays Offline or nothing happens.
async fn watch(relay: &Relay, shell: &Shell, sessions: &Sessions, limits: Limits) -> End {
    let (mut failures, mut offline) = (0, 0);
    loop {
        sleep(limits.recheck).await;
        // In a row: an Agent that reconnects its Session keeps its shells.
        offline = if sessions.is_online(shell.start.endpoint_id) {
            0
        } else {
            offline + 1
        };
        if offline == 3 {
            return "endpoint_lost".into();
        }
        match timeout(limits.recheck, shell.has_access()).await {
            Ok(Ok(true)) => failures = 0,
            Ok(Ok(false)) => return "access_lost".into(),
            Ok(Err(_)) | Err(_) => failures += 1,
        }
        if failures == 3 {
            return "access_lost".into();
        }
        if relay.active.lock().unwrap().elapsed() >= limits.idle {
            return "idle".into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_servers_own_pages_are_same_origin() {
        let check = |origin: Option<&str>, host: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("host", host.parse().unwrap());
            if let Some(origin) = origin {
                headers.insert("origin", origin.parse().unwrap());
            }
            same_origin(&headers)
        };
        assert!(check(Some("https://rmm.example"), "rmm.example"));
        assert!(check(Some("https://rmm.example:8443"), "RMM.example:8443"));
        for origin in [
            None,
            Some("null"),
            Some("http://rmm.example"),
            Some("https://evil.example"),
            Some("https://a.rmm.example"),
            Some("https://rmm.example.evil"),
            Some("https://rmm.example:8443"),
        ] {
            assert!(!check(origin, "rmm.example"), "{origin:?}");
        }
    }
}
