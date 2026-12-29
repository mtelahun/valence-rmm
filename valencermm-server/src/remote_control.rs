//! Remote control, which is a Remote Shell, a Console Takeover or a Private Desktop: the tickets
//! that open them, and the relay between the browser's WebSockets and the Agent's call. In memory
//! only: a Server restart ends them all. What passes is never read, logged or stored.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Path;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sqlx::PgPool;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::{interval_at, sleep, timeout, Interval, MissedTickBehavior};
use tonic::codegen::BoxStream;
use tonic::Status;
use uuid::Uuid;
use valencermm_proto::agent::v1::{
    remote_desktop_from_agent as desktop_from, remote_desktop_request::Mode,
    remote_desktop_to_agent as desktop_to, remote_shell_from_agent as shell_from,
    remote_shell_to_agent as shell_to, server_message, RemoteDesktopFromAgent,
    RemoteDesktopRequest, RemoteDesktopToAgent, RemoteShellFromAgent, RemoteShellRequest,
    RemoteShellToAgent, ServerMessage,
};

use crate::audit;
use crate::auth;
use crate::holds::is_invisible;
use crate::pairing::hash_secret;
use crate::sessions::Sessions;

/// Output the browser may have yet to acknowledge before the relay stops reading more.
const WINDOW: u64 = 256 * 1024;
const MESSAGE_LIMIT: usize = 64 * 1024;
/// How long the page's `end` is still waited for once the picture socket has closed.
const END_BEHIND: Duration = Duration::from_millis(500);
/// The most input in one message to the Agent.
const CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Shell,
    Takeover,
    Private,
}

impl Kind {
    /// Most of this kind waiting or open on one Endpoint.
    fn per_endpoint(self) -> usize {
        match self {
            Self::Shell => 5,
            Self::Takeover => 1,
            Self::Private => 2,
        }
    }

    /// Input the Agent may have yet to take. Input must never hold up a shell's acknowledgements:
    /// output would stop, and with it the program that should read the input.
    fn input_limit(self) -> usize {
        match self {
            Self::Shell => 1024 * 1024,
            Self::Takeover | Self::Private => 64 * 1024,
        }
    }

    /// The kind whose route and Agent call this one uses: a Private Desktop shares a takeover's.
    fn channel(self) -> Self {
        match self {
            Self::Private => Self::Takeover,
            kind => kind,
        }
    }

    pub fn start_action(self) -> &'static str {
        match self {
            Self::Shell => audit::START_REMOTE_SHELL,
            Self::Takeover => audit::START_CONSOLE_TAKEOVER,
            Self::Private => audit::START_PRIVATE_DESKTOP,
        }
    }

    fn end_action(self) -> &'static str {
        match self {
            Self::Shell => audit::END_REMOTE_SHELL,
            Self::Takeover => audit::END_CONSOLE_TAKEOVER,
            Self::Private => audit::END_PRIVATE_DESKTOP,
        }
    }

    /// What the audit log calls its id.
    pub fn id_key(self) -> &'static str {
        match self {
            Self::Shell => "shell_id",
            Self::Takeover => "takeover_id",
            Self::Private => "private_desktop_id",
        }
    }
}

/// What the Agent says over either kind of call.
pub enum FromAgent {
    Asking,
    Started {
        people_notified: u32,
        user: Option<String>,
    },
    State(desktop_from::State),
    Output(Vec<u8>),
    Ended(End),
    /// Attach again, or something newer than this Server.
    Other,
}

impl From<RemoteShellFromAgent> for FromAgent {
    fn from(m: RemoteShellFromAgent) -> Self {
        use shell_from::{ended::Reason, Message};
        match m.message {
            Some(Message::Asking(_)) => Self::Asking,
            Some(Message::Started(s)) => Self::Started {
                people_notified: s.people_notified,
                user: None,
            },
            Some(Message::Output(bytes)) => Self::Output(bytes),
            Some(Message::Ended(ended)) => Self::Ended(match ended.reason() {
                Reason::Exited => End {
                    reason: "exited",
                    exit_code: ended.exit_code,
                    signed_out: false,
                },
                Reason::NoticeFailed => "notice_failed".into(),
                Reason::StartFailed => "start_failed".into(),
                Reason::Refused => "refused".into(),
                Reason::NoAnswer => "no_answer".into(),
                Reason::CannotAsk => "cannot_ask".into(),
                Reason::Unspecified => "endpoint_lost".into(),
            }),
            Some(Message::Attach(_)) | None => Self::Other,
        }
    }
}

impl From<RemoteDesktopFromAgent> for FromAgent {
    fn from(m: RemoteDesktopFromAgent) -> Self {
        use desktop_from::{ended::Reason, Message};
        match m.message {
            Some(Message::Asking(_)) => Self::Asking,
            Some(Message::Started(s)) => Self::Started {
                people_notified: s.people_notified,
                // It goes into the audit log.
                user: Some(
                    s.user
                        .chars()
                        .filter(|&c| !is_invisible(c))
                        .take(256)
                        .collect::<String>(),
                )
                .filter(|user| !user.is_empty()),
            },
            Some(Message::State(state)) => Self::State(state),
            Some(Message::Output(bytes)) => Self::Output(bytes),
            Some(Message::Ended(ended)) => Self::Ended(End {
                signed_out: ended.signed_out,
                ..match ended.reason() {
                    Reason::Stopped => "stopped",
                    Reason::Refused => "refused",
                    Reason::NoAnswer => "no_answer",
                    Reason::NobodyAtScreen => "nobody_at_screen",
                    Reason::NoticeFailed => "notice_failed",
                    Reason::StartFailed => "start_failed",
                    Reason::PersonLeft => "person_left",
                    Reason::Idle => "idle",
                    Reason::InUse => "in_use",
                    Reason::InUseRemotely => "in_use_remotely",
                    Reason::RemoteDesktopOff => "remote_desktop_off",
                    Reason::AccountInUse => "account_in_use",
                    Reason::UnknownAccount => "unknown_account",
                    Reason::SignInFailed => "sign_in_failed",
                    Reason::NoFreeSession => "no_free_session",
                    Reason::PersonReturned => "person_returned",
                    Reason::Unspecified => "endpoint_lost",
                }
                .into()
            }),
            Some(Message::Attach(_)) | None => Self::Other,
        }
    }
}

/// What the Agent is sent over either kind of call.
pub enum ToAgent {
    Input(Vec<u8>),
    Resize(shell_to::Resize),
    Monitor(u32),
    ByCharacter(bool),
    /// The Operator ended a Private Desktop.
    End,
}

/// One for the other kind of call becomes an empty message, which the Agent ignores.
impl From<ToAgent> for RemoteShellToAgent {
    fn from(m: ToAgent) -> Self {
        let message = match m {
            ToAgent::Input(bytes) => Some(shell_to::Message::Input(bytes)),
            ToAgent::Resize(size) => Some(shell_to::Message::Resize(size)),
            ToAgent::Monitor(_) | ToAgent::ByCharacter(_) | ToAgent::End => None,
        };
        Self { message }
    }
}

impl From<ToAgent> for RemoteDesktopToAgent {
    fn from(m: ToAgent) -> Self {
        let message = match m {
            ToAgent::Input(bytes) => Some(desktop_to::Message::Input(bytes)),
            ToAgent::Monitor(index) => Some(desktop_to::Message::Monitor(index)),
            ToAgent::ByCharacter(on) => Some(desktop_to::Message::ByCharacter(on)),
            ToAgent::End => Some(desktop_to::Message::End(true)),
            ToAgent::Resize(_) => None,
        };
        Self { message }
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// How long a ticket works.
    pub ticket: Duration,
    /// How long the browser's first message, the Agent's call and the start may each take.
    pub start: Duration,
    /// How long a Prompt and what follows it may take: 30 seconds to answer, 15 to start.
    pub answer: Duration,
    /// How often to check that the Operator still has access.
    pub recheck: Duration,
    /// How long a Remote Shell may go without input or output.
    pub idle: Duration,
    /// How long the browser may be silent; it is pinged three times as often.
    pub silence: Duration,
    /// How long the Agent may take to sign a Private Desktop out, which itself waits 30 seconds.
    pub sign_out: Duration,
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
            sign_out: Duration::from_secs(40),
        }
    }
}

type Outbound = mpsc::Sender<ToAgent>;

/// The Agent's side.
pub struct AgentCall {
    pub kind: Kind,
    pub inbound: BoxStream<FromAgent>,
    pub outbound: Outbound,
}

#[derive(Default)]
pub struct RemoteControls {
    live: Mutex<HashMap<Uuid, Live>>,
    /// By the ticket's hash.
    waiting: Mutex<HashMap<Vec<u8>, Control>>,
    /// The picture sockets still to be opened, by their tickets' hashes.
    pictures: Mutex<HashMap<Vec<u8>, Picture>>,
    pub limits: Mutex<Limits>,
}

/// A Private Desktop's second ticket.
struct Picture {
    /// The desktop's id.
    id: Uuid,
    token_hash: Vec<u8>,
    endpoint_id: Uuid,
    until: Instant,
    socket: oneshot::Sender<WebSocket>,
}

/// One that waits to be opened or is open.
struct Live {
    kind: Kind,
    endpoint_id: Uuid,
    end: Arc<Notify>,
    /// Present while the Agent has been asked for its call and hasn't made it.
    agent: Option<oneshot::Sender<AgentCall>>,
}

/// What was started, by whom and where.
#[derive(Clone)]
pub struct Start {
    pub kind: Kind,
    pub operator: String,
    pub operator_id: Uuid,
    /// The account a Private Desktop signs in as.
    pub account: Option<String>,
    /// Of the login that started it, and with which it ends.
    pub token_hash: Vec<u8>,
    pub endpoint_id: Uuid,
    pub environment_id: Uuid,
    pub hostname: String,
    /// Whether someone signed in must agree first.
    pub prompt: bool,
}

/// One remote control's place in the registry. However it ends, dropping this frees the place and writes
/// the end audit entry.
pub struct Control {
    id: Uuid,
    start: Start,
    controls: Arc<RemoteControls>,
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
    /// Whose screen was taken over.
    user: Option<String>,
    /// The page sent `end` on a Private Desktop that had started.
    signed_out: bool,
    bytes_in: u64,
    bytes_out: u64,
}

impl RemoteControls {
    /// Takes a place for a new one; `None` when the Endpoint has too many.
    pub fn reserve(self: &Arc<Self>, pool: &PgPool, start: Start) -> Option<Control> {
        let id = Uuid::now_v7();
        let end = Arc::new(Notify::new());
        let mut live = self.live.lock().unwrap();
        let count = live
            .values()
            .filter(|l| l.endpoint_id == start.endpoint_id && l.kind == start.kind)
            .count();
        if count >= start.kind.per_endpoint() {
            return None;
        }
        live.insert(
            id,
            Live {
                kind: start.kind,
                endpoint_id: start.endpoint_id,
                end: end.clone(),
                agent: None,
            },
        );
        Some(Control {
            id,
            start,
            controls: self.clone(),
            pool: pool.clone(),
            end,
            started: false,
            outcome: Outcome {
                reason: "not_opened",
                exit_code: None,
                opened: None,
                asked: false,
                people_notified: None,
                user: None,
                signed_out: false,
                bytes_in: 0,
                bytes_out: 0,
            },
        })
    }

    /// Keeps `control` until its ticket, returned, is used or too old.
    pub fn issue(self: &Arc<Self>, control: Control) -> String {
        let (ticket, hash) = new_ticket();
        self.waiting.lock().unwrap().insert(hash.clone(), control);
        let (controls, life) = (self.clone(), self.limits.lock().unwrap().ticket);
        tokio::spawn(async move {
            sleep(life).await;
            let unused = controls.waiting.lock().unwrap().remove(&hash);
            drop(unused);
        });
        ticket
    }

    /// What `ticket` opens, which then no longer works, also if it is another login's or
    /// the other kind's.
    fn redeem(&self, kind: Kind, ticket: &str, token_hash: &[u8]) -> Option<Control> {
        let hash = hash_secret(ticket);
        let control = self.waiting.lock().unwrap().remove(&hash)?;
        (control.start.token_hash == token_hash && control.start.kind.channel() == kind)
            .then_some(control)
    }

    /// Gives up an unused ticket of this kind, if it was issued to this login.
    pub fn cancel(&self, kind: Kind, ticket: &str, token_hash: &[u8]) {
        let hash = hash_secret(ticket);
        let mut waiting = self.waiting.lock().unwrap();
        let unused = match waiting.get(&hash) {
            // Not `channel()`, which a Console Takeover and a Private Desktop share.
            Some(c) if c.start.kind == kind && c.start.token_hash == token_hash => {
                waiting.remove(&hash)
            }
            _ => None,
        };
        drop(waiting);
        drop(unused);
    }

    /// As `redeem`, for a picture socket.
    fn redeem_picture(&self, ticket: &str, token_hash: &[u8]) -> Option<Picture> {
        let hash = hash_secret(ticket);
        let picture = self.pictures.lock().unwrap().remove(&hash)?;
        (picture.token_hash == token_hash && picture.until > Instant::now()).then_some(picture)
    }

    /// Hands the Agent's call to what waits for it on that Endpoint.
    pub fn attach(&self, endpoint_id: Uuid, id: Uuid, call: AgentCall) -> Result<(), Status> {
        let waiting = self
            .live
            .lock()
            .unwrap()
            .get_mut(&id)
            .filter(|l| l.endpoint_id == endpoint_id && l.kind.channel() == call.kind)
            .and_then(|l| l.agent.take());
        waiting
            .and_then(|w| w.send(call).ok())
            .ok_or_else(not_waiting)
    }

    /// Ends all remote control of an Endpoint that is open. One still waiting for its browser fails the access
    /// check when that comes.
    pub fn end_all(&self, endpoint_id: Uuid) {
        let live = self.live.lock().unwrap();
        for control in live.values().filter(|l| l.endpoint_id == endpoint_id) {
            control.end.notify_one();
        }
    }
}

/// A new ticket and its hash.
fn new_ticket() -> (String, Vec<u8>) {
    let ticket = hex::encode(rand::random::<[u8; 32]>());
    let hash = hash_secret(&ticket);
    (ticket, hash)
}

pub fn not_waiting() -> Status {
    Status::not_found("nothing with that id is waiting for this Endpoint")
}

impl Control {
    pub fn id(&self) -> Uuid {
        self.id
    }

    fn expect_agent(&self) -> oneshot::Receiver<AgentCall> {
        let (tx, rx) = oneshot::channel();
        if let Some(live) = self.controls.live.lock().unwrap().get_mut(&self.id) {
            live.agent = Some(tx);
        }
        rx
    }

    async fn has_access(&self) -> sqlx::Result<bool> {
        has_access(&self.pool, &self.start.token_hash, self.start.endpoint_id).await
    }

    /// The ticket that opens this desktop's picture socket, which is then sent on `socket`.
    fn picture_ticket(&self, socket: oneshot::Sender<WebSocket>) -> String {
        let (ticket, hash) = new_ticket();
        let life = self.controls.limits.lock().unwrap().ticket;
        let picture = Picture {
            id: self.id,
            token_hash: self.start.token_hash.clone(),
            endpoint_id: self.start.endpoint_id,
            until: Instant::now() + life,
            socket,
        };
        self.controls.pictures.lock().unwrap().insert(hash, picture);
        ticket
    }
}

/// Whether the login still works and may use the Endpoint, and that is not Revoked.
async fn has_access(pool: &PgPool, token_hash: &[u8], endpoint_id: Uuid) -> sqlx::Result<bool> {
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
    .bind(token_hash)
    .bind(endpoint_id)
    .fetch_one(pool)
    .await
}

impl Control {
    fn shell_request(&self, size: shell_to::Resize) -> server_message::Message {
        server_message::Message::RemoteShell(RemoteShellRequest {
            id: self.id.to_string(),
            operator_username: self.start.operator.clone(),
            cols: size.cols,
            rows: size.rows,
            prompt: self.start.prompt,
        })
    }

    fn desktop_request(&self) -> server_message::Message {
        let mut request = RemoteDesktopRequest {
            id: self.id.to_string(),
            operator_username: self.start.operator.clone(),
            prompt: self.start.prompt,
            mode: Mode::ConsoleTakeover.into(),
            ..Default::default()
        };
        if let Some(account) = &self.start.account {
            request.mode = Mode::PrivateDesktop.into();
            request.account = account.clone();
            request.operator_id = self.start.operator_id.to_string();
        }
        server_message::Message::RemoteDesktop(request)
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        self.controls.live.lock().unwrap().remove(&self.id);
        let mut pictures = self.controls.pictures.lock().unwrap();
        pictures.retain(|_, p| p.id != self.id);
        drop(pictures);
        // No runtime: the Server is stopping.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.started {
            return;
        }
        let (pool, start, o) = (self.pool.clone(), self.start.clone(), &self.outcome);
        let mut detail = json!({
            "reason": o.reason,
            "seconds": o.opened.map_or(0, |at| at.elapsed().as_secs()),
            "bytes_in": o.bytes_in,
            "bytes_out": o.bytes_out,
            "prompt": start.prompt,
        });
        detail[start.kind.id_key()] = json!(self.id.to_string());
        if start.kind == Kind::Private {
            detail["session"] = json!(if o.signed_out { "signed_out" } else { "left" });
        }
        if let Some(user) = &o.user {
            detail["user"] = json!(user);
        }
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
                action: start.kind.end_action(),
                environment_id: Some(start.environment_id),
                target_id: Some(start.endpoint_id),
                target_name: &start.hostname,
                detail,
            };
            if let Err(e) = audit::record(&pool, entry).await {
                eprintln!("cannot record the end of remote control: {e}");
            }
        });
    }
}

/// The browser's side, on the Operator port.
pub fn routes(pool: PgPool, sessions: Arc<Sessions>) -> axum::Router {
    let route = {
        let (pool, sessions) = (pool.clone(), sessions.clone());
        move |kind| {
            let (pool, sessions) = (pool.clone(), sessions.clone());
            axum::routing::get(
                move |Path(ticket): Path<String>, headers: HeaderMap, ws: WebSocketUpgrade| {
                    open(kind, pool, sessions, ticket, headers, ws)
                },
            )
        }
    };
    let picture = axum::routing::get(
        move |Path(ticket): Path<String>, headers: HeaderMap, ws: WebSocketUpgrade| {
            open_picture(pool, sessions, ticket, headers, ws)
        },
    );
    axum::Router::new()
        .route("/remote-shell/ws/{ticket}", route(Kind::Shell))
        .route("/remote-desktop/ws/{ticket}", route(Kind::Takeover))
        .route("/remote-desktop/rdp/{ticket}", picture)
}

/// Who opens a WebSocket from this Server's own page; the response refuses anyone else.
async fn operator(pool: &PgPool, headers: &HeaderMap) -> Result<auth::Operator, StatusCode> {
    // Browsers send the cookie with any site's WebSocket and ask no one first.
    if !same_origin(headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    auth::authenticate_cookie(pool, headers)
        .await
        .map_err(|e| match e.code() {
            tonic::Code::Unauthenticated => StatusCode::UNAUTHORIZED,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

/// The refusal when the access check did not pass.
fn require_access(access: sqlx::Result<bool>) -> Result<(), StatusCode> {
    match access {
        Ok(true) => Ok(()),
        Ok(false) => Err(StatusCode::FORBIDDEN),
        Err(e) => {
            auth::internal(e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn limited(ws: WebSocketUpgrade) -> WebSocketUpgrade {
    ws.max_message_size(MESSAGE_LIMIT)
        .max_frame_size(MESSAGE_LIMIT)
}

async fn open(
    kind: Kind,
    pool: PgPool,
    sessions: Arc<Sessions>,
    ticket: String,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let operator = match operator(&pool, &headers).await {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Some(control) = sessions
        .remote_control
        .redeem(kind, &ticket, &operator.token_hash)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Err(status) = require_access(control.has_access().await) {
        return status.into_response();
    }
    limited(ws).on_upgrade(move |socket| relay(socket, control, sessions))
}

async fn open_picture(
    pool: PgPool,
    sessions: Arc<Sessions>,
    ticket: String,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let operator = match operator(&pool, &headers).await {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Some(picture) = sessions
        .remote_control
        .redeem_picture(&ticket, &operator.token_hash)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let access = has_access(&pool, &picture.token_hash, picture.endpoint_id).await;
    if let Err(status) = require_access(access) {
        return status.into_response();
    }
    limited(ws).on_upgrade(move |socket| async move {
        // Ended meanwhile: dropping the socket closes it.
        let _ = picture.socket.send(socket);
    })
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

/// Why it ended, for the browser and the audit log.
pub struct End {
    reason: &'static str,
    exit_code: Option<i32>,
    /// What the Agent said of a Private Desktop's Windows session.
    signed_out: bool,
}

impl From<&'static str> for End {
    fn from(reason: &'static str) -> Self {
        Self {
            reason,
            exit_code: None,
            signed_out: false,
        }
    }
}

struct Started {
    at: Instant,
    people_notified: u32,
    user: Option<String>,
}

/// What the parts of one relay share.
struct Relay {
    kind: Kind,
    started: OnceLock<Started>,
    input: mpsc::UnboundedSender<ToAgent>,
    /// Input bytes the Agent's call has yet to take; see `cost`.
    queued: AtomicUsize,
    sent: AtomicU64,
    acknowledged: AtomicU64,
    acknowledgement: Notify,
    bytes_in: AtomicU64,
    asked: AtomicBool,
    /// When input or output last passed.
    active: Mutex<Instant>,
    /// The page sent `end` on a Private Desktop that had started.
    ending: AtomicBool,
    end_asked: Notify,
}

impl Relay {
    /// Queues a message for the Agent; `false` when too much waits already.
    fn queue(&self, message: ToAgent) -> bool {
        let size = cost(&message);
        let fits = self.queued.fetch_add(size, Ordering::Relaxed) + size <= self.kind.input_limit();
        let _ = self.input.send(message);
        fits
    }
}

/// What a queued message counts for: a small one too takes memory while the Agent is stalled.
fn cost(message: &ToAgent) -> usize {
    match message {
        ToAgent::Input(bytes) => bytes.len(),
        ToAgent::Resize(_) | ToAgent::Monitor(_) | ToAgent::ByCharacter(_) | ToAgent::End => 64,
    }
}

/// The picture socket once opened, and the two ends of the channel of what goes out on it.
type PictureSide<'a> = (
    &'a mut Option<WebSocket>,
    mpsc::Sender<Vec<u8>>,
    &'a mut mpsc::Receiver<Vec<u8>>,
);

/// What the output part needs for a Private Desktop: who issues the picture ticket, with where
/// its socket goes, and where the output goes.
type ToPicture<'a> = (
    Option<(&'a Control, oneshot::Sender<WebSocket>)>,
    mpsc::Sender<Vec<u8>>,
);

async fn relay(mut socket: WebSocket, mut control: Control, sessions: Arc<Sessions>) {
    let limits = *sessions.remote_control.limits.lock().unwrap();
    let request = match control.start.kind {
        Kind::Shell => match timeout(limits.start, first_size(&mut socket)).await {
            Ok(Some(size)) => Some(control.shell_request(size)),
            _ => None,
        },
        Kind::Takeover | Kind::Private => Some(control.desktop_request()),
    };
    // A Private Desktop's second socket, and what has yet to go out on it.
    let mut picture = None;
    let (to_picture, mut pictures) = mpsc::channel(1);
    let end = match request {
        Some(request) => {
            let second = (&mut picture, to_picture, &mut pictures);
            run(
                &mut socket,
                &mut control,
                &sessions,
                limits,
                request,
                second,
            )
            .await
        }
        None => "start_failed".into(),
    };
    control.outcome.reason = end.reason;
    control.outcome.exit_code = end.exit_code;
    drop(control); // The place is free before the browser can ask for another.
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
    let picture_goodbye = async {
        let Some(mut socket) = picture else { return };
        while let Ok(bytes) = pictures.try_recv() {
            let _ = socket.send(Message::Binary(bytes.into())).await;
        }
        let _ = socket.send(Message::Close(None)).await;
        while let Some(Ok(_)) = socket.recv().await {}
    };
    let both = async { tokio::join!(goodbye, picture_goodbye) };
    let _ = timeout(Duration::from_secs(5), both).await;
}

async fn first_size(socket: &mut WebSocket) -> Option<shell_to::Resize> {
    match socket.recv().await?.ok()? {
        Message::Text(text) => match browser_message(Kind::Shell, &text)? {
            Browser::Pass(ToAgent::Resize(size)) => Some(size),
            _ => None,
        },
        _ => None,
    }
}

enum Browser {
    Pass(ToAgent),
    Ack(u64),
    End,
}

fn browser_message(kind: Kind, text: &str) -> Option<Browser> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let number = |key: &str| v[key].as_u64();
    match (kind, v["type"].as_str()?) {
        (Kind::Shell, "resize") => Some(Browser::Pass(ToAgent::Resize(shell_to::Resize {
            cols: number("cols")?.try_into().ok()?,
            rows: number("rows")?.try_into().ok()?,
        }))),
        (Kind::Shell, "ack") => Some(Browser::Ack(number("bytes")?)),
        (Kind::Takeover, "monitor") => Some(Browser::Pass(ToAgent::Monitor(
            number("index")?.try_into().ok()?,
        ))),
        (Kind::Takeover, "keyboard") => match v["by"].as_str()? {
            "character" => Some(Browser::Pass(ToAgent::ByCharacter(true))),
            "position" => Some(Browser::Pass(ToAgent::ByCharacter(false))),
            _ => None,
        },
        (_, "end") => Some(Browser::End),
        _ => None,
    }
}

fn state_message(state: &desktop_from::State) -> String {
    use desktop_from::state::Pause;
    let pause = match state.pause() {
        Pause::Unspecified | Pause::None => "none",
        Pause::Locked => "locked",
        Pause::SecureScreen => "secure_screen",
        Pause::OurMessage => "our_message",
    };
    json!({
        "type": "state",
        "monitors": state.monitors,
        "monitor": state.monitor,
        "pause": pause,
        "admin_window": state.admin_window,
    })
    .to_string()
}

async fn run(
    socket: &mut WebSocket,
    control: &mut Control,
    sessions: &Sessions,
    limits: Limits,
    request: server_message::Message,
    (picture_socket, to_picture, pictures): PictureSide<'_>,
) -> End {
    let agent = control.expect_agent();
    let request = ServerMessage {
        message: Some(request),
    };
    let asked = sessions
        .sender(control.start.endpoint_id)
        .is_some_and(|s| s.try_send(Ok(request)).is_ok());
    if !asked {
        return "start_failed".into();
    }

    let (input, input_rx) = mpsc::unbounded_channel();
    let relay = Relay {
        kind: control.start.kind,
        started: OnceLock::new(),
        input,
        queued: AtomicUsize::new(0),
        sent: AtomicU64::new(0),
        acknowledged: AtomicU64::new(0),
        acknowledgement: Notify::new(),
        bytes_in: AtomicU64::new(0),
        asked: AtomicBool::new(false),
        active: Mutex::new(Instant::now()),
        ending: AtomicBool::new(false),
        end_asked: Notify::new(),
    };
    let (outbound_tx, outbound_rx) = oneshot::channel();
    let (mut to_browser, mut from_browser) = socket.split();

    let (picture_tx, picture_rx) = oneshot::channel();
    // Only a Private Desktop issues the ticket; otherwise the picture part just waits.
    let ticket = (control.start.kind == Kind::Private).then_some((&*control, picture_tx));
    let second = (ticket, to_picture);

    // The parts borrow `control` until this block ends.
    let (end, signed_out) = {
        // Each part waits for one thing only, so none can hold up another.
        let mut output = std::pin::pin!(output(
            &relay,
            agent,
            outbound_tx,
            &mut to_browser,
            second,
            limits
        ));
        let mut feed = std::pin::pin!(feed(&relay, outbound_rx, input_rx));
        let mut answer = None;
        let mut end = tokio::select! {
            end = &mut output => {
                answer = Some(end.signed_out);
                end
            }
            end = browser(&relay, &mut from_browser, limits, false) => end,
            end = picture(&relay, picture_socket, picture_rx, pictures, limits) => end,
            end = &mut feed => end,
            end = watch(&relay, control, sessions, limits) => end,
            _ = control.end.notified() => "access_lost".into(),
        };
        // The page's `end` may arrive just behind the close of the picture socket.
        if relay.kind == Kind::Private
            && relay.started.get().is_some()
            && end.reason == "closed"
            && !relay.ending.load(Ordering::Relaxed)
        {
            let behind = browser(&relay, &mut from_browser, limits, false);
            let _ = timeout(END_BEHIND, behind).await;
        }
        // The call stays open until the Agent says whether it signed the session out.
        let mut signed_out = false;
        if relay.ending.load(Ordering::Relaxed) {
            signed_out = match answer {
                Some(signed_out) => signed_out,
                None => tokio::select! {
                    said = timeout(limits.sign_out, &mut output) => said.is_ok_and(|e| e.signed_out),
                    _ = &mut feed => false,
                },
            };
            end = "closed".into();
        }
        (end, signed_out)
    };
    control.outcome.asked = relay.asked.load(Ordering::Relaxed);
    if let Some(started) = relay.started.get() {
        control.outcome.opened = Some(started.at);
        control.outcome.people_notified = Some(started.people_notified);
        control.outcome.user = started.user.clone();
    }
    control.outcome.bytes_in = relay.bytes_in.load(Ordering::Relaxed);
    control.outcome.bytes_out = relay.sent.load(Ordering::Relaxed);
    control.outcome.signed_out = signed_out;
    end
}

/// Waits for the Agent's call and its start, then passes output to the browser.
async fn output(
    relay: &Relay,
    agent: oneshot::Receiver<AgentCall>,
    outbound: oneshot::Sender<Outbound>,
    to_browser: &mut (impl SinkExt<Message> + Unpin),
    (picture_ticket, to_picture): ToPicture<'_>,
    limits: Limits,
) -> End {
    let Ok(Ok(call)) = timeout(limits.start, agent).await else {
        return "start_failed".into();
    };
    let mut inbound = call.inbound;
    let _ = outbound.send(call.outbound);
    let mut first = timeout(limits.start, inbound.next()).await;
    if let Ok(Some(Ok(FromAgent::Asking))) = first {
        relay.asked.store(true, Ordering::Relaxed);
        let text = json!({"type": "asking"}).to_string();
        if to_browser.send(Message::Text(text.into())).await.is_err() {
            return "connection_lost".into();
        }
        first = timeout(limits.answer, inbound.next()).await;
    }
    let (people_notified, user) = match first {
        Ok(Some(Ok(FromAgent::Started {
            people_notified,
            user,
        }))) => (people_notified, user),
        Ok(Some(Ok(FromAgent::Ended(end)))) => return end,
        _ => return "start_failed".into(),
    };
    let mut text = json!({"type": "started"});
    if let Some(user) = &user {
        text["user"] = json!(user);
    }
    if let Some((control, socket)) = picture_ticket {
        text["ticket"] = json!(control.picture_ticket(socket));
    }
    let _ = relay.started.set(Started {
        at: Instant::now(),
        people_notified,
        user,
    });
    let text = text.to_string();
    if to_browser.send(Message::Text(text.into())).await.is_err() {
        return "connection_lost".into();
    }

    let mut ping = pings(limits);
    // A Private Desktop's output that waits for its picture socket.
    let mut held = None;
    loop {
        let sent = relay.sent.load(Ordering::Relaxed);
        // A takeover's pictures are held back by the socket alone, one message at a time.
        let open = held.is_none()
            && (relay.kind != Kind::Shell
                || sent.saturating_sub(relay.acknowledged.load(Ordering::Relaxed)) < WINDOW);
        let next = tokio::select! {
            msg = inbound.next(), if open => match msg {
                Some(Ok(FromAgent::Output(bytes))) => {
                    // RDP clients speak first, so output ahead of the picture socket's input is
                    // unasked for; dropping it keeps an `Ended` behind it in view.
                    if relay.kind == Kind::Private && relay.bytes_in.load(Ordering::Relaxed) == 0 {
                        continue;
                    }
                    relay.sent.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    *relay.active.lock().unwrap() = Instant::now();
                    if relay.kind == Kind::Private {
                        held = Some(bytes);
                        continue;
                    }
                    Message::Binary(bytes.into())
                }
                Some(Ok(FromAgent::State(state))) if relay.kind == Kind::Takeover => Message::Text(state_message(&state).into()),
                Some(Ok(FromAgent::Ended(end))) => return end,
                Some(Ok(_)) => continue,
                None | Some(Err(_)) => return "endpoint_lost".into(),
            },
            Ok(room) = to_picture.reserve(), if held.is_some() => {
                if let Some(bytes) = held.take() {
                    room.send(bytes);
                }
                continue;
            }
            _ = relay.acknowledgement.notified() => continue,
            _ = relay.end_asked.notified() => return ended(&mut inbound).await,
            _ = ping.tick() => Message::Ping(Default::default()),
        };
        if to_browser.send(next).await.is_err() && !relay.ending.load(Ordering::Relaxed) {
            return "connection_lost".into();
        }
    }
}

/// The Agent's `Ended` after the page's `end`. Output is dropped, so that none hides it.
async fn ended(inbound: &mut (impl StreamExt<Item = Result<FromAgent, Status>> + Unpin)) -> End {
    while let Some(Ok(message)) = inbound.next().await {
        if let FromAgent::Ended(end) = message {
            return end;
        }
    }
    "closed".into()
}

fn pings(limits: Limits) -> Interval {
    let every = limits.silence / 3;
    let mut ping = interval_at(tokio::time::Instant::now() + every, every);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ping
}

/// Passes a Private Desktop's RDP bytes over its second socket, once that is opened.
async fn picture(
    relay: &Relay,
    slot: &mut Option<WebSocket>,
    socket: oneshot::Receiver<WebSocket>,
    output: &mut mpsc::Receiver<Vec<u8>>,
    limits: Limits,
) -> End {
    let Ok(socket) = socket.await else {
        // No ticket, or one that expired unused: that alone ends nothing.
        return std::future::pending().await;
    };
    let (mut to_browser, mut from_browser) = slot.insert(socket).split();
    let write = async {
        let mut ping = pings(limits);
        loop {
            let next = tokio::select! {
                Some(bytes) = output.recv() => Message::Binary(bytes.into()),
                _ = ping.tick() => Message::Ping(Default::default()),
            };
            if to_browser.send(next).await.is_err() {
                return "connection_lost".into();
            }
        }
    };
    tokio::select! {
        end = write => end,
        end = browser(relay, &mut from_browser, limits, true) => end,
    }
}

/// Takes the browser's messages from one socket. Never waits for the Agent.
async fn browser(
    relay: &Relay,
    from_browser: &mut (impl StreamExt<Item = Result<Message, axum::Error>> + Unpin),
    limits: Limits,
    picture: bool,
) -> End {
    loop {
        let msg = match timeout(limits.silence, from_browser.next()).await {
            Err(_) => return "connection_lost".into(),
            Ok(None | Some(Ok(Message::Close(_)))) => return "closed".into(),
            Ok(Some(Err(e))) => return broken(e),
            Ok(Some(Ok(msg))) => msg,
        };
        match msg {
            // Nobody has seen the banner yet.
            Message::Binary(_) if relay.kind == Kind::Takeover && relay.started.get().is_none() => {
                return "bad_message".into()
            }
            // A Private Desktop's bytes belong on the picture socket, and only they do.
            Message::Binary(_) if relay.kind == Kind::Private && !picture => {
                return "bad_message".into()
            }
            Message::Text(_) if picture => return "bad_message".into(),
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
            Message::Text(text) => match browser_message(relay.kind, &text) {
                Some(Browser::Pass(message)) => {
                    if !relay.queue(message) {
                        return "input_overflow".into();
                    }
                }
                Some(Browser::Ack(bytes)) => {
                    relay.acknowledged.fetch_add(bytes, Ordering::Relaxed);
                    relay.acknowledgement.notify_one();
                }
                Some(Browser::End) => {
                    if relay.kind == Kind::Private && relay.started.get().is_some() {
                        relay.ending.store(true, Ordering::Relaxed);
                        relay.queue(ToAgent::End);
                        relay.end_asked.notify_one();
                    }
                    return "closed".into();
                }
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
            if outbound.send(message).await.is_err() {
                break;
            }
            relay.queued.fetch_sub(size, Ordering::Relaxed);
        }
    }
    // The Agent's call is over: the output part says why.
    std::future::pending().await
}

/// Ends it once the Operator loses access, the Endpoint stays Offline or nothing happens.
async fn watch(relay: &Relay, control: &Control, sessions: &Sessions, limits: Limits) -> End {
    let (mut failures, mut offline) = (0, 0);
    loop {
        sleep(limits.recheck).await;
        // In a row: an Agent that reconnects its Session keeps them.
        offline = if sessions.is_online(control.start.endpoint_id) {
            0
        } else {
            offline + 1
        };
        if offline == 3 {
            return "endpoint_lost".into();
        }
        match timeout(limits.recheck, control.has_access()).await {
            Ok(Ok(true)) => failures = 0,
            Ok(Ok(false)) => return "access_lost".into(),
            Ok(Err(_)) | Err(_) => failures += 1,
        }
        if failures == 3 {
            return "access_lost".into();
        }
        // The Agent watches a takeover: its page keeps asking for pictures.
        if relay.kind == Kind::Shell && relay.active.lock().unwrap().elapsed() >= limits.idle {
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

    fn desktop_user(name: &str) -> Option<String> {
        let started = desktop_from::Started {
            people_notified: 1,
            user: name.into(),
        };
        let message = RemoteDesktopFromAgent {
            message: Some(desktop_from::Message::Started(started)),
        };
        match FromAgent::from(message) {
            FromAgent::Started { user, .. } => user,
            _ => panic!("not Started"),
        }
    }

    #[test]
    fn console_takeover_user_name_has_no_hidden_characters() {
        assert_eq!(
            desktop_user("CORP\\al\u{200B}i\u{200F}ce\n").as_deref(),
            Some("CORP\\alice")
        );
        assert_eq!(
            desktop_user("José Müller 2").as_deref(),
            Some("José Müller 2")
        );
        assert_eq!(desktop_user(&"é".repeat(300)), Some("é".repeat(256)));
        let padded = "\u{200B}".repeat(300) + &"ö".repeat(300);
        assert_eq!(desktop_user(&padded), Some("ö".repeat(256)));
        assert_eq!(desktop_user("\u{200B}\u{200F}\n"), None);
        assert_eq!(desktop_user(""), None);
    }

    #[test]
    fn desktop_user_name_has_no_blank_or_annotation_characters() {
        let hidden = "\u{2800}\u{FFF0}\u{FFFB}\u{1BCA0}\u{1BCA3}\u{1D173}\u{1D17A}";
        assert_eq!(
            desktop_user(&format!("ad{hidden}min")).as_deref(),
            Some("admin")
        );
        assert_eq!(desktop_user(hidden), None);
    }

    #[test]
    fn private_desktop_user_name_has_no_hidden_characters() {
        assert_eq!(
            desktop_user("ad\u{200B}mi\u{200F}n\n").as_deref(),
            Some("admin")
        );
        assert_eq!(
            desktop_user("Дмитрий 山田太郎").as_deref(),
            Some("Дмитрий 山田太郎")
        );
        assert_eq!(desktop_user(&"д".repeat(300)), Some("д".repeat(256)));
        let padded = "\u{200B}".repeat(300) + &"山".repeat(300);
        assert_eq!(desktop_user(&padded), Some("山".repeat(256)));
        assert_eq!(desktop_user("\u{200B}\u{200F}\n"), None);
        assert_eq!(desktop_user(""), None);
    }
}
