//! Live Agent Sessions. Online status lives here, in memory: an Endpoint is Online while it has
//! a registered Session. A newer Session for the same Endpoint replaces and closes the old one.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, oneshot, Notify};
use tonic::Status;
use uuid::Uuid;

use crate::remote_control::RemoteControls;
use valencermm_proto::agent::v1::{
    server_message, CatalogSearchReply, CatalogSearchRequest, CheckUpdatesDone,
    CheckUpdatesRequest, ProcessList, ProcessListRequest, ServerMessage,
};
use valencermm_proto::common::v1::ProcessInfo;
use valencermm_proto::operator::v1::{ConsoleTakeoverState, PrivateDesktopState, RemoteShellState};

pub type Outbound = mpsc::Sender<Result<ServerMessage, Status>>;
type ProcessListReply = oneshot::Sender<Vec<ProcessInfo>>;
type CheckUpdatesReply = oneshot::Sender<bool>;

/// After a Session was ended for not taking messages, its Endpoint's offline Alert resolves (or
/// re-arms) only once a later Session has lasted this long, so a stuck Agent cannot flap it.
pub const STUCK_HOLD: chrono::Duration = chrono::Duration::hours(1);

/// Session timing, sent to Agents in HelloAck where relevant.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub heartbeat_interval: Duration,
    /// A Session with no message for this long, or whose channel has been full for this long, is
    /// closed and its Endpoint goes Offline.
    pub offline_after: Duration,
    pub sample_interval: Duration,
    pub inventory_interval: Duration,
    /// Minimum gap between `last_seen_at` writes for one Endpoint.
    pub last_seen_write_interval: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(30),
            offline_after: Duration::from_secs(90),
            sample_interval: Duration::from_secs(30),
            inventory_interval: Duration::from_secs(3600),
            last_seen_write_interval: Duration::from_secs(60),
        }
    }
}

struct Handle {
    id: u64,
    /// The Agent's Hello `protocol_version`.
    protocol_version: u32,
    /// Whether its Hello said it can run a Remote Shell.
    remote_shell: bool,
    /// Whether it said it can do a Console Takeover.
    console_takeover: bool,
    /// Whether it said it can do a Private Desktop.
    private_desktop: bool,
    /// Unique to this Session, stored on the installs requested over it. A UUID v7 made under
    /// the `live` lock, so a later Session's token sorts after an earlier one's: a report ends
    /// only records with an older token.
    token: Uuid,
    outbound: Outbound,
    close: Arc<Notify>,
    started: DateTime<Utc>,
}

#[derive(Default)]
pub struct Sessions {
    live: Mutex<HashMap<Uuid, Handle>>,
    /// Endpoints whose last Session the Server ended because it stopped taking messages.
    not_taking: Mutex<HashSet<Uuid>>,
    next_id: AtomicU64,
    /// Process-list requests awaiting the Agent's reply, keyed by (Endpoint, request id).
    pending_process_lists: Mutex<HashMap<(Uuid, String), ProcessListReply>>,
    pending_catalog_searches: Mutex<HashMap<(Uuid, String), oneshot::Sender<CatalogSearchReply>>>,
    pending_update_checks: Mutex<HashMap<(Uuid, String), CheckUpdatesReply>>,
    pub remote_control: Arc<RemoteControls>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LiveError {
    #[error("Endpoint is Offline")]
    Offline,
    #[error("Endpoint did not reply in time")]
    Timeout,
}

/// A waiting request's entry, removed on drop: also when the caller gives up and the request is
/// cancelled before the reply or the timeout.
struct Slot<'a, T> {
    map: &'a Mutex<HashMap<(Uuid, String), T>>,
    key: (Uuid, String),
}

impl<T> Drop for Slot<'_, T> {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(&self.key);
    }
}

/// A registered Session: `close` fires when it is replaced or disconnected.
pub struct Registration {
    pub id: u64,
    pub token: Uuid,
    pub close: Arc<Notify>,
    /// Non-owning, so the registry stays the only strong holder of the channel.
    pub outbound: mpsc::WeakSender<Result<ServerMessage, Status>>,
}

impl Sessions {
    /// Registers a Session, replacing (and closing) any existing one for the Endpoint.
    pub fn register(
        &self,
        endpoint_id: Uuid,
        outbound: Outbound,
        protocol_version: u32,
    ) -> Registration {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let close = Arc::new(Notify::new());
        let weak = outbound.downgrade();
        let mut live = self.live.lock().unwrap();
        let token = Uuid::now_v7();
        let old = live.insert(
            endpoint_id,
            Handle {
                id,
                protocol_version,
                remote_shell: false,
                console_takeover: false,
                private_desktop: false,
                token,
                outbound,
                close: close.clone(),
                started: Utc::now(),
            },
        );
        self.end_waiting_requests(endpoint_id);
        drop(live);
        if let Some(old) = old {
            // notify_one stores a permit, so the old Session sees it even if not yet waiting.
            old.close.notify_one();
        }
        Registration {
            id,
            token,
            close,
            outbound: weak,
        }
    }

    /// The live Session's Agent protocol version, if the Endpoint is Online.
    pub fn protocol_version(&self, endpoint_id: Uuid) -> Option<u32> {
        self.live
            .lock()
            .unwrap()
            .get(&endpoint_id)
            .map(|h| h.protocol_version)
    }

    /// Notes what kinds of remote control the Session's Hello said the Agent can do.
    pub fn set_remote_control(
        &self,
        endpoint_id: Uuid,
        session_id: u64,
        remote_shell: bool,
        console_takeover: bool,
        private_desktop: bool,
    ) {
        let mut live = self.live.lock().unwrap();
        if let Some(h) = live.get_mut(&endpoint_id).filter(|h| h.id == session_id) {
            h.remote_shell = remote_shell;
            h.console_takeover = console_takeover;
            h.private_desktop = private_desktop;
        }
    }

    /// Whether a Remote Shell can be started on the Endpoint now.
    /// `prompts`: whether one must ask first.
    pub fn remote_shell_state(&self, endpoint_id: Uuid, prompts: bool) -> RemoteShellState {
        match self.live.lock().unwrap().get(&endpoint_id) {
            None => RemoteShellState::Offline,
            Some(h) if h.protocol_version < 10 => RemoteShellState::AgentTooOld,
            Some(h) if !h.remote_shell => RemoteShellState::OsTooOld,
            // It would ignore the request for a Prompt.
            Some(h) if prompts && h.protocol_version < 11 => RemoteShellState::AgentCannotPrompt,
            Some(_) => RemoteShellState::Available,
        }
    }

    /// Whether a Console Takeover can be started on the Endpoint now.
    pub fn console_takeover_state(&self, endpoint_id: Uuid) -> ConsoleTakeoverState {
        match self.live.lock().unwrap().get(&endpoint_id) {
            None => ConsoleTakeoverState::Offline,
            Some(h) if h.protocol_version < 11 => ConsoleTakeoverState::AgentTooOld,
            Some(h) if !h.console_takeover => ConsoleTakeoverState::OsUnsupported,
            Some(_) => ConsoleTakeoverState::Available,
        }
    }

    /// Whether a Private Desktop can be started on the Endpoint now.
    pub fn private_desktop_state(&self, endpoint_id: Uuid) -> PrivateDesktopState {
        match self.live.lock().unwrap().get(&endpoint_id) {
            None => PrivateDesktopState::Offline,
            Some(h) if h.protocol_version < 12 => PrivateDesktopState::AgentTooOld,
            Some(h) if !h.private_desktop => PrivateDesktopState::OsUnsupported,
            Some(_) => PrivateDesktopState::Available,
        }
    }

    /// The live Session's outbound channel, if the Endpoint is Online.
    pub fn sender(&self, endpoint_id: Uuid) -> Option<Outbound> {
        let live = self.live.lock().unwrap();
        live.get(&endpoint_id).map(|h| h.outbound.clone())
    }

    /// The live Session's outbound channel and token, if the Endpoint is Online.
    pub fn sender_with_token(&self, endpoint_id: Uuid) -> Option<(Outbound, Uuid)> {
        let live = self.live.lock().unwrap();
        live.get(&endpoint_id)
            .map(|h| (h.outbound.clone(), h.token))
    }

    /// Asks the Endpoint for its process list and waits up to `wait` for the reply.
    /// Nothing is stored.
    pub async fn request_process_list(
        &self,
        endpoint_id: Uuid,
        wait: Duration,
    ) -> Result<Vec<ProcessInfo>, LiveError> {
        let request_id = Uuid::now_v7().to_string();
        let key = (endpoint_id, request_id.clone());
        let (tx, rx) = oneshot::channel();
        let outbound = {
            let live = self.live.lock().unwrap();
            let handle = live.get(&endpoint_id).ok_or(LiveError::Offline)?;
            self.pending_process_lists
                .lock()
                .unwrap()
                .insert(key.clone(), tx);
            handle.outbound.clone()
        };
        let _slot = Slot {
            map: &self.pending_process_lists,
            key,
        };
        let request = ServerMessage {
            message: Some(server_message::Message::ProcessListRequest(
                ProcessListRequest { request_id },
            )),
        };
        // Full (the Agent is not reading) or closed: Offline at once.
        match outbound.try_send(Ok(request)) {
            Err(_) => Err(LiveError::Offline),
            Ok(()) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(processes)) => Ok(processes),
                // The sender was dropped: the Session ended.
                Ok(Err(_)) => Err(LiveError::Offline),
                Err(_) => Err(LiveError::Timeout),
            },
        }
    }

    /// Delivers an Agent's process list to the request waiting for it, if any.
    /// Keyed by Endpoint too, so one Agent cannot answer another's request.
    pub fn complete_process_list(&self, endpoint_id: Uuid, list: ProcessList) {
        let key = (endpoint_id, list.request_id);
        if let Some(tx) = self.pending_process_lists.lock().unwrap().remove(&key) {
            let _ = tx.send(list.processes);
        }
    }

    /// Asks the Endpoint to search the winget catalog and waits up to `wait` for the reply.
    /// Nothing is stored.
    pub async fn request_catalog_search(
        &self,
        endpoint_id: Uuid,
        query: String,
        wait: Duration,
    ) -> Result<CatalogSearchReply, LiveError> {
        let request_id = Uuid::now_v7().to_string();
        let key = (endpoint_id, request_id.clone());
        let (tx, rx) = oneshot::channel();
        let outbound = {
            let live = self.live.lock().unwrap();
            let handle = live.get(&endpoint_id).ok_or(LiveError::Offline)?;
            self.pending_catalog_searches
                .lock()
                .unwrap()
                .insert(key.clone(), tx);
            handle.outbound.clone()
        };
        let _slot = Slot {
            map: &self.pending_catalog_searches,
            key,
        };
        let request = ServerMessage {
            message: Some(server_message::Message::CatalogSearchRequest(
                CatalogSearchRequest { request_id, query },
            )),
        };
        match outbound.try_send(Ok(request)) {
            Err(_) => Err(LiveError::Offline),
            Ok(()) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(reply)) => Ok(reply),
                // The sender was dropped: the Session ended.
                Ok(Err(_)) => Err(LiveError::Offline),
                Err(_) => Err(LiveError::Timeout),
            },
        }
    }

    /// Delivers an Agent's search reply to the request waiting for it, if any.
    pub fn complete_catalog_search(&self, endpoint_id: Uuid, reply: CatalogSearchReply) {
        let key = (endpoint_id, reply.request_id.clone());
        if let Some(tx) = self.pending_catalog_searches.lock().unwrap().remove(&key) {
            let _ = tx.send(reply);
        }
    }

    /// Asks the Endpoint to refresh its Update metadata and re-check, and waits up to `wait`
    /// for its Done. Returns whether the Agent's check worked; the new list arrives (and is
    /// stored) on the Session before Done. No Command is created.
    pub async fn request_check_updates(
        &self,
        endpoint_id: Uuid,
        wait: Duration,
    ) -> Result<bool, LiveError> {
        let request_id = Uuid::now_v7().to_string();
        let key = (endpoint_id, request_id.clone());
        let (tx, rx) = oneshot::channel();
        let outbound = {
            let live = self.live.lock().unwrap();
            let handle = live.get(&endpoint_id).ok_or(LiveError::Offline)?;
            self.pending_update_checks
                .lock()
                .unwrap()
                .insert(key.clone(), tx);
            handle.outbound.clone()
        };
        let _slot = Slot {
            map: &self.pending_update_checks,
            key,
        };
        let request = ServerMessage {
            message: Some(server_message::Message::CheckUpdatesRequest(
                CheckUpdatesRequest { request_id },
            )),
        };
        // Full (the Agent is not reading) or closed: Offline at once.
        match outbound.try_send(Ok(request)) {
            Err(_) => Err(LiveError::Offline),
            Ok(()) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(ok)) => Ok(ok),
                // The sender was dropped: the Session ended.
                Ok(Err(_)) => Err(LiveError::Offline),
                Err(_) => Err(LiveError::Timeout),
            },
        }
    }

    /// Delivers an Agent's Done to the check waiting for it, if any.
    pub fn complete_check_updates(&self, endpoint_id: Uuid, done: CheckUpdatesDone) {
        let key = (endpoint_id, done.request_id);
        if let Some(tx) = self.pending_update_checks.lock().unwrap().remove(&key) {
            let _ = tx.send(done.ok);
        }
    }

    /// Removes the Session if it is still the registered one (a replacement may already exist).
    pub fn remove(&self, endpoint_id: Uuid, session_id: u64) {
        let mut live = self.live.lock().unwrap();
        if live.get(&endpoint_id).is_some_and(|h| h.id == session_id) {
            live.remove(&endpoint_id);
            self.end_waiting_requests(endpoint_id);
        }
    }

    /// Drops the waiting requests of an Endpoint whose Session ended: no reply can come. Called
    /// with `live` locked, so a request is never added between the two.
    fn end_waiting_requests(&self, endpoint_id: Uuid) {
        self.pending_process_lists
            .lock()
            .unwrap()
            .retain(|(id, _), _| *id != endpoint_id);
        self.pending_catalog_searches
            .lock()
            .unwrap()
            .retain(|(id, _), _| *id != endpoint_id);
        self.pending_update_checks
            .lock()
            .unwrap()
            .retain(|(id, _), _| *id != endpoint_id);
    }

    pub fn online_ids(&self) -> Vec<Uuid> {
        self.live.lock().unwrap().keys().copied().collect()
    }

    pub fn is_online(&self, endpoint_id: Uuid) -> bool {
        self.live.lock().unwrap().contains_key(&endpoint_id)
    }

    /// Whether the Endpoint is Online and its channel can take a message now.
    pub fn has_room(&self, endpoint_id: Uuid) -> bool {
        self.sender(endpoint_id)
            .is_some_and(|o| !o.is_closed() && o.capacity() > 0)
    }

    /// Records that the Server ended the Endpoint's Session because it stopped taking messages.
    pub fn mark_not_taking(&self, endpoint_id: Uuid) {
        self.not_taking.lock().unwrap().insert(endpoint_id);
    }

    /// Whether the Endpoint is Online and past any not-taking-messages hold: unmarked, or its
    /// live Session started `STUCK_HOLD` before `now` (which also clears the mark).
    pub fn is_settled(&self, endpoint_id: Uuid, now: DateTime<Utc>) -> bool {
        let live = self.live.lock().unwrap();
        let Some(h) = live.get(&endpoint_id) else {
            return false;
        };
        let mut marked = self.not_taking.lock().unwrap();
        if !marked.contains(&endpoint_id) {
            return true;
        }
        let settled = now - h.started >= STUCK_HOLD;
        if settled {
            marked.remove(&endpoint_id);
        }
        settled
    }

    /// Closes the Endpoint's Session, e.g. when it is Revoked or deleted.
    pub fn disconnect(&self, endpoint_id: Uuid) {
        self.remote_control.end_all(endpoint_id);
        self.not_taking.lock().unwrap().remove(&endpoint_id);
        let mut live = self.live.lock().unwrap();
        let old = live.remove(&endpoint_id);
        self.end_waiting_requests(endpoint_id);
        drop(live);
        if let Some(old) = old {
            old.close.notify_one();
        }
    }
}

#[cfg(test)]
impl Sessions {
    /// Fills the live Session's channel, as an Agent that stays connected but stops reading does.
    pub fn fill(&self, endpoint_id: Uuid) {
        let outbound = self.sender(endpoint_id).unwrap();
        while outbound.try_send(Ok(ServerMessage::default())).is_ok() {}
    }
}

/// Empties a channel and returns its messages, without those of `Sessions::fill`.
#[cfg(test)]
pub fn drain(
    rx: &mut mpsc::Receiver<Result<ServerMessage, Status>>,
) -> Vec<server_message::Message> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|m| m.unwrap().message)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn has_room_only_on_a_live_session_with_a_free_place() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        assert!(!sessions.has_room(ep), "no Session");
        let (tx, mut rx) = mpsc::channel(2);
        let _reg = sessions.register(ep, tx, 2);
        assert!(sessions.has_room(ep));
        sessions.fill(ep);
        assert!(!sessions.has_room(ep), "full");
        drain(&mut rx);
        assert!(sessions.has_room(ep));
        drop(rx);
        assert!(!sessions.has_room(ep), "closed");
    }

    #[tokio::test]
    async fn newest_session_wins_and_old_removal_is_ignored() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx1, _rx1) = mpsc::channel(1);
        let (tx2, _rx2) = mpsc::channel(1);
        let first = sessions.register(ep, tx1, 2);
        let second = sessions.register(ep, tx2, 2);

        // The first Session is told to close...
        tokio::time::timeout(Duration::from_secs(1), first.close.notified())
            .await
            .expect("old Session should be closed");
        // ...and its cleanup must not unregister the replacement.
        sessions.remove(ep, first.id);
        assert!(sessions.is_online(ep));

        sessions.remove(ep, second.id);
        assert!(!sessions.is_online(ep));
    }

    #[tokio::test]
    async fn a_cancelled_request_leaves_no_waiting_entry() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(4);
        let _reg = sessions.register(ep, tx, 2);
        let long = Duration::from_secs(60);
        let short = Duration::from_millis(50);
        // The caller gives up long before the reply or the request's own timeout.
        let _ = tokio::time::timeout(short, sessions.request_process_list(ep, long)).await;
        let _ = tokio::time::timeout(short, sessions.request_check_updates(ep, long)).await;
        assert!(sessions.pending_process_lists.lock().unwrap().is_empty());
        assert!(sessions.pending_update_checks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_catalog_search_ends_when_its_session_does() {
        for reconnect in [false, true] {
            let sessions = Arc::new(Sessions::default());
            let ep = Uuid::now_v7();
            let (tx, mut rx) = mpsc::channel(4);
            let reg = sessions.register(ep, tx, 13);
            let search = tokio::spawn({
                let sessions = sessions.clone();
                async move {
                    sessions
                        .request_catalog_search(ep, "git".into(), Duration::from_secs(60))
                        .await
                }
            });
            rx.recv().await.unwrap().unwrap(); // The Agent has the request.
            let (new, _new_rx) = mpsc::channel(4);
            if reconnect {
                sessions.register(ep, new, 13);
            } else {
                sessions.remove(ep, reg.id);
            }
            let ended = tokio::time::timeout(Duration::from_secs(1), search)
                .await
                .unwrap_or_else(|_| panic!("still waiting, reconnect: {reconnect}"));
            assert_eq!(ended.unwrap(), Err(LiveError::Offline));
        }
    }

    /// A waiting process list and update check: each request's task and its id.
    struct Waiting {
        list: tokio::task::JoinHandle<Result<Vec<ProcessInfo>, LiveError>>,
        list_id: String,
        check: tokio::task::JoinHandle<Result<bool, LiveError>>,
        check_id: String,
    }

    /// A process list and an update check, both received by the Agent and waiting for its reply.
    async fn waiting(
        sessions: &Arc<Sessions>,
        ep: Uuid,
        rx: &mut mpsc::Receiver<Result<ServerMessage, Status>>,
    ) -> Waiting {
        let long = Duration::from_secs(60);
        let s = sessions.clone();
        let list = tokio::spawn(async move { s.request_process_list(ep, long).await });
        let list_id = match rx.recv().await.unwrap().unwrap().message {
            Some(server_message::Message::ProcessListRequest(r)) => r.request_id,
            other => panic!("expected a process list request, got {other:?}"),
        };
        let s = sessions.clone();
        let check = tokio::spawn(async move { s.request_check_updates(ep, long).await });
        let check_id = match rx.recv().await.unwrap().unwrap().message {
            Some(server_message::Message::CheckUpdatesRequest(r)) => r.request_id,
            other => panic!("expected an update check request, got {other:?}"),
        };
        Waiting {
            list,
            list_id,
            check,
            check_id,
        }
    }

    /// Answers both waiting requests and checks that the replies arrive.
    async fn answer(sessions: &Sessions, ep: Uuid, waiting: Waiting) {
        sessions.complete_process_list(
            ep,
            ProcessList {
                request_id: waiting.list_id,
                processes: Vec::new(),
            },
        );
        sessions.complete_check_updates(
            ep,
            CheckUpdatesDone {
                request_id: waiting.check_id,
                ok: true,
            },
        );
        assert_eq!(waiting.list.await.unwrap(), Ok(Vec::new()));
        assert_eq!(waiting.check.await.unwrap(), Ok(true));
    }

    #[tokio::test]
    async fn a_process_list_and_an_update_check_end_when_their_session_does() {
        for end in ["remove", "register", "disconnect"] {
            let sessions = Arc::new(Sessions::default());
            let ep = Uuid::now_v7();
            let (tx, mut rx) = mpsc::channel(4);
            let reg = sessions.register(ep, tx, 13);
            let Waiting { list, check, .. } = waiting(&sessions, ep, &mut rx).await;
            let (new, _new_rx) = mpsc::channel(4);
            match end {
                "remove" => sessions.remove(ep, reg.id),
                "register" => drop(sessions.register(ep, new, 13)),
                _ => sessions.disconnect(ep),
            }
            let outer = Duration::from_secs(1);
            let list = tokio::time::timeout(outer, list)
                .await
                .unwrap_or_else(|_| panic!("process list still waiting after {end}"));
            assert_eq!(list.unwrap(), Err(LiveError::Offline), "{end}");
            let check = tokio::time::timeout(outer, check)
                .await
                .unwrap_or_else(|_| panic!("update check still waiting after {end}"));
            assert_eq!(check.unwrap(), Err(LiveError::Offline), "{end}");
        }
    }

    #[tokio::test]
    async fn the_old_sessions_removal_leaves_requests_on_the_new_one_waiting() {
        let sessions = Arc::new(Sessions::default());
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(4);
        let old = sessions.register(ep, tx, 13);
        let (new, mut new_rx) = mpsc::channel(4);
        let _reg = sessions.register(ep, new, 13);
        let requests = waiting(&sessions, ep, &mut new_rx).await;
        sessions.remove(ep, old.id);
        answer(&sessions, ep, requests).await;
    }

    #[tokio::test]
    async fn ending_one_endpoints_session_leaves_another_endpoints_requests_waiting() {
        let sessions = Arc::new(Sessions::default());
        let (ep, other) = (Uuid::now_v7(), Uuid::now_v7());
        let (other_tx, mut other_rx) = mpsc::channel(4);
        let _other = sessions.register(other, other_tx, 13);
        let requests = waiting(&sessions, other, &mut other_rx).await;
        let (tx, _rx) = mpsc::channel(4);
        let reg = sessions.register(ep, tx, 13);
        let (new, _new_rx) = mpsc::channel(4);
        let _new = sessions.register(ep, new, 13);
        sessions.remove(ep, reg.id);
        sessions.disconnect(ep);
        let (tx, _rx) = mpsc::channel(4);
        let reg = sessions.register(ep, tx, 13);
        sessions.remove(ep, reg.id);
        answer(&sessions, other, requests).await;
    }

    #[tokio::test]
    async fn an_agent_that_does_not_read_fails_live_requests_at_once() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(4);
        let _reg = sessions.register(ep, tx, 2);
        sessions.fill(ep);
        let long = Duration::from_secs(60);
        let outer = Duration::from_secs(1);
        for _ in 0..3 {
            let list = tokio::time::timeout(outer, sessions.request_process_list(ep, long)).await;
            assert!(matches!(list, Ok(Err(LiveError::Offline))));
            let check = tokio::time::timeout(outer, sessions.request_check_updates(ep, long)).await;
            assert!(matches!(check, Ok(Err(LiveError::Offline))));
        }
        assert!(sessions.pending_process_lists.lock().unwrap().is_empty());
        assert!(sessions.pending_update_checks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn disconnect_closes_and_takes_offline() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(1);
        let reg = sessions.register(ep, tx, 2);
        sessions.disconnect(ep);
        assert!(!sessions.is_online(ep));
        tokio::time::timeout(Duration::from_secs(1), reg.close.notified())
            .await
            .expect("Session should be closed");
    }

    #[tokio::test]
    async fn the_not_taking_mark_is_held_once_cleared_by_disconnect_and_waits_an_hour() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(2);
        let _reg = sessions.register(ep, tx, 2);
        let now = Utc::now();
        assert!(sessions.is_settled(ep, now), "unmarked");
        for _ in 0..3 {
            sessions.mark_not_taking(ep);
        }
        assert_eq!(sessions.not_taking.lock().unwrap().len(), 1);
        assert!(!sessions.is_settled(ep, now));
        assert!(!sessions.is_settled(ep, now + STUCK_HOLD - chrono::Duration::minutes(2)));
        assert!(sessions.is_settled(ep, now + STUCK_HOLD + chrono::Duration::minutes(1)));
        assert!(sessions.not_taking.lock().unwrap().is_empty(), "cleared");
        sessions.mark_not_taking(ep);
        sessions.disconnect(ep);
        assert!(sessions.not_taking.lock().unwrap().is_empty());
        assert!(!sessions.is_settled(ep, now), "offline");
    }
}
