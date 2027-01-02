//! Software installs: winget applications installed or upgraded on one Windows Endpoint, or
//! packages installed with apt or dnf on one Linux Endpoint. Sent
//! over a live Session, run by the Agent apart from itself, outcome stored once and
//! acknowledged on every receipt.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use prost::Message;
use serde_json::json;
use sqlx::{PgConnection, PgExecutor, PgPool};
use tokio::sync::mpsc::error::TrySendError;
use uuid::Uuid;
use valencermm_proto::agent::v1::{
    server_message, ListKind, ServerMessage, SoftwareInstallAck, SoftwareInstallCancel,
};
use valencermm_proto::common::v1::{
    Inventory, SoftwareInstallAction, SoftwareInstallOutcome, SoftwareInstallRequest,
    SoftwareInstallResult, SoftwareInstallResultKind, SoftwareUpdatesState, WingetBundleFile,
};
use valencermm_proto::operator::v1::{
    HoldOs, ListLimit, SoftwareInstallRecord, SoftwareInstallStatus,
};

use crate::agent_service::log_err;
use crate::audit;
use crate::holds;
use crate::holds::matching_winget_hold;
use crate::operator_service::{holds_for, operator_has_access, ts};
use crate::sessions::{Outbound, Sessions};
use crate::update_installs::busy_with_update_install;
use crate::winget_bundle;

/// The first Agent protocol version that answers a winget catalog search.
pub const CATALOG_SEARCH_PROTOCOL_VERSION: u32 = 13;
/// The first Agent protocol version that can cancel a Software install.
pub const CANCEL_PROTOCOL_VERSION: u32 = 5;
/// The first Agent protocol version that knows uninstall; an older one would install the ids.
pub const UNINSTALL_PROTOCOL_VERSION: u32 = 6;
/// The first Agent protocol version that installs packages on Linux; an older one would record
/// them as failed.
pub const LINUX_INSTALL_PROTOCOL_VERSION: u32 = 9;
/// The first Agent protocol version that knows pinned installs; an older one would ignore the
/// version and install whatever winget picks.
pub const PINNED_PROTOCOL_VERSION: u32 = 8;
/// The first that knows Install winget; an older one would run `winget install winget`.
pub const BOOTSTRAP_WINGET_PROTOCOL_VERSION: u32 = 14;
/// Endpoints that can have a turn at Install winget at once: with more, a slow Server's downloads
/// (about 320 MB each) outlast the Agent's 30 minutes.
const BOOTSTRAP_TURNS: usize = 5;
/// How long after it was sent an Install winget can hold its turn: above the sum of the Agent's own
/// limits, for an Agent that never reports.
const BOOTSTRAP_TURN: chrono::Duration = chrono::Duration::minutes(60);
/// How long after its start the Server waits for an Offline Endpoint: the Agent's longest reconnect
/// backoff.
const RECONNECT_GRACE: chrono::Duration = chrono::Duration::minutes(5);
/// The error of a waiting install whose Operator lost access before its turn.
const ACCESS_LOST: &str = "access to the Environment was lost";
const BOOTSTRAP_PASS_INTERVAL: Duration = Duration::from_secs(5);
const MAX_IDS: usize = 50;
const MAX_VERSION_LEN: usize = 64;
const MAX_ID_LEN: usize = 128;
/// Most characters of a Linux install's error lines kept per result.
const MAX_TAIL: usize = 4000;
/// Most REMOVED ids kept per install for the application removed Alerts.
const MAX_REMOVED_IDS: usize = 50;
/// `SoftwareInstallResultKind`: Installed, Upgraded, Already up to date.
const INSTALLED_KINDS: [i32; 3] = [1, 2, 3];
/// The results of a pinned install that create its Hold: Installed, Upgraded, Already installed.
const HOLD_KINDS: [i32; 3] = [
    SoftwareInstallResultKind::Installed as i32,
    SoftwareInstallResultKind::Upgraded as i32,
    SoftwareInstallResultKind::AlreadyInstalled as i32,
];

/// Whether a pinned install asks for a winget Hold once it succeeds.
#[derive(Clone, Copy, PartialEq)]
pub enum HoldAfter {
    No,
    /// One Endpoint: stores its own armed intent for this Operator, if the install is accepted.
    Own(Uuid),
    /// An Environment fan-out: the intent is stored before the first Endpoint is asked.
    Intent(Uuid),
}

#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("no such Endpoint")]
    NotFound,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("Agent too old for pinned installs")]
    AgentTooOld,
    #[error("Agent too old for Install winget")]
    AgentTooOldForWinget,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum CancelError {
    #[error("no such Software install")]
    NotFound,
    #[error("{0}")]
    Refused(&'static str),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

pub struct NewSoftwareInstall {
    pub endpoint_id: Uuid,
    pub operator_username: String,
    pub ids: Vec<String>,
    pub all: bool,
    /// With `all`: the Endpoint's wanted Required applications are installed too.
    pub required: bool,
    pub action: SoftwareInstallAction,
    /// Whether a Linux Endpoint may take this install (a single Endpoint's install by name); else
    /// it is not available there, as for any other non-Windows Endpoint.
    pub allow_linux: bool,
    /// An Environment fan-out: on a Linux Endpoint, what would be `Invalid` (all, a version, an id
    /// that is not a package name) is stored as not available there, so the others still run.
    pub fan_out: bool,
    /// A pinned install: never empty when set.
    pub version: Option<String>,
    /// Needs a `version`.
    pub hold: HoldAfter,
}

/// The Required applications wanted on each of the Endpoints that report winget: on the
/// Environment's list, reported missing and not excluded (ASCII case-insensitively), as (Endpoint, id).
pub async fn wanted_required(
    pool: &PgPool,
    endpoint_ids: &[Uuid],
) -> sqlx::Result<Vec<(Uuid, String)>> {
    sqlx::query_as(
        "SELECT r.endpoint_id, r.winget_id
         FROM endpoint_required_applications r
         JOIN endpoints e ON e.id = r.endpoint_id AND e.software_updates_state = 2
         JOIN environment_required_applications l
           ON l.environment_id = e.environment_id AND l.package_manager = 'winget'
         WHERE r.endpoint_id = ANY($1) AND r.state = 2 AND r.winget_id = ANY(l.ids)
           AND NOT EXISTS (
             SELECT 1 FROM endpoint_required_application_exclusions x, unnest(x.ids) AS u
             WHERE x.endpoint_id = r.endpoint_id AND x.package_manager = 'winget'
               AND lower(u) = lower(r.winget_id))
         ORDER BY r.winget_id",
    )
    .bind(endpoint_ids)
    .fetch_all(pool)
    .await
}

/// Whether `id` is a winget id that is safe to put on a command line (never led by `-`, which
/// winget could read as an option).
pub fn valid_id(id: &str) -> bool {
    !id.starts_with('-')
        && (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Whether `name` is a Linux package name that is safe to put on a command line: lowercase
/// letters, digits and `. + - _`, never led or ended by `-`.
pub fn valid_package_name(name: &str) -> bool {
    !name.starts_with('-')
        && !name.ends_with('-')
        && (1..=MAX_ID_LEN).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b'-' | b'_'))
}

/// An Agent's error lines as stored: no NUL (Postgres refuses it) and at most `MAX_TAIL` characters.
fn clean_tail(tail: &str) -> String {
    tail.chars().filter(|c| *c != '\0').take(MAX_TAIL).collect()
}

/// Whether `version` is safe to put on a command line (never led by `-`, which winget could read
/// as an option).
pub fn valid_version(version: &str) -> bool {
    !version.starts_with('-')
        && (1..=MAX_VERSION_LEN).contains(&version.len())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// The ids without duplicates, in order, or why they are not acceptable.
pub(crate) fn checked_ids(ids: Vec<String>) -> Result<Vec<String>, RequestError> {
    checked(
        ids,
        valid_id,
        "an id must be 1 to 128 characters of letters, digits, . _ + -",
    )
}

/// The package names without duplicates, in order, or why they are not acceptable.
fn checked_names(names: Vec<String>) -> Result<Vec<String>, RequestError> {
    checked(
        names,
        valid_package_name,
        "a package name must be 1 to 128 characters of lowercase letters, digits, . + - _, not led or ended by -",
    )
}

fn checked(
    ids: Vec<String>,
    valid: fn(&str) -> bool,
    invalid: &'static str,
) -> Result<Vec<String>, RequestError> {
    let mut seen = std::collections::HashSet::new();
    let ids: Vec<String> = ids.into_iter().filter(|i| seen.insert(i.clone())).collect();
    if ids.is_empty() {
        return Err(RequestError::Invalid("give at least one id, or all"));
    }
    if ids.iter().any(|i| !valid(i)) {
        return Err(RequestError::Invalid(invalid));
    }
    if ids.len() > MAX_IDS {
        return Err(RequestError::Invalid("at most 50 ids per request"));
    }
    Ok(ids)
}

/// Records the Software install and sends it to the Endpoint's live Session. Never queued: a
/// refusal (Offline, not available, busy, nothing to install) is stored as a record in that
/// status, sent nowhere and not audited. An install skips the ids a winget Hold holds, read now:
/// they are stored as held and not sent, and when all are held the record is Finished at once. An uninstall also needs a Session at protocol version 6
/// or later (9 on Linux; not available otherwise) and exact ids. Returns the record's id.
pub async fn request(
    pool: &PgPool,
    sessions: &Sessions,
    new: NewSoftwareInstall,
) -> Result<Uuid, RequestError> {
    let uninstall = new.action == SoftwareInstallAction::Uninstall;
    if uninstall && new.all {
        return Err(RequestError::Invalid(
            "an uninstall needs exact ids, not all",
        ));
    }
    let (environment_id, hostname, state, inventory): (Uuid, String, Option<i32>, Option<Vec<u8>>) =
        sqlx::query_as(
            "SELECT e.environment_id, e.hostname, e.software_updates_state,
                    (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                     ORDER BY received_at DESC, id DESC LIMIT 1)
             FROM endpoints e WHERE e.id = $1",
        )
        .bind(new.endpoint_id)
        .fetch_optional(pool)
        .await?
        .ok_or(RequestError::NotFound)?;
    let family = inventory
        .and_then(|b| Inventory::decode(b.as_slice()).ok())
        .and_then(|i| i.os)
        .map(|os| os.family);
    let windows = family.as_deref() == Some("windows");
    let linux = new.allow_linux && family.as_deref() == Some("linux");
    // Explicit ids are not even checked when `all` is set.
    let mut fan_out_refused = false;
    let explicit = if linux {
        let names = if new.all {
            Err(RequestError::Invalid("upgrades are Updates; see Patching"))
        } else {
            checked_names(new.ids.clone())
        };
        match names {
            Ok(names) => names,
            Err(_) if new.fan_out => {
                fan_out_refused = true;
                new.ids.clone()
            }
            Err(e) => return Err(e),
        }
    } else if new.all {
        Vec::new()
    } else {
        checked_ids(new.ids.clone())?
    };
    if new.hold != HoldAfter::No && new.version.is_none() {
        return Err(RequestError::Invalid(
            "holding an application needs a version",
        ));
    }
    if linux && new.fan_out && new.version.is_some() {
        fan_out_refused = true;
    } else if let Some(version) = &new.version {
        if linux || uninstall || new.all || explicit.len() != 1 {
            return Err(RequestError::Invalid(
                "a pinned install needs exactly one id, not all, and an install on Windows",
            ));
        }
        if !valid_version(version) {
            return Err(RequestError::Invalid(
                "a version must be 1 to 64 characters of letters, digits, . _ + -, not starting with -",
            ));
        }
    }
    let id = Uuid::now_v7();
    let (n, h, e) = (&new, &hostname, &explicit);
    let refuse = |status| async move {
        insert(pool, id, n, h, e, &[], status, None, None, None, None).await?;
        Ok::<_, RequestError>(id)
    };

    if fan_out_refused {
        return refuse(SoftwareInstallStatus::NotAvailable).await;
    }
    let Some((outbound, token)) = sessions.sender_with_token(new.endpoint_id) else {
        return refuse(SoftwareInstallStatus::SkippedOffline).await;
    };
    let protocol = sessions.protocol_version(new.endpoint_id);
    if new.version.is_some() && protocol.is_none_or(|v| v < PINNED_PROTOCOL_VERSION) {
        return Err(RequestError::AgentTooOld);
    }
    let old_agent = uninstall && protocol.is_none_or(|v| v < UNINSTALL_PROTOCOL_VERSION);
    let available = if linux {
        protocol.is_some_and(|v| v >= LINUX_INSTALL_PROTOCOL_VERSION)
    } else {
        windows && state == Some(SoftwareUpdatesState::Known as i32) && !old_agent
    };
    if !available {
        return refuse(SoftwareInstallStatus::NotAvailable).await;
    }
    if busy_with_update_install(pool, new.endpoint_id).await? {
        return refuse(SoftwareInstallStatus::RejectedBusy).await;
    }
    let ids = if new.all {
        // The Software updates the Endpoint lists now (what ListSoftwareUpdates reads).
        let mut listed: Vec<String> = sqlx::query_scalar(
            "SELECT winget_id FROM software_updates WHERE endpoint_id = $1 ORDER BY winget_id",
        )
        .bind(new.endpoint_id)
        .fetch_all(pool)
        .await?;
        if new.required {
            for (_, id) in wanted_required(pool, &[new.endpoint_id]).await? {
                if !listed.contains(&id) {
                    listed.push(id);
                }
            }
        }
        if listed.is_empty() {
            return refuse(SoftwareInstallStatus::NothingToInstall).await;
        }
        listed
    } else {
        explicit.clone()
    };

    let held: Vec<String> = if uninstall {
        Vec::new()
    } else {
        let holds = holds_for(pool, environment_id, Some(new.endpoint_id), false).await?;
        let now = Utc::now();
        ids.iter()
            .filter(|i| matching_winget_hold(&holds, i, now).is_some())
            .cloned()
            .collect()
    };
    let sent: Vec<String> = ids.iter().filter(|i| !held.contains(i)).cloned().collect();
    let status = if sent.is_empty() {
        SoftwareInstallStatus::Finished
    } else {
        SoftwareInstallStatus::Running
    };

    // The partial unique index decides "busy" between two Software installs, so two concurrent
    // requests cannot both pass. Stored before sending so a fast outcome always finds its row.
    match insert(
        pool,
        id,
        &new,
        &hostname,
        &ids,
        &held,
        status,
        Some(environment_id),
        Some(token),
        None,
        None,
    )
    .await
    {
        Ok(()) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
            return refuse(SoftwareInstallStatus::RejectedBusy).await;
        }
        Err(e) => return Err(e.into()),
    }

    if sent.is_empty() {
        return Ok(id);
    }
    let message = ServerMessage {
        message: Some(server_message::Message::SoftwareInstall(
            SoftwareInstallRequest {
                id: id.to_string(),
                ids: sent,
                action: new.action as i32,
                version: new.version.clone(),
                bundle: Vec::new(),
            },
        )),
    };
    if outbound.try_send(Ok(message)).is_err() {
        // The Session closed between lookup and send, or its channel is full (never waits for an
        // Agent that does not read its stream): it never reached the Agent. The audit entry stays:
        // the request was accepted.
        sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
            .bind(id)
            .bind(SoftwareInstallStatus::SkippedOffline as i16)
            .execute(pool)
            .await?;
    }
    Ok(id)
}

/// An Install winget request after its checks.
struct Bootstrap {
    environment_id: Uuid,
    hostname: String,
    new: NewSoftwareInstall,
    /// The live Session to send it over, or the status that refuses it.
    checked: Result<(Outbound, Uuid), SoftwareInstallStatus>,
}

/// The checks of Install winget on one Endpoint. The Software updates need not be known: an
/// Endpoint without winget has none.
async fn check_bootstrap(
    pool: &PgPool,
    sessions: &Sessions,
    endpoint_id: Uuid,
    operator_username: String,
) -> Result<Bootstrap, RequestError> {
    let (environment_id, hostname, inventory): (Uuid, String, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT e.environment_id, e.hostname,
                (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e WHERE e.id = $1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?
    .ok_or(RequestError::NotFound)?;
    let windows = inventory
        .and_then(|b| Inventory::decode(b.as_slice()).ok())
        .and_then(|i| i.os)
        .is_some_and(|os| os.family == "windows");
    let checked = match sessions.sender_with_token(endpoint_id) {
        None => Err(SoftwareInstallStatus::SkippedOffline),
        Some(_) if !windows => Err(SoftwareInstallStatus::NotAvailable),
        Some(_)
            if sessions
                .protocol_version(endpoint_id)
                .is_none_or(|v| v < BOOTSTRAP_WINGET_PROTOCOL_VERSION) =>
        {
            Err(SoftwareInstallStatus::AgentTooOld)
        }
        Some(_) if busy_with_update_install(pool, endpoint_id).await? => {
            Err(SoftwareInstallStatus::RejectedBusy)
        }
        Some(live) => Ok(live),
    };
    Ok(Bootstrap {
        environment_id,
        hostname,
        new: NewSoftwareInstall {
            endpoint_id,
            operator_username,
            ids: vec!["winget".into()],
            all: false,
            required: false,
            action: SoftwareInstallAction::BootstrapWinget,
            allow_linux: false,
            fan_out: false,
            version: None,
            hold: HoldAfter::No,
        },
        checked,
    })
}

impl Bootstrap {
    /// Stores the record as accepted in `status` (Running needs the Session's `token`, Waiting the
    /// `operator_id`), or as Rejected (busy) when the Endpoint already has one in it. Returns the
    /// status stored.
    async fn accept(
        &self,
        pool: &PgPool,
        id: Uuid,
        status: SoftwareInstallStatus,
        token: Option<Uuid>,
        operator_id: Option<Uuid>,
        bundle: &winget_bundle::Manifest,
    ) -> sqlx::Result<SoftwareInstallStatus> {
        let stored = insert(
            pool,
            id,
            &self.new,
            &self.hostname,
            &self.new.ids,
            &[],
            status,
            Some(self.environment_id),
            token,
            operator_id,
            Some(&bundle.tag),
        )
        .await;
        match stored {
            Ok(()) => Ok(status),
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => {
                self.refuse(pool, id, SoftwareInstallStatus::RejectedBusy)
                    .await
            }
            Err(e) => Err(e),
        }
    }

    async fn refuse(
        &self,
        pool: &PgPool,
        id: Uuid,
        status: SoftwareInstallStatus,
    ) -> sqlx::Result<SoftwareInstallStatus> {
        let (new, hostname) = (&self.new, &self.hostname);
        insert(
            pool,
            id,
            new,
            hostname,
            &new.ids,
            &[],
            status,
            None,
            None,
            None,
            None,
        )
        .await?;
        Ok(status)
    }
}

/// Install winget on one Endpoint from the stored `bundle`, sent at once. Refusals are stored like
/// `request`'s, except an Agent too old, which is an error.
pub async fn bootstrap_winget(
    pool: &PgPool,
    sessions: &Sessions,
    endpoint_id: Uuid,
    operator_username: String,
    bundle: &winget_bundle::Manifest,
) -> Result<Uuid, RequestError> {
    let b = check_bootstrap(pool, sessions, endpoint_id, operator_username).await?;
    let id = Uuid::now_v7();
    match &b.checked {
        Err(SoftwareInstallStatus::AgentTooOld) => return Err(RequestError::AgentTooOldForWinget),
        Err(refused) => {
            b.refuse(pool, id, *refused).await?;
        }
        Ok((outbound, token)) => {
            let running = SoftwareInstallStatus::Running;
            if b.accept(pool, id, running, Some(*token), None, bundle)
                .await?
                == running
            {
                send_bootstrap(pool, outbound, id, bundle).await?;
            }
        }
    }
    Ok(id)
}

/// Install winget on one Endpoint of an Environment: accepted, it is stored as Waiting and
/// `bootstrap_pass` sends it. Returns the status stored; every refusal is stored.
pub async fn queue_bootstrap(
    pool: &PgPool,
    sessions: &Sessions,
    endpoint_id: Uuid,
    (operator_id, operator_username): (Uuid, String),
    bundle: &winget_bundle::Manifest,
) -> Result<(Uuid, SoftwareInstallStatus), RequestError> {
    let b = check_bootstrap(pool, sessions, endpoint_id, operator_username).await?;
    let id = Uuid::now_v7();
    let status = match b.checked {
        Err(refused) => b.refuse(pool, id, refused).await?,
        // The unique index on Running does not stop a Waiting record.
        Ok(_) if running(pool, endpoint_id).await? => {
            b.refuse(pool, id, SoftwareInstallStatus::RejectedBusy)
                .await?
        }
        Ok(_) => {
            let waiting = SoftwareInstallStatus::Waiting;
            b.accept(pool, id, waiting, None, Some(operator_id), bundle)
                .await?
        }
    };
    Ok((id, status))
}

/// Sends a Running Install winget; one that never reached the Agent becomes Skipped (Offline), as
/// in `request`.
async fn send_bootstrap(
    pool: &PgPool,
    outbound: &Outbound,
    id: Uuid,
    bundle: &winget_bundle::Manifest,
) -> sqlx::Result<()> {
    if outbound
        .try_send(Ok(bootstrap_message(id, bundle)))
        .is_err()
    {
        sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
            .bind(id)
            .bind(SoftwareInstallStatus::SkippedOffline as i16)
            .execute(pool)
            .await?;
    }
    Ok(())
}

fn bootstrap_message(id: Uuid, bundle: &winget_bundle::Manifest) -> ServerMessage {
    ServerMessage {
        message: Some(server_message::Message::SoftwareInstall(
            SoftwareInstallRequest {
                id: id.to_string(),
                ids: vec!["winget".into()],
                action: SoftwareInstallAction::BootstrapWinget as i32,
                version: None,
                bundle: bundle
                    .files
                    .iter()
                    .map(|f| WingetBundleFile {
                        name: f.name.clone(),
                        size: f.size,
                        sha256: f.sha256.clone(),
                    })
                    .collect(),
            },
        )),
    }
}

/// Runs `bootstrap_pass` for as long as the Server does. Nothing else runs passes, so two never
/// exceed the limit together.
pub async fn run_bootstrap_queue(
    pool: PgPool,
    sessions: Arc<Sessions>,
    state_dir: PathBuf,
    started_at: DateTime<Utc>,
) {
    loop {
        log_err(bootstrap_pass(&pool, &sessions, &state_dir, started_at, Utc::now()).await);
        tokio::time::sleep(BOOTSTRAP_PASS_INTERVAL).await;
    }
}

/// Gives the free turns to the Waiting Install winget records, oldest first. A turn is taken by
/// each Running Install winget of an Online Endpoint sent less than `BOOTSTRAP_TURN` ago.
pub async fn bootstrap_pass(
    pool: &PgPool,
    sessions: &Sessions,
    state_dir: &Path,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let sent: Vec<Uuid> = sqlx::query_scalar(
        "SELECT endpoint_id FROM software_installs
         WHERE status = $1 AND action = $2 AND COALESCE(sent_at, created_at) > $3",
    )
    .bind(SoftwareInstallStatus::Running as i16)
    .bind(SoftwareInstallAction::BootstrapWinget as i16)
    .bind(now - BOOTSTRAP_TURN)
    .fetch_all(pool)
    .await?;
    let taken = sent.iter().filter(|e| sessions.is_online(**e)).count();
    let mut free = BOOTSTRAP_TURNS.saturating_sub(taken);
    if free == 0 {
        return Ok(());
    }
    let waiting: Vec<(Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(
        "SELECT id, endpoint_id, operator_id FROM software_installs
         WHERE status = $1 ORDER BY created_at, id",
    )
    .bind(SoftwareInstallStatus::Waiting as i16)
    .fetch_all(pool)
    .await?;
    let reconnecting = now - started_at < RECONNECT_GRACE;
    for record in waiting {
        if free == 0 {
            break;
        }
        match take_turn(pool, sessions, state_dir, record, reconnecting, now).await {
            Ok(true) => free -= 1,
            Ok(false) => {}
            Err(e) => log_err(Err(e)),
        }
    }
    Ok(())
}

/// Sends one Waiting record, ends it, or leaves it Waiting. Returns whether it took a turn. Every
/// change is made only if the record still waits: it can be cancelled meanwhile.
async fn take_turn(
    pool: &PgPool,
    sessions: &Sessions,
    state_dir: &Path,
    (id, endpoint_id, operator_id): (Uuid, Uuid, Option<Uuid>),
    reconnecting: bool,
    now: DateTime<Utc>,
) -> sqlx::Result<bool> {
    let end = |status: SoftwareInstallStatus| async move {
        sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1 AND status = $3")
            .bind(id)
            .bind(status as i16)
            .bind(SoftwareInstallStatus::Waiting as i16)
            .execute(pool)
            .await?;
        Ok(false)
    };
    let environment_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT environment_id FROM endpoints WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;
    let Some(environment_id) = environment_id else {
        // Deleted or Revoked: no Agent comes back, whether or not its Session is closed yet.
        return end(SoftwareInstallStatus::SkippedOffline).await;
    };
    // Read again now: the request can be hours old.
    let allowed = match operator_id {
        Some(operator_id) => operator_has_access(pool, operator_id, environment_id).await?,
        None => false,
    };
    if !allowed {
        let failed = winget_result(SoftwareInstallResultKind::Failed, ACCESS_LOST);
        finish_waiting(pool, id, failed, None).await?;
        return Ok(false);
    }
    let offline = || async move {
        if reconnecting {
            return Ok(false);
        }
        end(SoftwareInstallStatus::SkippedOffline).await
    };
    let (Some((outbound, token)), Some(protocol)) = (
        sessions.sender_with_token(endpoint_id),
        sessions.protocol_version(endpoint_id),
    ) else {
        return offline().await;
    };
    // A place in the channel, freed by an early return. A full one is only slow: try again later.
    let permit = match outbound.try_reserve() {
        Ok(permit) => permit,
        Err(TrySendError::Full(())) => return Ok(false),
        Err(TrySendError::Closed(())) => return offline().await,
    };
    if busy_with_update_install(pool, endpoint_id).await? || running(pool, endpoint_id).await? {
        return Ok(false);
    }
    if protocol < BOOTSTRAP_WINGET_PROTOCOL_VERSION {
        return end(SoftwareInstallStatus::AgentTooOld).await;
    }
    let Some(bundle) = winget_bundle::stored(state_dir) else {
        let failed = winget_result(SoftwareInstallResultKind::Failed, winget_bundle::NONE);
        finish_waiting(pool, id, failed, None).await?;
        return Ok(false);
    };
    let started = sqlx::query(
        "UPDATE software_installs SET status = $2, sent_at = $3, session_token = $4
         WHERE id = $1 AND status = $5",
    )
    .bind(id)
    .bind(SoftwareInstallStatus::Running as i16)
    .bind(now)
    .bind(token)
    .bind(SoftwareInstallStatus::Waiting as i16)
    .execute(pool)
    .await;
    match started {
        Ok(r) if r.rows_affected() == 0 => Ok(false),
        Ok(_) => {
            permit.send(Ok(bootstrap_message(id, &bundle)));
            Ok(true)
        }
        // Another Software install started since the check: busy.
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => Ok(false),
        Err(e) => Err(e),
    }
}

/// The one result of an Install winget that the Server ends itself.
fn winget_result(kind: SoftwareInstallResultKind, error_tail: &str) -> serde_json::Value {
    json!([{"winget_id": "winget", "kind": kind as i32, "hresult": null,
            "reboot_required": false, "error_tail": error_tail}])
}

/// Finishes a record that still waits, as cancelled by `cancelled_by` if given. Returns whether it
/// did.
async fn finish_waiting(
    db: impl PgExecutor<'_>,
    id: Uuid,
    results: serde_json::Value,
    cancelled_by: Option<&str>,
) -> sqlx::Result<bool> {
    let set = sqlx::query(
        "UPDATE software_installs
         SET status = $2, results = $3, finished_at = now(), cancelled_by = $4,
             cancelled_at = CASE WHEN $4 IS NOT NULL THEN now() END
         WHERE id = $1 AND status = $5",
    )
    .bind(id)
    .bind(SoftwareInstallStatus::Finished as i16)
    .bind(results)
    .bind(cancelled_by)
    .bind(SoftwareInstallStatus::Waiting as i16)
    .execute(db)
    .await?;
    Ok(set.rows_affected() > 0)
}

/// Whether `id` is a Running Install winget of this Endpoint.
pub async fn bootstrapping(pool: &PgPool, endpoint_id: Uuid, id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM software_installs
                        WHERE id = $1 AND endpoint_id = $2 AND status = $3 AND action = $4)",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Running as i16)
    .bind(SoftwareInstallAction::BootstrapWinget as i16)
    .fetch_one(pool)
    .await
}

/// Stores the record; with an `environment_id` (an accepted request) also its audit entry, in
/// one transaction.
#[allow(clippy::too_many_arguments)]
async fn insert(
    pool: &PgPool,
    id: Uuid,
    new: &NewSoftwareInstall,
    hostname: &str,
    ids: &[String],
    held: &[String],
    status: SoftwareInstallStatus,
    environment_id: Option<Uuid>,
    session_token: Option<Uuid>,
    waiting_operator_id: Option<Uuid>,
    winget_release: Option<&str>,
) -> sqlx::Result<()> {
    // Everything held: nothing runs, so the record is done now.
    let finished = status == SoftwareInstallStatus::Finished;
    let results = if finished {
        merge_results(ids, held, Vec::new())
    } else {
        Vec::new()
    };
    let mut tx = pool.begin().await?;
    // A refused or held install stores no intent of its own.
    let intent = match (new.hold, environment_id) {
        (HoldAfter::Intent(intent), Some(_)) => Some(intent),
        (HoldAfter::Own(operator_id), Some(environment_id))
            if status == SoftwareInstallStatus::Running =>
        {
            let intent = Uuid::now_v7();
            // `request` refuses a hold without a version.
            let version = new.version.as_deref().expect("a hold has a version");
            store_hold_intent(
                &mut *tx,
                (intent, environment_id, Some(new.endpoint_id), operator_id),
                (&ids[0], version),
                true,
            )
            .await?;
            Some(intent)
        }
        _ => None,
    };
    sqlx::query(
        "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                        status, ids, action, held_ids, results, finished_at,
                                        session_token, version, hold_intent_id,
                                        operator_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $10 THEN now() END, $11, $12, $13,
                 $14)",
    )
    .bind(id)
    .bind(new.endpoint_id)
    .bind(hostname)
    .bind(&new.operator_username)
    .bind(status as i16)
    .bind(ids)
    .bind(new.action as i16)
    .bind(held)
    .bind(serde_json::Value::Array(results))
    .bind(finished)
    .bind(session_token)
    .bind(&new.version)
    .bind(intent)
    .bind(waiting_operator_id)
    .execute(&mut *tx)
    .await?;
    if environment_id.is_some() {
        let mut detail = json!({
            "software_install_id": id.to_string(),
            "ids": ids,
            "held_ids": held,
            "version": new.version,
            "action": match new.action {
                SoftwareInstallAction::Uninstall => "uninstall",
                SoftwareInstallAction::BootstrapWinget => "bootstrap_winget",
                _ => "install",
            },
        });
        if let Some(release) = winget_release {
            detail["winget_release"] = release.into();
        }
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: &new.operator_username,
                action: audit::INSTALL_SOFTWARE,
                environment_id,
                target_id: Some(new.endpoint_id),
                target_name: hostname,
                detail,
            },
        )
        .await?;
    }
    tx.commit().await
}

/// Asks the Agent to start no further application of a Running Software install; the one running
/// finishes. A refused cancel (the Endpoint is Offline, its channel is full or its Agent too old) is
/// not stored for later. Already cancel-requested is a success that changes and sends nothing.
/// Never waits for the Agent: a place in the Session's channel is reserved first, then the cancel is
/// stored and audited, and it is sent only after the commit. A Session that closes in between loses
/// it, and one that took it may not have delivered it, so each new Session gets it again while the
/// install is Running (`resend_cancel`): the Agent may receive it more than once.
/// A Waiting install ends at once instead, whether or not the Endpoint is Online.
pub async fn cancel(
    pool: &PgPool,
    sessions: &Sessions,
    endpoint_id: Uuid,
    install_id: Uuid,
    operator_username: &str,
) -> Result<(), CancelError> {
    let state = || async {
        sqlx::query_as::<_, (i16, Option<String>)>(
            "SELECT status, cancelled_by FROM software_installs WHERE id = $1 AND endpoint_id = $2",
        )
        .bind(install_id)
        .bind(endpoint_id)
        .fetch_optional(pool)
        .await
    };
    let (mut status, mut cancelled_by) = state().await?.ok_or(CancelError::NotFound)?;
    if status == SoftwareInstallStatus::Waiting as i16 {
        if cancel_waiting(pool, endpoint_id, install_id, operator_username).await? {
            return Ok(());
        }
        // Its turn came, or another Operator cancelled it, since the check.
        (status, cancelled_by) = state().await?.ok_or(CancelError::NotFound)?;
        if cancelled_by.is_some() {
            return Ok(());
        }
    }
    if status != SoftwareInstallStatus::Running as i16 {
        return Err(CancelError::Refused("the Software install is not running"));
    }
    if cancelled_by.is_some() {
        return Ok(());
    }
    let Some((outbound, token)) = sessions.sender_with_token(endpoint_id) else {
        return Err(CancelError::Refused("Endpoint is Offline"));
    };
    if sessions
        .protocol_version(endpoint_id)
        .is_some_and(|v| v < CANCEL_PROTOCOL_VERSION)
    {
        return Err(CancelError::Refused("Agent too old to cancel"));
    }
    let (environment_id, hostname) = environment_and_hostname(pool, endpoint_id).await?;
    // Full or closed: refused. An early return below drops the permit, which frees the place.
    let Ok(permit) = outbound.try_reserve() else {
        return Err(CancelError::Refused("Endpoint is Offline"));
    };
    let mut tx = pool.begin().await?;
    let set = sqlx::query(
        "UPDATE software_installs SET cancelled_by = $2, cancelled_at = now()
         WHERE id = $1 AND status = $3 AND cancelled_by IS NULL",
    )
    .bind(install_id)
    .bind(operator_username)
    .bind(SoftwareInstallStatus::Running as i16)
    .execute(&mut *tx)
    .await?;
    if set.rows_affected() == 0 {
        // Finished or cancelled by another Operator since the check.
        return match state().await?.ok_or(CancelError::NotFound)? {
            (_, Some(_)) => Ok(()),
            _ => Err(CancelError::Refused("the Software install is not running")),
        };
    }
    audit::record(
        &mut *tx,
        cancel_entry(
            operator_username,
            environment_id,
            endpoint_id,
            &hostname,
            install_id,
        ),
    )
    .await?;
    tx.commit().await?;
    permit.send(Ok(cancel_message(install_id)));
    // A Session that replaced ours before the commit looked for a cancel too early to see this one.
    if sessions
        .sender_with_token(endpoint_id)
        .is_some_and(|(_, live)| live != token)
    {
        log_err(resend_cancel(pool, sessions, endpoint_id).await);
    }
    Ok(())
}

/// Ends a Waiting install as cancelled, with its audit entry; false if it no longer waits.
async fn cancel_waiting(
    pool: &PgPool,
    endpoint_id: Uuid,
    install_id: Uuid,
    operator_username: &str,
) -> Result<bool, CancelError> {
    let (environment_id, hostname) = environment_and_hostname(pool, endpoint_id).await?;
    let mut tx = pool.begin().await?;
    let cancelled = winget_result(SoftwareInstallResultKind::Cancelled, "");
    if !finish_waiting(&mut *tx, install_id, cancelled, Some(operator_username)).await? {
        return Ok(false);
    }
    audit::record(
        &mut *tx,
        cancel_entry(
            operator_username,
            environment_id,
            endpoint_id,
            &hostname,
            install_id,
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

async fn environment_and_hostname(
    pool: &PgPool,
    endpoint_id: Uuid,
) -> Result<(Uuid, String), CancelError> {
    sqlx::query_as("SELECT environment_id, hostname FROM endpoints WHERE id = $1")
        .bind(endpoint_id)
        .fetch_optional(pool)
        .await?
        .ok_or(CancelError::NotFound)
}

fn cancel_entry<'a>(
    operator_username: &'a str,
    environment_id: Uuid,
    endpoint_id: Uuid,
    hostname: &'a str,
    install_id: Uuid,
) -> audit::Entry<'a> {
    audit::Entry {
        actor: operator_username,
        action: audit::CANCEL_SOFTWARE_INSTALL,
        environment_id: Some(environment_id),
        target_id: Some(endpoint_id),
        target_name: hostname,
        detail: json!({"software_install_id": install_id.to_string()}),
    }
}

fn cancel_message(install_id: Uuid) -> ServerMessage {
    ServerMessage {
        message: Some(server_message::Message::SoftwareInstallCancel(
            SoftwareInstallCancel {
                id: install_id.to_string(),
            },
        )),
    }
}

/// Sends the recorded cancel of the Endpoint's Running install, if any, over its live Session: the
/// Session that accepted it may have been dead. Only reads the database.
pub async fn resend_cancel(
    pool: &PgPool,
    sessions: &Sessions,
    endpoint_id: Uuid,
) -> sqlx::Result<()> {
    // At most one: an Endpoint has one Running install.
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM software_installs
         WHERE endpoint_id = $1 AND status = $2 AND cancelled_by IS NOT NULL",
    )
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Running as i16)
    .fetch_optional(pool)
    .await?;
    let Some(id) = id else {
        return Ok(());
    };
    if sessions
        .protocol_version(endpoint_id)
        .is_some_and(|v| v >= CANCEL_PROTOCOL_VERSION)
    {
        if let Some(outbound) = sessions.sender(endpoint_id) {
            // Never waits for an Agent that does not read its stream; the next Session tries again.
            let _ = outbound.try_send(Ok(cancel_message(id)));
        }
    }
    Ok(())
}

/// One result per requested id, in order: HELD for a held id, else the next Agent result.
/// Results beyond the Agent-run ids are kept at the end.
fn merge_results(
    ids: &[String],
    held: &[String],
    agent: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let mut agent = agent.into_iter();
    let mut merged: Vec<_> = ids
        .iter()
        .filter_map(|i| {
            if held.contains(i) {
                Some(
                    json!({"winget_id": i, "kind": SoftwareInstallResultKind::Held as i32,
                            "hresult": null, "reboot_required": false}),
                )
            } else {
                agent.next()
            }
        })
        .collect();
    merged.extend(agent);
    merged
}

/// Whether a Software install is unfinished on the Endpoint.
pub async fn running(pool: &PgPool, endpoint_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM software_installs WHERE endpoint_id = $1 AND status = $2)",
    )
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Running as i16)
    .fetch_one(pool)
    .await
}

/// Ends the Endpoint's Running installs the Agent's report does not list, but only those
/// requested over an earlier Session than this one (`token`, a UUID v7: older sorts lower), so a
/// late report never ends an install of a newer Session. They are Lost. A record without a token
/// counts as earlier.
pub async fn end_unlisted(
    pool: &PgPool,
    endpoint_id: Uuid,
    token: Uuid,
    listed: &[String],
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE software_installs SET status = $4, finished_at = now()
         WHERE endpoint_id = $1 AND status = $5 AND (session_token IS NULL OR session_token < $2)
           AND id::text <> ALL($3)",
    )
    .bind(endpoint_id)
    .bind(token)
    .bind(listed)
    .bind(SoftwareInstallStatus::Lost as i16)
    .bind(SoftwareInstallStatus::Running as i16)
    .execute(pool)
    .await?;
    Ok(())
}

/// Stores a request to hold `(winget id, version)` after its pinned install(s). An intent that is
/// not armed does nothing yet.
pub async fn store_hold_intent<'e>(
    db: impl PgExecutor<'e>,
    (id, environment_id, endpoint_id, operator_id): (Uuid, Uuid, Option<Uuid>, Uuid),
    (winget_id, version): (&str, &str),
    armed: bool,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO software_install_holds (id, environment_id, endpoint_id, operator_id,
                                             winget_id, version, armed)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(environment_id)
    .bind(endpoint_id)
    .bind(operator_id)
    .bind(winget_id)
    .bind(version)
    .bind(armed)
    .execute(db)
    .await?;
    Ok(())
}

/// Arms a fan-out's intent once every Endpoint was asked, and creates the Hold if a result is in.
pub async fn arm_hold_intent(pool: &PgPool, intent: Uuid) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE software_install_holds SET armed = true WHERE id = $1")
        .bind(intent)
        .execute(&mut *tx)
        .await?;
    create_hold_if_due(&mut tx, intent).await?;
    tx.commit().await
}

/// Creates the Hold of an armed intent that has a linked install with an installed, upgraded or
/// already installed result, and deletes the intent. The intent row is locked before `armed` and
/// the results are read, so simultaneous finishes, or a finish during arming, make exactly one.
/// With the Operator's access gone, or an equal active Hold at the same scope, only the intent
/// is deleted.
async fn create_hold_if_due(tx: &mut PgConnection, intent: Uuid) -> sqlx::Result<()> {
    let row: Option<(Uuid, Option<Uuid>, Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT environment_id, endpoint_id, operator_id, winget_id, version, armed
         FROM software_install_holds WHERE id = $1 FOR UPDATE",
    )
    .bind(intent)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((environment_id, endpoint_id, operator_id, winget_id, version, true)) = row else {
        return Ok(());
    };
    let succeeded: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM software_installs s, jsonb_array_elements(s.results) r
                        WHERE s.hold_intent_id = $1 AND s.status = $2
                          AND (r->>'kind')::int = ANY($3))",
    )
    .bind(intent)
    .bind(SoftwareInstallStatus::Finished as i16)
    .bind(&HOLD_KINDS[..])
    .fetch_one(&mut *tx)
    .await?;
    if !succeeded {
        return Ok(());
    }
    sqlx::query("DELETE FROM software_install_holds WHERE id = $1")
        .bind(intent)
        .execute(&mut *tx)
        .await?;
    if !operator_has_access(&mut *tx, operator_id, environment_id).await? {
        return Ok(());
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM holds
                        WHERE environment_id = $1 AND endpoint_id IS NOT DISTINCT FROM $2
                          AND os = $3 AND lower(match_pattern) = lower($4)
                          AND ended_at IS NULL AND (expires_at IS NULL OR expires_at > now()))",
    )
    .bind(environment_id)
    .bind(endpoint_id)
    .bind(HoldOs::Winget as i32 as i16)
    .bind(&winget_id)
    .fetch_one(&mut *tx)
    .await?;
    if exists {
        return Ok(());
    }
    let username: String = sqlx::query_scalar("SELECT username FROM operators WHERE id = $1")
        .bind(operator_id)
        .fetch_one(&mut *tx)
        .await?;
    holds::insert(
        tx,
        environment_id,
        endpoint_id,
        HoldOs::Winget,
        (
            &winget_id,
            &format!("After the pinned install of {winget_id} {version}"),
        ),
        None,
        &username,
    )
    .await?;
    Ok(())
}

/// Stores an Agent outcome. Only the Endpoint it was sent to can end it, and only once (a Lost
/// record counts as unfinished): a resent outcome is ignored. A reboot-required result sets the
/// Endpoint's Reboot required to yes, and the fresh Software updates are stored as the Agent's
/// report of them is.
pub async fn record_outcome(
    pool: &PgPool,
    endpoint_id: Uuid,
    outcome: &SoftwareInstallOutcome,
) -> sqlx::Result<()> {
    let Ok(id) = outcome.id.parse::<Uuid>() else {
        return Ok(()); // Not one of ours.
    };
    // The Agent's list is untrusted: at most `MAX_SOFTWARE_ITEMS` results (a real outcome has one
    // per requested id), and none whose id Postgres' jsonb refuses (a NUL), which would leave the
    // install Running to be resent.
    let reported: Vec<&SoftwareInstallResult> = outcome
        .results
        .iter()
        .take(crate::ingest::MAX_SOFTWARE_ITEMS)
        .filter(|r| !r.winget_id.contains('\0'))
        .collect();
    let results: Vec<_> = reported
        .iter()
        .map(|r| {
            json!({"winget_id": r.winget_id, "kind": r.kind, "hresult": r.hresult,
                   "reboot_required": r.reboot_required, "error_tail": clean_tail(&r.error_tail)})
        })
        .collect();
    let Some((ids, held, action)): Option<(Vec<String>, Vec<String>, i16)> = sqlx::query_as(
        "SELECT ids, held_ids, action FROM software_installs
         WHERE id = $1 AND endpoint_id = $2 AND status IN ($3, $4)",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Running as i16)
    .bind(SoftwareInstallStatus::Lost as i16)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(());
    };
    // Clamped: Postgres refuses a time before 4713 BC, which would leave the install Running.
    let finished = crate::ingest::agent_time(outcome.finished_at.as_ref())
        .clamp(chrono::DateTime::UNIX_EPOCH, Utc::now());
    // A Linux outcome (it names its package manager) touches neither the application removed
    // Alerts nor the Software updates (it has none), but it does set Reboot required.
    let package_manager = outcome
        .package_manager
        .as_deref()
        .filter(|m| matches!(*m, "apt" | "dnf"));
    let linux = package_manager.is_some();
    // Nor does Install winget touch the Alerts: `winget` is not an application.
    let winget = action == SoftwareInstallAction::BootstrapWinget as i16;
    let (removed, reinstalled) = if linux || winget {
        (Vec::new(), Vec::new())
    } else {
        alert_ids(pool, endpoint_id, finished, (&ids, &held), &reported).await?
    };
    let results = merge_results(&ids, &held, results);
    // The finish time is the Agent's, but never in the future, so an install ages out of the
    // lookback of the application removed Alerts.
    let mut tx = pool.begin().await?;
    let stored: Option<(Option<Uuid>,)> = sqlx::query_as(
        "UPDATE software_installs SET status = $3, results = $4, finished_at = $5,
                removed_ids = $8, reinstalled_ids = $9, package_manager = $10
         WHERE id = $1 AND endpoint_id = $2 AND status IN ($6, $7)
         RETURNING hold_intent_id",
    )
    .bind(id)
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Finished as i16)
    .bind(serde_json::Value::Array(results))
    .bind(finished)
    .bind(SoftwareInstallStatus::Running as i16)
    .bind(SoftwareInstallStatus::Lost as i16)
    .bind(&removed)
    .bind(&reinstalled)
    .bind(package_manager)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((intent,)) = stored else {
        return Ok(());
    };
    // In the same transaction: if the Hold cannot be created the result is not stored, and the
    // Agent's resend tries again.
    if let Some(intent) = intent {
        create_hold_if_due(&mut tx, intent).await?;
    }
    // Before the commit, so whoever sees the install finished also sees these. A failure rolls
    // back to a savepoint, keeping the result, and is returned below.
    let updated = match (&outcome.updates, outcome.updates_too_large_bytes) {
        (Some(updates), _) => crate::ingest::software_updates(&mut *tx, endpoint_id, updates).await,
        (None, Some(bytes)) => {
            let list = ListKind::SoftwareUpdates;
            eprintln!(
                "endpoint {endpoint_id}: {} of {bytes} bytes too large to send",
                list.as_str_name()
            );
            let winget = outcome.updates_too_large_winget.as_ref();
            crate::ingest::too_large(&mut *tx, endpoint_id, list, ListLimit::AgentSize, winget)
                .await
        }
        (None, None) => Ok(()),
    };
    tx.commit().await?;
    if reported.iter().any(|r| r.reboot_required) {
        sqlx::query(
            "UPDATE endpoints SET reboot_required = $1, reboot_required_since = now()
             WHERE id = $2",
        )
        .bind(valencermm_proto::common::v1::RebootRequired::Yes as i16)
        .bind(endpoint_id)
        .execute(pool)
        .await?;
    }
    updated?;
    Ok(())
}

/// The ids of an outcome the application removed Alerts need, from the Agent's untrusted results:
/// (removed: requested, unheld, valid, distinct, at most `MAX_REMOVED_IDS`; reinstalled: left
/// installed, upgraded or up to date, and named by an open Alert or a recent install's removed
/// ids of the Endpoint). Both are small however many results the Agent sent. A removed id that a
/// later finished install of the Endpoint already left installed is dropped.
async fn alert_ids(
    pool: &PgPool,
    endpoint_id: Uuid,
    finished: chrono::DateTime<Utc>,
    (ids, held): (&[String], &[String]),
    results: &[&SoftwareInstallResult],
) -> sqlx::Result<(Vec<String>, Vec<String>)> {
    use std::collections::HashSet;
    // The ids of the Endpoint's open Alerts and of its installs' removed ids of the last 8 days.
    let wanted: HashSet<String> = sqlx::query_scalar(
        "SELECT detail FROM alerts WHERE endpoint_id = $1 AND kind = 8 AND resolved_at IS NULL
         UNION SELECT unnest(removed_ids) FROM software_installs
                WHERE endpoint_id = $1 AND status = $2 AND finished_at > now() - interval '8 days'",
    )
    .bind(endpoint_id)
    .bind(SoftwareInstallStatus::Finished as i16)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let requested: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let held: HashSet<&str> = held.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    // At most `MAX_REMOVED_IDS` per install, and per Endpoint: a new id needs room beside `wanted`
    // (one already in it is fine), so what an Agent builds up over many installs stays bounded.
    let mut room = MAX_REMOVED_IDS.saturating_sub(wanted.len());
    let mut removed: Vec<String> = Vec::new();
    for i in results
        .iter()
        .filter(|r| r.kind == SoftwareInstallResultKind::Removed as i32)
        .map(|r| r.winget_id.as_str())
        .filter(|i| requested.contains(i) && !held.contains(i) && valid_id(i) && seen.insert(*i))
    {
        if removed.len() == MAX_REMOVED_IDS {
            break;
        }
        if wanted.contains(i) {
            removed.push(i.to_string());
        } else if room > 0 {
            room -= 1;
            removed.push(i.to_string());
        }
    }
    // A late outcome (of an install that was Lost) can follow a later install that put an
    // application back: those ids open nothing. Only the at most 50 candidates are looked up, in
    // the newest 10 installs finished after this one, within 8 days.
    if !removed.is_empty() {
        let back: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT r->>'winget_id'
             FROM (SELECT results FROM software_installs
                   WHERE endpoint_id = $1 AND status = $2 AND finished_at > $3
                     AND finished_at > now() - interval '8 days'
                   ORDER BY finished_at DESC LIMIT 10) j,
                  jsonb_array_elements(j.results) r
             WHERE (r->>'kind')::int = ANY($4) AND r->>'winget_id' = ANY($5)",
        )
        .bind(endpoint_id)
        .bind(SoftwareInstallStatus::Finished as i16)
        .bind(finished)
        .bind(&INSTALLED_KINDS[..])
        .bind(&removed)
        .fetch_all(pool)
        .await?;
        removed.retain(|i| !back.contains(i));
    }
    let mut seen = HashSet::new();
    let reinstalled = results
        .iter()
        .filter(|r| {
            matches!(
                SoftwareInstallResultKind::try_from(r.kind),
                Ok(SoftwareInstallResultKind::Installed
                    | SoftwareInstallResultKind::Upgraded
                    | SoftwareInstallResultKind::AlreadyUpToDate)
            )
        })
        .filter(|r| wanted.contains(&r.winget_id) && seen.insert(r.winget_id.as_str()))
        .map(|r| r.winget_id.clone())
        .collect();
    Ok((removed, reinstalled))
}

/// The acknowledgement of a stored outcome, sent on every receipt.
pub fn ack(id: String) -> ServerMessage {
    ServerMessage {
        message: Some(server_message::Message::SoftwareInstallAck(
            SoftwareInstallAck { id },
        )),
    }
}

#[derive(sqlx::FromRow)]
pub struct Row {
    id: Uuid,
    pub endpoint_id: Uuid,
    endpoint_hostname: String,
    operator_username: String,
    status: i16,
    created_at: chrono::DateTime<Utc>,
    finished_at: Option<chrono::DateTime<Utc>>,
    ids: Vec<String>,
    results: serde_json::Value,
    cancelled_by: Option<String>,
    cancelled_at: Option<chrono::DateTime<Utc>>,
    action: i16,
    held_ids: Vec<String>,
    package_manager: Option<String>,
    version: Option<String>,
}

pub const SELECT: &str = "SELECT id, endpoint_id, endpoint_hostname, operator_username, status,
        created_at, finished_at, ids, results, cancelled_by, cancelled_at, action,
        held_ids, package_manager, version FROM software_installs";

impl Row {
    /// The record as it was just after its request: one the Agent already ended (or lost) is
    /// Running with no results. Only an install whose every id is held is Finished by the Server;
    /// `held_ids` tells, since an Agent can report a HELD result too.
    pub fn into_requested_record(mut self) -> SoftwareInstallRecord {
        let ended = self.status == SoftwareInstallStatus::Finished as i16
            || self.status == SoftwareInstallStatus::Lost as i16;
        if ended && self.held_ids != self.ids {
            self.status = SoftwareInstallStatus::Running as i16;
            self.finished_at = None;
            self.results = serde_json::Value::Null;
        }
        self.into_record()
    }

    /// An accepted `queue_bootstrap` record as it was just after its request, whatever a pass or a
    /// cancel did to it since.
    pub fn into_waiting_record(self) -> SoftwareInstallRecord {
        SoftwareInstallRecord {
            status: SoftwareInstallStatus::Waiting as i32,
            finished_at: None,
            results: Vec::new(),
            cancelled_by: None,
            cancelled_at: None,
            ..self.into_record()
        }
    }

    pub fn into_record(self) -> SoftwareInstallRecord {
        let field = |r: &serde_json::Value, k: &str| r.get(k).cloned().unwrap_or_default();
        let results = self
            .results
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        SoftwareInstallRecord {
            id: self.id.to_string(),
            endpoint_id: self.endpoint_id.to_string(),
            endpoint_hostname: self.endpoint_hostname,
            operator_username: self.operator_username,
            created_at: Some(ts(self.created_at)),
            status: self.status.into(),
            finished_at: self.finished_at.map(ts),
            ids: self.ids,
            cancelled_by: self.cancelled_by,
            cancelled_at: self.cancelled_at.map(ts),
            action: self.action.into(),
            package_manager: self.package_manager,
            version: self.version,
            results: results
                .iter()
                .map(|r| valencermm_proto::common::v1::SoftwareInstallResult {
                    winget_id: field(r, "winget_id").as_str().unwrap_or_default().into(),
                    kind: field(r, "kind").as_i64().unwrap_or_default() as i32,
                    hresult: field(r, "hresult").as_i64().map(|n| n as i32),
                    reboot_required: field(r, "reboot_required").as_bool().unwrap_or_default(),
                    error_tail: field(r, "error_tail").as_str().unwrap_or_default().into(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn endpoint(pool: &PgPool) -> Uuid {
        let (env, ep) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $2)")
            .bind(env)
            .bind(env.to_string())
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'a')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        ep
    }

    async fn install(
        pool: &PgPool,
        ep: Uuid,
        status: SoftwareInstallStatus,
        token: Option<Uuid>,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO software_installs
                 (id, endpoint_id, endpoint_hostname, operator_username, status, ids, session_token)
             VALUES ($1, $2, 'a', 'alice', $3, '{git}', $4)",
        )
        .bind(id)
        .bind(ep)
        .bind(status as i16)
        .bind(token)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn status(pool: &PgPool, id: Uuid) -> i16 {
        sqlx::query_scalar("SELECT status FROM software_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn outcome(id: Uuid, kind: SoftwareInstallResultKind) -> SoftwareInstallOutcome {
        SoftwareInstallOutcome {
            id: id.to_string(),
            results: vec![valencermm_proto::common::v1::SoftwareInstallResult {
                winget_id: "git".into(),
                kind: kind as i32,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    async fn results(pool: &PgPool, id: Uuid) -> serde_json::Value {
        sqlx::query_scalar("SELECT results FROM software_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_report_ends_only_unlisted_installs_of_earlier_sessions(pool: PgPool) {
        use SoftwareInstallStatus::{Finished, Lost, Running};
        let (earlier, own, newer) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        // (status, token, listed, expected): one record per Endpoint, as one Running is allowed.
        let cases = [
            (Running, Some(earlier), false, Lost),
            (Running, None, false, Lost),
            (Running, Some(earlier), true, Running),
            (Running, Some(own), false, Running),
            // A late report from a replaced Session: this one is newer.
            (Running, Some(newer), false, Running),
            (Finished, Some(earlier), false, Finished),
        ];
        for (status_before, token, listed, expected) in cases {
            let ep = endpoint(&pool).await;
            let id = install(&pool, ep, status_before, token).await;
            let ids = if listed {
                vec![id.to_string(), "not-an-id".into()]
            } else {
                Vec::new()
            };
            // Another Endpoint's report changes nothing.
            end_unlisted(&pool, endpoint(&pool).await, own, &[])
                .await
                .unwrap();
            assert_eq!(status(&pool, id).await, status_before as i16);
            end_unlisted(&pool, ep, own, &ids).await.unwrap();
            assert_eq!(status(&pool, id).await, expected as i16);
            if expected == Lost {
                assert!(!running(&pool, ep).await.unwrap());
                let finished_at: Option<chrono::DateTime<Utc>> =
                    sqlx::query_scalar("SELECT finished_at FROM software_installs WHERE id = $1")
                        .bind(id)
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                assert!(finished_at.is_some());
            }
        }
    }

    #[sqlx::test]
    async fn a_lost_install_frees_the_endpoint_and_takes_one_late_outcome(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        end_unlisted(&pool, ep, Uuid::now_v7(), &[]).await.unwrap();
        assert!(!running(&pool, ep).await.unwrap());
        // Another install is accepted by the partial unique index.
        install(&pool, ep, SoftwareInstallStatus::Running, None).await;

        record_outcome(
            &pool,
            ep,
            &outcome(id, SoftwareInstallResultKind::Installed),
        )
        .await
        .unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Finished as i16
        );
        let stored = results(&pool, id).await;
        assert_eq!(
            stored[0]["kind"],
            SoftwareInstallResultKind::Installed as i32
        );
        // A second, different outcome for the same install is ignored once it is Finished.
        record_outcome(&pool, ep, &outcome(id, SoftwareInstallResultKind::Failed))
            .await
            .unwrap();
        assert_eq!(results(&pool, id).await, stored);
    }

    async fn warned_limits(pool: &PgPool, ep: Uuid) -> Vec<i16> {
        sqlx::query_scalar("SELECT passed_limit FROM oversized_lists WHERE endpoint_id = $1")
            .bind(ep)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn an_outcome_with_updates_too_large_to_send_warns_once(pool: PgPool) {
        use valencermm_proto::common::v1::{SoftwareUpdates, SoftwareUpdatesState};
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let mut o = outcome(id, SoftwareInstallResultKind::Installed);
        o.updates_too_large_bytes = Some(2 << 20);
        let winget = valencermm_proto::common::v1::WingetSetup {
            state: valencermm_proto::common::v1::WingetState::NewEnough as i32,
            ..Default::default()
        };
        o.updates_too_large_winget = Some(winget.clone());
        record_outcome(&pool, ep, &o).await.unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Finished as i16
        );
        assert_eq!(
            warned_limits(&pool, ep).await,
            [ListLimit::AgentSize as i16]
        );
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT winget_setup FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, prost::Message::encode_to_vec(&winget));
        let list = SoftwareUpdates {
            state: SoftwareUpdatesState::Known as i32,
            ..Default::default()
        };
        crate::ingest::software_updates(&pool, ep, &list)
            .await
            .unwrap();
        assert!(warned_limits(&pool, ep).await.is_empty());
        // The resent outcome does not set it again.
        record_outcome(&pool, ep, &o).await.unwrap();
        assert!(warned_limits(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn an_outcome_with_too_many_updates_is_finished_and_keeps_the_last_list(pool: PgPool) {
        use valencermm_proto::common::v1::{SoftwareUpdate, SoftwareUpdates, SoftwareUpdatesState};
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let list = |n: usize| SoftwareUpdates {
            state: SoftwareUpdatesState::Known as i32,
            items: (0..n)
                .map(|i| SoftwareUpdate {
                    id: format!("A.{i}"),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        crate::ingest::software_updates(&pool, ep, &list(1))
            .await
            .unwrap();
        let mut o = outcome(id, SoftwareInstallResultKind::Installed);
        o.updates = Some(list(crate::ingest::MAX_SOFTWARE_ITEMS + 1));
        record_outcome(&pool, ep, &o).await.unwrap();
        assert_eq!(
            warned_limits(&pool, ep).await,
            [ListLimit::ServerEntries as i16]
        );
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Finished as i16
        );
        assert_eq!(results(&pool, id).await[0]["winget_id"], "git");
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT winget_id FROM software_updates WHERE endpoint_id = $1")
                .bind(ep)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(ids, ["A.0"]);
    }

    type Rx = tokio::sync::mpsc::Receiver<Result<ServerMessage, tonic::Status>>;

    #[sqlx::test]
    async fn a_requested_record_never_carries_an_agents_answer(pool: PgPool) {
        use SoftwareInstallResultKind as K;
        use SoftwareInstallStatus as S;
        let requested = |id: Uuid| {
            let pool = pool.clone();
            async move {
                let row: Row = sqlx::query_as(&format!("{SELECT} WHERE id = $1"))
                    .bind(id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                row.into_requested_record()
            }
        };
        let ep = endpoint(&pool).await;
        // An Agent may claim its result is HELD: still not the Server's doing.
        for kind in [K::Upgraded, K::Held] {
            let id = install(&pool, ep, S::Running, None).await;
            record_outcome(&pool, ep, &outcome(id, kind)).await.unwrap();
            let r = requested(id).await;
            assert_eq!(r.status(), S::Running);
            assert!(r.results.is_empty() && r.finished_at.is_none());
            assert_eq!(status(&pool, id).await, S::Finished as i16);
        }
        let id = install(&pool, ep, S::Lost, None).await;
        assert_eq!(requested(id).await.status(), S::Running);
        assert_eq!(status(&pool, id).await, S::Lost as i16);
        let id = install(&pool, ep, S::SkippedOffline, None).await;
        assert_eq!(requested(id).await.status(), S::SkippedOffline);

        let new = NewSoftwareInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            ids: vec!["git".into()],
            all: false,
            action: SoftwareInstallAction::Install,
            required: false,
            allow_linux: false,
            fan_out: false,
            version: None,
            hold: HoldAfter::No,
        };
        let (id, held) = (Uuid::now_v7(), ["git".to_string()]);
        insert(
            &pool,
            id,
            &new,
            "a",
            &held,
            &held,
            S::Finished,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let r = requested(id).await;
        assert_eq!(r.status(), S::Finished);
        assert_eq!(r.results[0].kind(), K::Held);
    }

    async fn cancel_audits(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar("SELECT actor FROM audit_log WHERE action = $1")
            .bind(audit::CANCEL_SOFTWARE_INSTALL)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    async fn cancelled_by(pool: &PgPool, id: Uuid) -> Option<String> {
        sqlx::query_scalar("SELECT cancelled_by FROM software_installs WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// Starts `cancel` and holds it up after it reserved its place in the channel and before its
    /// commit, until the returned transaction (which locks the install's row) ends.
    async fn held_up_cancel(
        pool: &PgPool,
        sessions: &std::sync::Arc<Sessions>,
        ep: Uuid,
        id: Uuid,
    ) -> (
        sqlx::Transaction<'static, sqlx::Postgres>,
        tokio::task::JoinHandle<Result<(), CancelError>>,
        Rx,
    ) {
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM software_installs WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *lock)
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        sessions.register(ep, tx.clone(), CANCEL_PROTOCOL_VERSION);
        let cancelling = tokio::spawn({
            let (pool, sessions) = (pool.clone(), sessions.clone());
            async move { cancel(&pool, &sessions, ep, id, "alice").await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while tx.capacity() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancel should reserve a place");
        (lock, cancelling, rx)
    }

    #[sqlx::test]
    async fn a_cancel_that_raced_a_reconnect_also_goes_to_the_newer_session(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let sessions = std::sync::Arc::new(Sessions::default());
        let (lock, cancelling, mut old_rx) = held_up_cancel(&pool, &sessions, ep, id).await;
        let (new_tx, mut new_rx) = tokio::sync::mpsc::channel(1);
        sessions.register(ep, new_tx, CANCEL_PROTOCOL_VERSION);
        // The new Session's own look at its start finds nothing yet.
        resend_cancel(&pool, &sessions, ep).await.unwrap();
        assert!(new_rx.try_recv().is_err());
        assert!(old_rx.try_recv().is_err(), "not sent before the commit");

        lock.rollback().await.unwrap();
        cancelling.await.unwrap().unwrap();
        assert_eq!(old_rx.try_recv().unwrap().unwrap(), cancel_message(id));
        assert_eq!(new_rx.try_recv().unwrap().unwrap(), cancel_message(id));
        assert!(new_rx.try_recv().is_err(), "one cancel");
        assert_eq!(cancel_audits(&pool).await, ["alice"]);
    }

    #[sqlx::test]
    async fn a_cancel_whose_session_closed_before_the_commit_goes_to_the_next_one(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let sessions = std::sync::Arc::new(Sessions::default());
        let (lock, cancelling, old_rx) = held_up_cancel(&pool, &sessions, ep, id).await;
        drop(old_rx);
        lock.rollback().await.unwrap();
        cancelling.await.unwrap().unwrap();
        assert_eq!(cancelled_by(&pool, id).await.as_deref(), Some("alice"));

        let (new_tx, mut new_rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, new_tx, CANCEL_PROTOCOL_VERSION);
        resend_cancel(&pool, &sessions, ep).await.unwrap();
        assert_eq!(new_rx.try_recv().unwrap().unwrap(), cancel_message(id));
        assert!(new_rx.try_recv().is_err(), "one cancel");
        assert_eq!(cancel_audits(&pool).await, ["alice"]);
    }

    #[sqlx::test]
    async fn a_cancel_that_finds_the_install_finished_frees_its_place(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let sessions = std::sync::Arc::new(Sessions::default());
        let (mut lock, cancelling, mut rx) = held_up_cancel(&pool, &sessions, ep, id).await;
        sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
            .bind(id)
            .bind(SoftwareInstallStatus::Finished as i16)
            .execute(&mut *lock)
            .await
            .unwrap();
        lock.commit().await.unwrap();
        assert!(matches!(
            cancelling.await.unwrap(),
            Err(CancelError::Refused("the Software install is not running"))
        ));
        assert!(rx.try_recv().is_err());
        assert!(sessions.has_room(ep));
        assert!(cancel_audits(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn a_cancel_for_an_agent_that_does_not_read_is_refused_at_once(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let id = install(&pool, ep, SoftwareInstallStatus::Running, None).await;
        let sessions = Sessions::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, tx, CANCEL_PROTOCOL_VERSION);
        sessions.fill(ep);
        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            cancel(&pool, &sessions, ep, id, "alice"),
        )
        .await
        .expect("never waits for the Agent");
        assert!(matches!(
            refused,
            Err(CancelError::Refused("Endpoint is Offline"))
        ));
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Running as i16
        );
        assert_eq!(cancelled_by(&pool, id).await, None);
        assert!(cancel_audits(&pool).await.is_empty());
        assert!(crate::sessions::drain(&mut rx).is_empty());
    }

    #[sqlx::test]
    async fn an_agent_that_does_not_read_is_skipped_offline_and_not_left_busy(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let inventory = Inventory {
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: "windows".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now(), now(), $2)",
        )
        .bind(ep)
        .bind(inventory.encode_to_vec())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE endpoints SET software_updates_state = $2 WHERE id = $1")
            .bind(ep)
            .bind(SoftwareUpdatesState::Known as i32)
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, tx, CANCEL_PROTOCOL_VERSION);
        sessions.fill(ep);
        let new = || NewSoftwareInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            ids: vec!["git".into()],
            all: false,
            action: SoftwareInstallAction::Install,
            required: false,
            allow_linux: false,
            fan_out: false,
            version: None,
            hold: HoldAfter::No,
        };
        let id = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            request(&pool, &sessions, new()),
        )
        .await
        .expect("never waits for the Agent")
        .unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::SkippedOffline as i16
        );
        assert!(crate::sessions::drain(&mut rx).is_empty());

        let id = request(&pool, &sessions, new()).await.unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Running as i16
        );
        assert_eq!(crate::sessions::drain(&mut rx).len(), 1);
    }

    #[test]
    fn versions_are_checked_like_the_agents() {
        for ok in ["1.2.3", "2.45.0.windows.1", "1_0+b-2", &"1".repeat(64)] {
            assert!(valid_version(ok), "{ok}");
        }
        for bad in ["", "1.0 --force", "-1", "1 0", "1;2", &"1".repeat(65)] {
            assert!(!valid_version(bad), "{bad}");
        }
    }

    #[sqlx::test]
    async fn an_all_install_adds_required_applications_only_when_asked(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let inventory = Inventory {
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: "windows".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now(), now(), $2)",
        )
        .bind(ep)
        .bind(inventory.encode_to_vec())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE endpoints SET software_updates_state = 2 WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO software_updates (endpoint_id, winget_id, name, installed, available, source)
             VALUES ($1, 'A.A', 'A', '1', '2', 'winget')",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_required_applications (environment_id, package_manager, ids)
             SELECT environment_id, 'winget', '{C.C}' FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO endpoint_required_applications (endpoint_id, winget_id, state)
             VALUES ($1, 'C.C', 2)",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        let sessions = Sessions::default();
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, tx, PINNED_PROTOCOL_VERSION);
        let ids_of = |id: Uuid| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, Vec<String>>(
                    "SELECT ids FROM software_installs WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
            }
        };
        for (required, expected) in [(false, vec!["A.A"]), (true, vec!["A.A", "C.C"])] {
            let new = NewSoftwareInstall {
                endpoint_id: ep,
                operator_username: "alice".into(),
                ids: Vec::new(),
                all: true,
                required,
                action: SoftwareInstallAction::Install,
                allow_linux: false,
                fan_out: false,
                version: None,
                hold: HoldAfter::No,
            };
            let id = request(&pool, &sessions, new).await.unwrap();
            assert_eq!(ids_of(id).await, expected);
            sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
                .bind(id)
                .bind(SoftwareInstallStatus::Finished as i16)
                .execute(&pool)
                .await
                .unwrap();
        }
    }

    #[sqlx::test]
    async fn a_pinned_install_is_sent_stored_and_audited_or_refused(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let inventory = Inventory {
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: "windows".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now(), now(), $2)",
        )
        .bind(ep)
        .bind(inventory.encode_to_vec())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE endpoints SET software_updates_state = $2 WHERE id = $1")
            .bind(ep)
            .bind(SoftwareUpdatesState::Known as i32)
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, tx, PINNED_PROTOCOL_VERSION);
        let new = |ids: &[&str], all, action, version: &str| NewSoftwareInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            ids: ids.iter().map(|i| i.to_string()).collect(),
            all,
            action,
            required: false,
            allow_linux: false,
            fan_out: false,
            version: Some(version.into()),
            hold: HoldAfter::No,
        };
        let install = SoftwareInstallAction::Install;
        let invalid = [
            new(&["a", "b"], false, install, "1.0"),
            new(&["a"], true, install, "1.0"),
            new(&["a"], false, SoftwareInstallAction::Uninstall, "1.0"),
            new(&["a"], false, install, "1.0 --force"),
            new(&["a"], false, install, "-1"),
            new(&["a"], false, install, &"1".repeat(65)),
        ];
        for n in invalid {
            assert!(matches!(
                request(&pool, &sessions, n).await,
                Err(RequestError::Invalid(_))
            ));
        }
        // Duplicates collapse to one id.
        let id = request(&pool, &sessions, new(&["a", "a"], false, install, "1.0"))
            .await
            .unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Running as i16
        );
        match crate::sessions::drain(&mut rx).as_slice() {
            [server_message::Message::SoftwareInstall(r)] => {
                assert_eq!(
                    (r.ids.as_slice(), r.version.as_deref()),
                    (&["a".to_string()][..], Some("1.0"))
                );
            }
            other => panic!("{other:?}"),
        }
        let stored: Option<String> =
            sqlx::query_scalar("SELECT version FROM software_installs WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored.as_deref(), Some("1.0"));
        let audited: Option<String> =
            sqlx::query_scalar("SELECT detail->>'version' FROM audit_log WHERE action = $1")
                .bind(audit::INSTALL_SOFTWARE)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audited.as_deref(), Some("1.0"));

        // An older Agent: nothing stored or sent.
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        sessions.register(ep, tx, PINNED_PROTOCOL_VERSION - 1);
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM software_installs")
            .fetch_one(&pool)
            .await
            .unwrap();
        let refused = request(&pool, &sessions, new(&["a"], false, install, "1.0")).await;
        assert!(matches!(refused, Err(RequestError::AgentTooOld)));
        let after: i64 = sqlx::query_scalar("SELECT count(*) FROM software_installs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, after);
        assert!(crate::sessions::drain(&mut rx).is_empty());
    }

    use SoftwareInstallResultKind as K;

    struct Hosts {
        env: Uuid,
        operator: Uuid,
        eps: Vec<Uuid>,
        sessions: Sessions,
        _kept: Vec<(
            crate::sessions::Registration,
            tokio::sync::mpsc::Receiver<Result<ServerMessage, tonic::Status>>,
        )>,
    }

    /// An Admin Operator and `n` Windows Endpoints of one Environment, online at protocol 9.
    async fn hosts(pool: &PgPool, n: usize) -> Hosts {
        let (env, operator) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'e')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO operators (id, username, password_hash, is_admin)
             VALUES ($1, 'alice', 'x', true)",
        )
        .bind(operator)
        .execute(pool)
        .await
        .unwrap();
        let inventory = Inventory {
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: "windows".into(),
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec();
        let sessions = Sessions::default();
        let (mut eps, mut kept) = (Vec::new(), Vec::new());
        for i in 0..n {
            let ep = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO endpoints (id, environment_id, hostname, software_updates_state)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(ep)
            .bind(env)
            .bind(format!("h{i}"))
            .bind(SoftwareUpdatesState::Known as i32)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
                 VALUES ($1, now(), now(), $2)",
            )
            .bind(ep)
            .bind(&inventory)
            .execute(pool)
            .await
            .unwrap();
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            kept.push((sessions.register(ep, tx, PINNED_PROTOCOL_VERSION), rx));
            eps.push(ep);
        }
        Hosts {
            env,
            operator,
            eps,
            sessions,
            _kept: kept,
        }
    }

    async fn pinned(pool: &PgPool, h: &Hosts, ep: Uuid, hold: HoldAfter) -> Uuid {
        let new = NewSoftwareInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            ids: vec!["Git.Git".into()],
            all: false,
            action: SoftwareInstallAction::Install,
            required: false,
            allow_linux: false,
            fan_out: false,
            version: Some("2.0".into()),
            hold,
        };
        request(pool, &h.sessions, new).await.unwrap()
    }

    /// A fan-out's intent, as the handler stores it.
    async fn intent(pool: &PgPool, h: &Hosts) -> Uuid {
        let id = Uuid::now_v7();
        store_hold_intent(
            pool,
            (id, h.env, None, h.operator),
            ("Git.Git", "2.0"),
            false,
        )
        .await
        .unwrap();
        id
    }

    async fn holds_now(pool: &PgPool) -> Vec<(Option<Uuid>, String, String, String, bool)> {
        sqlx::query_as(
            "SELECT endpoint_id, match_pattern, note, created_by, expires_at IS NULL
             FROM holds WHERE os = $1 AND ended_at IS NULL",
        )
        .bind(HoldOs::Winget as i32 as i16)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn hold_audits(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1 AND actor = 'alice'")
            .bind(audit::CREATE_HOLD)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn intents(pool: &PgPool) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM software_install_holds")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_pinned_install_holds_the_application_after_a_success(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        for kind in [K::Installed, K::Upgraded, K::AlreadyInstalled] {
            let id = pinned(&pool, &h, h.eps[0], HoldAfter::Own(h.operator)).await;
            assert_eq!(intents(&pool).await, 1);
            assert!(holds_now(&pool).await.is_empty());
            record_outcome(&pool, h.eps[0], &outcome(id, kind))
                .await
                .unwrap();
            assert_eq!(
                holds_now(&pool).await,
                [(
                    Some(h.eps[0]),
                    "Git.Git".to_string(),
                    "After the pinned install of Git.Git 2.0".to_string(),
                    "alice".to_string(),
                    true
                )]
            );
            assert_eq!(intents(&pool).await, 0);
            sqlx::query("UPDATE holds SET ended_at = now()")
                .execute(&pool)
                .await
                .unwrap();
        }
        assert_eq!(hold_audits(&pool).await, 3);
    }

    #[sqlx::test]
    async fn a_pinned_install_without_a_success_or_acceptance_holds_nothing(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        for kind in [
            K::Failed,
            K::VersionNotFound,
            K::RefusedOlder,
            K::VersionNotComparable,
            K::Cancelled,
        ] {
            let id = pinned(&pool, &h, h.eps[0], HoldAfter::Own(h.operator)).await;
            record_outcome(&pool, h.eps[0], &outcome(id, kind))
                .await
                .unwrap();
            assert!(holds_now(&pool).await.is_empty(), "{kind:?}");
        }
        // Offline: refused, so no intent.
        let before = intents(&pool).await;
        let off = Hosts {
            sessions: Sessions::default(),
            ..h
        };
        pinned(&pool, &off, off.eps[0], HoldAfter::Own(off.operator)).await;
        assert_eq!(intents(&pool).await, before);
    }

    #[sqlx::test]
    async fn a_fan_out_holds_the_environment_after_one_success(pool: PgPool) {
        let h = hosts(&pool, 3).await;
        let intent = intent(&pool, &h).await;
        let mut ids = Vec::new();
        for ep in &h.eps {
            ids.push(pinned(&pool, &h, *ep, HoldAfter::Intent(intent)).await);
        }
        arm_hold_intent(&pool, intent).await.unwrap();
        for (i, kind) in [(0, K::Failed), (1, K::Installed), (2, K::Installed)] {
            record_outcome(&pool, h.eps[i], &outcome(ids[i], kind))
                .await
                .unwrap();
            assert_eq!(holds_now(&pool).await.len(), usize::from(i > 0));
        }
        let holds = holds_now(&pool).await;
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].0, None);
        assert_eq!(hold_audits(&pool).await, 1);
    }

    #[sqlx::test]
    async fn a_fan_out_without_a_success_holds_nothing(pool: PgPool) {
        let h = hosts(&pool, 2).await;
        let intent = intent(&pool, &h).await;
        let a = pinned(&pool, &h, h.eps[0], HoldAfter::Intent(intent)).await;
        let b = pinned(&pool, &h, h.eps[1], HoldAfter::Intent(intent)).await;
        arm_hold_intent(&pool, intent).await.unwrap();
        record_outcome(&pool, h.eps[0], &outcome(a, K::Failed))
            .await
            .unwrap();
        record_outcome(&pool, h.eps[1], &outcome(b, K::NotFound))
            .await
            .unwrap();
        assert!(holds_now(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn a_fan_out_never_holds_its_own_install(pool: PgPool) {
        let h = hosts(&pool, 2).await;
        let intent = intent(&pool, &h).await;
        let a = pinned(&pool, &h, h.eps[0], HoldAfter::Intent(intent)).await;
        // The first Endpoint succeeds before the intent is armed: no Hold yet.
        record_outcome(&pool, h.eps[0], &outcome(a, K::Installed))
            .await
            .unwrap();
        assert!(holds_now(&pool).await.is_empty());
        let b = pinned(&pool, &h, h.eps[1], HoldAfter::Intent(intent)).await;
        assert_eq!(
            status(&pool, b).await,
            SoftwareInstallStatus::Running as i16
        );
        arm_hold_intent(&pool, intent).await.unwrap();
        assert_eq!(holds_now(&pool).await.len(), 1);
        assert_eq!(intents(&pool).await, 0);
    }

    #[sqlx::test]
    async fn simultaneous_successes_create_one_hold(pool: PgPool) {
        let h = hosts(&pool, 2).await;
        let intent = intent(&pool, &h).await;
        let a = pinned(&pool, &h, h.eps[0], HoldAfter::Intent(intent)).await;
        let b = pinned(&pool, &h, h.eps[1], HoldAfter::Intent(intent)).await;
        arm_hold_intent(&pool, intent).await.unwrap();
        let (oa, ob) = (outcome(a, K::Installed), outcome(b, K::Installed));
        let (x, y) = tokio::join!(
            record_outcome(&pool, h.eps[0], &oa),
            record_outcome(&pool, h.eps[1], &ob),
        );
        x.unwrap();
        y.unwrap();
        assert_eq!(holds_now(&pool).await.len(), 1);
        assert_eq!(hold_audits(&pool).await, 1);
    }

    #[sqlx::test]
    async fn a_repeated_outcome_or_a_lost_install_makes_no_hold_until_a_success(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        let id = pinned(&pool, &h, h.eps[0], HoldAfter::Own(h.operator)).await;
        sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
            .bind(id)
            .bind(SoftwareInstallStatus::Lost as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert!(holds_now(&pool).await.is_empty());
        record_outcome(&pool, h.eps[0], &outcome(id, K::Installed))
            .await
            .unwrap();
        assert_eq!(holds_now(&pool).await.len(), 1);
        sqlx::query("UPDATE holds SET ended_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        record_outcome(&pool, h.eps[0], &outcome(id, K::Installed))
            .await
            .unwrap();
        assert!(holds_now(&pool).await.is_empty());
        assert_eq!(hold_audits(&pool).await, 1);
    }

    #[sqlx::test]
    async fn an_equal_hold_is_not_made_twice(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        let id = pinned(&pool, &h, h.eps[0], HoldAfter::Own(h.operator)).await;
        sqlx::query(
            "INSERT INTO holds (id, environment_id, endpoint_id, os, match_pattern, note, created_by)
             VALUES ($1, $2, $3, $4, 'git.git', 'n', 'bob')",
        )
        .bind(Uuid::now_v7())
        .bind(h.env)
        .bind(h.eps[0])
        .bind(HoldOs::Winget as i32 as i16)
        .execute(&pool)
        .await
        .unwrap();
        record_outcome(&pool, h.eps[0], &outcome(id, K::Installed))
            .await
            .unwrap();
        assert_eq!(holds_now(&pool).await.len(), 1);
        assert_eq!(hold_audits(&pool).await, 0);
        assert_eq!(intents(&pool).await, 0);
    }

    #[sqlx::test]
    async fn an_operator_who_lost_access_creates_no_hold_but_the_result_is_stored(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        let id = pinned(&pool, &h, h.eps[0], HoldAfter::Own(h.operator)).await;
        sqlx::query("UPDATE operators SET disabled_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        record_outcome(&pool, h.eps[0], &outcome(id, K::Installed))
            .await
            .unwrap();
        assert_eq!(
            status(&pool, id).await,
            SoftwareInstallStatus::Finished as i16
        );
        assert!(holds_now(&pool).await.is_empty());
        assert_eq!(intents(&pool).await, 0);
    }

    #[sqlx::test]
    async fn a_hold_needs_a_version(pool: PgPool) {
        let h = hosts(&pool, 1).await;
        for hold in [
            HoldAfter::Own(h.operator),
            HoldAfter::Intent(Uuid::now_v7()),
        ] {
            let new = NewSoftwareInstall {
                endpoint_id: h.eps[0],
                operator_username: "alice".into(),
                ids: vec!["Git.Git".into()],
                all: false,
                action: SoftwareInstallAction::Install,
                required: false,
                allow_linux: false,
                fan_out: false,
                version: None,
                hold,
            };
            assert!(matches!(
                request(&pool, &h.sessions, new).await,
                Err(RequestError::Invalid(_))
            ));
        }
        assert_eq!(intents(&pool).await, 0);
    }
}
