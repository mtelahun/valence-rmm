//! The Update policy scheduler: starts one Update Install per Online Endpoint in each open Update
//! window. State is in `update_policy_runs`, so a restart resumes where it left off.

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, Utc};
use chrono_tz::Tz;
use prost::Message;
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::common::v1::{
    Inventory, RebootPolicy, SoftwareInstallAction, SoftwareUpdatesState, UpdateSelection,
};
use valencermm_proto::operator::v1::{
    SoftwareInstallStatus, UpdateInstallStatus, UpdatePolicy, UpdatePolicyStatus, WindowKey,
    WindowRollup,
};

use crate::sessions::Sessions;
use crate::software_installs::{
    self, CancelError, HoldAfter, NewSoftwareInstall, CANCEL_PROTOCOL_VERSION,
};
use crate::update_installs::{self, NewUpdateInstall, RequestError};
use crate::update_window::{next_window_unless, window_containing};

const PENDING: i16 = 1;
const STARTED: i16 = 2;
const MISSED: i16 = 3;
const MISSED_BUSY: i16 = 4;

/// The reserved requester name of scheduled installs; `add_operator` rejects it.
pub const REQUESTER: &str = "policy";

/// How long a busy Endpoint waits before the next start attempt.
const BUSY_RETRY: Duration = Duration::minutes(15);

/// The least time a window must have left for the automatic Software install to start.
const SOFTWARE_MIN_LEFT: Duration = Duration::minutes(30);

/// Opens a row for each Endpoint in an enabled policy's open window, starts the pending ones that
/// are Online and not busy, and closes pending ones whose window ended. Endpoints inside the
/// startup grace are left alone. Returns the rows changed.
pub async fn run_policies(
    pool: &PgPool,
    sessions: &Sessions,
    started_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> sqlx::Result<u64> {
    let in_grace = |threshold: Option<i32>| {
        threshold.is_some_and(|t| now - started_at <= Duration::minutes(t.into()))
    };
    let mut changed = 0;

    type Open = (
        Uuid,
        Vec<i16>,
        NaiveTime,
        i16,
        i16,
        i16,
        String,
        i32,
        Option<Vec<u8>>,
        bool,
    );
    let endpoints: Vec<Open> = sqlx::query_as(
        "SELECT e.id, p.days, p.start_time, p.length_hours, p.selection, p.reboot, p.timezone,
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes),
                (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1),
                p.software_updates
         FROM endpoints e
         JOIN environments env ON env.id = e.environment_id
         JOIN update_policies p ON p.environment_id = env.id
         WHERE p.enabled AND e.revoked_at IS NULL",
    )
    .fetch_all(pool)
    .await?;
    for (id, days, start, hours, selection, reboot, timezone, threshold, inventory, software) in
        endpoints
    {
        if in_grace(Some(threshold)) {
            continue;
        }
        let inventory = inventory.and_then(|b| Inventory::decode(b.as_slice()).ok());
        if inventory
            .as_ref()
            .and_then(|i| i.os.as_ref())
            .is_some_and(|os| os.family == "macos")
        {
            continue;
        }
        let policy = UpdatePolicy {
            enabled: true,
            days: days.into_iter().map(|d| d as u32).collect(),
            start_time: start.format("%H:%M").to_string(),
            length_hours: hours as u32,
            timezone,
            ..Default::default()
        };
        let tz = inventory.as_ref().map(|i| i.timezone.as_str());
        let Some(w) = window_containing(&policy, tz.filter(|t| !t.is_empty()), now) else {
            continue;
        };
        // The zone `window_containing` used, so the key's date matches the window.
        let Some(zone) = tz
            .and_then(|t| t.parse::<Tz>().ok())
            .or_else(|| policy.timezone.parse().ok())
        else {
            continue;
        };
        changed += sqlx::query(
            "INSERT INTO update_policy_runs
                 (endpoint_id, window_start, window_end, state, selection, reboot,
                  rollup_local_date, rollup_start_time, software_updates, run_date)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $7) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(w.start)
        .bind(w.end)
        .bind(PENDING)
        .bind(selection)
        .bind(reboot)
        .bind(w.start.with_timezone(&zone).date_naive())
        .bind(start)
        .bind(software)
        .execute(pool)
        .await?
        .rows_affected();
    }

    type Pending = (
        Uuid,
        DateTime<Utc>,
        DateTime<Utc>,
        i16,
        i16,
        Option<DateTime<Utc>>,
        bool,
        Option<i32>,
        bool,
        Option<Uuid>,
    );
    let pending: Vec<Pending> = sqlx::query_as(
        "SELECT r.endpoint_id, r.window_start, r.window_end, r.selection, r.reboot, r.next_attempt_at,
                coalesce(p.enabled, false),
                coalesce(e.offline_threshold_minutes, env.offline_threshold_minutes),
                r.software_updates, r.software_install_id
         FROM update_policy_runs r
         LEFT JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN environments env ON env.id = e.environment_id
         LEFT JOIN update_policies p ON p.environment_id = env.id
         WHERE r.state = $1",
    )
    .bind(PENDING)
    .fetch_all(pool)
    .await?;
    for (id, start, end, selection, reboot, next_attempt, enabled, threshold, software, linked) in
        pending
    {
        if in_grace(threshold) {
            continue;
        }
        let key = (id, start);
        let mut software_install = linked;
        if software && software_install.is_none() {
            // A restart between the request and the link: the install is already there.
            software_install = sqlx::query_scalar(
                "SELECT id FROM software_installs
                 WHERE endpoint_id = $1 AND operator_username = $2 AND created_at >= $3
                       AND status IN ($4, $5)
                       AND NOT EXISTS (SELECT 1 FROM update_policy_runs
                                       WHERE software_install_id = software_installs.id)",
            )
            .bind(id)
            .bind(REQUESTER)
            .bind(start)
            .bind(SoftwareInstallStatus::Running as i16)
            .bind(SoftwareInstallStatus::Finished as i16)
            .fetch_optional(pool)
            .await?;
            if let Some(install) = software_install {
                changed += link_software_install(pool, key, install, now).await?;
            }
        }
        if end <= now {
            let state = if next_attempt.is_some() {
                MISSED_BUSY
            } else {
                MISSED
            };
            changed += set_state(pool, key, state, None, None).await?;
            continue;
        }
        if !enabled || next_attempt.is_some_and(|t| t > now) || !sessions.has_room(id) {
            continue;
        }
        if software {
            if let Some(n) = software_step(
                pool,
                sessions,
                key,
                end,
                software_install,
                busy_update(pool, id).await?,
                now,
            )
            .await?
            {
                changed += n;
                continue;
            }
        }
        let busy = busy_update(pool, id).await?;
        let new = NewUpdateInstall {
            endpoint_id: id,
            operator_username: REQUESTER.into(),
            selection: UpdateSelection::try_from(selection as i32).unwrap_or_default(),
            reboot: RebootPolicy::try_from(reboot as i32).unwrap_or_default(),
        };
        let result = if busy {
            Ok((Uuid::nil(), UpdateInstallStatus::RejectedBusy))
        } else {
            update_installs::request(pool, sessions, new).await
        };
        changed += match result {
            Ok((install, UpdateInstallStatus::Requested)) => {
                set_state(pool, key, STARTED, Some(install), None).await?
            }
            Ok((_, UpdateInstallStatus::RejectedBusy)) => {
                set_state(pool, key, PENDING, None, Some(now + BUSY_RETRY)).await?
            }
            // Offline or a full channel (a race), no supported inventory yet, or a Hold the Agent is too old to honour: try again next tick.
            Ok(_)
            | Err(
                RequestError::NotFound | RequestError::Unsupported | RequestError::HoldsUnsupported,
            ) => 0,
            Err(RequestError::Db(e)) => return Err(e),
        };
    }
    cancel_after_close(pool, sessions, now).await?;
    close_rollups(pool, now).await?;
    Ok(changed)
}

async fn busy_update(pool: &PgPool, endpoint_id: Uuid) -> sqlx::Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM update_installs WHERE endpoint_id = $1 AND status IN ($2, $3))",
    )
    .bind(endpoint_id)
    .bind(UpdateInstallStatus::Requested as i16)
    .bind(UpdateInstallStatus::Running as i16)
    .fetch_one(pool)
    .await
}

/// Links the run to its automatic Software install and makes the Update Install due at `now`, so
/// a run that never gets to start it ends as missed (busy).
async fn link_software_install(
    pool: &PgPool,
    key: (Uuid, DateTime<Utc>),
    install: Uuid,
    now: DateTime<Utc>,
) -> sqlx::Result<u64> {
    sqlx::query(
        "UPDATE update_policy_runs SET software_install_id = $3, next_attempt_at = $4
         WHERE endpoint_id = $1 AND window_start = $2 AND state = $5",
    )
    .bind(key.0)
    .bind(key.1)
    .bind(install)
    .bind(now)
    .bind(PENDING)
    .execute(pool)
    .await
    .map(|r| r.rows_affected())
}

/// The automatic Software install of a pending run that is Online. `None` means the Update Install
/// may go ahead: the install is not wanted or has ended. `Some(n)` means this pass is used up.
async fn software_step(
    pool: &PgPool,
    sessions: &Sessions,
    key: (Uuid, DateTime<Utc>),
    end: DateTime<Utc>,
    linked: Option<Uuid>,
    busy_update: bool,
    now: DateTime<Utc>,
) -> sqlx::Result<Option<u64>> {
    let id = key.0;
    if let Some(install) = linked {
        let running: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM software_installs WHERE id = $1 AND status = $2)",
        )
        .bind(install)
        .bind(SoftwareInstallStatus::Running as i16)
        .fetch_one(pool)
        .await?;
        return Ok(running.then_some(0));
    }
    let (state, listed, inventory): (Option<i32>, bool, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT e.software_updates_state,
                EXISTS (SELECT 1 FROM software_updates WHERE endpoint_id = e.id),
                (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    let windows = inventory
        .and_then(|b| Inventory::decode(b.as_slice()).ok())
        .and_then(|i| i.os)
        .is_some_and(|os| os.family == "windows");
    let wanted = !software_installs::wanted_required(pool, &[id])
        .await?
        .is_empty();
    let due = end - now >= SOFTWARE_MIN_LEFT
        && windows
        && (listed || wanted)
        && state == Some(SoftwareUpdatesState::Known as i32)
        && sessions
            .protocol_version(id)
            .is_some_and(|v| v >= CANCEL_PROTOCOL_VERSION);
    if !due {
        return Ok(None);
    }
    if busy_update || software_installs::running(pool, id).await? {
        return set_state(pool, key, PENDING, None, Some(now + BUSY_RETRY))
            .await
            .map(Some);
    }
    let new = NewSoftwareInstall {
        endpoint_id: id,
        operator_username: REQUESTER.into(),
        ids: Vec::new(),
        all: true,
        required: true,
        action: SoftwareInstallAction::Install,
        allow_linux: false,
        fan_out: false,
        version: None,
        hold: HoldAfter::No,
    };
    let install = match software_installs::request(pool, sessions, new).await {
        Ok(install) => install,
        Err(software_installs::RequestError::Db(e)) => return Err(e),
        Err(_) => return Ok(Some(0)),
    };
    let status: i16 = sqlx::query_scalar("SELECT status FROM software_installs WHERE id = $1")
        .bind(install)
        .fetch_one(pool)
        .await?;
    // A refusal (Offline, full channel or busy, raced) is no install of this window; try again.
    if status == SoftwareInstallStatus::Running as i16
        || status == SoftwareInstallStatus::Finished as i16
    {
        return link_software_install(pool, key, install, now)
            .await
            .map(Some);
    }
    if status == SoftwareInstallStatus::RejectedBusy as i16 {
        return set_state(pool, key, PENDING, None, Some(now + BUSY_RETRY))
            .await
            .map(Some);
    }
    Ok(Some(0))
}

/// Cancels each automatic Software install still running after its window closed, whatever the
/// run's state or the policy. A refused cancel (Offline, full
/// channel, Agent too old) is tried again next pass.
async fn cancel_after_close(
    pool: &PgPool,
    sessions: &Sessions,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    let due: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT r.endpoint_id, r.software_install_id
         FROM update_policy_runs r
         JOIN software_installs s ON s.id = r.software_install_id
         WHERE r.window_end <= $1 AND s.status = $2 AND s.cancelled_by IS NULL",
    )
    .bind(now)
    .bind(SoftwareInstallStatus::Running as i16)
    .fetch_all(pool)
    .await?;
    for (endpoint, install) in due {
        if let Err(CancelError::Db(e)) =
            software_installs::cancel(pool, sessions, endpoint, install, REQUESTER).await
        {
            return Err(e);
        }
    }
    Ok(())
}

/// The six rollup counts of a window's runs, in column order; binds $2 to $4 are the run states,
/// $5 and $6 the Succeeded and Failed statuses and $7 those counted as interrupted (Interrupted,
/// Lost). Shared by the rollup writer and the in-progress read.
const COUNTS: &str = "(count(*) FILTER (WHERE r.state = $2 AND i.status = $5))::int,
                (count(*) FILTER (WHERE r.state = $2 AND i.status = $6))::int,
                (count(*) FILTER (WHERE r.state = $2 AND i.status = ANY($7)))::int,
                (count(*) FILTER (WHERE r.state = $3))::int,
                (count(*) FILTER (WHERE r.state = $4))::int,
                (count(*) FILTER (WHERE r.state = $2
                                    AND coalesce(i.status, 0) NOT IN ($5, $6)
                                    AND NOT coalesce(i.status, 0) = ANY($7)))::int";

type RollupRow = (NaiveDate, NaiveTime, i32, i32, i32, i32, i32, i32);

fn rollup((date, time, a, b, c, d, e, f): RollupRow) -> WindowRollup {
    WindowRollup {
        key: Some(key(date, time)),
        succeeded: a as u32,
        failed: b as u32,
        interrupted: c as u32,
        missed: d as u32,
        missed_busy: e as u32,
        in_progress: f as u32,
    }
}

fn key(date: NaiveDate, time: NaiveTime) -> WindowKey {
    WindowKey {
        local_date: date.format("%Y-%m-%d").to_string(),
        start_time: time.format("%H:%M").to_string(),
    }
}

/// The Environment's next window (the earliest across its tracked Endpoints, each in its own
/// timezone), its last closed rollup and the newest window not yet closed.
pub async fn status(
    pool: &PgPool,
    environment: Uuid,
    policy: &UpdatePolicy,
    now: DateTime<Utc>,
) -> sqlx::Result<UpdatePolicyStatus> {
    let inventories: Vec<(Uuid, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT e.id, (SELECT inventory FROM inventories WHERE endpoint_id = e.id
                 ORDER BY received_at DESC, id DESC LIMIT 1)
         FROM endpoints e WHERE e.environment_id = $1 AND e.revoked_at IS NULL",
    )
    .bind(environment)
    .fetch_all(pool)
    .await?;
    let mut zones: Vec<(Uuid, Option<String>)> = Vec::new();
    for (id, inventory) in inventories {
        let inventory = inventory.and_then(|b| Inventory::decode(b.as_slice()).ok());
        if inventory
            .as_ref()
            .and_then(|i| i.os.as_ref())
            .is_some_and(|os| os.family == "macos")
        {
            continue;
        }
        // An unparseable Inventory timezone falls back to the policy's, as the scheduler does.
        zones.push((
            id,
            inventory
                .map(|i| i.timezone)
                .filter(|t| t.parse::<Tz>().is_ok()),
        ));
    }
    if zones.is_empty() {
        zones.push((Uuid::nil(), None));
    }
    // Two days back covers every zone's "today"; later windows can only clash with those runs.
    let run_dates: Vec<(Uuid, NaiveDate)> = sqlx::query_as(
        "SELECT r.endpoint_id, r.run_date FROM update_policy_runs r
         JOIN endpoints e ON e.id = r.endpoint_id
         WHERE e.environment_id = $1 AND r.run_date >= $2",
    )
    .bind(environment)
    .bind(now.date_naive() - Duration::days(2))
    .fetch_all(pool)
    .await?;
    let next = zones
        .iter()
        .filter_map(|(id, tz)| {
            // One run per Endpoint per local date: a date with a run never opens another.
            let w = next_window_unless(policy, tz.as_deref(), now, |d| {
                run_dates.contains(&(*id, d))
            })?;
            let zone: Tz = tz.as_deref().unwrap_or(&policy.timezone).parse().ok()?;
            Some((w.start, w.start.with_timezone(&zone).date_naive()))
        })
        .min()
        .and_then(|(_, date)| {
            Some(key(
                date,
                NaiveTime::parse_from_str(&policy.start_time, "%H:%M").ok()?,
            ))
        });
    let last_closed: Option<RollupRow> = sqlx::query_as(
        "SELECT local_date, start_time, succeeded, failed, interrupted, missed, missed_busy,
                in_progress
         FROM update_window_rollups WHERE environment_id = $1
         ORDER BY local_date DESC, start_time DESC LIMIT 1",
    )
    .bind(environment)
    .fetch_optional(pool)
    .await?;
    let in_progress: Option<RollupRow> = sqlx::query_as(&format!(
        "SELECT r.rollup_local_date, r.rollup_start_time, {COUNTS}
         FROM update_policy_runs r
         JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN update_installs i ON i.id = r.update_install_id
         WHERE e.environment_id = $1 AND r.rollup_local_date IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM update_window_rollups w
                           WHERE w.environment_id = e.environment_id
                             AND w.local_date = r.rollup_local_date
                             AND w.start_time = r.rollup_start_time)
         GROUP BY r.rollup_local_date, r.rollup_start_time
         ORDER BY r.rollup_local_date DESC, r.rollup_start_time DESC LIMIT 1"
    ))
    .bind(environment)
    .bind(STARTED)
    .bind(MISSED)
    .bind(MISSED_BUSY)
    .bind(UpdateInstallStatus::Succeeded as i16)
    .bind(UpdateInstallStatus::Failed as i16)
    .bind([
        UpdateInstallStatus::Interrupted as i16,
        UpdateInstallStatus::Lost as i16,
    ])
    .fetch_optional(pool)
    .await?;
    Ok(UpdatePolicyStatus {
        enabled: policy.enabled,
        next_window: next,
        last_closed: last_closed.map(rollup),
        in_progress: in_progress.map(rollup),
    })
}

/// Writes a rollup for each window key whose runs have all ended and none is pending. Idempotent:
/// a closed rollup is never recomputed.
async fn close_rollups(pool: &PgPool, now: DateTime<Utc>) -> sqlx::Result<()> {
    sqlx::query(&format!(
        "INSERT INTO update_window_rollups
             (environment_id, local_date, start_time, succeeded, failed, interrupted, missed,
              missed_busy, in_progress, closed_at)
         SELECT e.environment_id, r.rollup_local_date, r.rollup_start_time,
                {COUNTS},
                $1
         FROM update_policy_runs r
         JOIN endpoints e ON e.id = r.endpoint_id
         LEFT JOIN update_installs i ON i.id = r.update_install_id
         WHERE r.rollup_local_date IS NOT NULL
         GROUP BY e.environment_id, r.rollup_local_date, r.rollup_start_time
         HAVING bool_and(r.window_end <= $1) AND bool_and(r.state <> $8)
         ON CONFLICT DO NOTHING",
    ))
    .bind(now)
    .bind(STARTED)
    .bind(MISSED)
    .bind(MISSED_BUSY)
    .bind(UpdateInstallStatus::Succeeded as i16)
    .bind(UpdateInstallStatus::Failed as i16)
    .bind([
        UpdateInstallStatus::Interrupted as i16,
        UpdateInstallStatus::Lost as i16,
    ])
    .bind(PENDING)
    .execute(pool)
    .await?;
    Ok(())
}

/// The Agent rejected a started run's install as busy: back to pending, to retry later.
pub async fn retry_busy(pool: &PgPool, install: Uuid) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE update_policy_runs
         SET state = $2, next_attempt_at = now() + make_interval(secs => $3)
         WHERE update_install_id = $1 AND state = $4",
    )
    .bind(install)
    .bind(PENDING)
    .bind(BUSY_RETRY.num_seconds() as f64)
    .bind(STARTED)
    .execute(pool)
    .await?;
    Ok(())
}

/// Sets a pending row's state, install and next attempt. Returns the rows changed.
async fn set_state(
    pool: &PgPool,
    (endpoint_id, window_start): (Uuid, DateTime<Utc>),
    state: i16,
    install: Option<Uuid>,
    next_attempt: Option<DateTime<Utc>>,
) -> sqlx::Result<u64> {
    Ok(sqlx::query(
        "UPDATE update_policy_runs
         SET state = $3, update_install_id = $4, next_attempt_at = coalesce($5, next_attempt_at)
         WHERE endpoint_id = $1 AND window_start = $2 AND state = $6",
    )
    .bind(endpoint_id)
    .bind(window_start)
    .bind(state)
    .bind(install)
    .bind(next_attempt)
    .bind(PENDING)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::drain;
    use chrono::NaiveDate;
    use valencermm_proto::agent::v1::server_message;
    use valencermm_proto::common::v1::{
        SoftwareInstallOutcome, SoftwareInstallResult, SoftwareInstallResultKind,
        UpdateInstallOutcome, UpdateInstallOutcomeKind,
    };

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    // 2026-06-03 is a Wednesday. Window: Wed 02:00 UTC, 3 h.
    const OPEN: &str = "2026-06-03T02:30:00Z";

    async fn env_with_policy(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $1::text)")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO update_policies (environment_id, enabled, days, start_time, length_hours,
                                          selection, reboot, timezone)
             VALUES ($1, true, '{3}', '02:00', 3, 2, 1, 'UTC')",
        )
        .bind(env)
        .execute(pool)
        .await
        .unwrap();
        env
    }

    async fn endpoint_in(pool: &PgPool, env: Uuid, family: &str, tz: &str) -> Uuid {
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let inv = Inventory {
            timezone: tz.into(),
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: family.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, now(), now(), $2)",
        )
        .bind(ep)
        .bind(inv.encode_to_vec())
        .execute(pool)
        .await
        .unwrap();
        ep
    }

    async fn endpoint(pool: &PgPool) -> (Uuid, Uuid) {
        let env = env_with_policy(pool).await;
        (env, endpoint_in(pool, env, "linux", "UTC").await)
    }

    fn online(sessions: &Sessions, ep: Uuid) -> impl Sized {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        (rx, sessions.register(ep, tx, 2))
    }

    /// `run_policies` with a Server that started long ago.
    async fn tick(pool: &PgPool, sessions: &Sessions, now: &str) -> u64 {
        run_policies(pool, sessions, utc("2026-06-01T00:00:00Z"), utc(now))
            .await
            .unwrap()
    }

    async fn runs(pool: &PgPool, ep: Uuid) -> Vec<(i16, i16, i16, Option<Uuid>)> {
        sqlx::query_as(
            "SELECT state, selection, reboot, update_install_id FROM update_policy_runs
             WHERE endpoint_id = $1 ORDER BY window_start",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn installs(pool: &PgPool, ep: Uuid) -> Vec<(Uuid, String, i16)> {
        sqlx::query_as(
            "SELECT id, operator_username, status FROM update_installs WHERE endpoint_id = $1",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn two_ticks_start_one_install(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, OPEN).await, 2);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:31:00Z").await, 0);
        let i = installs(&pool, ep).await;
        assert_eq!(i.len(), 1);
        assert_eq!(i[0].1, "policy");
        assert_eq!(runs(&pool, ep).await, vec![(STARTED, 2, 1, Some(i[0].0))]);
    }

    #[sqlx::test]
    async fn starts_once_the_endpoint_comes_online(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, ep).await[0].0, PENDING);
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, "2026-06-03T03:00:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn busy_endpoint_retries_every_15_minutes_then_misses_busy(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'h', 'alice', 1, 1, 2)")
            .bind(Uuid::now_v7())
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, OPEN).await, 2);
        // Next attempt at 02:45.
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:44:00Z").await, 0);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:45:00Z").await, 1);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED_BUSY);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn offline_all_window_is_missed(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(tick(&pool, &sessions, "2026-06-03T04:59:00Z").await, 0);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED);
        assert!(installs(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn failed_install_is_not_retried(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_installs SET status = $1")
            .bind(UpdateInstallStatus::Failed as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        assert_eq!(runs(&pool, ep).await.len(), 1);
    }

    /// Starts the policy install at `OPEN`, then stores `outcome` for it as the Endpoint's.
    async fn started_then(
        pool: &PgPool,
        sessions: &Sessions,
        ep: Uuid,
        kind: UpdateInstallOutcomeKind,
    ) -> Uuid {
        tick(pool, sessions, OPEN).await;
        let id = installs(pool, ep).await[0].0;
        let outcome = UpdateInstallOutcome {
            id: id.to_string(),
            kind: kind as i32,
            ..Default::default()
        };
        update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
        id
    }

    #[sqlx::test]
    async fn agent_busy_retries_in_15_minutes_then_misses_busy(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        started_then(&pool, &sessions, ep, UpdateInstallOutcomeKind::RejectedBusy).await;
        let (state, wait): (i16, f64) = sqlx::query_as(
            "SELECT state, extract(epoch FROM next_attempt_at - now())::float8
             FROM update_policy_runs",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(state, PENDING);
        assert!((wait - 900.0).abs() < 60.0, "{wait}");
        // The test clock is fake: pin the attempt to 02:45.
        sqlx::query("UPDATE update_policy_runs SET next_attempt_at = $1")
            .bind(utc("2026-06-03T02:45:00Z"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:44:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T02:45:00Z").await, 1);
        assert_eq!(installs(&pool, ep).await.len(), 2);
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        // Busy again, window closed.
        sqlx::query("UPDATE update_policy_runs SET state = $1, next_attempt_at = $2")
            .bind(PENDING)
            .bind(utc("2026-06-03T03:00:00Z"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T05:00:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED_BUSY);
    }

    #[sqlx::test]
    async fn a_failed_outcome_leaves_the_run_started(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        started_then(
            &pool,
            &sessions,
            ep,
            UpdateInstallOutcomeKind::FailedToStart,
        )
        .await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn the_snapshot_wins_over_later_edits(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET selection = 1, reboot = 2, days = '{3,4}'")
            .execute(&pool)
            .await
            .unwrap();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, "2026-06-03T03:00:00Z").await;
        let stored: (i16, i16) =
            sqlx::query_as("SELECT selection, reboot FROM update_installs WHERE endpoint_id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, (2, 1));
        // Thursday's window carries the new values.
        tick(&pool, &sessions, "2026-06-04T02:30:00Z").await;
        let r = runs(&pool, ep).await;
        assert_eq!((r[1].1, r[1].2), (1, 2));
        let _ = env;
    }

    #[sqlx::test]
    async fn restart_resumes_pending_and_leaves_started(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        let _on = online(&sessions, ep);
        // A fresh Server inside its grace starts nothing; later it starts exactly one.
        let restarted = utc("2026-06-03T02:35:00Z");
        let now = utc("2026-06-03T02:40:00Z");
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            0
        );
        let now = utc("2026-06-03T03:00:00Z");
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            run_policies(&pool, &sessions, restarted, now)
                .await
                .unwrap(),
            0
        );
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn disabled_policy_stops_new_rows_and_starts(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        let _on = online(&sessions, ep);
        assert_eq!(tick(&pool, &sessions, "2026-06-03T03:00:00Z").await, 0);
        assert!(installs(&pool, ep).await.is_empty());
        // The old pending row closes, but next week's window gets no row.
        assert_eq!(tick(&pool, &sessions, "2026-06-10T02:30:00Z").await, 1);
        assert_eq!(runs(&pool, ep).await.len(), 1);
        assert_eq!(runs(&pool, ep).await[0].0, MISSED);
    }

    #[sqlx::test]
    async fn disabled_policy_leaves_started_rows(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(tick(&pool, &sessions, "2026-06-03T06:00:00Z").await, 0);
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
    }

    #[sqlx::test]
    async fn each_endpoint_uses_its_own_timezone(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let utc_ep = endpoint_in(&pool, env, "linux", "UTC").await;
        // 02:00 in Tokyo is 17:00 UTC the day before.
        let tokyo = endpoint_in(&pool, env, "linux", "Asia/Tokyo").await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, utc_ep).await.len(), 1);
        assert!(runs(&pool, tokyo).await.is_empty());
        // 2026-06-02 17:30Z is Wed 02:30 in Tokyo.
        tick(&pool, &sessions, "2026-06-02T17:30:00Z").await;
        assert_eq!(runs(&pool, tokyo).await.len(), 1);
    }

    #[sqlx::test]
    async fn revoked_and_macos_endpoints_get_no_row(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let revoked = endpoint_in(&pool, env, "linux", "UTC").await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        let mac = endpoint_in(&pool, env, "macos", "UTC").await;
        let sessions = Sessions::default();
        assert_eq!(tick(&pool, &sessions, OPEN).await, 0);
        assert!(runs(&pool, revoked).await.is_empty());
        assert!(runs(&pool, mac).await.is_empty());
    }

    #[sqlx::test]
    async fn homebrew_updates_are_never_behind_or_installed(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        sqlx::query("UPDATE update_policies SET software_behind_days = 1")
            .execute(&pool)
            .await
            .unwrap();
        // A macOS Endpoint with a known list, long past the threshold.
        let mac = windows_ep(&pool, env).await;
        let macos = Inventory {
            timezone: "UTC".into(),
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: "macos".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query("UPDATE inventories SET inventory = $2 WHERE endpoint_id = $1")
            .bind(mac)
            .bind(macos.encode_to_vec())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE endpoints SET update_metadata_refreshed_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE software_updates SET source = 'homebrew', first_seen_at = now() - interval '10 days'",
        )
        .execute(&pool)
        .await
        .unwrap();
        let sessions = Sessions::default();
        let _online = online(&sessions, mac);
        tick(&pool, &sessions, OPEN).await;
        assert!(sw(&pool, mac).await.is_empty());

        let state = |pool: PgPool| async move {
            let loaded = crate::compliance::load(&pool, &[mac], Utc::now()).await;
            loaded.unwrap()[&mac].state
        };
        assert_eq!(
            state(pool.clone()).await,
            valencermm_proto::operator::v1::ComplianceState::Compliant as i32
        );
        let alerts = crate::jobs::check_behind_alerts(&pool, Utc::now(), None).await;
        assert_eq!(alerts.unwrap(), 0);

        // The same rows from winget, on Windows, do count.
        let windows = endpoint_in(&pool, env, "windows", "UTC").await;
        sqlx::query(
            "UPDATE inventories SET inventory =
                 (SELECT inventory FROM inventories WHERE endpoint_id = $2)
             WHERE endpoint_id = $1",
        )
        .bind(mac)
        .bind(windows)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE software_updates SET source = 'winget'")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            state(pool.clone()).await,
            valencermm_proto::operator::v1::ComplianceState::Behind as i32
        );
        let alerts = crate::jobs::check_behind_alerts(&pool, Utc::now(), None).await;
        assert_eq!(alerts.unwrap(), 1);
    }

    type Rollup = (NaiveDate, NaiveTime, i32, i32, i32, i32, i32, i32);

    async fn rollups(pool: &PgPool) -> Vec<Rollup> {
        sqlx::query_as(
            "SELECT local_date, start_time, succeeded, failed, interrupted, missed, missed_busy,
                    in_progress FROM update_window_rollups ORDER BY local_date, start_time",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn closed_at(pool: &PgPool) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT closed_at FROM update_window_rollups")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn date(s: &str) -> NaiveDate {
        s.parse().unwrap()
    }

    fn time(s: &str) -> NaiveTime {
        s.parse().unwrap()
    }

    #[sqlx::test]
    async fn one_rollup_across_timezones_closes_once_and_stays(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let a = endpoint_in(&pool, env, "linux", "UTC").await;
        let b = endpoint_in(&pool, env, "linux", "America/New_York").await;
        let sessions = Sessions::default();
        // A's window is 02:00-05:00 UTC, B's 06:00-09:00 UTC; both are 02:00 on 2026-06-03 locally.
        tick(&pool, &sessions, OPEN).await;
        tick(&pool, &sessions, "2026-06-03T06:30:00Z").await;
        let key = "SELECT rollup_local_date, rollup_start_time FROM update_policy_runs
                   WHERE endpoint_id = $1";
        for ep in [a, b] {
            let k: (NaiveDate, NaiveTime) =
                sqlx::query_as(key).bind(ep).fetch_one(&pool).await.unwrap();
            assert_eq!(k, (date("2026-06-03"), time("02:00")));
        }
        // A's window has ended, B's has not.
        assert!(rollups(&pool).await.is_empty());
        tick(&pool, &sessions, "2026-06-03T09:00:00Z").await;
        assert_eq!(
            rollups(&pool).await,
            vec![(date("2026-06-03"), time("02:00"), 0, 0, 0, 2, 0, 0)]
        );
        let first = closed_at(&pool).await;
        tick(&pool, &sessions, "2026-06-03T10:00:00Z").await;
        assert_eq!(closed_at(&pool).await, first);
        assert_eq!(rollups(&pool).await.len(), 1);
    }

    #[sqlx::test]
    async fn rollup_counts_each_outcome(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let sessions = Sessions::default();
        // (run state, install status): succeeded, failed, interrupted, missed, missed (busy),
        // running, lost (8, counted as interrupted).
        let cases = [
            (STARTED, Some(3)),
            (STARTED, Some(4)),
            (STARTED, Some(5)),
            (MISSED, None),
            (MISSED_BUSY, None),
            (STARTED, Some(2)),
            (STARTED, Some(8)),
        ];
        let mut eps = Vec::new();
        for _ in cases {
            eps.push(endpoint_in(&pool, env, "linux", "UTC").await);
        }
        tick(&pool, &sessions, OPEN).await;
        for (ep, (state, status)) in eps.into_iter().zip(cases) {
            let install = status.map(|s| (Uuid::now_v7(), s));
            if let Some((id, status)) = install {
                sqlx::query(
                    "INSERT INTO update_installs
                         (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot,
                          status)
                     VALUES ($1, $2, 'h', 'policy', 2, 1, $3)",
                )
                .bind(id)
                .bind(ep)
                .bind(status as i16)
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(
                "UPDATE update_policy_runs SET state = $2, update_install_id = $3
                 WHERE endpoint_id = $1",
            )
            .bind(ep)
            .bind(state)
            .bind(install.map(|(id, _)| id))
            .execute(&pool)
            .await
            .unwrap();
        }
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        assert_eq!(
            rollups(&pool).await,
            vec![(date("2026-06-03"), time("02:00"), 1, 1, 2, 1, 1, 1)]
        );
    }

    #[sqlx::test]
    async fn a_start_time_edit_gives_the_next_window_a_new_key(pool: PgPool) {
        let (env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET start_time = '04:00' WHERE environment_id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-10T04:30:00Z").await;
        tick(&pool, &sessions, "2026-06-10T07:00:00Z").await;
        let keys: Vec<(NaiveDate, NaiveTime)> = sqlx::query_as(
            "SELECT rollup_local_date, rollup_start_time FROM update_policy_runs
             WHERE endpoint_id = $1 ORDER BY window_start",
        )
        .bind(ep)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            keys,
            vec![
                (date("2026-06-03"), time("02:00")),
                (date("2026-06-10"), time("04:00"))
            ]
        );
        let r = rollups(&pool).await;
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].0, r[0].1), keys[0]);
        assert_eq!((r[1].0, r[1].1), keys[1]);
    }

    #[sqlx::test]
    async fn rows_without_a_key_never_roll_up(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        sqlx::query(
            "INSERT INTO update_policy_runs
                 (endpoint_id, window_start, window_end, state, selection, reboot)
             VALUES ($1, '2026-05-27T02:00:00Z', '2026-05-27T05:00:00Z', 3, 2, 1)",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        tick(&pool, &Sessions::default(), "2026-06-03T05:00:00Z").await;
        assert!(rollups(&pool)
            .await
            .iter()
            .all(|r| r.0 != date("2026-05-27")));
        let (null_rows,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM update_policy_runs WHERE rollup_local_date IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(null_rows, 1);
    }

    type Rx = tokio::sync::mpsc::Receiver<
        Result<valencermm_proto::agent::v1::ServerMessage, tonic::Status>,
    >;

    fn online_v(
        sessions: &Sessions,
        ep: Uuid,
        version: u32,
    ) -> (Rx, crate::sessions::Registration) {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        (rx, sessions.register(ep, tx, version))
    }

    /// A Windows Endpoint in `env` listing `A.A` and `B.B`, with Software updates known.
    async fn windows_ep(pool: &PgPool, env: Uuid) -> Uuid {
        let ep = endpoint_in(pool, env, "windows", "UTC").await;
        sqlx::query("UPDATE endpoints SET software_updates_state = 2 WHERE id = $1")
            .bind(ep)
            .execute(pool)
            .await
            .unwrap();
        for id in ["A.A", "B.B"] {
            sqlx::query(
                "INSERT INTO software_updates (endpoint_id, winget_id, name, installed, available, source)
                 VALUES ($1, $2, $2, '1', '2', 'winget')",
            )
            .bind(ep)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
        }
        ep
    }

    async fn software_on(pool: &PgPool, env: Uuid, on: bool) {
        sqlx::query("UPDATE update_policies SET software_updates = $2 WHERE environment_id = $1")
            .bind(env)
            .bind(on)
            .execute(pool)
            .await
            .unwrap();
    }

    /// (id, operator, status, ids, cancelled_by) of the Endpoint's Software installs.
    async fn sw(pool: &PgPool, ep: Uuid) -> Vec<(Uuid, String, i16, Vec<String>, Option<String>)> {
        sqlx::query_as(
            "SELECT id, operator_username, status, ids, cancelled_by FROM software_installs
             WHERE endpoint_id = $1 ORDER BY created_at, id",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn update_installs_of(pool: &PgPool, ep: Uuid) -> i64 {
        installs(pool, ep).await.len() as i64
    }

    async fn finish(pool: &PgPool, ep: Uuid, id: Uuid, kind: SoftwareInstallResultKind) {
        let outcome = SoftwareInstallOutcome {
            id: id.to_string(),
            results: vec![SoftwareInstallResult {
                winget_id: "A.A".into(),
                kind: kind as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        software_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
    }

    async fn audits(pool: &PgPool, action: &str) -> Vec<String> {
        sqlx::query_scalar("SELECT actor FROM audit_log WHERE action = $1")
            .bind(action)
            .fetch_all(pool)
            .await
            .unwrap()
    }

    const RUNNING: i16 = SoftwareInstallStatus::Running as i16;
    const FINISHED: i16 = SoftwareInstallStatus::Finished as i16;

    #[sqlx::test]
    async fn software_off_starts_only_the_update_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        assert!(sw(&pool, ep).await.is_empty());
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    #[sqlx::test]
    async fn software_install_comes_first_then_the_update_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].1.as_str(), s[0].2), ("policy", RUNNING));
        assert_eq!(s[0].3, vec!["A.A".to_string(), "B.B".to_string()]);
        assert_eq!(audits(&pool, "install_software").await, vec!["policy"]);
        // While it runs: pending, and no Update Install of any status.
        for now in ["2026-06-03T02:31:00Z", "2026-06-03T03:00:00Z"] {
            tick(&pool, &sessions, now).await;
            assert_eq!(runs(&pool, ep).await[0].0, PENDING);
            assert_eq!(update_installs_of(&pool, ep).await, 0);
            assert_eq!(sw(&pool, ep).await.len(), 1);
        }
        finish(&pool, ep, s[0].0, SoftwareInstallResultKind::Upgraded).await;
        tick(&pool, &sessions, "2026-06-03T03:01:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(update_installs_of(&pool, ep).await, 1);
        assert_eq!(sw(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn a_lost_software_install_lets_the_run_go_on_to_the_update_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (_rx, reg) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let install = sw(&pool, ep).await[0].0;
        // Requested over this Session: a report on it does not end it.
        software_installs::end_unlisted(&pool, ep, reg.token, &[])
            .await
            .unwrap();
        assert_eq!(sw(&pool, ep).await[0].2, RUNNING);
        // A later Session's report does.
        software_installs::end_unlisted(&pool, ep, Uuid::now_v7(), &[])
            .await
            .unwrap();
        assert_eq!(sw(&pool, ep).await[0].2, SoftwareInstallStatus::Lost as i16);
        tick(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(update_installs_of(&pool, ep).await, 1);
        assert_eq!(sw(&pool, ep).await[0].0, install);
    }

    #[sqlx::test]
    async fn a_lost_update_install_does_not_make_the_window_busy(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let ep = endpoint_in(&pool, env, "linux", "UTC").await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'h', 'alice', 1, 1, $3)")
            .bind(Uuid::now_v7())
            .bind(ep)
            .bind(UpdateInstallStatus::Lost as i16)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!update_installs::busy_with_update_install(&pool, ep)
            .await
            .unwrap());
        tick(&pool, &sessions, OPEN).await;
        // The window starts its install rather than missing (busy).
        assert_eq!(update_installs_of(&pool, ep).await, 2);
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
    }

    #[sqlx::test]
    async fn update_install_follows_whatever_the_result(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let sessions = Sessions::default();
        let mut eps = Vec::new();
        for kind in [
            SoftwareInstallResultKind::Failed,
            SoftwareInstallResultKind::TimedOut,
            SoftwareInstallResultKind::Removed,
        ] {
            let ep = windows_ep(&pool, env).await;
            eps.push((ep, kind, online_v(&sessions, ep, 5)));
        }
        tick(&pool, &sessions, OPEN).await;
        for (ep, kind, _) in &eps {
            finish(&pool, *ep, sw(&pool, *ep).await[0].0, *kind).await;
        }
        tick(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        for (ep, _, _) in &eps {
            assert_eq!(runs(&pool, *ep).await[0].0, STARTED);
            assert_eq!(sw(&pool, *ep).await.len(), 1);
        }
    }

    #[sqlx::test]
    async fn held_ids_are_not_sent_and_all_held_starts_the_update_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        for id in ["A.A", "B.B"] {
            sqlx::query(
                "INSERT INTO holds (id, environment_id, os, match_pattern, note, created_by)
                 VALUES (gen_random_uuid(), $1, 4, $2, '', 'alice')",
            )
            .bind(env)
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        }
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!((s.len(), s[0].2), (1, FINISHED));
        assert!(rx.try_recv().is_err(), "nothing was sent");
        tick(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    /// `list` is the Environment's Required applications; `states` are the Endpoint's reported
    /// (id, state); `exclude` its exclusions.
    async fn required(
        pool: &PgPool,
        env: Uuid,
        ep: Uuid,
        list: &[&str],
        states: &[(&str, i16)],
        exclude: &[&str],
    ) {
        let list: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        let exclude: Vec<String> = exclude.iter().map(|s| s.to_string()).collect();
        sqlx::query(
            "INSERT INTO environment_required_applications (environment_id, package_manager, ids)
             VALUES ($1, 'winget', $2)",
        )
        .bind(env)
        .bind(list)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO endpoint_required_application_exclusions (endpoint_id, package_manager, ids)
             VALUES ($1, 'winget', $2)",
        )
        .bind(ep)
        .bind(exclude)
        .execute(pool)
        .await
        .unwrap();
        for (id, state) in states {
            sqlx::query(
                "INSERT INTO endpoint_required_applications (endpoint_id, winget_id, state)
                 VALUES ($1, $2, $3)",
            )
            .bind(ep)
            .bind(id)
            .bind(state)
            .execute(pool)
            .await
            .unwrap();
        }
    }

    #[sqlx::test]
    async fn missing_required_applications_join_the_software_updates_in_one_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        required(&pool, env, ep, &["C.C"], &[("C.C", 2)], &[]).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!((s.len(), s[0].1.as_str(), s[0].2), (1, "policy", RUNNING));
        assert_eq!(s[0].3, ["A.A", "B.B", "C.C"]);
        assert_eq!(update_installs_of(&pool, ep).await, 0);
        finish(&pool, ep, s[0].0, SoftwareInstallResultKind::Upgraded).await;
        tick(&pool, &sessions, "2026-06-03T03:01:00Z").await;
        assert_eq!(update_installs_of(&pool, ep).await, 1);
        assert_eq!(sw(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn a_missing_required_application_alone_makes_the_install_due(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        sqlx::query("DELETE FROM software_updates")
            .execute(&pool)
            .await
            .unwrap();
        required(&pool, env, ep, &["C.C"], &[("C.C", 2)], &[]).await;
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!((s.len(), s[0].2), (1, RUNNING));
        assert_eq!(s[0].3, ["C.C"]);
        let sent = rx.try_recv().unwrap().unwrap();
        let Some(valencermm_proto::agent::v1::server_message::Message::SoftwareInstall(m)) =
            sent.message
        else {
            panic!("not a Software install");
        };
        assert_eq!(m.ids, ["C.C"]);
    }

    #[sqlx::test]
    async fn excluded_unknown_present_and_unchecked_ids_are_not_installed(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        sqlx::query("DELETE FROM software_updates")
            .execute(&pool)
            .await
            .unwrap();
        required(
            &pool,
            env,
            ep,
            &["C.C", "D.D", "E.E", "F.F", "G.G"],
            &[("C.C", 2), ("D.D", 3), ("E.E", 1), ("G.G", 2)],
            &["c.c", "G.G"],
        )
        .await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        assert!(sw(&pool, ep).await.is_empty());
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    #[sqlx::test]
    async fn missing_required_applications_wait_for_the_software_updates_setting(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let ep = windows_ep(&pool, env).await;
        required(&pool, env, ep, &["C.C"], &[("C.C", 2)], &[]).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        assert!(sw(&pool, ep).await.is_empty());
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    #[sqlx::test]
    async fn a_held_required_application_is_not_sent(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        sqlx::query("DELETE FROM software_updates")
            .execute(&pool)
            .await
            .unwrap();
        required(&pool, env, ep, &["C.C"], &[("C.C", 2)], &[]).await;
        sqlx::query(
            "INSERT INTO holds (id, environment_id, os, match_pattern, note, created_by)
             VALUES (gen_random_uuid(), $1, 4, 'c.c', '', 'alice')",
        )
        .bind(env)
        .execute(&pool)
        .await
        .unwrap();
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!((s.len(), s[0].2), (1, FINISHED));
        assert!(rx.try_recv().is_err(), "nothing was sent");
        tick(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    #[sqlx::test]
    async fn more_than_50_combined_ids_go_in_one_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let ids: Vec<String> = (0..50).map(|i| format!("R.App{i:02}")).collect();
        let list: Vec<&str> = ids.iter().map(String::as_str).collect();
        let states: Vec<(&str, i16)> = list.iter().map(|i| (*i, 2)).collect();
        required(&pool, env, ep, &list, &states, &[]).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let s = sw(&pool, ep).await;
        assert_eq!((s.len(), s[0].2, s[0].3.len()), (1, RUNNING, 52));
    }

    #[sqlx::test]
    async fn empty_list_gets_no_software_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        sqlx::query("DELETE FROM software_updates")
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        assert!(sw(&pool, ep).await.is_empty());
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    #[sqlx::test]
    async fn software_install_needs_30_minutes_left(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let a = windows_ep(&pool, env).await;
        let b = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _a = online_v(&sessions, a, 5);
        tick(&pool, &sessions, "2026-06-03T04:30:00Z").await;
        assert_eq!(sw(&pool, a).await.len(), 1);
        let _b = online_v(&sessions, b, 5);
        tick(&pool, &sessions, "2026-06-03T04:31:00Z").await;
        assert!(sw(&pool, b).await.is_empty());
        assert_eq!(update_installs_of(&pool, b).await, 1);
    }

    #[sqlx::test]
    async fn busy_endpoint_waits_15_minutes_then_software_goes_first(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let a = windows_ep(&pool, env).await;
        let b = windows_ep(&pool, env).await;
        // a: an Operator's Software install; b: an unfinished Update Install.
        sqlx::query("INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username, status) VALUES ($1, $2, 'h', 'alice', 1)")
            .bind(Uuid::now_v7())
            .bind(a)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username, selection, reboot, status) VALUES ($1, $2, 'h', 'alice', 1, 1, 2)")
            .bind(Uuid::now_v7())
            .bind(b)
            .execute(&pool)
            .await
            .unwrap();
        let sessions = Sessions::default();
        let _a = online_v(&sessions, a, 5);
        let _b = online_v(&sessions, b, 5);
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(sw(&pool, a).await.len(), 1);
        assert_eq!(sw(&pool, b).await.len(), 0);
        assert_eq!(update_installs_of(&pool, a).await, 0);
        assert_eq!(update_installs_of(&pool, b).await, 1);
        // Both finish; 15 minutes after the first pass the Software install starts first.
        sqlx::query("UPDATE software_installs SET status = 2")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE update_installs SET status = 3")
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-03T02:44:00Z").await;
        assert_eq!(sw(&pool, b).await.len(), 0);
        tick(&pool, &sessions, "2026-06-03T02:45:00Z").await;
        assert_eq!(sw(&pool, b).await.len(), 1);
        assert_eq!(sw(&pool, a).await.len(), 2);
        assert_eq!(
            update_installs_of(&pool, b).await,
            1,
            "no new Update Install"
        );
    }

    #[sqlx::test]
    async fn restart_starts_no_second_software_install(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        let restarted = |now: &str| {
            let (pool, sessions) = (pool.clone(), &sessions);
            let now = utc(now);
            async move {
                run_policies(&pool, sessions, now - Duration::days(1), now)
                    .await
                    .unwrap()
            }
        };
        restarted(OPEN).await;
        restarted("2026-06-03T02:31:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1);
        // The Server stopped between storing the install and linking it.
        sqlx::query(
            "UPDATE update_policy_runs SET software_install_id = NULL, next_attempt_at = NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        restarted("2026-06-03T02:32:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1);
        assert_eq!(update_installs_of(&pool, ep).await, 0);
        sqlx::query("UPDATE software_installs SET status = 2")
            .execute(&pool)
            .await
            .unwrap();
        restarted("2026-06-03T02:33:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1);
        assert_eq!(update_installs_of(&pool, ep).await, 1);
        // The next window starts a new one.
        sqlx::query("UPDATE update_installs SET status = 3")
            .execute(&pool)
            .await
            .unwrap();
        restarted("2026-06-10T02:30:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 2);
    }

    #[sqlx::test]
    async fn window_close_cancels_once_and_the_run_is_missed_busy(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        let id = sw(&pool, ep).await[0].0;
        assert!(rx.try_recv().is_ok(), "the install request");
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        tick(&pool, &sessions, "2026-06-03T05:01:00Z").await;
        assert!(rx.try_recv().is_ok(), "one cancel");
        assert!(rx.try_recv().is_err());
        assert_eq!(sw(&pool, ep).await[0].4.as_deref(), Some("policy"));
        assert_eq!(
            audits(&pool, "cancel_software_install").await,
            vec!["policy"]
        );
        assert_eq!(runs(&pool, ep).await[0].0, MISSED_BUSY);
        finish(&pool, ep, id, SoftwareInstallResultKind::Upgraded).await;
        tick(&pool, &sessions, "2026-06-03T05:02:00Z").await;
        assert_eq!(update_installs_of(&pool, ep).await, 0);
    }

    #[sqlx::test]
    async fn a_lost_window_close_cancel_is_sent_again_on_a_new_session(pool: PgPool) {
        use valencermm_proto::agent::v1::{server_message::Message, SoftwareInstallCancel};
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        // Never delivered: this Session is dead but still Online.
        let (_undelivered, _dead) = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        let cancelled = || async {
            let c: (Uuid, Option<String>, Option<DateTime<Utc>>) =
                sqlx::query_as("SELECT id, cancelled_by, cancelled_at FROM software_installs")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            c
        };
        let before = cancelled().await;
        assert_eq!(before.1.as_deref(), Some("policy"));

        let (mut rx, _live) = online_v(&sessions, ep, 5);
        software_installs::resend_cancel(&pool, &sessions, ep)
            .await
            .unwrap();
        assert_eq!(
            rx.try_recv().unwrap().unwrap().message,
            Some(Message::SoftwareInstallCancel(SoftwareInstallCancel {
                id: before.0.to_string()
            }))
        );
        tick(&pool, &sessions, "2026-06-03T05:01:00Z").await;
        assert!(rx.try_recv().is_err(), "one cancel");
        assert_eq!(cancelled().await, before);
        assert_eq!(
            audits(&pool, "cancel_software_install").await,
            vec!["policy"]
        );
    }

    #[sqlx::test]
    async fn offline_at_close_cancels_when_back_online_unless_it_ended(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let a = windows_ep(&pool, env).await;
        let b = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (mut ra, _ga) = online_v(&sessions, a, 5);
        let (mut rb, _gb) = online_v(&sessions, b, 5);
        tick(&pool, &sessions, OPEN).await;
        let ib = sw(&pool, b).await[0].0;
        sessions.disconnect(a);
        sessions.disconnect(b);
        while ra.try_recv().is_ok() {}
        while rb.try_recv().is_ok() {}
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        assert_eq!(sw(&pool, a).await[0].4, None);
        // b's install ends while it is Offline.
        finish(&pool, b, ib, SoftwareInstallResultKind::Upgraded).await;
        let (mut ra, _a) = online_v(&sessions, a, 5);
        let (mut rb, _b) = online_v(&sessions, b, 5);
        tick(&pool, &sessions, "2026-06-03T05:01:00Z").await;
        tick(&pool, &sessions, "2026-06-03T05:02:00Z").await;
        assert!(ra.try_recv().is_ok() && ra.try_recv().is_err());
        assert_eq!(sw(&pool, a).await[0].4.as_deref(), Some("policy"));
        assert!(rb.try_recv().is_err());
    }

    #[sqlx::test]
    async fn close_cancel_is_sent_after_the_policy_was_turned_off(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        assert_eq!(sw(&pool, ep).await[0].4.as_deref(), Some("policy"));
    }

    #[sqlx::test]
    async fn an_operators_software_install_is_not_cancelled_at_close(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, OPEN).await;
        // Started by an Operator after the Update Install finished.
        sqlx::query("UPDATE update_installs SET status = 3")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username, status) VALUES ($1, $2, 'h', 'alice', 1)")
            .bind(Uuid::now_v7())
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        let s = sw(&pool, ep).await;
        assert_eq!((s[0].2, s[0].4.clone()), (RUNNING, None));
    }

    #[sqlx::test]
    async fn endpoints_that_cannot_take_part_get_the_update_install_only(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let linux = endpoint_in(&pool, env, "linux", "UTC").await;
        let not_available = windows_ep(&pool, env).await;
        sqlx::query("UPDATE endpoints SET software_updates_state = 1 WHERE id = $1")
            .bind(not_available)
            .execute(&pool)
            .await
            .unwrap();
        let unreported = windows_ep(&pool, env).await;
        sqlx::query("UPDATE endpoints SET software_updates_state = NULL WHERE id = $1")
            .bind(unreported)
            .execute(&pool)
            .await
            .unwrap();
        let old = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let _l = online_v(&sessions, linux, 5);
        let _n = online_v(&sessions, not_available, 5);
        let _u = online_v(&sessions, unreported, 5);
        let _o = online_v(&sessions, old, 4);
        tick(&pool, &sessions, OPEN).await;
        for ep in [linux, not_available, unreported, old] {
            assert!(sw(&pool, ep).await.is_empty());
            assert_eq!(update_installs_of(&pool, ep).await, 1);
        }
    }

    #[sqlx::test]
    async fn each_timezone_gets_its_software_install_in_its_own_window(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        // 02:00 local: Berlin (UTC+2 in June) opens at 00:00 UTC, New York (UTC-4) at 06:00 UTC.
        sqlx::query("UPDATE update_policies SET days = '{1,2,3,4,5,6,7}'")
            .execute(&pool)
            .await
            .unwrap();
        let berlin = windows_ep(&pool, env).await;
        let new_york = windows_ep(&pool, env).await;
        for (ep, tz) in [(berlin, "Europe/Berlin"), (new_york, "America/New_York")] {
            let inv = Inventory {
                timezone: tz.into(),
                os: Some(valencermm_proto::common::v1::OsInfo {
                    family: "windows".into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            sqlx::query("UPDATE inventories SET inventory = $2 WHERE endpoint_id = $1")
                .bind(ep)
                .bind(inv.encode_to_vec())
                .execute(&pool)
                .await
                .unwrap();
        }
        let sessions = Sessions::default();
        let _b = online_v(&sessions, berlin, 5);
        let _n = online_v(&sessions, new_york, 5);
        tick(&pool, &sessions, "2026-06-03T00:30:00Z").await;
        assert_eq!(sw(&pool, berlin).await.len(), 1);
        assert!(sw(&pool, new_york).await.is_empty());
        tick(&pool, &sessions, "2026-06-03T06:30:00Z").await;
        assert_eq!(sw(&pool, new_york).await.len(), 1);
    }

    #[sqlx::test]
    async fn the_setting_is_fixed_when_the_window_opens(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        tick(&pool, &sessions, OPEN).await; // Offline: the row exists, nothing started.
        software_on(&pool, env, false).await;
        let _on = online_v(&sessions, ep, 5);
        tick(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1, "on at opening");
        // Next window: off at opening, then turned on.
        sqlx::query("UPDATE update_installs SET status = 3")
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-10T02:30:00Z").await;
        software_on(&pool, env, true).await;
        tick(&pool, &sessions, "2026-06-10T02:31:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1, "off at opening");
        assert_eq!(update_installs_of(&pool, ep).await, 1);
    }

    /// `tick`, failing instead of hanging when the pass waits for an Agent.
    async fn tick_in_time(pool: &PgPool, sessions: &Sessions, now: &str) -> u64 {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tick(pool, sessions, now),
        )
        .await
        .expect("a pass never waits for an Agent")
    }

    async fn audits_of(pool: &PgPool, ep: Uuid, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE target_id = $1 AND action = $2")
            .bind(ep)
            .bind(action)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn an_agent_that_does_not_read_holds_up_no_other_endpoint(pool: PgPool) {
        let (env, stuck) = endpoint(&pool).await;
        let other = endpoint_in(&pool, env, "linux", "UTC").await;
        let sessions = Sessions::default();
        let (_stuck_rx, _stuck) = online_v(&sessions, stuck, 5);
        let (mut rx, _other) = online_v(&sessions, other, 5);
        sessions.fill(stuck);
        tick_in_time(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, other).await[0].0, STARTED);
        let sent = drain(&mut rx);
        assert!(
            matches!(sent[..], [server_message::Message::UpdateInstall(_)]),
            "got {sent:?}"
        );

        // The stuck one waits for a later pass, and no pass leaves a record.
        for now in ["2026-06-03T02:31:00Z", "2026-06-03T02:32:00Z"] {
            tick_in_time(&pool, &sessions, now).await;
        }
        assert_eq!(runs(&pool, stuck).await, vec![(PENDING, 2, 1, None)]);
        let next: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT next_attempt_at FROM update_policy_runs WHERE endpoint_id = $1",
        )
        .bind(stuck)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(next, None);
        tick_in_time(&pool, &sessions, "2026-06-03T05:00:00Z").await;
        assert_eq!(runs(&pool, stuck).await[0].0, MISSED);
        assert!(installs(&pool, stuck).await.is_empty());
        assert_eq!(audits_of(&pool, stuck, "install_updates").await, 0);
    }

    #[sqlx::test]
    async fn an_agent_that_reads_again_gets_its_update_install(pool: PgPool) {
        let (_, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        sessions.fill(ep);
        tick_in_time(&pool, &sessions, OPEN).await;
        assert_eq!(runs(&pool, ep).await[0].0, PENDING);
        assert!(drain(&mut rx).is_empty());
        tick_in_time(&pool, &sessions, "2026-06-03T02:31:00Z").await;
        assert_eq!(runs(&pool, ep).await[0].0, STARTED);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        assert_eq!(drain(&mut rx).len(), 1);
    }

    #[sqlx::test]
    async fn an_agent_that_does_not_read_gets_no_software_install_rows(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        sessions.fill(ep);
        for now in [OPEN, "2026-06-03T02:31:00Z", "2026-06-03T02:32:00Z"] {
            tick_in_time(&pool, &sessions, now).await;
        }
        assert!(sw(&pool, ep).await.is_empty());
        assert_eq!(update_installs_of(&pool, ep).await, 0);
        assert_eq!(audits_of(&pool, ep, "install_software").await, 0);
        // The same Endpoint gets one once its Agent reads again.
        drain(&mut rx);
        tick_in_time(&pool, &sessions, "2026-06-03T02:33:00Z").await;
        assert_eq!(sw(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn the_window_close_cancel_waits_for_no_agent(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        let stuck = windows_ep(&pool, env).await;
        let other = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (mut stuck_rx, _stuck) = online_v(&sessions, stuck, 5);
        let (mut rx, _other) = online_v(&sessions, other, 5);
        tick(&pool, &sessions, OPEN).await;
        assert_eq!(drain(&mut stuck_rx).len(), 1, "the install request");
        assert_eq!(drain(&mut rx).len(), 1, "the install request");
        sessions.fill(stuck);
        for now in ["2026-06-03T05:00:00Z", "2026-06-03T05:01:00Z"] {
            tick_in_time(&pool, &sessions, now).await;
        }
        let sent = drain(&mut rx);
        assert!(
            matches!(
                sent[..],
                [server_message::Message::SoftwareInstallCancel(_)]
            ),
            "got {sent:?}"
        );
        assert_eq!(sw(&pool, other).await[0].4.as_deref(), Some("policy"));
        assert_eq!(audits_of(&pool, other, "cancel_software_install").await, 1);
        assert_eq!(sw(&pool, stuck).await[0].4, None);
        assert_eq!(audits_of(&pool, stuck, "cancel_software_install").await, 0);

        assert!(drain(&mut stuck_rx).is_empty());
        for now in ["2026-06-03T05:02:00Z", "2026-06-03T05:03:00Z"] {
            tick_in_time(&pool, &sessions, now).await;
        }
        let sent = drain(&mut stuck_rx);
        assert!(
            matches!(
                sent[..],
                [server_message::Message::SoftwareInstallCancel(_)]
            ),
            "got {sent:?}"
        );
        assert_eq!(sw(&pool, stuck).await[0].4.as_deref(), Some("policy"));
        assert_eq!(audits_of(&pool, stuck, "cancel_software_install").await, 1);
    }

    /// Replaces what the Endpoint reports as its timezone (keeping the OS family).
    async fn report_tz(pool: &PgPool, ep: Uuid, family: &str, tz: &str) {
        let inv = Inventory {
            timezone: tz.into(),
            os: Some(valencermm_proto::common::v1::OsInfo {
                family: family.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        sqlx::query(
            "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
             VALUES ($1, clock_timestamp(), clock_timestamp(), $2)",
        )
        .bind(ep)
        .bind(inv.encode_to_vec())
        .execute(pool)
        .await
        .unwrap();
    }

    async fn every_day(pool: &PgPool, env: Uuid, start: &str, hours: i16) {
        sqlx::query(
            "UPDATE update_policies SET days = '{1,2,3,4,5,6,7}', start_time = $2::time,
                                       length_hours = $3 WHERE environment_id = $1",
        )
        .bind(env)
        .bind(start)
        .bind(hours)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn window_starts(pool: &PgPool, ep: Uuid) -> Vec<DateTime<Utc>> {
        sqlx::query_scalar(
            "SELECT window_start FROM update_policy_runs WHERE endpoint_id = $1
             ORDER BY window_start",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// Ends every running Software install and Update Install of the Endpoint.
    async fn finish_all(pool: &PgPool, ep: Uuid) {
        for (id, _, _, _, _) in sw(pool, ep).await {
            software_installs::record_outcome(
                pool,
                ep,
                &SoftwareInstallOutcome {
                    id: id.to_string(),
                    results: vec![SoftwareInstallResult {
                        winget_id: "A.A".into(),
                        kind: SoftwareInstallResultKind::Upgraded as i32,
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
        for (id, _, _) in installs(pool, ep).await {
            let outcome = UpdateInstallOutcome {
                id: id.to_string(),
                kind: UpdateInstallOutcomeKind::Finished as i32,
                ..Default::default()
            };
            update_installs::record_outcome(pool, ep, &outcome)
                .await
                .unwrap();
        }
    }

    /// An Agent that reports a new timezone before every pass for three UTC days still gets at
    /// most one run per local date, each with one Update Install and one Software install.
    #[sqlx::test]
    async fn timezone_churn_opens_one_run_per_local_date(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        software_on(&pool, env, true).await;
        every_day(&pool, env, "02:00", 8).await;
        let ep = windows_ep(&pool, env).await;
        let sessions = Sessions::default();
        let (mut rx, _on) = online_v(&sessions, ep, 5);
        let zones = [
            "Pacific/Honolulu",
            "America/New_York",
            "UTC",
            "Europe/Berlin",
            "Asia/Kolkata",
            "Asia/Tokyo",
            "Pacific/Auckland",
        ];
        let mut now = utc("2026-06-03T00:00:00Z");
        let mut i = 0;
        while now < utc("2026-06-06T00:00:00Z") {
            report_tz(&pool, ep, "windows", zones[i % zones.len()]).await;
            i += 1;
            run_policies(&pool, &sessions, utc("2026-06-01T00:00:00Z"), now)
                .await
                .unwrap();
            while rx.try_recv().is_ok() {}
            finish_all(&pool, ep).await;
            now += Duration::minutes(15);
        }
        let keys: Vec<(NaiveDate,)> = sqlx::query_as(
            "SELECT DISTINCT rollup_local_date FROM update_policy_runs WHERE endpoint_id = $1",
        )
        .bind(ep)
        .fetch_all(&pool)
        .await
        .unwrap();
        let all = runs(&pool, ep).await;
        assert_eq!(keys.len(), all.len(), "no two runs share a local date");
        assert!((2..=3 + 2).contains(&all.len()), "{} runs", all.len());
        let started = all.iter().filter(|r| r.0 == STARTED).count();
        assert!(started >= 2);
        assert_eq!(update_installs_of(&pool, ep).await as usize, started);
        assert_eq!(sw(&pool, ep).await.len(), started);
    }

    #[sqlx::test]
    async fn going_back_to_an_earlier_timezone_does_not_reopen_a_date(pool: PgPool) {
        let (_env, ep) = endpoint(&pool).await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        // 02:00 on 2026-06-03 in Honolulu is 12:00Z, a later instant on the same local date.
        report_tz(&pool, ep, "linux", "Pacific/Honolulu").await;
        tick(&pool, &sessions, "2026-06-03T12:30:00Z").await;
        report_tz(&pool, ep, "linux", "UTC").await;
        tick(&pool, &sessions, "2026-06-03T12:40:00Z").await;
        assert_eq!(runs(&pool, ep).await.len(), 1);
        assert_eq!(installs(&pool, ep).await.len(), 1);
    }

    #[sqlx::test]
    async fn a_fixed_timezone_opens_one_run_a_day_across_a_clock_change(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        every_day(&pool, env, "03:00", 3).await;
        let ep = endpoint_in(&pool, env, "linux", "Europe/Berlin").await;
        let sessions = Sessions::default();
        // Berlin moves from UTC+1 to UTC+2 on 2026-03-29.
        for now in [
            "2026-03-28T02:30:00Z",
            "2026-03-29T01:30:00Z",
            "2026-03-30T01:30:00Z",
        ] {
            for _ in 0..2 {
                run_policies(&pool, &sessions, utc("2026-01-01T00:00:00Z"), utc(now))
                    .await
                    .unwrap();
            }
        }
        assert_eq!(
            window_starts(&pool, ep).await,
            vec![
                utc("2026-03-28T02:00:00Z"),
                utc("2026-03-29T01:00:00Z"),
                utc("2026-03-30T01:00:00Z")
            ]
        );
    }

    #[sqlx::test]
    async fn a_start_time_moved_later_on_a_day_with_a_run_applies_from_the_next_day(pool: PgPool) {
        let env = env_with_policy(&pool).await;
        every_day(&pool, env, "02:00", 3).await;
        let ep = endpoint_in(&pool, env, "linux", "UTC").await;
        let sessions = Sessions::default();
        let _on = online(&sessions, ep);
        tick(&pool, &sessions, OPEN).await;
        sqlx::query("UPDATE update_policies SET start_time = '06:00' WHERE environment_id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-03T06:30:00Z").await;
        assert_eq!(runs(&pool, ep).await.len(), 1);
        assert_eq!(installs(&pool, ep).await.len(), 1);
        tick(&pool, &sessions, "2026-06-04T06:30:00Z").await;
        // A start time changed before that day's window opened gives one run at the new time.
        sqlx::query("UPDATE update_policies SET start_time = '08:00' WHERE environment_id = $1")
            .bind(env)
            .execute(&pool)
            .await
            .unwrap();
        tick(&pool, &sessions, "2026-06-05T02:30:00Z").await;
        tick(&pool, &sessions, "2026-06-05T08:30:00Z").await;
        assert_eq!(
            window_starts(&pool, ep).await,
            vec![
                utc("2026-06-03T02:00:00Z"),
                utc("2026-06-04T06:00:00Z"),
                utc("2026-06-05T08:00:00Z")
            ]
        );
    }

    async fn insert_run(pool: &PgPool, ep: Uuid, start: &str, conflict: &str) -> sqlx::Result<u64> {
        sqlx::query(&format!(
            "INSERT INTO update_policy_runs
                 (endpoint_id, window_start, window_end, state, selection, reboot,
                  rollup_local_date, rollup_start_time, software_updates, run_date)
             VALUES ($1, $2::timestamptz, $2::timestamptz + interval '3 hours', 1, 2, 1,
                     '2026-06-03', '02:00', false, '2026-06-03') {conflict}"
        ))
        .bind(ep)
        .bind(start)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
    }

    #[sqlx::test]
    async fn the_database_allows_one_run_per_endpoint_and_date(pool: PgPool) {
        let (_env, ep) = endpoint(&pool).await;
        let on_conflict = "ON CONFLICT DO NOTHING";
        assert_eq!(
            insert_run(&pool, ep, "2026-06-03T02:00:00Z", on_conflict)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            insert_run(&pool, ep, "2026-06-03T12:00:00Z", on_conflict)
                .await
                .unwrap(),
            0
        );
        let err = insert_run(&pool, ep, "2026-06-03T12:00:00Z", "")
            .await
            .unwrap_err();
        assert!(err.as_database_error().unwrap().is_unique_violation());
    }

    #[sqlx::test(migrations = false)]
    async fn migration_0047_keeps_duplicates_and_blocks_new_ones(pool: PgPool) {
        let mut old = sqlx::migrate!();
        old.migrations = old
            .migrations
            .iter()
            .filter(|m| m.version <= 46)
            .cloned()
            .collect::<Vec<_>>()
            .into();
        old.run(&pool).await.unwrap();
        let env = env_with_policy(&pool).await;
        let (dup, other, open, undated) = (
            endpoint_in(&pool, env, "linux", "UTC").await,
            endpoint_in(&pool, env, "linux", "UTC").await,
            endpoint_in(&pool, env, "linux", "UTC").await,
            endpoint_in(&pool, env, "linux", "UTC").await,
        );
        let stored = Uuid::now_v7();
        // (endpoint, window start, state, update install, local date), all with start time 02:00.
        for (ep, start, state, install, local) in [
            (
                dup,
                "2026-06-03T06:00:00Z",
                PENDING,
                None,
                Some("2026-06-03"),
            ),
            (
                dup,
                "2026-06-03T02:00:00Z",
                STARTED,
                Some(stored),
                Some("2026-06-03"),
            ),
            (undated, "2026-06-03T02:00:00Z", PENDING, None, None),
            (
                other,
                "2026-06-03T02:00:00Z",
                PENDING,
                None,
                Some("2026-06-03"),
            ),
            (open, "2026-06-10T02:00:00Z", PENDING, None, None),
        ] {
            sqlx::query(
                "INSERT INTO update_policy_runs
                     (endpoint_id, window_start, window_end, state, selection, reboot,
                      update_install_id, rollup_local_date, rollup_start_time)
                 VALUES ($1, $2::timestamptz, $2::timestamptz + interval '3 hours', $3, 2, 1, $4,
                         $5::date, CASE WHEN $5::date IS NULL THEN NULL ELSE '02:00'::time END)",
            )
            .bind(ep)
            .bind(start)
            .bind(state)
            .bind(install)
            .bind(local)
            .execute(&pool)
            .await
            .unwrap();
        }
        let snapshot = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT (to_jsonb(r) - 'run_date')::text FROM update_policy_runs r
                 ORDER BY endpoint_id, window_start",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        let before = snapshot().await;
        sqlx::raw_sql(include_str!(
            "../migrations/0047_update_policy_run_per_date.sql"
        ))
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(snapshot().await, before);
        let dated: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as(
            "SELECT endpoint_id, window_start FROM update_policy_runs WHERE run_date IS NOT NULL",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(dated.iter().filter(|d| d.0 == dup).count(), 1);
        assert!(dated.contains(&(dup, utc("2026-06-03T02:00:00Z"))));
        assert!(!dated.iter().any(|d| d.0 == undated));
        assert_eq!(
            insert_run(&pool, dup, "2026-06-03T12:00:00Z", "ON CONFLICT DO NOTHING")
                .await
                .unwrap(),
            0
        );
        // The duplicates still close into one rollup that counts both; a pending row from before
        // the migration with an open window is still retried.
        let sessions = Sessions::default();
        let _on = online(&sessions, open);
        tick(&pool, &sessions, "2026-06-10T02:30:00Z").await;
        let (rollups, counted): (i64, i64) = sqlx::query_as(
            "SELECT count(*), coalesce(sum(succeeded + failed + interrupted + missed
                    + missed_busy + in_progress), 0)::bigint
             FROM update_window_rollups WHERE local_date = '2026-06-03'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((rollups, counted), (1, 3));
        assert_eq!(installs(&pool, open).await.len(), 1);
    }
}
