//! Stores what Agents send over their Sessions.

use chrono::{DateTime, Utc};
use prost::Message;
use serde_json::json;
use sqlx::{Acquire, PgConnection, PgPool, Postgres};
use uuid::Uuid;
use valencermm_proto::agent::v1::{ListKind, ListTooLarge};
use valencermm_proto::common::v1::{
    InstalledSoftware, Inventory, PendingUpdates, RequiredApplicationState, RequiredApplications,
    Sample, ServiceState, ServiceStatus, SoftwareUpdates, SoftwareUpdatesState, WingetSetup,
    WingetState,
};
use valencermm_proto::operator::v1::{ListLimit, UpdateInstallRebootState};

/// Stores the Inventory only if it differs from the latest one (ignoring `collected_at`),
/// and keeps the Endpoint's hostname current. Returns whether a row was written.
pub async fn inventory(pool: &PgPool, endpoint_id: Uuid, inv: &Inventory) -> sqlx::Result<bool> {
    let latest: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT inventory FROM inventories WHERE endpoint_id = $1
         ORDER BY received_at DESC, id DESC LIMIT 1",
    )
    .bind(endpoint_id)
    .fetch_optional(pool)
    .await?;
    let unchanged = latest
        .and_then(|bytes| Inventory::decode(bytes.as_slice()).ok())
        .is_some_and(|prev| without_timestamp(prev) == without_timestamp(inv.clone()));
    if unchanged {
        return Ok(false);
    }

    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO inventories (endpoint_id, collected_at, received_at, inventory)
         VALUES ($1, $2, now(), $3)",
    )
    .bind(endpoint_id)
    .bind(agent_time(inv.collected_at.as_ref()))
    .bind(inv.encode_to_vec())
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE endpoints SET hostname = $2 WHERE id = $1")
        .bind(endpoint_id)
        .bind(&inv.hostname)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Records that a newer list than the stored one was too large, on the Server's clock. The stored
/// list and its dates stay. `winget` is the setup the report carried, for Software updates.
pub async fn too_large<'a>(
    db: impl Acquire<'a, Database = Postgres>,
    endpoint_id: Uuid,
    list: ListKind,
    limit: ListLimit,
    winget: Option<&WingetSetup>,
) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    // A list too large to send or store proves that winget is there and works.
    if list == ListKind::SoftwareUpdates {
        let stored: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT winget_setup FROM endpoints WHERE id = $1 FOR UPDATE")
                .bind(endpoint_id)
                .fetch_one(&mut *tx)
                .await?;
        // The report's own setup is newer than the stored one; without one, correct that.
        let setup = winget_setup(winget).or_else(|| {
            stored
                .and_then(|b| WingetSetup::decode(b.as_slice()).ok())
                .filter(|w| matches!(w.state(), WingetState::TooOld | WingetState::NewEnough))
                .map(|w| {
                    WingetSetup {
                        check_failed: false,
                        ..w
                    }
                    .encode_to_vec()
                })
        });
        sqlx::query("UPDATE endpoints SET winget_setup = $2 WHERE id = $1")
            .bind(endpoint_id)
            .bind(setup)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "INSERT INTO oversized_lists (endpoint_id, list, passed_limit, reported_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (endpoint_id, list) DO UPDATE SET
             passed_limit = EXCLUDED.passed_limit, reported_at = EXCLUDED.reported_at",
    )
    .bind(endpoint_id)
    .bind(list as i16)
    .bind(limit as i16)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The Agent's report that it left a list out. Its size is untrusted, so it is only logged.
pub async fn list_too_large(
    pool: &PgPool,
    endpoint_id: Uuid,
    report: &ListTooLarge,
) -> sqlx::Result<()> {
    let list = report.list();
    if list == ListKind::Unspecified {
        return Ok(());
    }
    eprintln!(
        "endpoint {endpoint_id}: {} of {} bytes too large to send",
        list.as_str_name(),
        report.bytes
    );
    let winget = report.winget.as_ref();
    too_large(pool, endpoint_id, list, ListLimit::AgentSize, winget).await
}

/// Removes the warning, in the transaction that stores a list of that kind.
async fn clear_too_large(
    tx: &mut PgConnection,
    endpoint_id: Uuid,
    list: ListKind,
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM oversized_lists WHERE endpoint_id = $1 AND list = $2")
        .bind(endpoint_id)
        .bind(list as i16)
        .execute(tx)
        .await?;
    Ok(())
}

/// Replaces the Endpoint's pending Updates with a known list: new keys get `first_seen_at = now()`,
/// existing keys keep theirs, keys no longer listed are deleted. An unknown list changes nothing
/// but records the failed check. A known list with no security Update sets `behind_since`.
pub async fn pending_updates(
    pool: &PgPool,
    endpoint_id: Uuid,
    list: &PendingUpdates,
) -> sqlx::Result<()> {
    if !list.known {
        sqlx::query("UPDATE endpoints SET update_check_failed_at = now() WHERE id = $1")
            .bind(endpoint_id)
            .execute(pool)
            .await?;
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    for u in &list.updates {
        sqlx::query(
            "INSERT INTO pending_updates (endpoint_id, install_key, title, security,
                                          installed_version, new_version, severity, advisory_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (endpoint_id, install_key) DO UPDATE SET
                 title = EXCLUDED.title, security = EXCLUDED.security,
                 installed_version = EXCLUDED.installed_version,
                 new_version = EXCLUDED.new_version, severity = EXCLUDED.severity,
                 advisory_id = EXCLUDED.advisory_id",
        )
        .bind(endpoint_id)
        .bind(&u.install_key)
        .bind(&u.title)
        .bind(u.security)
        .bind(&u.installed_version)
        .bind(&u.new_version)
        .bind(&u.severity)
        .bind(&u.advisory_id)
        .execute(&mut *tx)
        .await?;
    }
    let keys: Vec<&str> = list
        .updates
        .iter()
        .map(|u| u.install_key.as_str())
        .collect();
    sqlx::query(
        "DELETE FROM pending_updates WHERE endpoint_id = $1 AND NOT (install_key = ANY($2))",
    )
    .bind(endpoint_id)
    .bind(&keys)
    .execute(&mut *tx)
    .await?;
    let any_security = list.updates.iter().any(|u| u.security == Some(true));
    sqlx::query(
        "UPDATE endpoints SET update_metadata_refreshed_at = $2, update_check_failed_at = NULL,
             behind_since = CASE WHEN $3 THEN behind_since ELSE now() END
         WHERE id = $1",
    )
    .bind(endpoint_id)
    .bind(
        list.metadata_refreshed_at
            .as_ref()
            .map(|t| agent_time(Some(t))),
    )
    .bind(any_security)
    .execute(&mut *tx)
    .await?;
    clear_too_large(&mut tx, endpoint_id, ListKind::PendingUpdates).await?;
    tx.commit().await
}

/// A longer installed software or Software updates list is not stored at all; an install outcome's
/// results are capped at this many.
pub const MAX_SOFTWARE_ITEMS: usize = 20_000;

/// Replaces the Endpoint's installed software with a known list and records when it was
/// reported. An unknown list changes nothing.
pub async fn installed_software(
    pool: &PgPool,
    endpoint_id: Uuid,
    list: &InstalledSoftware,
) -> sqlx::Result<()> {
    if !list.known {
        return Ok(());
    }
    let items = &list.items;
    if items.len() > MAX_SOFTWARE_ITEMS {
        eprintln!(
            "endpoint {endpoint_id}: installed software list of {} entries not stored",
            items.len()
        );
        let list = ListKind::InstalledSoftware;
        return too_large(pool, endpoint_id, list, ListLimit::ServerEntries, None).await;
    }
    let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    let versions: Vec<&str> = items.iter().map(|i| i.version.as_str()).collect();
    let publishers: Vec<Option<&str>> = items.iter().map(|i| i.publisher.as_deref()).collect();
    let archs: Vec<Option<&str>> = items.iter().map(|i| i.architecture.as_deref()).collect();
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM installed_software WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO installed_software (endpoint_id, name, version, publisher, architecture)
         SELECT $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[])",
    )
    .bind(endpoint_id)
    .bind(&names)
    .bind(&versions)
    .bind(&publishers)
    .bind(&archs)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE endpoints SET software_reported_at = now() WHERE id = $1")
        .bind(endpoint_id)
        .execute(&mut *tx)
        .await?;
    clear_too_large(&mut tx, endpoint_id, ListKind::InstalledSoftware).await?;
    tx.commit().await
}

/// Replaces the Endpoint's stored Required application states with the report, keeping only the
/// ids on its Environment's list now (the list row is locked, so a change waits for this).
pub async fn required_applications(
    pool: &PgPool,
    endpoint_id: Uuid,
    report: &RequiredApplications,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    let listed: Vec<String> = sqlx::query_scalar(
        "SELECT r.ids FROM endpoints e
         JOIN environment_required_applications r
           ON r.environment_id = e.environment_id AND r.package_manager = 'winget'
         WHERE e.id = $1 FOR SHARE OF r",
    )
    .bind(endpoint_id)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or_default();
    let (ids, states): (Vec<&str>, Vec<i32>) = report
        .items
        .iter()
        .filter(|i| listed.contains(&i.id) && i.state() != RequiredApplicationState::Unspecified)
        .map(|i| (i.id.as_str(), i.state))
        .unzip();
    // Ids the Agent did not reach keep their earlier state; ids off the list lose it.
    sqlx::query(
        "DELETE FROM endpoint_required_applications
         WHERE endpoint_id = $1 AND winget_id <> ALL($2::text[])",
    )
    .bind(endpoint_id)
    .bind(&listed)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO endpoint_required_applications (endpoint_id, winget_id, state)
         SELECT DISTINCT ON (id) $1, id, state FROM UNNEST($2::text[], $3::int[]) AS u (id, state)
         ON CONFLICT (endpoint_id, winget_id) DO UPDATE SET state = EXCLUDED.state, checked_at = now()",
    )
    .bind(endpoint_id)
    .bind(&ids)
    .bind(&states)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The encoded winget setup to store, or None when the report has none worth keeping.
fn winget_setup(winget: Option<&WingetSetup>) -> Option<Vec<u8>> {
    let mut winget = winget
        .filter(|w| {
            w.check_failed
                || !matches!(
                    WingetState::try_from(w.state),
                    Err(_) | Ok(WingetState::Unspecified)
                )
        })?
        .clone();
    winget.version = winget.version.chars().take(64).collect();
    Some(winget.encode_to_vec())
}

/// Updates the Endpoint's Software updates to a known list (keeping the first-seen time of ids
/// still listed), or clears them when winget is not
/// available, and records the state and when the Agent collected it.
pub async fn software_updates<'a>(
    db: impl Acquire<'a, Database = Postgres>,
    endpoint_id: Uuid,
    list: &SoftwareUpdates,
) -> sqlx::Result<()> {
    let state = list.state();
    if state == SoftwareUpdatesState::Unspecified {
        // A failed check changes only winget's setup; the last good list stays.
        if list.winget.as_ref().is_some_and(|w| w.check_failed) {
            let mut tx = db.begin().await?;
            sqlx::query("UPDATE endpoints SET winget_setup = $2 WHERE id = $1")
                .bind(endpoint_id)
                .bind(winget_setup(list.winget.as_ref()))
                .execute(&mut *tx)
                .await?;
            clear_too_large(&mut tx, endpoint_id, ListKind::SoftwareUpdates).await?;
            tx.commit().await?;
        }
        return Ok(());
    }
    if state == SoftwareUpdatesState::Known && list.items.len() > MAX_SOFTWARE_ITEMS {
        eprintln!(
            "endpoint {endpoint_id}: Software updates list of {} entries not stored",
            list.items.len()
        );
        let winget = list.winget.as_ref();
        let list = ListKind::SoftwareUpdates;
        return too_large(db, endpoint_id, list, ListLimit::ServerEntries, winget).await;
    }
    let items = if state == SoftwareUpdatesState::Known {
        &list.items[..]
    } else {
        &[]
    };
    let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    let installed: Vec<&str> = items.iter().map(|i| i.installed.as_str()).collect();
    let available: Vec<&str> = items.iter().map(|i| i.available.as_str()).collect();
    let sources: Vec<&str> = items.iter().map(|i| i.source.as_str()).collect();
    let mut tx = db.begin().await?;
    // Ids not listed go; a listed id keeps its first_seen_at, so a returning id starts again.
    // NOT IN over the unnested list stays fast under a generic plan; the ids are never null.
    sqlx::query(
        "DELETE FROM software_updates
         WHERE endpoint_id = $1 AND winget_id NOT IN (SELECT unnest($2::text[]))",
    )
    .bind(endpoint_id)
    .bind(&ids)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO software_updates (endpoint_id, winget_id, name, installed, available, source)
         SELECT DISTINCT ON (id) $1, * FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
             AS u (id, name, installed, available, source)
         ON CONFLICT (endpoint_id, winget_id) DO UPDATE SET
             name = EXCLUDED.name, installed = EXCLUDED.installed,
             available = EXCLUDED.available, source = EXCLUDED.source",
    )
    .bind(endpoint_id)
    .bind(&ids)
    .bind(&names)
    .bind(&installed)
    .bind(&available)
    .bind(&sources)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE endpoints SET software_updates_state = $2, software_updates_collected_at = $3,
             winget_setup = $4
         WHERE id = $1",
    )
    .bind(endpoint_id)
    .bind(state as i32)
    .bind(agent_time(list.collected_at.as_ref()))
    .bind(winget_setup(list.winget.as_ref()))
    .execute(&mut *tx)
    .await?;
    clear_too_large(&mut tx, endpoint_id, ListKind::SoftwareUpdates).await?;
    tx.commit().await
}

pub async fn sample(pool: &PgPool, endpoint_id: Uuid, s: &Sample) -> sqlx::Result<()> {
    let disks: Vec<_> = s
        .disks
        .iter()
        .map(|d| {
            json!({
                "name": d.name,
                "used_bytes": d.used_bytes,
                "read_bytes_per_sec": d.read_bytes_per_sec,
                "write_bytes_per_sec": d.write_bytes_per_sec,
            })
        })
        .collect();
    let interfaces: Vec<_> = s
        .interfaces
        .iter()
        .map(|i| {
            json!({
                "name": i.name,
                "rx_bytes_per_sec": i.rx_bytes_per_sec,
                "tx_bytes_per_sec": i.tx_bytes_per_sec,
                "link_speed_bps": i.link_speed_bps, // null when unknown
            })
        })
        .collect();
    sqlx::query(
        "INSERT INTO samples (endpoint_id, collected_at, received_at, cpu_usage_percent,
                              memory_used_bytes, memory_total_bytes, disks, interfaces)
         VALUES ($1, $2, now(), $3, $4, $5, $6, $7)",
    )
    .bind(endpoint_id)
    .bind(agent_time(s.collected_at.as_ref()))
    .bind(s.cpu_usage_percent)
    .bind(to_bigint(s.memory_used_bytes))
    .bind(to_bigint(s.memory_total_bytes))
    .bind(json!(disks))
    .bind(json!(interfaces))
    .execute(pool)
    .await?;
    services(pool, endpoint_id, &s.services).await
}

/// Keeps the latest state of each watched service the Sample reports and counts consecutive
/// stopped reports. Names off the Endpoint's watch list are ignored, and dropped if stored.
async fn services(pool: &PgPool, endpoint_id: Uuid, states: &[ServiceState]) -> sqlx::Result<()> {
    let (names, statuses): (Vec<&str>, Vec<i16>) = states
        .iter()
        .filter(|s| {
            (ServiceStatus::Running as i32..=ServiceStatus::NotFound as i32).contains(&s.status)
        })
        .map(|s| (s.name.as_str(), s.status as i16))
        .unzip();
    sqlx::query(
        "WITH watched AS (
             SELECT endpoint_watched_services($1) AS names),
         gone AS (
             DELETE FROM endpoint_services
             WHERE endpoint_id = $1 AND name <> ALL (SELECT unnest(names) FROM watched))
         INSERT INTO endpoint_services (endpoint_id, name, status, down_reports, reported_at)
         SELECT DISTINCT ON (t.name) $1, t.name, t.status, (t.status = 2)::int, now()
         FROM unnest($2::text[], $3::smallint[]) AS t(name, status)
         WHERE t.name = ANY (SELECT unnest(names) FROM watched)
         ON CONFLICT (endpoint_id, name) DO UPDATE SET status = excluded.status,
             down_reports = CASE WHEN excluded.status = 2
                                 THEN endpoint_services.down_reports + 1 ELSE 0 END,
             reported_at = excluded.reported_at",
    )
    .bind(endpoint_id)
    .bind(names)
    .bind(statuses)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch_last_seen(pool: &PgPool, endpoint_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE endpoints SET last_seen_at = now() WHERE id = $1")
        .bind(endpoint_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Stores the boot time from a Hello; the latest Session wins. A later boot clears the reboot
/// signal.
pub async fn set_boot_time(
    pool: &PgPool,
    endpoint_id: Uuid,
    boot_time: DateTime<Utc>,
) -> sqlx::Result<()> {
    // A boot after the signal was stored means the reboot happened: the signal is stale.
    sqlx::query(
        "UPDATE endpoints SET boot_time = $1,
             reboot_required = CASE WHEN $1 > reboot_required_since THEN NULL ELSE reboot_required END,
             reboot_required_since = CASE WHEN $1 > reboot_required_since THEN NULL ELSE reboot_required_since END
         WHERE id = $2",
    )
        .bind(boot_time)
        .bind(endpoint_id)
        .execute(pool)
        .await?;
    // Both clocks are the Agent's. Rows already Back or Reboot failed stay final.
    sqlx::query(
        "UPDATE update_installs SET reboot_state = $3, reboot_state_at = now()
         WHERE endpoint_id = $1 AND reboot_state IN ($4, $5) AND finished_at < $2",
    )
    .bind(endpoint_id)
    .bind(boot_time)
    .bind(UpdateInstallRebootState::Back as i16)
    .bind(UpdateInstallRebootState::Rebooting as i16)
    .bind(UpdateInstallRebootState::NotBack as i16)
    .execute(pool)
    .await?;
    Ok(())
}

fn without_timestamp(mut inv: Inventory) -> Inventory {
    inv.collected_at = None;
    inv
}

/// The Agent's timestamp; falls back to now if the Agent omitted or garbled it.
pub fn agent_time(ts: Option<&prost_types::Timestamp>) -> DateTime<Utc> {
    ts.and_then(|t| DateTime::from_timestamp(t.seconds, u32::try_from(t.nanos).ok()?))
        .unwrap_or_else(Utc::now)
}

fn to_bigint(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use valencermm_proto::common::v1::{
        PendingUpdate, RebootRequired, SoftwareItem, UpdateInstallOutcome, UpdateInstallOutcomeKind,
    };

    async fn endpoint(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, $1::text)")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        ep
    }

    fn list(updates: &[(&str, &str)]) -> PendingUpdates {
        PendingUpdates {
            known: true,
            updates: updates
                .iter()
                .map(|(key, version)| PendingUpdate {
                    install_key: key.to_string(),
                    title: key.to_string(),
                    new_version: version.to_string(),
                    ..Default::default()
                })
                .collect(),
            metadata_refreshed_at: None,
        }
    }

    async fn rows(pool: &PgPool, ep: Uuid) -> Vec<(String, String, DateTime<Utc>)> {
        sqlx::query_as(
            "SELECT install_key, new_version, first_seen_at FROM pending_updates
             WHERE endpoint_id = $1 ORDER BY install_key",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn first_seen_is_kept_across_reports_and_a_version_bump(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        let first = rows(&pool, ep).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "2")]))
            .await
            .unwrap();
        let second = rows(&pool, ep).await;
        assert_eq!(first[0], second[0], "same report keeps the row");
        assert_eq!(second[1].1, "2", "the version updates");
        assert_eq!(first[1].2, second[1].2, "first seen survives the bump");
    }

    #[sqlx::test]
    async fn an_update_no_longer_listed_is_deleted(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &list(&[("vim", "1")]))
            .await
            .unwrap();
        let keys: Vec<_> = rows(&pool, ep).await.into_iter().map(|r| r.0).collect();
        assert_eq!(keys, ["vim"]);
    }

    #[sqlx::test]
    async fn an_unknown_report_keeps_the_last_list_and_refresh_time(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let mut known = list(&[("curl", "1")]);
        known.metadata_refreshed_at = Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        });
        pending_updates(&pool, ep, &known).await.unwrap();
        let before = rows(&pool, ep).await;
        pending_updates(&pool, ep, &PendingUpdates::default())
            .await
            .unwrap();
        assert_eq!(rows(&pool, ep).await, before);
        let refreshed: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT update_metadata_refreshed_at FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(refreshed.unwrap().timestamp(), 1_700_000_000);
    }

    #[sqlx::test]
    async fn a_known_empty_list_deletes_all_rows(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1"), ("vim", "1")]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &list(&[])).await.unwrap();
        assert!(rows(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn a_list_adds_no_inventory_row_and_goes_with_its_endpoint(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &list(&[("curl", "1")]))
            .await
            .unwrap();
        let inventories: i64 = sqlx::query_scalar("SELECT count(*) FROM inventories")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(inventories, 0);
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(ep)
            .execute(&pool)
            .await
            .unwrap();
        assert!(rows(&pool, ep).await.is_empty(), "cascade");
    }

    fn software(names: &[(&str, &str)]) -> InstalledSoftware {
        InstalledSoftware {
            known: true,
            items: names
                .iter()
                .map(|(name, version)| SoftwareItem {
                    name: name.to_string(),
                    version: version.to_string(),
                    publisher: Some("Acme".into()),
                    architecture: None,
                })
                .collect(),
            collected_at: None,
        }
    }

    async fn software_rows(pool: &PgPool, ep: Uuid) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as(
            "SELECT name, version, publisher FROM installed_software
             WHERE endpoint_id = $1 ORDER BY name, version",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn software_reported_at(pool: &PgPool, ep: Uuid) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT software_reported_at FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_known_software_list_replaces_the_last_one(pool: PgPool) {
        let ep = endpoint(&pool).await;
        assert!(software_reported_at(&pool, ep).await.is_none());
        installed_software(
            &pool,
            ep,
            &software(&[("curl", "1"), ("vim", "1"), ("vim", "2")]),
        )
        .await
        .unwrap();
        assert_eq!(software_rows(&pool, ep).await.len(), 3);
        assert!(software_reported_at(&pool, ep).await.is_some());
        installed_software(&pool, ep, &software(&[("vim", "3")]))
            .await
            .unwrap();
        assert_eq!(
            software_rows(&pool, ep).await,
            [("vim".to_string(), "3".to_string(), Some("Acme".to_string()))]
        );
        installed_software(&pool, ep, &software(&[])).await.unwrap();
        assert!(software_rows(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn required_applications_report_replaces_state_for_listed_ids_only(pool: PgPool) {
        use valencermm_proto::common::v1::RequiredApplication;
        let ep = endpoint(&pool).await;
        sqlx::query(
            "INSERT INTO environment_required_applications (environment_id, package_manager, ids)
             SELECT environment_id, 'winget', '{A.A,B.B}' FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .execute(&pool)
        .await
        .unwrap();
        let report = |items: &[(&str, RequiredApplicationState)]| RequiredApplications {
            items: items
                .iter()
                .map(|(id, s)| RequiredApplication {
                    id: id.to_string(),
                    state: *s as i32,
                })
                .collect(),
        };
        let stored = || async {
            sqlx::query_as::<_, (String, i32)>(
                "SELECT winget_id, state FROM endpoint_required_applications
                 WHERE endpoint_id = $1 ORDER BY winget_id",
            )
            .bind(ep)
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        required_applications(
            &pool,
            ep,
            &report(&[
                ("A.A", RequiredApplicationState::Present),
                ("C.C", RequiredApplicationState::Missing),
            ]),
        )
        .await
        .unwrap();
        assert_eq!(stored().await, [("A.A".to_string(), 1)]);
        required_applications(
            &pool,
            ep,
            &report(&[("B.B", RequiredApplicationState::Unknown)]),
        )
        .await
        .unwrap();
        assert_eq!(
            stored().await,
            [("A.A".to_string(), 1), ("B.B".to_string(), 3)]
        );
        // An empty report (the limit cut everything off) keeps the earlier state.
        required_applications(&pool, ep, &report(&[]))
            .await
            .unwrap();
        assert_eq!(stored().await.len(), 2);
        // A later report replaces an id's state.
        required_applications(
            &pool,
            ep,
            &report(&[("A.A", RequiredApplicationState::Missing)]),
        )
        .await
        .unwrap();
        assert_eq!(
            stored().await,
            [("A.A".to_string(), 2), ("B.B".to_string(), 3)]
        );
        // An id no longer on the list loses its state even when not reported.
        sqlx::query("UPDATE environment_required_applications SET ids = '{B.B}'")
            .execute(&pool)
            .await
            .unwrap();
        required_applications(&pool, ep, &report(&[]))
            .await
            .unwrap();
        assert_eq!(stored().await, [("B.B".to_string(), 3)]);
    }

    fn updates(state: SoftwareUpdatesState, ids: &[&str]) -> SoftwareUpdates {
        SoftwareUpdates {
            state: state as i32,
            items: ids
                .iter()
                .map(|id| valencermm_proto::common::v1::SoftwareUpdate {
                    id: id.to_string(),
                    name: "App".into(),
                    installed: "1".into(),
                    available: "2".into(),
                    source: "winget".into(),
                })
                .collect(),
            winget: None,
            collected_at: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 0,
            }),
        }
    }

    async fn update_rows(pool: &PgPool, ep: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT winget_id FROM software_updates WHERE endpoint_id = $1 ORDER BY winget_id",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn a_formula_and_a_cask_sharing_a_name_are_both_kept(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let list = updates(SoftwareUpdatesState::Known, &["docker", "cask/docker"]);
        software_updates(&pool, ep, &list).await.unwrap();
        assert_eq!(update_rows(&pool, ep).await, ["cask/docker", "docker"]);
    }

    async fn updates_state(pool: &PgPool, ep: Uuid) -> (Option<i32>, Option<DateTime<Utc>>) {
        sqlx::query_as(
            "SELECT software_updates_state, software_updates_collected_at FROM endpoints
             WHERE id = $1",
        )
        .bind(ep)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn software_updates_are_stored_replaced_and_cleared(pool: PgPool) {
        let ep = endpoint(&pool).await;
        assert_eq!(updates_state(&pool, ep).await, (None, None));
        software_updates(
            &pool,
            ep,
            &updates(SoftwareUpdatesState::Known, &["A.A", "B.B"]),
        )
        .await
        .unwrap();
        assert_eq!(update_rows(&pool, ep).await, ["A.A", "B.B"]);
        let (state, at) = updates_state(&pool, ep).await;
        assert_eq!(state, Some(SoftwareUpdatesState::Known as i32));
        assert_eq!(at.unwrap().timestamp(), 1_700_000_000);

        software_updates(&pool, ep, &updates(SoftwareUpdatesState::Known, &["C.C"]))
            .await
            .unwrap();
        assert_eq!(update_rows(&pool, ep).await, ["C.C"]);

        software_updates(
            &pool,
            ep,
            &updates(SoftwareUpdatesState::NotAvailable, &["D.D"]),
        )
        .await
        .unwrap();
        assert!(update_rows(&pool, ep).await.is_empty());
        assert_eq!(
            updates_state(&pool, ep).await.0,
            Some(SoftwareUpdatesState::NotAvailable as i32)
        );
    }

    #[sqlx::test]
    async fn software_updates_keep_first_seen_until_the_id_leaves(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let first_seen = |id: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_as::<_, (DateTime<Utc>, String)>(
                    "SELECT first_seen_at, available FROM software_updates
                     WHERE endpoint_id = $1 AND winget_id = $2",
                )
                .bind(ep)
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap()
            }
        };
        let known = |ids: &[&str]| updates(SoftwareUpdatesState::Known, ids);
        software_updates(&pool, ep, &known(&["A.A", "B.B"]))
            .await
            .unwrap();
        sqlx::query("UPDATE software_updates SET first_seen_at = now() - interval '10 days'")
            .execute(&pool)
            .await
            .unwrap();
        let (old, _) = first_seen("A.A").await.unwrap();
        // A newer available version of a listed id keeps the time; the id left out is deleted.
        let mut newer = known(&["A.A"]);
        newer.items[0].available = "3".into();
        software_updates(&pool, ep, &newer).await.unwrap();
        assert_eq!(first_seen("A.A").await.unwrap(), (old, "3".to_string()));
        assert!(first_seen("B.B").await.is_none());
        // A returning id starts again.
        software_updates(&pool, ep, &known(&["A.A", "B.B"]))
            .await
            .unwrap();
        assert!(first_seen("B.B").await.unwrap().0 > old);
        assert_eq!(first_seen("A.A").await.unwrap().0, old);
        // Not available clears every row; the id then starts again.
        software_updates(&pool, ep, &updates(SoftwareUpdatesState::NotAvailable, &[]))
            .await
            .unwrap();
        assert!(first_seen("A.A").await.is_none());
        software_updates(&pool, ep, &known(&["A.A"])).await.unwrap();
        assert!(first_seen("A.A").await.unwrap().0 > old);
    }

    #[sqlx::test]
    async fn an_unknown_software_list_keeps_the_last_one(pool: PgPool) {
        let ep = endpoint(&pool).await;
        installed_software(&pool, ep, &software(&[("curl", "1")]))
            .await
            .unwrap();
        let reported = software_reported_at(&pool, ep).await;
        installed_software(&pool, ep, &InstalledSoftware::default())
            .await
            .unwrap();
        assert_eq!(software_rows(&pool, ep).await.len(), 1);
        assert_eq!(software_reported_at(&pool, ep).await, reported);
    }

    #[sqlx::test]
    async fn an_installed_software_list_over_the_limit_is_not_stored(pool: PgPool) {
        let (ep, fresh) = (endpoint(&pool).await, endpoint(&pool).await);
        let names: Vec<String> = (0..=MAX_SOFTWARE_ITEMS)
            .map(|i| format!("pkg{i}"))
            .collect();
        let refs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "1")).collect();
        installed_software(&pool, ep, &software(&refs[..MAX_SOFTWARE_ITEMS]))
            .await
            .unwrap();
        let rows = software_rows(&pool, ep).await;
        assert_eq!(rows.len(), MAX_SOFTWARE_ITEMS);
        let reported = software_reported_at(&pool, ep).await;
        let over: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "2")).collect();
        for e in [ep, fresh] {
            installed_software(&pool, e, &software(&over))
                .await
                .unwrap();
        }
        assert_eq!(software_rows(&pool, ep).await, rows);
        assert_eq!(software_reported_at(&pool, ep).await, reported);
        assert!(software_rows(&pool, fresh).await.is_empty());
        assert_eq!(software_reported_at(&pool, fresh).await, None);
    }

    #[sqlx::test]
    async fn a_software_updates_list_over_the_limit_is_not_stored(pool: PgPool) {
        let (ep, fresh) = (endpoint(&pool).await, endpoint(&pool).await);
        let ids: Vec<String> = (0..MAX_SOFTWARE_ITEMS * 2 + 1)
            .map(|i| format!("A.{i}"))
            .collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let (first, over) = refs.split_at(MAX_SOFTWARE_ITEMS);
        let setup = |version: &str| {
            Some(WingetSetup {
                state: WingetState::NewEnough as i32,
                version: version.into(),
                ..Default::default()
            })
        };
        let stored = |ep: Uuid| {
            let pool = pool.clone();
            async move {
                let rows: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
                    "SELECT winget_id, first_seen_at FROM software_updates
                     WHERE endpoint_id = $1 ORDER BY winget_id",
                )
                .bind(ep)
                .fetch_all(&pool)
                .await
                .unwrap();
                let winget: Option<Vec<u8>> =
                    sqlx::query_scalar("SELECT winget_setup FROM endpoints WHERE id = $1")
                        .bind(ep)
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                (rows, updates_state(&pool, ep).await, winget)
            }
        };
        let mut list = updates(SoftwareUpdatesState::Known, first);
        list.winget = setup("1.0");
        software_updates(&pool, ep, &list).await.unwrap();
        let before = stored(ep).await;
        assert_eq!(before.0.len(), MAX_SOFTWARE_ITEMS);

        let mut list = updates(SoftwareUpdatesState::Known, over);
        list.winget = setup("2.0");
        list.collected_at = Some(prost_types::Timestamp {
            seconds: 1_800_000_000,
            nanos: 0,
        });
        for e in [ep, fresh] {
            software_updates(&pool, e, &list).await.unwrap();
        }
        // The list and its dates stay; the setup is the report's own.
        let reported = setup("2.0").map(|w| w.encode_to_vec());
        assert_eq!(stored(ep).await, (before.0, before.1, reported.clone()));
        assert_eq!(stored(fresh).await, (vec![], (None, None), reported));
    }

    fn security_list(updates: &[(&str, &str, bool)]) -> PendingUpdates {
        let mut l = list(&[]);
        l.updates = updates
            .iter()
            .map(|(key, version, security)| PendingUpdate {
                install_key: key.to_string(),
                title: key.to_string(),
                new_version: version.to_string(),
                security: Some(*security),
                ..Default::default()
            })
            .collect();
        l
    }

    async fn marks(pool: &PgPool, ep: Uuid) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
        sqlx::query_as("SELECT behind_since, update_check_failed_at FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn behind_since_tracks_the_last_list_without_security_updates(pool: PgPool) {
        let ep = endpoint(&pool).await;
        assert_eq!(marks(&pool, ep).await, (None, None), "never known");
        pending_updates(&pool, ep, &security_list(&[("curl", "1", true)]))
            .await
            .unwrap();
        assert_eq!(
            marks(&pool, ep).await.0,
            None,
            "security pending from the start"
        );
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        let since = marks(&pool, ep)
            .await
            .0
            .expect("set by a list with no security Update");
        pending_updates(&pool, ep, &security_list(&[("curl", "1", true)]))
            .await
            .unwrap();
        pending_updates(&pool, ep, &security_list(&[("curl", "2", true)]))
            .await
            .unwrap();
        assert_eq!(
            marks(&pool, ep).await.0,
            Some(since),
            "kept across versions"
        );
    }

    #[sqlx::test]
    async fn unknown_list_records_only_the_failure_until_a_known_list(pool: PgPool) {
        let ep = endpoint(&pool).await;
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        let (since, _) = marks(&pool, ep).await;
        pending_updates(&pool, ep, &PendingUpdates::default())
            .await
            .unwrap();
        let (kept, failed) = marks(&pool, ep).await;
        assert_eq!(kept, since);
        assert!(failed.is_some());
        pending_updates(&pool, ep, &security_list(&[("vim", "1", false)]))
            .await
            .unwrap();
        assert_eq!(marks(&pool, ep).await.1, None);
    }

    async fn outcome_with(pool: &PgPool, ep: Uuid, signal: RebootRequired) {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                          selection, reboot, status)
             VALUES ($1, $2, 'h', 'x', 1, 1, 1)",
        )
        .bind(id)
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        let outcome = UpdateInstallOutcome {
            id: id.to_string(),
            kind: UpdateInstallOutcomeKind::Finished as i32,
            reboot_required: signal as i32,
            ..Default::default()
        };
        crate::update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
        // A resend changes nothing.
        crate::update_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
    }

    async fn signal(pool: &PgPool, ep: Uuid) -> (Option<i16>, Option<DateTime<Utc>>) {
        sqlx::query_as("SELECT reboot_required, reboot_required_since FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn a_later_outcome_replaces_the_reboot_signal(pool: PgPool) {
        let ep = endpoint(&pool).await;
        outcome_with(&pool, ep, RebootRequired::Yes).await;
        let (yes, first) = signal(&pool, ep).await;
        assert_eq!(yes, Some(RebootRequired::Yes as i16));
        outcome_with(&pool, ep, RebootRequired::No).await;
        let (no, second) = signal(&pool, ep).await;
        assert_eq!(no, Some(RebootRequired::No as i16));
        assert!(second > first);
    }

    #[sqlx::test]
    async fn only_a_later_boot_clears_the_reboot_signal(pool: PgPool) {
        let ep = endpoint(&pool).await;
        outcome_with(&pool, ep, RebootRequired::Yes).await;
        let since = signal(&pool, ep).await.1.unwrap();
        for boot in [since, since - chrono::Duration::hours(1)] {
            set_boot_time(&pool, ep, boot).await.unwrap();
            assert_eq!(signal(&pool, ep).await, (Some(1), Some(since)));
        }
        set_boot_time(&pool, ep, since + chrono::Duration::seconds(1))
            .await
            .unwrap();
        assert_eq!(signal(&pool, ep).await, (None, None));
    }

    /// An Update Install finished an hour ago with the given reboot state.
    async fn install_in(pool: &PgPool, ep: Uuid, state: UpdateInstallRebootState) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                 selection, reboot, status, finished_at, reboot_state)
             VALUES ($1, $2, 'h', 'op', 1, 1, 3, now() - interval '1 hour', $3)",
        )
        .bind(id)
        .bind(ep)
        .bind(state as i16)
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn reboot_state_of(pool: &PgPool, id: Uuid) -> (i16, bool) {
        sqlx::query_as(
            "SELECT reboot_state, reboot_state_at IS NOT NULL FROM update_installs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn reboot_hello_with_a_later_boot_marks_installs_back(pool: PgPool) {
        use UpdateInstallRebootState as S;
        let ep = endpoint(&pool).await;
        let rebooting = install_in(&pool, ep, S::Rebooting).await;
        let not_back = install_in(&pool, ep, S::NotBack).await;
        let failed = install_in(&pool, ep, S::RebootFailed).await;
        let not_needed = install_in(&pool, ep, S::NotNeeded).await;
        let unknown = install_in(&pool, ep, S::Unknown).await;
        // Older than the install's finish: nothing changes.
        set_boot_time(&pool, ep, Utc::now() - chrono::Duration::hours(2))
            .await
            .unwrap();
        assert_eq!(
            reboot_state_of(&pool, rebooting).await,
            (S::Rebooting as i16, false)
        );
        assert_eq!(
            reboot_state_of(&pool, not_back).await,
            (S::NotBack as i16, false)
        );
        set_boot_time(&pool, ep, Utc::now()).await.unwrap();
        assert_eq!(
            reboot_state_of(&pool, rebooting).await,
            (S::Back as i16, true)
        );
        assert_eq!(
            reboot_state_of(&pool, not_back).await,
            (S::Back as i16, true)
        );
        assert_eq!(
            reboot_state_of(&pool, failed).await.0,
            S::RebootFailed as i16
        );
        assert_eq!(
            reboot_state_of(&pool, not_needed).await.0,
            S::NotNeeded as i16
        );
        assert_eq!(reboot_state_of(&pool, unknown).await.0, S::Unknown as i16);
    }

    /// (list, limit) of each warning the Endpoint has.
    async fn warnings(pool: &PgPool, ep: Uuid) -> Vec<(i16, i16)> {
        sqlx::query_as(
            "SELECT list, passed_limit FROM oversized_lists WHERE endpoint_id = $1 ORDER BY list",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    fn warning(list: ListKind, limit: ListLimit) -> (i16, i16) {
        (list as i16, limit as i16)
    }

    async fn report_too_large(pool: &PgPool, ep: Uuid, list: ListKind) {
        let report = ListTooLarge {
            list: list.into(),
            bytes: u64::MAX,
            winget: None,
        };
        list_too_large(pool, ep, &report).await.unwrap();
    }

    /// The Endpoint's row and list rows, as text.
    async fn stored(pool: &PgPool, ep: Uuid) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT row_to_json(e)::text FROM endpoints e WHERE id = $1
             UNION ALL SELECT row_to_json(p)::text FROM pending_updates p WHERE endpoint_id = $1
             UNION ALL SELECT row_to_json(i)::text FROM installed_software i WHERE endpoint_id = $1
             UNION ALL SELECT row_to_json(s)::text FROM software_updates s WHERE endpoint_id = $1",
        )
        .bind(ep)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    const LISTS: [ListKind; 3] = [
        ListKind::PendingUpdates,
        ListKind::InstalledSoftware,
        ListKind::SoftwareUpdates,
    ];

    async fn store_each(pool: &PgPool, ep: Uuid, which: ListKind) {
        match which {
            ListKind::PendingUpdates => pending_updates(pool, ep, &list(&[("k", "1")])).await,
            ListKind::InstalledSoftware => {
                installed_software(pool, ep, &software(&[("curl", "1")])).await
            }
            _ => software_updates(pool, ep, &updates(SoftwareUpdatesState::Known, &["A.A"])).await,
        }
        .unwrap();
    }

    #[sqlx::test]
    async fn a_too_large_report_sets_that_lists_warning_and_changes_nothing_else(pool: PgPool) {
        let ep = endpoint(&pool).await;
        for which in LISTS {
            store_each(&pool, ep, which).await;
        }
        let before = stored(&pool, ep).await;
        let now = Utc::now();
        let compliance = crate::compliance::load(&pool, &[ep], now).await.unwrap();
        for which in LISTS {
            sqlx::query("DELETE FROM oversized_lists")
                .execute(&pool)
                .await
                .unwrap();
            report_too_large(&pool, ep, which).await;
            assert_eq!(
                warnings(&pool, ep).await,
                [warning(which, ListLimit::AgentSize)]
            );
            assert_eq!(stored(&pool, ep).await, before);
        }
        assert_eq!(
            crate::compliance::load(&pool, &[ep], now).await.unwrap(),
            compliance
        );
        // An unknown list is ignored.
        sqlx::query("DELETE FROM oversized_lists")
            .execute(&pool)
            .await
            .unwrap();
        let unknown = ListTooLarge {
            list: 9,
            bytes: 1,
            winget: None,
        };
        list_too_large(&pool, ep, &unknown).await.unwrap();
        assert!(warnings(&pool, ep).await.is_empty());
    }

    #[sqlx::test]
    async fn a_list_over_the_entry_limit_sets_the_servers_warning(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let names: Vec<String> = (0..=MAX_SOFTWARE_ITEMS).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let items: Vec<_> = refs.iter().map(|n| (*n, "1")).collect();
        installed_software(&pool, ep, &software(&items))
            .await
            .unwrap();
        software_updates(&pool, ep, &updates(SoftwareUpdatesState::Known, &refs))
            .await
            .unwrap();
        assert_eq!(
            warnings(&pool, ep).await,
            [
                warning(ListKind::InstalledSoftware, ListLimit::ServerEntries),
                warning(ListKind::SoftwareUpdates, ListLimit::ServerEntries),
            ]
        );
        // The newer report replaces the limit.
        report_too_large(&pool, ep, ListKind::SoftwareUpdates).await;
        assert_eq!(
            warnings(&pool, ep).await[1],
            warning(ListKind::SoftwareUpdates, ListLimit::AgentSize)
        );
    }

    #[sqlx::test]
    async fn a_stored_list_clears_only_its_own_warning(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let all = LISTS.map(|l| warning(l, ListLimit::AgentSize));
        for which in LISTS {
            store_each(&pool, ep, which).await;
        }
        for which in LISTS {
            for l in LISTS {
                report_too_large(&pool, ep, l).await;
            }
            // Equal to the list stored before.
            store_each(&pool, ep, which).await;
            let mut left = all.to_vec();
            left.retain(|w| w.0 != which as i16);
            assert_eq!(warnings(&pool, ep).await, left);
        }

        for l in LISTS {
            report_too_large(&pool, ep, l).await;
        }
        // Unknown lists keep their warnings, and a too-large report keeps a failed check.
        let unknown = PendingUpdates::default();
        pending_updates(&pool, ep, &unknown).await.unwrap();
        installed_software(&pool, ep, &InstalledSoftware::default())
            .await
            .unwrap();
        software_updates(&pool, ep, &updates(SoftwareUpdatesState::Unspecified, &[]))
            .await
            .unwrap();
        report_too_large(&pool, ep, ListKind::PendingUpdates).await;
        assert_eq!(warnings(&pool, ep).await, all);
        let failed: Option<DateTime<Utc>> =
            sqlx::query_scalar("SELECT update_check_failed_at FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(failed.is_some());

        software_updates(&pool, ep, &updates(SoftwareUpdatesState::NotAvailable, &[]))
            .await
            .unwrap();
        assert_eq!(warnings(&pool, ep).await, all[..2]);
    }

    #[sqlx::test]
    async fn a_too_large_software_updates_list_proves_winget_works(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let setup = |state: WingetState, check_failed| WingetSetup {
            state: state as i32,
            version: "1.10.0".into(),
            supported: true,
            check_failed,
        };
        let failed = |state| SoftwareUpdates {
            winget: Some(setup(state, true)),
            ..updates(SoftwareUpdatesState::Unspecified, &[])
        };
        let stored_setup = || async {
            sqlx::query_scalar::<_, Option<Vec<u8>>>(
                "SELECT winget_setup FROM endpoints WHERE id = $1",
            )
            .bind(ep)
            .fetch_one(&pool)
            .await
            .unwrap()
            .map(|b| WingetSetup::decode(b.as_slice()).unwrap())
        };
        let names: Vec<String> = (0..=MAX_SOFTWARE_ITEMS).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let over = updates(SoftwareUpdatesState::Known, &refs);
        for (state, kept) in [
            (WingetState::TooOld, true),
            (WingetState::NewEnough, true),
            (WingetState::Unusable, false),
            (WingetState::Missing, false),
        ] {
            for by_entries in [false, true] {
                software_updates(&pool, ep, &failed(state)).await.unwrap();
                assert!(warnings(&pool, ep).await.is_empty());
                assert!(stored_setup().await.unwrap().check_failed);
                if by_entries {
                    software_updates(&pool, ep, &over).await.unwrap();
                } else {
                    report_too_large(&pool, ep, ListKind::SoftwareUpdates).await;
                }
                assert_eq!(warnings(&pool, ep).await.len(), 1);
                assert_eq!(stored_setup().await, kept.then(|| setup(state, false)));
            }
        }
        // A failed check after it sets the failure and removes the warning.
        software_updates(&pool, ep, &failed(WingetState::TooOld))
            .await
            .unwrap();
        assert!(warnings(&pool, ep).await.is_empty());
        assert!(stored_setup().await.unwrap().check_failed);
    }

    #[sqlx::test]
    async fn a_too_large_report_stores_the_winget_setup_it_carries(pool: PgPool) {
        let ep = endpoint(&pool).await;
        let setup = |state: WingetState, version: &str| WingetSetup {
            state: state as i32,
            version: version.into(),
            supported: true,
            check_failed: false,
        };
        let old = setup(WingetState::TooOld, "1.2");
        let new = setup(WingetState::NewEnough, "1.10.0");
        let names: Vec<String> = (0..=MAX_SOFTWARE_ITEMS).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let over = SoftwareUpdates {
            winget: Some(new.clone()),
            ..updates(SoftwareUpdatesState::Known, &refs)
        };
        let report = ListTooLarge {
            list: ListKind::SoftwareUpdates.into(),
            bytes: 2 << 20,
            winget: Some(new.clone()),
        };
        for by_entries in [false, true] {
            let last = SoftwareUpdates {
                winget: Some(old.clone()),
                ..updates(SoftwareUpdatesState::Known, &["A.A"])
            };
            software_updates(&pool, ep, &last).await.unwrap();
            let rows = update_rows(&pool, ep).await;
            let dates = updates_state(&pool, ep).await;
            if by_entries {
                software_updates(&pool, ep, &over).await.unwrap();
            } else {
                list_too_large(&pool, ep, &report).await.unwrap();
            }
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT winget_setup FROM endpoints WHERE id = $1")
                    .bind(ep)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(WingetSetup::decode(stored.as_slice()).unwrap(), new);
            assert_eq!(warnings(&pool, ep).await.len(), 1);
            assert_eq!(update_rows(&pool, ep).await, rows);
            assert_eq!(updates_state(&pool, ep).await, dates);
        }
    }
}
