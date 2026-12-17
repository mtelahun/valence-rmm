//! Application removed Alerts: an automatic Software install (one an Update policy run requested)
//! left an application REMOVED, because its upgrade failed and winget no longer lists it.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::operator::v1::AlertSeverity;

use crate::jobs::{notify_recipients, queue_digests, Digests, Links};

/// `alerts.kind` of an application removed Alert.
const APPLICATION_REMOVED: i16 = 8;
/// `notifications.kind` of the Alert opening and resolving.
const WENT_REMOVED: i16 = 16;
const BACK: i16 = 17;
/// `software_installs.status` Finished.
const FINISHED: i16 = 2;
/// `SoftwareInstallResultKind`: Removed, and Installed, Upgraded or Already up to date.
const REMOVED: i32 = 7;
const INSTALLED_KINDS: [i32; 3] = [1, 2, 3];
/// Installs older than this never open an Alert, so old history stays quiet after downtime.
const LOOKBACK: chrono::Duration = chrono::Duration::days(7);

/// An application of an Endpoint with its Environment; `alert_id` is set when the Alert is open.
#[derive(sqlx::FromRow)]
struct Row {
    endpoint_id: Uuid,
    environment_id: Uuid,
    environment_name: String,
    hostname: String,
    winget_id: String,
    install_id: Uuid,
    finished_at: DateTime<Utc>,
    alert_id: Option<Uuid>,
    /// Alerts are on and the Endpoint is not Revoked.
    active: bool,
    /// A later finished install left the application installed.
    back: bool,
}

/// Opens an Error Alert for each application a finished automatic Software install in the last
/// 7 days left REMOVED, once per install and application (a resolved one is not reopened), and
/// resolves it when a later finished install installs the application again. An Alert of an
/// Endpoint with alerts off or Revoked resolves silently. Returns the Alerts opened plus resolved.
pub async fn check_removed_alerts<'a>(
    pool: &PgPool,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    // One row per (install, application) with a REMOVED result; `alert_id` is its open Alert.
    // Only open Alerts and installs without any Alert are wanted (hence the NOT EXISTS below).
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.endpoint_id, e.environment_id, env.name AS environment_name, e.hostname,
                r->>'winget_id' AS winget_id, i.id AS install_id, i.finished_at,
                a.id AS alert_id,
                e.alerts_enabled AND e.revoked_at IS NULL AS active,
                EXISTS (SELECT 1 FROM software_installs j, jsonb_array_elements(j.results) jr
                        WHERE j.endpoint_id = i.endpoint_id AND j.status = $1
                          AND j.finished_at > i.finished_at
                          AND jr->>'winget_id' = r->>'winget_id'
                          AND (jr->>'kind')::int = ANY($3)) AS back
         FROM software_installs i
         CROSS JOIN LATERAL jsonb_array_elements(i.results) r
         JOIN endpoints e ON e.id = i.endpoint_id
         JOIN environments env ON env.id = e.environment_id
         LEFT JOIN alerts a ON a.software_install_id = i.id AND a.detail = r->>'winget_id'
                           AND a.kind = $4 AND a.resolved_at IS NULL
         WHERE i.status = $1 AND (r->>'kind')::int = $2
           AND EXISTS (SELECT 1 FROM update_policy_runs p WHERE p.software_install_id = i.id)
           AND (a.id IS NOT NULL
                OR (i.finished_at > $5
                    AND NOT EXISTS (SELECT 1 FROM alerts h
                                    WHERE h.software_install_id = i.id
                                      AND h.detail = r->>'winget_id' AND h.kind = $4)))",
    )
    .bind(FINISHED)
    .bind(REMOVED)
    .bind(&INSTALLED_KINDS[..])
    .bind(APPLICATION_REMOVED)
    .bind(now - LOOKBACK)
    .fetch_all(pool)
    .await?;

    let mut changed = 0;
    let mut digests = Digests::new();
    for r in rows {
        let mut tx = pool.begin().await?;
        let (kind, seen, text) = match r.alert_id {
            Some(alert) if !r.active || r.back => {
                sqlx::query(
                    "UPDATE alerts SET resolved_at = $2 WHERE id = $1 AND resolved_at IS NULL",
                )
                .bind(alert)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                // Silently when alerts are off or the Endpoint is Revoked.
                (
                    r.active.then_some(BACK),
                    now,
                    format!("{} is installed again", r.winget_id),
                )
            }
            Some(_) => continue,
            None if !r.active || r.back => continue,
            None => {
                let opened = sqlx::query(
                    "INSERT INTO alerts (id, endpoint_id, last_seen_at, opened_at, kind, severity,
                                         detail, software_install_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
                )
                .bind(Uuid::now_v7())
                .bind(r.endpoint_id)
                .bind(r.finished_at)
                .bind(now)
                .bind(APPLICATION_REMOVED)
                .bind(AlertSeverity::Error as i16)
                .bind(&r.winget_id)
                .bind(r.install_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if opened == 0 {
                    continue;
                }
                (
                    Some(WENT_REMOVED),
                    r.finished_at,
                    format!(
                        "{} was removed by an automatic Software install",
                        r.winget_id
                    ),
                )
            }
        };
        let mut pending = None;
        if let Some(kind) = kind {
            pending = Some(
                notify_recipients(
                    &mut tx,
                    (r.endpoint_id, r.environment_id, &r.hostname),
                    (kind, seen, None),
                    Some(&text),
                    now,
                    links,
                )
                .await?,
            );
        }
        tx.commit().await?;
        digests.add(r.environment_id, &r.environment_name, pending);
        changed += 1;
    }
    queue_digests(pool, digests, links).await;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const URL: &str = "https://rmm.example.com/";

    /// An Environment "lab" with Operator alice as a dashboard recipient, and one Endpoint "h".
    async fn setup(pool: &PgPool) -> Uuid {
        let env = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'lab')")
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        let alice =
            crate::operators::add_operator(pool, "alice", "correct horse battery", "a@example.com")
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO environment_members (environment_id, operator_id) VALUES ($1, $2)",
        )
        .bind(env)
        .bind(alice)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_alert_recipients (environment_id, operator_id, dashboard)
             VALUES ($1, $2, true)",
        )
        .bind(env)
        .bind(alice)
        .execute(pool)
        .await
        .unwrap();
        let ep = Uuid::now_v7();
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, 'h')")
            .bind(ep)
            .bind(env)
            .execute(pool)
            .await
            .unwrap();
        ep
    }

    /// A finished Software install `days_ago` days ago with one result `(id, kind)`; `automatic`
    /// links it from an Update policy run. Returns its id.
    async fn install(
        pool: &PgPool,
        ep: Uuid,
        automatic: bool,
        username: &str,
        days_ago: i32,
        result: (&str, i32),
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                            status, finished_at, ids, results)
             VALUES ($1, $2, 'h', $3, $4, now() - make_interval(days => $5), ARRAY[$6], $7)",
        )
        .bind(id)
        .bind(ep)
        .bind(username)
        .bind(FINISHED)
        .bind(days_ago)
        .bind(result.0)
        .bind(
            json!([{"winget_id": result.0, "kind": result.1, "hresult": null,
                      "reboot_required": false}]),
        )
        .execute(pool)
        .await
        .unwrap();
        if automatic {
            sqlx::query(
                "INSERT INTO update_policy_runs (endpoint_id, window_start, window_end, state,
                                                 selection, reboot, software_install_id)
                 VALUES ($1, now(), now(), 2, 1, 1, $2)",
            )
            .bind(ep)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
        }
        id
    }

    async fn check(pool: &PgPool) -> u64 {
        check_removed_alerts(pool, Utc::now(), Some(URL))
            .await
            .unwrap()
    }

    /// (detail, severity, open, install) of every Alert, with its kind checked.
    async fn alerts(pool: &PgPool) -> Vec<(String, i16, bool, Option<Uuid>)> {
        sqlx::query_as(
            "SELECT detail, severity, resolved_at IS NULL, software_install_id FROM alerts
             WHERE kind = 8 ORDER BY detail, opened_at",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    async fn notified(pool: &PgPool) -> Vec<(i16, String, String)> {
        sqlx::query_as("SELECT kind, hostname, detail FROM notifications ORDER BY id")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn an_automatic_install_that_removed_an_application_opens_one_alert(pool: PgPool) {
        let ep = setup(&pool).await;
        let i = install(&pool, ep, true, "policy", 0, ("A.A", 7)).await;
        assert_eq!(check(&pool).await, 1);
        assert_eq!(check(&pool).await, 0);
        assert_eq!(
            alerts(&pool).await,
            [(
                "A.A".to_string(),
                AlertSeverity::Error as i16,
                true,
                Some(i)
            )]
        );
        assert_eq!(
            notified(&pool).await,
            [(
                16,
                "h".to_string(),
                "A.A was removed by an automatic Software install".to_string()
            )]
        );
    }

    #[sqlx::test]
    async fn other_installs_and_results_open_nothing(pool: PgPool) {
        let ep = setup(&pool).await;
        // An Operator's install, even one named "policy"; failed, timed out, not found, lost.
        install(&pool, ep, false, "bob", 0, ("A.A", 7)).await;
        install(&pool, ep, false, "policy", 0, ("A.A", 7)).await;
        for kind in [4, 5, 6, 12] {
            install(&pool, ep, true, "policy", 0, ("B.B", kind)).await;
        }
        // Too old.
        install(&pool, ep, true, "policy", 8, ("C.C", 7)).await;
        assert_eq!(check(&pool).await, 0);
        assert!(alerts(&pool).await.is_empty());
        assert!(notified(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn a_later_install_resolves_it_with_a_back_notification(pool: PgPool) {
        let ep = setup(&pool).await;
        install(&pool, ep, true, "policy", 1, ("A.A", 7)).await;
        check(&pool).await;
        // A failed later install changes nothing; an Upgraded one resolves it.
        install(&pool, ep, false, "bob", 0, ("A.A", 5)).await;
        assert_eq!(check(&pool).await, 0);
        install(&pool, ep, false, "bob", 0, ("A.A", 2)).await;
        assert_eq!(check(&pool).await, 1);
        assert!(!alerts(&pool).await[0].2);
        let kinds: Vec<_> = notified(&pool).await.into_iter().map(|n| n.0).collect();
        assert_eq!(kinds, [16, 17]);
        assert_eq!(notified(&pool).await[1].2, "A.A is installed again");
        // Not reopened.
        assert_eq!(check(&pool).await, 0);
        assert_eq!(alerts(&pool).await.len(), 1);
    }

    #[sqlx::test]
    async fn alerts_off_or_revoked_resolves_silently_and_opens_nothing(pool: PgPool) {
        let ep = setup(&pool).await;
        install(&pool, ep, true, "policy", 0, ("A.A", 7)).await;
        check(&pool).await;
        sqlx::query("UPDATE endpoints SET alerts_enabled = false")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 1);
        assert!(!alerts(&pool).await[0].2);
        assert_eq!(notified(&pool).await.len(), 1);
        // A new removal on an Endpoint with alerts off, or Revoked, opens nothing.
        install(&pool, ep, true, "policy", 0, ("B.B", 7)).await;
        assert_eq!(check(&pool).await, 0);
        sqlx::query("UPDATE endpoints SET alerts_enabled = true, revoked_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 0);
        assert_eq!(alerts(&pool).await.len(), 1);
    }

    #[sqlx::test]
    async fn resolved_by_hand_is_not_reopened(pool: PgPool) {
        let ep = setup(&pool).await;
        install(&pool, ep, true, "policy", 0, ("A.A", 7)).await;
        check(&pool).await;
        sqlx::query("UPDATE alerts SET resolved_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 0);
        assert_eq!(alerts(&pool).await.len(), 1);
        // A later automatic install that removes it again is a new install: a new Alert.
        install(&pool, ep, true, "policy", 0, ("A.A", 7)).await;
        assert_eq!(check(&pool).await, 1);
        assert_eq!(alerts(&pool).await.len(), 2);
    }
}
