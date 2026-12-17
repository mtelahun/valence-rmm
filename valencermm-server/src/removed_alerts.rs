//! Application removed Alerts: an automatic Software install (one an Update policy run requested)
//! left an application REMOVED, because its upgrade failed and winget no longer lists it.

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;
use valencermm_proto::operator::v1::AlertSeverity;

use crate::jobs::{notify_recipients, queue_digests, Digests, Links, Pending};

/// `alerts.kind` of an application removed Alert.
const APPLICATION_REMOVED: i16 = 8;
/// `notifications.kind` of the Alert opening and resolving.
const WENT_REMOVED: i16 = 16;
const BACK: i16 = 17;
/// `software_installs.status` Finished.
const FINISHED: i16 = 2;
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
/// Endpoint with alerts off or Revoked resolves silently. The ids are the install's `removed_ids`
/// (see `software_installs::record_outcome`). A row that fails is logged and skipped. Returns the Alerts
/// opened plus resolved.
pub async fn check_removed_alerts<'a>(
    pool: &PgPool,
    now: DateTime<Utc>,
    links: impl Into<Links<'a>>,
) -> sqlx::Result<u64> {
    let links = links.into();
    // One row per (install, removed id) with something to do: `alert_id` is its open Alert, which
    // resolves when alerts are off, the Endpoint is Revoked or a later install put the application
    // back; an install without any Alert opens one. The ids are the install's `removed_ids` and
    // `reinstalled_ids`, which `record_outcome` bounds. `b` reads each recent install's list once:
    // only installs finished in the last 8 days put an application back, so an outcome whose finish
    // time is older than that (an Agent offline for over a week with the outcome unsent) resolves
    // nothing, and the Operator resolves the Alert by hand.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT * FROM (
             SELECT i.endpoint_id, e.environment_id, env.name AS environment_name, e.hostname,
                    r AS winget_id, i.id AS install_id, i.finished_at, a.id AS alert_id,
                    e.alerts_enabled AND e.revoked_at IS NULL AS active,
                    coalesce(b.at > i.finished_at, false) AS back
             FROM software_installs i
             CROSS JOIN LATERAL unnest(i.removed_ids) r
             JOIN endpoints e ON e.id = i.endpoint_id
             JOIN environments env ON env.id = e.environment_id
             LEFT JOIN alerts a ON a.software_install_id = i.id AND a.detail = r
                               AND a.kind = $2 AND a.resolved_at IS NULL
             LEFT JOIN (SELECT j.endpoint_id, x AS id, max(j.finished_at) AS at
                        FROM software_installs j CROSS JOIN LATERAL unnest(j.reinstalled_ids) x
                        WHERE j.status = $1 AND j.finished_at > $3 - interval '1 day'
                        GROUP BY 1, 2) b ON b.endpoint_id = i.endpoint_id AND b.id = r
             WHERE i.status = $1
               AND EXISTS (SELECT 1 FROM update_policy_runs p WHERE p.software_install_id = i.id)
               AND (a.id IS NOT NULL
                    OR (i.finished_at > $3
                        AND NOT EXISTS (SELECT 1 FROM alerts h
                                        WHERE h.software_install_id = i.id
                                          AND h.detail = r AND h.kind = $2)
                        -- the same application's Alert from another install is open: the insert
                        -- would do nothing
                        AND NOT EXISTS (SELECT 1 FROM alerts o
                                        WHERE o.endpoint_id = i.endpoint_id AND o.detail = r
                                          AND o.kind = $2 AND o.resolved_at IS NULL)))
         ) q
         WHERE (alert_id IS NOT NULL AND (NOT active OR back))
            OR (alert_id IS NULL AND active AND NOT back)
         ORDER BY install_id, winget_id",
    )
    .bind(FINISHED)
    .bind(APPLICATION_REMOVED)
    .bind(now - LOOKBACK)
    .fetch_all(pool)
    .await?;

    let mut changed = 0;
    let mut digests = Digests::new();
    for r in rows {
        match one(pool, &r, now, links).await {
            Ok(Some(pending)) => {
                digests.add(r.environment_id, &r.environment_name, pending);
                changed += 1;
            }
            Ok(None) => {}
            Err(e) => eprintln!("removed alerts: {} on {}: {e}", r.winget_id, r.hostname),
        }
    }

    queue_digests(pool, digests, links).await;
    Ok(changed)
}

/// Opens or resolves one Alert. None: nothing changed; Some: the Notification to digest, if any.
async fn one(
    pool: &PgPool,
    r: &Row,
    now: DateTime<Utc>,
    links: Links<'_>,
) -> sqlx::Result<Option<Option<Pending>>> {
    let mut tx = pool.begin().await?;
    let (kind, seen, text) = match r.alert_id {
        Some(alert) if !r.active || r.back => {
            sqlx::query("UPDATE alerts SET resolved_at = $2 WHERE id = $1 AND resolved_at IS NULL")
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
        Some(_) => return Ok(None),
        None if !r.active || r.back => return Ok(None),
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
                return Ok(None);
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
    Ok(Some(pending))
}

#[cfg(test)]
mod tests {
    use super::*;
    use valencermm_proto::common::v1::{SoftwareInstallOutcome, SoftwareInstallResult};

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

    /// A Software install of `ids` (some `held`) that the Agent finished `days_ago` days ago
    /// (negative: in the future) with these `(id, kind)` results, stored by `record_outcome`;
    /// `automatic` links it from an Update policy run. Returns its id.
    async fn finish(
        pool: &PgPool,
        ep: Uuid,
        (automatic, user): (bool, &str),
        (ids, held): (&[String], &[String]),
        days_ago: i64,
        results: &[(String, i32)],
    ) -> Uuid {
        let id = begin(pool, ep, (automatic, user), (ids, held), 1).await;
        report(pool, ep, id, days_ago, results).await;
        id
    }

    /// An unfinished install (`status` 1 Running, 7 Lost) of `ids`.
    async fn begin(
        pool: &PgPool,
        ep: Uuid,
        (automatic, user): (bool, &str),
        (ids, held): (&[String], &[String]),
        status: i16,
    ) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                            status, ids, held_ids)
             VALUES ($1, $2, 'h', $3, $6, $4, $5)",
        )
        .bind(id)
        .bind(ep)
        .bind(user)
        .bind(ids)
        .bind(held)
        .bind(status)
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

    /// The Agent's outcome for install `id`, finished `days_ago` days ago.
    async fn report(pool: &PgPool, ep: Uuid, id: Uuid, days_ago: i64, results: &[(String, i32)]) {
        let outcome = SoftwareInstallOutcome {
            id: id.to_string(),
            results: results
                .iter()
                .map(|(i, k)| SoftwareInstallResult {
                    winget_id: i.clone(),
                    kind: *k,
                    ..Default::default()
                })
                .collect(),
            finished_at: Some(prost_types::Timestamp {
                seconds: Utc::now().timestamp() - days_ago * 86_400,
                nanos: 0,
            }),
            ..Default::default()
        };
        crate::software_installs::record_outcome(pool, ep, &outcome)
            .await
            .unwrap();
    }

    /// `finish` with one requested id and one result.
    async fn install(
        pool: &PgPool,
        ep: Uuid,
        automatic: bool,
        user: &str,
        days_ago: i64,
        result: (&str, i32),
    ) -> Uuid {
        let ids = names(&[result.0]);
        let results = [(result.0.into(), result.1)];
        finish(pool, ep, (automatic, user), (&ids, &[]), days_ago, &results).await
    }

    /// An automatic install of `ids`, all REMOVED.
    async fn removed_all(pool: &PgPool, ep: Uuid, ids: &[String], days_ago: i64) -> Uuid {
        let results: Vec<_> = ids.iter().map(|i| (i.clone(), 7)).collect();
        finish(pool, ep, (true, "policy"), (ids, &[]), days_ago, &results).await
    }

    fn names(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|i| i.to_string()).collect()
    }

    async fn second_endpoint(pool: &PgPool, ep: Uuid) -> Uuid {
        let other = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO endpoints (id, environment_id, hostname)
             SELECT $1, environment_id, 'h2' FROM endpoints WHERE id = $2",
        )
        .bind(other)
        .bind(ep)
        .execute(pool)
        .await
        .unwrap();
        other
    }

    #[sqlx::test]
    async fn only_requested_unheld_valid_ids_open_alerts(pool: PgPool) {
        let ep = setup(&pool).await;
        let long = "a".repeat(6400);
        let ids = names(&["A.A", "H.H", "-bad", &long]);
        // The Agent also reports ids nobody asked for.
        let removed = names(&["A.A", "H.H", "-bad", &long, "Evil.Unasked", "bad id!"]);
        let results: Vec<_> = removed.iter().map(|r| (r.clone(), 7)).collect();
        finish(
            &pool,
            ep,
            (true, "policy"),
            (&ids, &names(&["H.H"])),
            0,
            &results,
        )
        .await;
        assert_eq!(check(&pool).await, 1);
        let open: Vec<_> = alerts(&pool).await.into_iter().map(|a| a.0).collect();
        assert_eq!(open, ["A.A"]);
    }

    #[sqlx::test]
    async fn a_hostile_id_does_not_stop_other_endpoints(pool: PgPool) {
        let ep = setup(&pool).await;
        let other = second_endpoint(&pool, ep).await;
        let long = "a".repeat(6400);
        let ids = names(&[&long]);
        removed_all(&pool, ep, &ids, 0).await;
        let ids = names(&["Good.Id"]);
        removed_all(&pool, other, &ids, 0).await;
        assert_eq!(check(&pool).await, 1);
        assert_eq!(alerts(&pool).await.len(), 1);
    }

    #[sqlx::test]
    async fn a_failing_row_is_skipped_and_the_rest_still_open(pool: PgPool) {
        let ep = setup(&pool).await;
        sqlx::query(
            "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN IF NEW.detail = 'Bad.Id' THEN RAISE EXCEPTION 'no'; END IF; RETURN NEW; END $$",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER refuse BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION refuse()",
        )
        .execute(&pool)
        .await
        .unwrap();
        let ids = names(&["Bad.Id", "Good.Id"]);
        removed_all(&pool, ep, &ids, 0).await;
        assert_eq!(check(&pool).await, 1);
        let open: Vec<_> = alerts(&pool).await.into_iter().map(|a| a.0).collect();
        assert_eq!(open, ["Good.Id"]);
    }

    #[sqlx::test]
    async fn an_install_keeps_at_most_the_cap_and_resolving_does_not_refill_it(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids: Vec<String> = (0..120).map(|i| format!("App.N{i}")).collect();
        let i = removed_all(&pool, ep, &ids, 0).await;
        let stored: i32 = sqlx::query_scalar(
            "SELECT cardinality(removed_ids) FROM software_installs WHERE id = $1",
        )
        .bind(i)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, 50);
        assert_eq!(check(&pool).await, 50);
        // Resolved by hand: the other 70 are not offered.
        sqlx::query("UPDATE alerts SET resolved_at = now()")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(check(&pool).await, 0);
        assert_eq!(alerts(&pool).await.len(), 50);
    }

    #[sqlx::test]
    async fn a_finish_time_in_the_future_is_stored_as_now_and_ages_out(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids = names(&["A.A"]);
        let i = removed_all(&pool, ep, &ids, -3650).await;
        let ahead: bool =
            sqlx::query_scalar("SELECT finished_at > now() FROM software_installs WHERE id = $1")
                .bind(i)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(!ahead);
        // 8 days later the install is out of the 7-day lookback.
        let later = Utc::now() + chrono::Duration::days(8);
        assert_eq!(
            check_removed_alerts(&pool, later, Some(URL)).await.unwrap(),
            0
        );
    }

    #[sqlx::test]
    async fn a_later_install_stores_only_the_ids_an_alert_could_use(pool: PgPool) {
        let ep = setup(&pool).await;
        install(&pool, ep, true, "policy", 1, ("A.A", 7)).await;
        let ids: Vec<String> = (0..1000).map(|i| format!("App.N{i}")).collect();
        let mut results: Vec<_> = ids.iter().map(|i| (i.clone(), 2)).collect();
        results.push(("A.A".into(), 2));
        let later = finish(&pool, ep, (false, "bob"), (&ids, &[]), 0, &results).await;
        let stored: Vec<String> = sqlx::query_scalar(
            "SELECT unnest(reinstalled_ids) FROM software_installs WHERE id = $1",
        )
        .bind(later)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(stored, ["A.A"]);
        // Reinstalled before the job ran: no Alert opens.
        assert_eq!(check(&pool).await, 0);
        assert!(alerts(&pool).await.is_empty());
    }

    #[sqlx::test]
    async fn a_late_outcome_opens_nothing_for_an_id_a_later_install_put_back(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids = names(&["A.A", "B.B"]);
        let lost = begin(&pool, ep, (true, "policy"), (&ids, &[]), 7).await;
        // A later install puts A.A back; then the Lost install's REMOVED outcome arrives.
        install(&pool, ep, false, "bob", 0, ("A.A", 2)).await;
        let removed: Vec<_> = ids.iter().map(|i| (i.clone(), 7)).collect();
        report(&pool, ep, lost, 1, &removed).await;
        assert_eq!(check(&pool).await, 1);
        // Only B.B, which nothing put back.
        let open: Vec<_> = alerts(&pool).await.into_iter().map(|a| a.0).collect();
        assert_eq!(open, ["B.B"]);
    }

    #[sqlx::test]
    async fn an_outcome_stores_at_most_the_cap_of_results_and_skips_nul_ids(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids = names(&["A.A"]);
        let id = begin(&pool, ep, (true, "policy"), (&ids, &[]), 1).await;
        let mut results: Vec<_> = (0..crate::ingest::MAX_SOFTWARE_ITEMS + 5)
            .map(|_| (String::new(), 5))
            .collect();
        results.insert(0, ("A.A".into(), 7));
        results.insert(1, ("Bad\0Id".into(), 5));
        report(&pool, ep, id, 0, &results).await;
        let (status, n): (i16, i32) = sqlx::query_as(
            "SELECT status, jsonb_array_length(results) FROM software_installs WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        // Stored (not left Running by the NUL id), and cut to the cap.
        assert_eq!(
            (status, n as usize),
            (2, crate::ingest::MAX_SOFTWARE_ITEMS - 1)
        );
        assert_eq!(check(&pool).await, 1);
    }

    #[sqlx::test]
    async fn a_resent_outcome_for_a_finished_install_changes_nothing(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids = names(&["A.A"]);
        let id = begin(&pool, ep, (true, "policy"), (&ids, &[]), 1).await;
        report(&pool, ep, id, 1, &[("A.A".into(), 7)]).await;
        let read = || async {
            sqlx::query_as::<_, (serde_json::Value, chrono::DateTime<Utc>, Vec<String>)>(
                "SELECT results, finished_at, removed_ids FROM software_installs WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let before = read().await;
        // A resent outcome returns before any other query: with `alerts` gone it still succeeds.
        sqlx::query("DROP TABLE alerts CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        report(&pool, ep, id, 0, &[("A.A".into(), 2)]).await;
        assert_eq!(read().await, before);
    }

    #[sqlx::test]
    async fn many_installs_of_one_endpoint_keep_at_most_the_cap_of_open_alerts(pool: PgPool) {
        let ep = setup(&pool).await;
        // Six installs, each removing 20 ids of its own (a hostile Agent's list).
        for n in 0..6 {
            let ids: Vec<String> = (0..20).map(|i| format!("App.N{n}x{i}")).collect();
            removed_all(&pool, ep, &ids, 0).await;
        }
        let stored: i64 =
            sqlx::query_scalar("SELECT sum(cardinality(removed_ids)) FROM software_installs")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, 50);
        assert_eq!(check(&pool).await, 50);
        assert_eq!(alerts(&pool).await.len(), 50);
    }

    #[sqlx::test]
    async fn an_old_alert_still_resolves_after_many_other_installs(pool: PgPool) {
        let ep = setup(&pool).await;
        install(&pool, ep, true, "policy", 3, ("A.A", 7)).await;
        check(&pool).await;
        for n in 0..5 {
            let ids = names(&[&format!("Other.N{n}")]);
            removed_all(&pool, ep, &ids, 0).await;
        }
        check(&pool).await;
        install(&pool, ep, true, "policy", 0, ("A.A", 3)).await;
        check(&pool).await;
        let open: Vec<_> = alerts(&pool)
            .await
            .into_iter()
            .filter(|a| a.2)
            .map(|a| a.0)
            .collect();
        assert!(!open.contains(&"A.A".to_string()), "{open:?}");
        assert_eq!(open.len(), 5);
    }

    #[sqlx::test]
    async fn a_finish_time_too_old_for_postgres_is_stored(pool: PgPool) {
        let ep = setup(&pool).await;
        let ids = names(&["A.A"]);
        let id = begin(&pool, ep, (true, "policy"), (&ids, &[]), 1).await;
        report(&pool, ep, id, 3_000_000, &[("A.A".into(), 5)]).await;
        let status: i16 = sqlx::query_scalar("SELECT status FROM software_installs WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, 2);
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
