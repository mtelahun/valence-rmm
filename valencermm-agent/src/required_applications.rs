//! The Environment's Required applications: whether each is installed, from `winget list`.
//! Checks only; nothing is installed.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use valencermm_proto::common::v1::{
    RequiredApplication, RequiredApplicationState, RequiredApplications,
};

use crate::software_install::{is_listed_by, valid_id};
use crate::winget;

/// Time for the whole check. It is sent after Check now's Done, so it does not count against
/// the Server's wait for that.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Time for one id; a hung winget is reported as unknown and the next id still runs.
const ID_TIMEOUT: Duration = Duration::from_secs(60);

fn state(listed: Option<bool>) -> RequiredApplicationState {
    match listed {
        Some(true) => RequiredApplicationState::Present,
        Some(false) => RequiredApplicationState::Missing,
        None => RequiredApplicationState::Unknown,
    }
}

/// The state of each id that is safe to run (the others are skipped), or None when there is
/// nothing to report: no ids, not Windows, or no winget.
pub async fn check(ids: &[String]) -> Option<RequiredApplications> {
    if ids.is_empty() || !cfg!(windows) {
        return None;
    }
    let winget_exe = &winget::locate()?;
    Some(
        check_ids(ids, CHECK_TIMEOUT, ID_TIMEOUT, |id, deadline| async move {
            is_listed_by(winget_exe, &id, deadline).await
        })
        .await,
    )
}

/// Checks the ids in order, each for at most `per_id` (a hung one is unknown) and all within
/// `limit`; ids not reached when that runs out are left out of the report, never reported as
/// missing.
async fn check_ids<F, Fut>(
    ids: &[String],
    limit: Duration,
    per_id: Duration,
    probe: F,
) -> RequiredApplications
where
    F: Fn(String, Instant) -> Fut,
    Fut: Future<Output = Option<bool>>,
{
    let deadline = Instant::now() + limit;
    let mut items = Vec::new();
    for id in ids.iter().filter(|i| valid_id(i)) {
        let listed = probe(id.clone(), deadline.min(Instant::now() + per_id)).await;
        // The probe gave up at the overall deadline (killing winget): not a result.
        if listed.is_none() && Instant::now() >= deadline {
            break;
        }
        items.push(RequiredApplication {
            id: id.clone(),
            state: state(listed) as i32,
        });
    }
    RequiredApplications { items }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software_install::parse_listed;

    #[test]
    fn winget_output_maps_to_a_state() {
        let of = |out: &str| state(parse_listed(out, "A.A"));
        assert_eq!(
            of("No installed package found matching input criteria."),
            RequiredApplicationState::Missing
        );
        assert_eq!(
            of("Name  Id   Version\n-----\nApp   A.A  1.0"),
            RequiredApplicationState::Present
        );
        assert_eq!(of("Something else"), RequiredApplicationState::Unknown);
        assert_eq!(state(None), RequiredApplicationState::Unknown);
    }

    #[tokio::test]
    async fn nothing_is_checked_for_an_empty_list_or_off_windows() {
        assert!(check(&[]).await.is_none());
        if !cfg!(windows) {
            assert!(check(&["A.A".to_string()]).await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ids_not_reached_before_the_time_limit_are_not_reported() {
        let ids: Vec<String> = ["A.A", "B.B", "C.C"].map(String::from).to_vec();
        let secs = Duration::from_secs(10);
        let report = check_ids(&ids, secs, secs, |id, deadline| {
            let hang = id == "B.B";
            async move {
                if hang {
                    tokio::time::sleep_until(deadline).await;
                    return None;
                }
                Some(false)
            }
        })
        .await;
        let got: Vec<_> = report.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(got, ["A.A"]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hung_id_is_unknown_and_the_later_ones_are_still_checked() {
        let ids: Vec<String> = ["A.A", "B.B", "C.C"].map(String::from).to_vec();
        let report = check_ids(
            &ids,
            Duration::from_secs(100),
            Duration::from_secs(10),
            |id, deadline| async move {
                if id == "B.B" {
                    tokio::time::sleep_until(deadline).await;
                    return None;
                }
                Some(true)
            },
        )
        .await;
        let got: Vec<_> = report.items.iter().map(|i| i.state()).collect();
        assert_eq!(
            got,
            [
                RequiredApplicationState::Present,
                RequiredApplicationState::Unknown,
                RequiredApplicationState::Present
            ]
        );
    }
}
