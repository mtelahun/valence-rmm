//! The Environment's Required applications: whether each is installed, from `winget list`.
//! Checks only; nothing is installed.

use valencermm_proto::common::v1::{
    RequiredApplication, RequiredApplicationState, RequiredApplications,
};

use crate::software_install::{is_listed, valid_id};
use crate::winget;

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
    let winget_exe = winget::locate()?;
    let mut items = Vec::new();
    for id in ids.iter().filter(|i| valid_id(i)) {
        items.push(RequiredApplication {
            id: id.clone(),
            state: state(is_listed(&winget_exe, id).await) as i32,
        });
    }
    Some(RequiredApplications { items })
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
}
