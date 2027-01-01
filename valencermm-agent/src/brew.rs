//! Software updates from Homebrew, on a macOS Endpoint. The Agent runs as root and brew never
//! does: every call goes through `sudo` as the account that owns Homebrew's files.
//! Compiled and unit-tested everywhere, like `winget.rs`, but only macOS runs it.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::Instant;
use valencermm_proto::common::v1::{SoftwareUpdate, SoftwareUpdates, SoftwareUpdatesState};

use crate::system_tool::system_tool;

/// The whole check (update, outdated and info) gives up after this long.
const TIMEOUT: Duration = Duration::from_secs(300);
/// The most of that `brew update` may take, so that a slow one leaves the rest their turn.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(180);
/// The most a brew call may print.
const LIMIT: u64 = 16 * 1024 * 1024;
/// The file in the state folder that holds when `brew update` last started, in Unix seconds.
const MARKER: &str = "brew-update";
const UPDATE_EVERY: u64 = 24 * 60 * 60;

/// The Software updates, or None when the check failed. One check runs at a time.
pub async fn check(state_dir: &Path) -> Option<SoftwareUpdates> {
    // A task of its own: a Session that ends drops its caller, which must not free the lock
    // while brew is still running.
    tokio::spawn(check_one(state_dir.join(MARKER))).await.ok()?
}

async fn check_one(marker: PathBuf) -> Option<SoftwareUpdates> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    let (brew, repo) = layout(cfg!(target_arch = "aarch64"));
    let Some(uid) = owner(Path::new(brew), Path::new(repo))? else {
        return Some(updates(SoftwareUpdatesState::NotAvailable, Vec::new()));
    };
    let deadline = Instant::now() + TIMEOUT;
    check_with(&marker, deadline, |args, until| {
        run(command(uid, brew, args), until, LIMIT)
    })
    .await
}

fn updates(state: SoftwareUpdatesState, items: Vec<SoftwareUpdate>) -> SoftwareUpdates {
    SoftwareUpdates {
        state: state as i32,
        items,
        // Windows only.
        winget: None,
        collected_at: Some(prost_types::Timestamp::from(SystemTime::now())),
    }
}

/// `brew` and the Homebrew repository. One prefix per architecture, never both.
fn layout(aarch64: bool) -> (&'static str, &'static str) {
    if aarch64 {
        ("/opt/homebrew/bin/brew", "/opt/homebrew")
    } else {
        ("/usr/local/bin/brew", "/usr/local/Homebrew")
    }
}

/// The uid that owns the Homebrew repository. `Some(None)` when there is no Homebrew to check
/// (nothing there, or root owns it); None when that cannot be told.
fn owner(brew: &Path, repo: &Path) -> Option<Option<u32>> {
    if !brew.try_exists().ok()? {
        return Some(None);
    }
    match repo.metadata() {
        #[cfg(unix)]
        Ok(m) => {
            let uid = std::os::unix::fs::MetadataExt::uid(&m);
            Some((uid != 0).then_some(uid))
        }
        #[cfg(not(unix))]
        Ok(_) => Some(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

fn command(uid: u32, brew: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(system_tool("sudo"));
    cmd.args(["-n", "-H", "-u", &format!("#{uid}")])
        .arg(system_tool("env"))
        .args(["HOMEBREW_NO_AUTO_UPDATE=1", brew])
        .args(args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    // Its own group, so that the timeout's kill reaches brew and not only sudo.
    #[cfg(unix)]
    cmd.process_group(0);
    cmd
}

/// (exit code, stdout), or None when it could not run, passed the deadline or printed more than
/// `limit` bytes. The last two kill the whole process group.
async fn run(mut cmd: Command, deadline: Instant, limit: u64) -> Option<(i32, Vec<u8>)> {
    let mut child = cmd.spawn().ok()?;
    let pid = child.id();
    let mut stdout = child.stdout.take()?.take(limit + 1);
    let mut buf = Vec::new();
    let finished = tokio::time::timeout_at(deadline, async {
        stdout.read_to_end(&mut buf).await.ok()?;
        if buf.len() as u64 > limit {
            return None;
        }
        child.wait().await.ok()
    })
    .await
    .ok()
    .flatten();
    match finished {
        Some(status) => Some((status.code().unwrap_or(-1), buf)),
        None => {
            if let Some(pid) = pid {
                crate::commands::kill_tree(pid).await;
            }
            None
        }
    }
}

/// The check itself, with `run` standing for one brew call and the time it has to end by.
async fn check_with<F>(
    marker: &Path,
    deadline: Instant,
    run: impl Fn(&'static [&'static str], Instant) -> F,
) -> Option<SoftwareUpdates>
where
    F: Future<Output = Option<(i32, Vec<u8>)>>,
{
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let last = std::fs::read_to_string(marker)
        .ok()
        .and_then(|s| s.parse::<u64>().ok());
    // A time far in the future (the clock went back) is as stale as one long past. The marker is
    // written first, so a failed attempt counts, and without it there is no update at all.
    if last.is_none_or(|t| now.abs_diff(t) >= UPDATE_EVERY)
        && std::fs::write(marker, now.to_string()).is_ok()
    {
        // Stale data is better than no report, so the result doesn't matter.
        run(&["update"], deadline.min(Instant::now() + UPDATE_TIMEOUT)).await;
    }
    let (0, outdated) = run(&["outdated", "--json=v2"], deadline).await? else {
        return None;
    };
    let (0, info) = run(&["info", "--json=v2", "--installed"], deadline).await? else {
        return None;
    };
    Some(updates(
        SoftwareUpdatesState::Known,
        parse(&outdated, &info)?,
    ))
}

/// One installed formula or cask, as `brew info` describes it.
struct Installed<'a> {
    /// The full name (`full_name` or `full_token`), then the short one (`name` or `token`).
    names: [&'a str; 2],
    name: &'a str,
    tap: &'a Value,
    auto_updates: bool,
}

/// Every entry is read, outdated or not, and a missing key fails the whole list, so that a wrong
/// key name shows up wherever anything is installed.
fn formula(v: &Value) -> Option<Installed<'_>> {
    let name = v.get("name")?.as_str()?;
    Some(Installed {
        names: [v.get("full_name")?.as_str()?, name],
        name,
        tap: v.get("tap")?,
        auto_updates: false,
    })
}

fn cask(v: &Value) -> Option<Installed<'_>> {
    let token = v.get("token")?.as_str()?;
    Some(Installed {
        names: [v.get("full_token")?.as_str()?, token],
        name: match v.get("name")?.as_array()?.first() {
            Some(first) => first.as_str()?,
            None => token,
        },
        tap: v.get("tap")?,
        auto_updates: match v.get("auto_updates")? {
            Value::Null => false,
            b => b.as_bool()?,
        },
    })
}

/// The list from `brew outdated --json=v2` and `brew info --json=v2 --installed`. None if
/// either is unreadable or an outdated item is not among the installed ones.
fn parse(outdated: &[u8], info: &[u8]) -> Option<Vec<SoftwareUpdate>> {
    let outdated: Value = serde_json::from_slice(outdated).ok()?;
    let info: Value = serde_json::from_slice(info).ok()?;
    let mut items = Vec::new();
    for (kind, read) in [
        ("formulae", formula as fn(&Value) -> Option<Installed<'_>>),
        ("casks", cask),
    ] {
        let installed = info
            .get(kind)?
            .as_array()?
            .iter()
            .map(read)
            .collect::<Option<Vec<_>>>()?;
        for item in outdated.get(kind)?.as_array()? {
            let id = item.get("name")?.as_str()?;
            let found = (0..2).find_map(|n| installed.iter().find(|i| i.names[n] == id))?;
            if found.auto_updates || item.get("pinned").is_some_and(|p| p == true) {
                continue;
            }
            let source = match found.tap.as_str()? {
                "homebrew/core" | "homebrew/cask" => "homebrew",
                // A tap is `owner/repo`, so none can read as `winget`, which the Server upgrades.
                tap if tap.contains('/') => tap,
                _ => return None,
            };
            // A formula's id is `name` or `owner/repo/name`, never two parts, so a cask's is
            // never a formula's, on this Mac or on another: the Server groups Endpoints by id.
            let id = if kind == "casks" {
                format!("cask/{}", found.names[1])
            } else {
                id.into()
            };
            items.push(SoftwareUpdate {
                id,
                name: found.name.into(),
                installed: item
                    .get("installed_versions")?
                    .as_array()?
                    .last()?
                    .as_str()?
                    .into(),
                available: item.get("current_version")?.as_str()?.into(),
                source: source.into(),
            });
        }
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const OUTDATED: &[u8] = include_bytes!("../test/brew/outdated.json");
    const INFO: &[u8] = include_bytes!("../test/brew/info.json");

    #[test]
    fn parses_what_brew_prints() {
        let got: Vec<_> = parse(OUTDATED, INFO)
            .unwrap()
            .into_iter()
            .map(|i| [i.id, i.name, i.installed, i.available, i.source])
            .collect();
        // Not the pinned formula, nor the cask that updates itself.
        let want = [
            ["aws-c-auth", "aws-c-auth", "1.2.0", "1.2.1", "homebrew"],
            [
                "azure/bicep/bicep",
                "bicep",
                "0.49.2",
                "0.50.24",
                "azure/bicep",
            ],
            ["docker", "docker", "28.2.0", "28.3.0", "homebrew"],
            [
                "cask/docker",
                "Docker Desktop",
                "4.40.0",
                "4.41.0",
                "homebrew",
            ],
            [
                "cask/session-manager-plugin",
                "session-manager-plugin",
                "1.2.700.0",
                "1.2.707.0",
                "homebrew",
            ],
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn a_tap_formula_and_cask_of_one_name_have_different_ids() {
        let outdated = br#"{
            "formulae": [{"name": "owner/repo/tool", "installed_versions": ["1"], "current_version": "2"}],
            "casks": [{"name": "owner/repo/tool", "installed_versions": ["1"], "current_version": "2"}]
        }"#;
        let info = br#"{
            "formulae": [{"name": "tool", "full_name": "owner/repo/tool", "tap": "owner/repo"}],
            "casks": [{"token": "tool", "full_token": "owner/repo/tool", "name": [], "tap": "owner/repo", "auto_updates": null}]
        }"#;
        let ids: Vec<_> = parse(outdated, info)
            .unwrap()
            .into_iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, ["owner/repo/tool", "cask/tool"]);
    }

    #[test]
    fn a_missing_key_or_item_fails_the_list() {
        let info = std::str::from_utf8(INFO).unwrap();
        // Each on an entry that is not outdated or is left out, too.
        for (key, renamed) in [
            (r#""full_name": "tree""#, r#""fullName": "tree""#),
            (
                r#""full_name": "tree", "tap""#,
                r#""full_name": "tree", "Tap""#,
            ),
            (r#""full_token": "firefox""#, r#""fulltoken": "firefox""#),
            (r#""auto_updates": true"#, r#""autoUpdates": true"#),
            (r#""token": "docker""#, r#""token": "other""#),
        ] {
            let changed = info.replace(key, renamed);
            assert_ne!(changed, info);
            // The last leaves the cask "docker" to be found by its full token.
            let failed = parse(OUTDATED, changed.as_bytes()).is_none();
            assert_eq!(failed, !renamed.contains("other"), "{renamed}");
        }
        let posing = info.replace(r#""tap": "azure/bicep""#, r#""tap": "winget""#);
        assert_ne!(posing, info);
        assert!(parse(OUTDATED, posing.as_bytes()).is_none());
        let missing = info.replace(
            r#""name": "aws-c-auth", "full_name": "aws-c-auth""#,
            r#""name": "x", "full_name": "x""#,
        );
        assert!(parse(OUTDATED, missing.as_bytes()).is_none());
    }

    #[test]
    fn one_prefix_per_architecture() {
        assert_eq!(layout(true), ("/opt/homebrew/bin/brew", "/opt/homebrew"));
        assert_eq!(
            layout(false),
            ("/usr/local/bin/brew", "/usr/local/Homebrew")
        );
    }

    #[test]
    fn no_homebrew_is_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let brew = dir.path().join("brew");
        assert_eq!(owner(&brew, dir.path()), Some(None));
        std::fs::write(&brew, "").unwrap();
        assert_eq!(owner(&brew, &dir.path().join("none")), Some(None));
    }

    #[cfg(unix)]
    #[test]
    fn root_never_runs_brew() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let brew = dir.path().join("brew");
        std::fs::write(&brew, "").unwrap();
        // `/` belongs to root.
        assert_eq!(owner(&brew, Path::new("/")), Some(None));
        let me = dir.path().metadata().unwrap().uid();
        assert_eq!(owner(&brew, dir.path()), Some((me != 0).then_some(me)));
    }

    #[cfg(unix)]
    #[test]
    fn brew_runs_through_sudo() {
        let cmd = command(501, "/opt/homebrew/bin/brew", &["update"]);
        let cmd = cmd.as_std();
        assert_eq!(cmd.get_program(), "/usr/bin/sudo");
        let args: Vec<_> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "-n",
                "-H",
                "-u",
                "#501",
                "/usr/bin/env",
                "HOMEBREW_NO_AUTO_UPDATE=1",
                "/opt/homebrew/bin/brew",
                "update"
            ]
        );
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn too_much_output_or_too_long_is_no_result() {
        let sh = |script: &str| {
            let mut cmd = Command::new(system_tool("sh"));
            cmd.args(["-c", script])
                .stdout(Stdio::piped())
                .process_group(0);
            cmd
        };
        let soon = Instant::now() + Duration::from_secs(30);
        assert_eq!(
            run(sh("printf 1234"), soon, 4).await,
            Some((0, b"1234".to_vec()))
        );
        assert_eq!(run(sh("printf 12345"), soon, 4).await, None);
        // The kill reaches what the shell started, which holds the pipe.
        let now = Instant::now() + Duration::from_millis(100);
        assert_eq!(run(sh("sleep 30; true"), now, 4).await, None);
    }

    /// `check_with` against a brew that answers `outdated` and `info` as given, and the calls
    /// it made.
    async fn checked(
        marker: &Path,
        outdated: (i32, &[u8]),
        update_code: i32,
    ) -> (Option<SoftwareUpdates>, Vec<&'static str>) {
        let calls = Mutex::new(Vec::new());
        let result = check_with(marker, Instant::now() + TIMEOUT, |args, _| {
            calls.lock().unwrap().push(args[0]);
            let (code, out) = match args[0] {
                "update" => (update_code, &b""[..]),
                "outdated" => outdated,
                _ => (0, INFO),
            };
            let answer = Some((code, out.to_vec()));
            async move { answer }
        })
        .await;
        (result, calls.into_inner().unwrap())
    }

    #[tokio::test]
    async fn a_failed_call_is_a_failed_check() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(MARKER);
        let unknown = br#"{"formulae": [{"name": "nope"}], "casks": []}"#;
        for outdated in [(1, OUTDATED), (0, &b"Error: locked"[..]), (0, unknown)] {
            assert!(checked(&marker, outdated, 0).await.0.is_none());
        }
        let (list, _) = checked(&marker, (0, OUTDATED), 0).await;
        let list = list.unwrap();
        assert_eq!(list.state(), SoftwareUpdatesState::Known);
        // The winget setup is Windows's alone.
        assert_eq!(list.winget, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_uses_all_its_time_still_gives_a_report() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + TIMEOUT;
        let marker = dir.path().join(MARKER);
        let list = check_with(&marker, deadline, |args, until| async move {
            let out = match args[0] {
                "update" => {
                    tokio::time::sleep_until(until).await;
                    return None;
                }
                "outdated" => OUTDATED,
                _ => INFO,
            };
            (Instant::now() < until).then(|| (0, out.to_vec()))
        })
        .await;
        assert!(list.is_some());
    }

    #[tokio::test]
    async fn update_runs_once_a_day_and_may_fail() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(MARKER);
        let (list, calls) = checked(&marker, (0, OUTDATED), 1).await;
        assert!(list.is_some());
        assert_eq!(calls, ["update", "outdated", "info"]);
        // The marker, not memory, holds this, so it holds after a restart too.
        assert_eq!(
            checked(&marker, (0, OUTDATED), 0).await.1,
            ["outdated", "info"]
        );
        std::fs::write(&marker, "0").unwrap();
        assert_eq!(checked(&marker, (0, OUTDATED), 0).await.1[0], "update");
        // No marker, no update.
        let unwritable = dir.path().join("none").join(MARKER);
        assert_eq!(
            checked(&unwritable, (0, OUTDATED), 0).await.1,
            ["outdated", "info"]
        );
    }

    /// Run by CI on macOS as root with an empty environment:
    /// `sudo env -i <test binary> brew::tests::real_check_as_root --ignored --exact`.
    #[tokio::test]
    #[ignore = "needs root on a Mac with Homebrew"]
    async fn real_check_as_root() {
        assert!(std::env::var_os("HOME").is_none(), "run it under env -i");
        let (brew, repo) = layout(cfg!(target_arch = "aarch64"));
        let uid = owner(Path::new(brew), Path::new(repo))
            .flatten()
            .expect("Homebrew owned by a user");
        // Each call on its own first: the Agent discards stderr, so this says what failed.
        for args in [
            &["--version"][..],
            &["outdated", "--json=v2"],
            &["info", "--json=v2", "--installed"],
        ] {
            let started = Instant::now();
            let mut cmd = command(uid, brew, args);
            cmd.stderr(Stdio::inherit());
            let (code, out) = run(cmd, started + TIMEOUT, LIMIT).await.expect("brew ran");
            println!(
                "brew {args:?} as #{uid}: exit {code}, {} bytes, {:?}",
                out.len(),
                started.elapsed()
            );
            let Ok(json) = serde_json::from_slice::<Value>(&out) else {
                println!("{}", String::from_utf8_lossy(&out));
                continue;
            };
            for kind in ["formulae", "casks"] {
                let all = json[kind].as_array().expect(kind);
                let keys: Vec<_> = all
                    .first()
                    .and_then(Value::as_object)
                    .map(|o| o.keys().collect())
                    .unwrap_or_default();
                println!("{kind}: {} entries, keys {keys:?}", all.len());
            }
        }
        let state = tempfile::tempdir().unwrap();
        let checked = check(state.path()).await.expect("the check worked");
        println!("{checked:#?}");
        assert_eq!(checked.state(), SoftwareUpdatesState::Known);
        assert!(state.path().join(MARKER).exists(), "update was due");
    }
}
