//! Software updates from Homebrew, on a macOS Endpoint. The Agent runs as root and brew never
//! does: every call goes through `sudo` as the account that owns Homebrew's files.
// Compiled and unit-tested everywhere, but only macOS runs it.

use std::future::Future;
use std::path::Path;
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
/// The most a brew call may print.
const LIMIT: u64 = 16 * 1024 * 1024;
/// The file in the state folder that holds when `brew update` last started, in Unix seconds.
const MARKER: &str = "brew-update";
const UPDATE_EVERY: u64 = 24 * 60 * 60;

/// The Software updates, or None when the check failed. One check runs at a time.
pub async fn check(state_dir: &Path) -> Option<SoftwareUpdates> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    let (brew, repo) = layout(cfg!(target_arch = "aarch64"));
    let Some(uid) = owner(Path::new(brew), Path::new(repo))? else {
        return Some(updates(SoftwareUpdatesState::NotAvailable, Vec::new()));
    };
    let deadline = Instant::now() + TIMEOUT;
    check_with(&state_dir.join(MARKER), |args| {
        run(command(uid, brew, args), deadline, LIMIT)
    })
    .await
}

fn updates(state: SoftwareUpdatesState, items: Vec<SoftwareUpdate>) -> SoftwareUpdates {
    SoftwareUpdates {
        state: state as i32,
        items,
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

/// The check itself, with `run` standing for one brew call.
async fn check_with<F>(
    marker: &Path,
    run: impl Fn(&'static [&'static str]) -> F,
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
        run(&["update"]).await;
    }
    let (0, outdated) = run(&["outdated", "--json=v2"]).await? else {
        return None;
    };
    let (0, info) = run(&["info", "--json=v2", "--installed"]).await? else {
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
    let mut formulae = 0;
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
                tap => tap,
            };
            // A cask that shares a listed formula's name is told apart by its tap.
            let shared = items[..formulae]
                .iter()
                .any(|i: &SoftwareUpdate| i.id == id);
            items.push(SoftwareUpdate {
                id: if shared {
                    format!("{}/{}", found.tap.as_str()?, found.names[1])
                } else {
                    id.into()
                },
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
        if kind == "formulae" {
            formulae = items.len();
        }
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;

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
