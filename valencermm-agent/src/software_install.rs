//! Software installs: on Windows winget installs or upgrades applications one at a time (on Linux
//! see `linux`, which installs packages with apt or dnf the same way). The
//! Agent registers a one-shot scheduled task that runs as SYSTEM and runs this Agent's own
//! `software-install-run <id>` command, apart from the Session and the Agent service, so an Agent
//! restart never stops it. The task writes each result to `results.jsonl` as soon as it is known
//! and the outcome to `outcome.bin` when done; the Agent sends the outcome until the Server
//! acknowledges it. The exit-code mapping and the output parsing are plain logic, tested on every
//! OS. Everything is compiled everywhere, but only Windows runs it.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;
use tonic::transport::Channel;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::{agent_message, AgentMessage, SoftwareInstallStarted};
use valencermm_proto::common::v1::{
    SoftwareInstallAction, SoftwareInstallOutcome, SoftwareInstallRequest, SoftwareInstallResult,
    SoftwareInstallResultKind as Kind,
};

use crate::update_install::valid_id as valid_install_id;
use crate::{updates, winget};

mod bootstrap;
mod linux;

pub(crate) use bootstrap::{
    failed_check_setup, setup, system_setup as winget_setup, System, Windows,
};

const DIR_PREFIX: &str = "software-install-";
/// Each application gets this long; then its process tree is killed.
const PER_APP: Duration = Duration::from_secs(30 * 60);
/// The `winget list` checks around an application.
const LIST_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How often a running task is checked.
const POLL: Duration = Duration::from_secs(5);

// winget's exit codes are HRESULTs, printed as signed 32-bit integers.
const REBOOT_REQUIRED: i32 = 0x8A15_0109_u32 as i32;
const UPDATE_NOT_APPLICABLE: i32 = 0x8A15_002B_u32 as i32;
const NO_APPLICATIONS_FOUND: i32 = 0x8A15_0014_u32 as i32;
/// `--version` named a version winget has no manifest for.
const NO_VERSION_FOUND: i32 = 0x8A15_0017_u32 as i32;

/// Whether `id` is a winget id that is safe to put on a command line (never led by `-`, which
/// winget could read as an option). The Server checks the same.
pub fn valid_id(id: &str) -> bool {
    !id.starts_with('-')
        && (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Whether `version` is safe to put on a command line (never led by `-`). The Server checks the
/// same.
pub fn valid_version(version: &str) -> bool {
    !version.starts_with('-')
        && (1..=64).contains(&version.len())
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// The numeric dot parts of a version, None unless every part is only digits (and fits).
fn numeric_parts(version: &str) -> Option<Vec<u64>> {
    version
        .split('.')
        .map(|p| {
            (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
        })
        .collect()
}

/// How two versions compare by their numeric dot parts, a missing trailing part counting as 0
/// (1.2 equals 1.2.0). None when either is not purely numeric.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (mut a, mut b) = (numeric_parts(a)?, numeric_parts(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b))
}

/// The version `winget list --id <id> --exact` shows: the word after the id in its row. None when
/// there is no such row or no word after it.
pub fn parse_installed_version(out: &str, id: &str) -> Option<String> {
    out.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        words.find(|w| w.eq_ignore_ascii_case(id))?;
        words.next().map(str::to_string)
    })
}

/// What a pinned install does, given the `winget list` output.
#[derive(Debug, PartialEq)]
pub enum Pinned {
    /// Run winget with `--version`; `installed_before` picks upgrade over install.
    Run { installed_before: bool },
    /// Nothing runs: this is the result.
    Skip(Kind),
}

/// Decides a pinned install from the `winget list` output (None when the check failed): never
/// downgrades, never guesses.
pub fn decide_pinned(out: Option<&str>, id: &str, version: &str) -> Pinned {
    let not_comparable = Pinned::Skip(Kind::VersionNotComparable);
    let Some(out) = out else {
        return not_comparable;
    };
    match parse_listed(out, id) {
        Some(false) => Pinned::Run {
            installed_before: false,
        },
        Some(true) => match parse_installed_version(out, id)
            .and_then(|installed| compare_versions(version, &installed))
        {
            Some(std::cmp::Ordering::Less) => Pinned::Skip(Kind::RefusedOlder),
            Some(std::cmp::Ordering::Equal) => Pinned::Skip(Kind::AlreadyInstalled),
            Some(std::cmp::Ordering::Greater) => Pinned::Run {
                installed_before: true,
            },
            None => not_comparable,
        },
        None => not_comparable,
    }
}

/// The result, HRESULT and reboot flag of winget's exit code, given whether the application was
/// installed before (the command was `upgrade`) or not (`install`).
pub fn map_exit(code: i32, installed_before: bool) -> (Kind, Option<i32>, bool) {
    let done = if installed_before {
        Kind::Upgraded
    } else {
        Kind::Installed
    };
    match code {
        0 => (done, None, false),
        REBOOT_REQUIRED => (done, None, true),
        UPDATE_NOT_APPLICABLE => (Kind::AlreadyUpToDate, None, false),
        NO_APPLICATIONS_FOUND => (Kind::NotFound, None, false),
        other => (Kind::Failed, Some(other), false),
    }
}

/// `map_exit` for a run with `--version`: winget having no such version is its own result.
pub fn map_pinned_exit(code: i32, installed_before: bool) -> (Kind, Option<i32>, bool) {
    match code {
        NO_VERSION_FOUND => (Kind::VersionNotFound, None, false),
        other => map_exit(other, installed_before),
    }
}

/// The result, HRESULT and reboot flag of `winget uninstall`'s exit code. winget matches only
/// installed packages, so "no applications found" here means it could not match the id at all
/// (the `winget list` check before it is what tells not installed).
pub fn map_uninstall_exit(code: i32) -> (Kind, Option<i32>, bool) {
    match code {
        0 => (Kind::Uninstalled, None, false),
        REBOOT_REQUIRED => (Kind::Uninstalled, None, true),
        NO_APPLICATIONS_FOUND => (Kind::NotFound, None, false),
        other => (Kind::Failed, Some(other), false),
    }
}

/// A failed upgrade is removed when the application is no longer listed. `listed` is None when
/// the check itself failed. A failed fresh install is never removed.
pub fn after_failure(installed_before: bool, listed: Option<bool>) -> Kind {
    if installed_before && listed == Some(false) {
        Kind::Removed
    } else {
        Kind::Failed
    }
}

/// Whether `winget list --id <id> --exact` shows the application: Some(true) when a row has the
/// id, Some(false) when winget says nothing matched, None when the output can't tell.
pub fn parse_listed(out: &str, id: &str) -> Option<bool> {
    if out
        .split_whitespace()
        .any(|word| word.eq_ignore_ascii_case(id))
    {
        Some(true)
    } else if out.contains("No installed package found matching input criteria") {
        Some(false)
    } else {
        None
    }
}

/// What the task is asked to do, in `request.json`.
#[derive(Serialize, Deserialize)]
struct Request {
    id: String,
    ids: Vec<String>,
    /// Absent in a file written before uninstall existed: an install.
    #[serde(default)]
    uninstall: bool,
    /// Absent in a file written before pinned installs existed: unpinned.
    #[serde(default)]
    version: Option<String>,
    /// Absent in a file written before Install winget existed.
    #[serde(default)]
    bootstrap: bool,
}

/// One line of `results.jsonl`.
#[derive(Serialize, Deserialize)]
struct Line {
    winget_id: String,
    kind: i32,
    hresult: Option<i32>,
    reboot_required: bool,
    /// Absent in a line written before Linux installs existed.
    #[serde(default)]
    error_tail: String,
}

impl From<&SoftwareInstallResult> for Line {
    fn from(r: &SoftwareInstallResult) -> Self {
        Self {
            winget_id: r.winget_id.clone(),
            kind: r.kind,
            hresult: r.hresult,
            reboot_required: r.reboot_required,
            error_tail: r.error_tail.clone(),
        }
    }
}

impl From<Line> for SoftwareInstallResult {
    fn from(l: Line) -> Self {
        Self {
            winget_id: l.winget_id,
            kind: l.kind,
            hresult: l.hresult,
            reboot_required: l.reboot_required,
            error_tail: l.error_tail,
        }
    }
}

/// A result for an application that never ran.
fn unrun(winget_id: &str, kind: Kind) -> SoftwareInstallResult {
    SoftwareInstallResult {
        winget_id: winget_id.into(),
        kind: kind as i32,
        hresult: None,
        reboot_required: false,
        error_tail: String::new(),
    }
}

/// One result per requested id, in order: what was written, then failed for every id that never
/// got a result: cancelled when an Operator cancelled the install, else failed.
fn complete(
    ids: &[String],
    done: Vec<SoftwareInstallResult>,
    cancelled: bool,
) -> Vec<SoftwareInstallResult> {
    let kind = if cancelled {
        Kind::Cancelled
    } else {
        Kind::Failed
    };
    let mut results = done;
    results.truncate(ids.len());
    let known = results.len();
    results.extend(ids[known..].iter().map(|id| unrun(id, kind)));
    results
}

/// The file an Operator's cancel is written to, in the install's task directory.
fn cancel_marker(dir: &Path) -> PathBuf {
    dir.join("cancel")
}

/// A failed write is ignored.
fn write_cancel_marker(dir: &Path) {
    let _ = std::fs::File::create(cancel_marker(dir)).and_then(|f| f.sync_all());
}

fn now() -> Option<prost_types::Timestamp> {
    Some(prost_types::Timestamp::from(SystemTime::now()))
}

fn read_lines(dir: &Path) -> Vec<SoftwareInstallResult> {
    std::fs::read_to_string(dir.join("results.jsonl"))
        .unwrap_or_default()
        .lines()
        .map_while(|l| serde_json::from_str::<Line>(l).ok())
        .map(Into::into)
        .collect()
}

fn read_request(dir: &Path) -> Option<Request> {
    let request: Request =
        serde_json::from_slice(&std::fs::read(dir.join("request.json")).ok()?).ok()?;
    valid_install_id(&request.id).then_some(request)
}

/// Writes `outcome.bin` unless there is one: the task's own wins over one made afterwards.
fn write_outcome(dir: &Path, outcome: &SoftwareInstallOutcome) -> std::io::Result<()> {
    let tmp = dir.join("outcome.tmp");
    std::fs::write(&tmp, outcome.encode_to_vec())?;
    let target = dir.join("outcome.bin");
    if target.exists() {
        return std::fs::remove_file(tmp);
    }
    std::fs::rename(tmp, target)
}

/// The outcome of an install that did not finish: the results written so far, the rest failed
/// (cancelled when an Operator cancelled it).
fn settled(request: &Request, dir: &Path) -> SoftwareInstallOutcome {
    // What an interrupted Install winget downloaded.
    let _ = std::fs::remove_dir_all(bootstrap::files_dir(dir));
    SoftwareInstallOutcome {
        id: request.id.clone(),
        results: complete(&request.ids, read_lines(dir), cancel_marker(dir).exists()),
        started_at: now(),
        finished_at: now(),
        updates: None,
        package_manager: None,
        updates_too_large_bytes: None,
        updates_too_large_winget: None,
    }
}

fn task_name(id: &str) -> Option<String> {
    valid_install_id(id).then(|| format!("valencermm-software-{id}"))
}

/// What `winget list` says of one application: Some(true) when installed, None when it can't tell.
pub(crate) async fn is_listed(winget_exe: &Path, id: &str) -> Option<bool> {
    is_listed_by(winget_exe, id, Instant::now() + LIST_TIMEOUT).await
}

/// `is_listed`, giving up (and killing winget's whole process tree) at `deadline`.
pub(crate) async fn is_listed_by(winget_exe: &Path, id: &str, deadline: Instant) -> Option<bool> {
    let args = [
        "list",
        "--id",
        id,
        "--exact",
        "--accept-source-agreements",
        "--disable-interactivity",
    ];
    let (_, out) = winget::run(winget_exe, &args, deadline).await?;
    parse_listed(&out, id)
}

/// Uninstalls one application; never reboots. Not installed is a result, not a failure: it is
/// what `winget list` says before the uninstall runs.
async fn uninstall_one(
    winget_exe: &Path,
    logs: &Path,
    n: usize,
    id: &str,
) -> SoftwareInstallResult {
    if is_listed(winget_exe, id).await == Some(false) {
        return unrun(id, Kind::NotInstalled);
    }
    let log = logs.join(format!("{n}-{id}.log"));
    let log = log.to_string_lossy();
    let args = [
        "uninstall",
        "--id",
        id,
        "--exact",
        "--silent",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--log",
        &log,
    ];
    let deadline = Instant::now() + PER_APP;
    let (kind, hresult, reboot_required) = match winget::run(winget_exe, &args, deadline).await {
        Some((code, _)) => map_uninstall_exit(code),
        None if Instant::now() >= deadline => (Kind::TimedOut, None, false),
        None => (Kind::Failed, None, false),
    };
    SoftwareInstallResult {
        winget_id: id.into(),
        kind: kind as i32,
        hresult,
        reboot_required,
        error_tail: String::new(),
    }
}

/// What a `winget` call for one application came to.
async fn install_one(
    winget_exe: &Path,
    logs: &Path,
    n: usize,
    id: &str,
    version: Option<&str>,
) -> SoftwareInstallResult {
    let list_out = || async {
        let deadline = Instant::now() + LIST_TIMEOUT;
        let args = [
            "list",
            "--id",
            id,
            "--exact",
            "--accept-source-agreements",
            "--disable-interactivity",
        ];
        winget::run(winget_exe, &args, deadline).await.map(|r| r.1)
    };
    let list = || async {
        let deadline = Instant::now() + LIST_TIMEOUT;
        let args = [
            "list",
            "--id",
            id,
            "--exact",
            "--accept-source-agreements",
            "--disable-interactivity",
        ];
        let (_, out) = winget::run(winget_exe, &args, deadline).await?;
        parse_listed(&out, id)
    };
    let installed_before = match version {
        // A pinned install never guesses: a failed check is not "not installed".
        Some(v) => match decide_pinned(list_out().await.as_deref(), id, v) {
            Pinned::Run { installed_before } => installed_before,
            Pinned::Skip(kind) => return unrun(id, kind),
        },
        // A failed check counts as not installed: `install` then says what is wrong.
        None => list().await == Some(true),
    };
    let log = logs.join(format!("{n}-{id}.log"));
    let log = log.to_string_lossy();
    let verb = if installed_before {
        "upgrade"
    } else {
        "install"
    };
    let mut args = vec![
        verb,
        "--id",
        id,
        "--exact",
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--source",
        "winget",
        "--log",
        &log,
    ];
    if let Some(v) = version {
        args.extend(["--version", v]);
    }
    let deadline = Instant::now() + PER_APP;
    let (kind, hresult, reboot_required) = match winget::run(winget_exe, &args, deadline).await {
        Some((code, _)) => match if version.is_some() {
            map_pinned_exit(code, installed_before)
        } else {
            map_exit(code, installed_before)
        } {
            (Kind::Failed, hresult, _) => (
                after_failure(
                    installed_before,
                    if installed_before { list().await } else { None },
                ),
                hresult,
                false,
            ),
            mapped => mapped,
        },
        // `run` has killed the process tree at the deadline; otherwise winget could not run.
        None if Instant::now() >= deadline => (Kind::TimedOut, None, false),
        None => (Kind::Failed, None, false),
    };
    SoftwareInstallResult {
        winget_id: id.into(),
        kind: kind as i32,
        hresult,
        reboot_required,
        error_tail: String::new(),
    }
}

/// The scheduled task's work: runs the requested ids one at a time, then re-checks the Software
/// updates and writes the outcome.
pub async fn run_task(dir: &Path, id: &str) -> anyhow::Result<()> {
    let task_dir = dir.join(format!("{DIR_PREFIX}{id}"));
    let request = read_request(&task_dir).filter(|r| r.id == id);
    let request = request.ok_or_else(|| anyhow::anyhow!("no Software install {id}"))?;
    if request.bootstrap {
        let done = run_ids(&task_dir, &request, None, |_, _| {
            bootstrap::provision(&bootstrap::System, &task_dir)
        })
        .await;
        // After every result, a cancel that came before `provision` included.
        let _ = std::fs::remove_dir_all(bootstrap::files_dir(&task_dir));
        return done;
    }
    #[cfg(target_os = "linux")]
    return linux::run_task(&linux::System::new(dir), &task_dir, &request).await;
    #[cfg(not(target_os = "linux"))]
    run_winget_task(&task_dir, &request).await
}

async fn run_winget_task(task_dir: &Path, request: &Request) -> anyhow::Result<()> {
    let logs = task_dir.join("logs");
    std::fs::create_dir_all(&logs)?;
    let winget_exe = winget::locate();
    let uninstall = request.uninstall;
    let version = request.version.as_deref();
    run_ids(task_dir, request, None, |n, winget_id| {
        let (exe, logs) = (&winget_exe, &logs);
        async move {
            // The Server checks this too; ids end up on a command line.
            match (exe, valid_id(&winget_id)) {
                (Some(exe), true) if uninstall => uninstall_one(exe, logs, n, &winget_id).await,
                (Some(exe), true) => install_one(exe, logs, n, &winget_id, version).await,
                _ => unrun(&winget_id, Kind::Failed),
            }
        }
    })
    .await
}

/// Runs each id with `run`, writing every result as it is known. Before each application,
/// including the first, an Operator's cancel marker ends the loop: that id and the rest are
/// cancelled. The application already running is never interrupted.
async fn run_ids<F, Fut>(
    task_dir: &Path,
    request: &Request,
    package_manager: Option<&str>,
    mut run: F,
) -> anyhow::Result<()>
where
    F: FnMut(usize, String) -> Fut,
    Fut: std::future::Future<Output = SoftwareInstallResult>,
{
    use std::io::Write;
    let started_at = now();
    let mut results = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(task_dir.join("results.jsonl"))?;
    let mut cancelled = false;
    for (n, winget_id) in request.ids.iter().enumerate() {
        cancelled = cancelled || cancel_marker(task_dir).exists();
        let result = if cancelled {
            unrun(winget_id, Kind::Cancelled)
        } else {
            run(n, winget_id.clone()).await
        };
        writeln!(results, "{}", serde_json::to_string(&Line::from(&result))?)?;
        results.flush()?;
    }
    let outcome = SoftwareInstallOutcome {
        id: request.id.clone(),
        results: complete(&request.ids, read_lines(task_dir), cancelled),
        started_at,
        finished_at: now(),
        // The Linux install reports no Software updates: upgrades there are Updates.
        updates: match package_manager {
            None => winget::check().await,
            Some(_) => None,
        },
        package_manager: package_manager.map(str::to_owned),
        updates_too_large_bytes: None,
        updates_too_large_winget: None,
    };
    Ok(write_outcome(task_dir, &outcome)?)
}

/// The Agent's Software installs, shared across Sessions.
pub struct SoftwareInstaller {
    dir: PathBuf,
    /// Signalled when an outcome is recorded and should be sent.
    pub ready: Notify,
    /// Outcomes whose Installed software was already sent.
    reported: Mutex<HashSet<String>>,
    /// Requests accepted but not yet on disk, each with whether a cancel arrived for it.
    accepted: Mutex<HashMap<String, bool>>,
}

impl SoftwareInstaller {
    pub fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_path_buf(),
            ready: Notify::new(),
            reported: Mutex::new(HashSet::new()),
            accepted: Mutex::new(HashMap::new()),
        })
    }

    /// Notes a request the Session loop took, before its task is spawned, so a report sent right
    /// after cannot miss it.
    pub fn accept(&self, id: &str) {
        // A repeated request must not clear a cancel already held for it.
        self.accepted
            .lock()
            .unwrap()
            .entry(id.to_owned())
            .or_insert(false);
    }

    /// The ids this Agent knows: accepted, running, or finished and not yet acknowledged. An
    /// unreadable state folder is an error, not "none": a report must never omit an install
    /// that may still be running.
    pub fn ids(&self) -> std::io::Result<Vec<String>> {
        let mut ids: Vec<String> = self.accepted.lock().unwrap().keys().cloned().collect();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ids),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|n| n.strip_prefix(DIR_PREFIX));
            if let Some(id) = id.filter(|id| valid_install_id(id)) {
                ids.push(id.to_owned());
            }
        }
        Ok(ids)
    }

    fn task_dir(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{DIR_PREFIX}{id}"))
    }

    /// Handles an Operator's cancel: writes the marker the task checks before each application.
    /// For an accepted install not yet on disk, it is held until `request` writes the folder.
    /// Ignored for an unknown install or one that has an outcome. Nothing is killed.
    pub fn cancel(&self, id: &str) {
        let dir = self.task_dir(id);
        if !valid_install_id(id) || dir.join("outcome.bin").exists() {
            return;
        }
        // The flag is set even when the folder exists: a cancel that sees the folder may lose the
        // race to `request`, which removes the id and starts the task before this marker is
        // written. With the flag, `request` writes the marker itself before `start()`, and the
        // fsync stays outside the lock.
        let exists = {
            let mut accepted = self.accepted.lock().unwrap();
            if let Some(cancelled) = accepted.get_mut(id) {
                *cancelled = true;
            }
            dir.is_dir()
        };
        if exists {
            write_cancel_marker(&dir);
        }
    }

    /// Handles a request from the Server: starts the task and tells `tx` (the current Session),
    /// then waits for its outcome. An invalid request, or a machine that can't run it, is recorded
    /// as failed so the Server's record ends.
    pub async fn request(
        self: Arc<Self>,
        req: SoftwareInstallRequest,
        tx: mpsc::Sender<AgentMessage>,
    ) {
        let dir = self.task_dir(&req.id);
        if !valid_install_id(&req.id) || dir.exists() {
            self.accepted.lock().unwrap().remove(&req.id);
            return; // Not one of ours, or already running.
        }
        let request = Request {
            id: req.id.clone(),
            uninstall: req.action() == SoftwareInstallAction::Uninstall,
            ids: req.ids,
            version: req.version.filter(|v| !v.is_empty()),
            bootstrap: false,
        };
        let valid_name = if cfg!(target_os = "linux") {
            linux::valid_name
        } else {
            valid_id
        };
        // A pinned version is Windows only.
        let valid = !request.ids.is_empty()
            && request.ids.iter().all(|i| valid_name(i))
            && request.version.as_deref().is_none_or(|v| {
                cfg!(windows) && request.ids.len() == 1 && !request.uninstall && valid_version(v)
            });
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(dir.join("request.json"), serde_json::to_vec(&request)?));
        let cancelled = self.accepted.lock().unwrap().remove(&req.id) == Some(true);
        if cancelled && valid && written.is_ok() {
            write_cancel_marker(&dir);
        }
        let can_run = cfg!(windows) || cfg!(target_os = "linux");
        let started = valid && written.is_ok() && can_run && self.start(&req.id).await;
        if !started {
            let _ = std::fs::create_dir_all(&dir);
            let _ = write_outcome(&dir, &settled(&request, &dir));
            self.ready.notify_one();
            return;
        }
        let started = SoftwareInstallStarted { id: req.id.clone() };
        let m = AgentMessage {
            message: Some(agent_message::Message::SoftwareInstallStarted(started)),
        };
        let _ = tx.send(m).await;
        drop(tx); // Don't hold the Session open while the install runs.
        self.watch(&req.id).await;
    }

    /// Handles a request to install winget: downloads the release's files from the Server, then
    /// starts the task, and waits for its outcome like `request`. What needs no task (not
    /// supported, already there, a failed download) is recorded here.
    pub async fn bootstrap(
        self: Arc<Self>,
        req: SoftwareInstallRequest,
        tx: mpsc::Sender<AgentMessage>,
        client: AgentServiceClient<Channel>,
    ) {
        let dir = self.task_dir(&req.id);
        if !valid_install_id(&req.id) || dir.exists() {
            self.accepted.lock().unwrap().remove(&req.id);
            return;
        }
        let request = Request {
            id: req.id.clone(),
            ids: req.ids,
            uninstall: false,
            version: None,
            bootstrap: true,
        };
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(dir.join("request.json"), serde_json::to_vec(&request)?));
        if self.accepted.lock().unwrap().remove(&req.id) == Some(true) && written.is_ok() {
            write_cancel_marker(&dir);
        }
        let started = SoftwareInstallStarted { id: req.id.clone() };
        let m = AgentMessage {
            message: Some(agent_message::Message::SoftwareInstallStarted(started)),
        };
        let _ = tx.send(m).await;
        drop(tx); // Don't hold the Session open while it downloads and installs.
        let mut source = bootstrap::Server {
            client,
            id: req.id.clone(),
        };
        let done = match written {
            Err(e) => Some(unrun("winget", Kind::Failed)).inspect(|_| {
                eprintln!("Install winget {}: {e}", req.id);
            }),
            Ok(()) if cancel_marker(&dir).exists() => Some(unrun("winget", Kind::Cancelled)),
            Ok(()) => bootstrap::prepare(&bootstrap::System, &mut source, &dir, &req.bundle).await,
        };
        match done {
            Some(result) => {
                let _ = std::fs::create_dir_all(&dir);
                let _ = run_ids(&dir, &request, None, |_, _| {
                    std::future::ready(result.clone())
                })
                .await;
            }
            None if !cancel_marker(&dir).exists() && self.start(&req.id).await => {
                return self.watch(&req.id).await;
            }
            // Cancelled during the download, or the task could not start.
            None => {
                let _ = write_outcome(&dir, &settled(&request, &dir));
            }
        }
        let _ = std::fs::remove_dir_all(bootstrap::files_dir(&dir));
        self.ready.notify_one();
    }

    /// After an Agent restart: waits for each task still running, or settles one that ended while
    /// the Agent was down. Recorded outcomes are left for the Sessions to resend.
    pub async fn reattach(self: Arc<Self>) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let pending: Vec<String> = entries
            .filter_map(|e| {
                let name = e.ok()?.file_name().into_string().ok()?;
                let id = name.strip_prefix(DIR_PREFIX)?.to_owned();
                (valid_install_id(&id) && !self.task_dir(&id).join("outcome.bin").exists())
                    .then_some(id)
            })
            .collect();
        for id in pending {
            tokio::spawn(self.clone().watch_owned(id));
        }
    }

    async fn watch_owned(self: Arc<Self>, id: String) {
        self.watch(&id).await;
    }

    /// Waits until the task has written its outcome, or is gone without one (then settles it).
    async fn watch(&self, id: &str) {
        let dir = self.task_dir(id);
        loop {
            if dir.join("outcome.bin").exists() {
                break;
            }
            if !self.task_active(id).await && !dir.join("outcome.bin").exists() {
                if let Some(request) = read_request(&dir) {
                    let _ = write_outcome(&dir, &settled(&request, &dir));
                }
                break;
            }
            tokio::time::sleep(POLL).await;
        }
        self.ready.notify_one();
    }

    /// The outcomes not yet acknowledged by the Server.
    pub fn unsent(&self) -> Vec<SoftwareInstallOutcome> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .filter_map(|e| {
                let path = e.ok()?.path();
                let id = path
                    .file_name()?
                    .to_str()?
                    .strip_prefix(DIR_PREFIX)?
                    .to_owned();
                let outcome = SoftwareInstallOutcome::decode(
                    std::fs::read(path.join("outcome.bin")).ok()?.as_slice(),
                )
                .ok()?;
                (valid_install_id(&id) && outcome.id == id).then_some(outcome)
            })
            .collect()
    }

    /// True the first time for this outcome: the Installed software is sent once.
    pub fn first_report(&self, id: &str) -> bool {
        self.reported.lock().unwrap().insert(id.to_owned())
    }

    /// The Server stored the outcome: forget the Software install and its task.
    pub async fn acknowledge(&self, id: &str) {
        let dir = self.task_dir(id);
        if !valid_install_id(id) || !dir.join("outcome.bin").exists() {
            return;
        }
        let _ = std::fs::remove_dir_all(dir);
        if let Some(name) = task_name(id).filter(|_| cfg!(windows)) {
            // Best effort: a one-shot task stays registered after it ran.
            let _ = updates::output("schtasks", &["/Delete", "/TN", &name, "/F"]).await;
        }
    }

    /// Registers and runs the one-shot SYSTEM task.
    async fn start(&self, id: &str) -> bool {
        if cfg!(target_os = "linux") {
            return linux::start(&self.dir, id).await;
        }
        let (Some(name), Ok(exe)) = (task_name(id), std::env::current_exe()) else {
            return false;
        };
        let run = format!(
            "\"{}\" --state-dir \"{}\" software-install-run {id}",
            exe.display(),
            self.dir.display()
        );
        let create = [
            "/Create", "/TN", &name, "/TR", &run, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM",
            "/RL", "HIGHEST", "/F",
        ];
        let ok = |r: Option<(i32, String)>| matches!(r, Some((0, _)));
        ok(updates::output("schtasks", &create).await)
            && ok(updates::output("schtasks", &["/Run", "/TN", &name]).await)
    }

    /// Whether the task is queued or running; true when that can't be told.
    async fn task_active(&self, id: &str) -> bool {
        if cfg!(target_os = "linux") {
            return linux::task_active(id).await;
        }
        let Some(name) = task_name(id) else {
            return false;
        };
        let script =
            format!("(Get-ScheduledTask -TaskName {name} -ErrorAction SilentlyContinue).State");
        let args = ["-NoProfile", "-NonInteractive", "-Command", &script];
        match updates::output("powershell", &args).await {
            Some((0, out)) => matches!(out.trim(), "Running" | "Queued"),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0198c6d4-7a52-7a52-8a52-0123456789ab";

    #[tokio::test]
    async fn the_report_lists_disk_unacknowledged_and_accepted_installs_only() {
        const ACCEPTED: &str = "0198c6d4-7a52-7a52-8a52-0123456789ac";
        const ACKED: &str = "0198c6d4-7a52-7a52-8a52-0123456789ad";
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        std::fs::create_dir(installer.task_dir(ID)).unwrap();
        // Finished, with its outcome not yet acknowledged.
        let done = installer.task_dir(ACKED);
        std::fs::create_dir(&done).unwrap();
        let outcome = SoftwareInstallOutcome {
            id: ACKED.into(),
            ..Default::default()
        };
        write_outcome(&done, &outcome).unwrap();
        installer.accept(ACCEPTED);
        let listed = |installer: &SoftwareInstaller| -> HashSet<String> {
            installer.ids().unwrap().into_iter().collect()
        };
        assert_eq!(
            listed(&installer),
            HashSet::from([ID.to_owned(), ACCEPTED.to_owned(), ACKED.to_owned()])
        );
        installer.acknowledge(ACKED).await;
        assert_eq!(
            listed(&installer),
            HashSet::from([ID.to_owned(), ACCEPTED.to_owned()])
        );
    }

    #[test]
    fn an_unreadable_state_folder_is_an_error_not_no_installs() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(&dir.path().join("missing"));
        assert!(installer.ids().unwrap().is_empty());
        // A regular file where the folder should be.
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(SoftwareInstaller::new(&file).ids().is_err());
    }

    #[test]
    fn exit_codes_map_to_results() {
        let hr = |h: u32| h as i32;
        assert_eq!(map_exit(0, false), (Kind::Installed, None, false));
        assert_eq!(map_exit(0, true), (Kind::Upgraded, None, false));
        assert_eq!(
            map_exit(hr(0x8A150109), false),
            (Kind::Installed, None, true)
        );
        assert_eq!(map_exit(hr(0x8A150109), true), (Kind::Upgraded, None, true));
        assert_eq!(
            map_exit(hr(0x8A15002B), true),
            (Kind::AlreadyUpToDate, None, false)
        );
        assert_eq!(
            map_exit(hr(0x8A150014), false),
            (Kind::NotFound, None, false)
        );
        assert_eq!(map_exit(1603, false), (Kind::Failed, Some(1603), false));
        assert_eq!(
            map_exit(hr(0x8A150061), true),
            (Kind::Failed, Some(hr(0x8A150061)), false)
        );
    }

    #[test]
    fn only_a_failed_upgrade_that_is_gone_is_removed() {
        assert_eq!(after_failure(true, Some(false)), Kind::Removed);
        assert_eq!(after_failure(true, Some(true)), Kind::Failed);
        assert_eq!(after_failure(true, None), Kind::Failed);
        assert_eq!(after_failure(false, Some(false)), Kind::Failed);
        assert_eq!(after_failure(false, None), Kind::Failed);
    }

    #[test]
    fn list_output_says_whether_the_application_is_there() {
        let table = "Name  Id       Version  Source\n----------------------------\n\
                     Git   Git.Git  2.45.0   winget\n";
        assert_eq!(parse_listed(table, "Git.Git"), Some(true));
        assert_eq!(parse_listed(table, "Git.Gi"), None);
        let none = "\r   \r\nNo installed package found matching input criteria.\r\n";
        assert_eq!(parse_listed(none, "Git.Git"), Some(false));
        assert_eq!(parse_listed("", "Git.Git"), None);
    }

    #[test]
    fn ids_are_checked_like_the_servers() {
        for ok in [
            "Git.Git",
            "Microsoft.VisualStudio.2022.Community",
            "a_b+c-d",
            &"a".repeat(128),
        ] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in [
            "",
            "a b",
            "a;b",
            "a&b",
            "a\"b",
            "a'b",
            "a\nb",
            "a|b",
            "-a",
            "--override",
            &"a".repeat(129),
        ] {
            assert!(!valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn an_interrupted_install_fails_the_ids_it_never_reached() {
        let dir = tempfile::tempdir().unwrap();
        let line = Line {
            winget_id: "A.A".into(),
            kind: Kind::Installed as i32,
            hresult: None,
            reboot_required: true,
            error_tail: String::new(),
        };
        std::fs::write(
            dir.path().join("results.jsonl"),
            format!(
                "{}\n{{\"winget_id\": \"B.B\"",
                serde_json::to_string(&line).unwrap()
            ),
        )
        .unwrap();
        let request = Request {
            id: ID.into(),
            ids: vec!["A.A".into(), "B.B".into(), "C.C".into()],
            uninstall: false,
            version: None,
            bootstrap: false,
        };
        let outcome = settled(&request, dir.path());
        let got: Vec<_> = outcome
            .results
            .iter()
            .map(|r| (r.winget_id.as_str(), r.kind, r.reboot_required))
            .collect();
        assert_eq!(
            got,
            [
                ("A.A", Kind::Installed as i32, true),
                ("B.B", Kind::Failed as i32, false),
                ("C.C", Kind::Failed as i32, false),
            ]
        );
    }

    fn request3() -> Request {
        Request {
            id: ID.into(),
            ids: vec!["A.A".into(), "B.B".into(), "C.C".into()],
            uninstall: false,
            version: None,
            bootstrap: false,
        }
    }

    fn kinds(dir: &Path) -> Vec<(String, i32)> {
        let outcome = SoftwareInstallOutcome::decode(
            std::fs::read(dir.join("outcome.bin")).unwrap().as_slice(),
        )
        .unwrap();
        outcome
            .results
            .into_iter()
            .map(|r| (r.winget_id, r.kind))
            .collect()
    }

    #[tokio::test]
    async fn a_cancel_during_an_application_lets_it_finish_and_cancels_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let task = installer.task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        installer.cancel(ID);
        std::fs::remove_file(cancel_marker(&task)).unwrap();
        // The marker appears while application 1 runs; it still ends with its own result.
        run_ids(&task, &request3(), None, |n, id| {
            let installer = installer.clone();
            async move {
                if n == 0 {
                    installer.cancel(ID);
                }
                unrun(&id, Kind::Installed)
            }
        })
        .await
        .unwrap();
        let installed = Kind::Installed as i32;
        let cancelled = Kind::Cancelled as i32;
        assert_eq!(
            kinds(&task),
            [
                ("A.A".into(), installed),
                ("B.B".into(), cancelled),
                ("C.C".into(), cancelled)
            ]
        );
    }

    #[tokio::test]
    async fn a_second_cancel_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let task = installer.task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        run_ids(&task, &request3(), None, |_, id| {
            installer.cancel(ID);
            installer.cancel(ID);
            async move { unrun(&id, Kind::Installed) }
        })
        .await
        .unwrap();
        assert_eq!(
            kinds(&task),
            [
                ("A.A".into(), Kind::Installed as i32),
                ("B.B".into(), Kind::Cancelled as i32),
                ("C.C".into(), Kind::Cancelled as i32)
            ]
        );
    }

    #[tokio::test]
    async fn a_marker_before_the_task_starts_cancels_every_id_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let task = SoftwareInstaller::new(dir.path()).task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        SoftwareInstaller::new(dir.path()).cancel(ID);
        // A fresh installer (an Agent restart) sees the marker on disk.
        let restarted = SoftwareInstaller::new(dir.path());
        assert!(cancel_marker(&restarted.task_dir(ID)).exists());
        let outcome = settled(&request3(), &task);
        assert!(outcome
            .results
            .iter()
            .all(|r| r.kind == Kind::Cancelled as i32));
        run_ids(&task, &request3(), None, |_, id| async move {
            unrun(&id, Kind::Installed)
        })
        .await
        .unwrap();
        assert!(kinds(&task)
            .iter()
            .all(|(_, k)| *k == Kind::Cancelled as i32));
    }

    #[test]
    fn uninstall_exit_codes_map_to_results() {
        let map = |code| map_uninstall_exit(code);
        assert_eq!(map(0), (Kind::Uninstalled, None, false));
        assert_eq!(map(REBOOT_REQUIRED), (Kind::Uninstalled, None, true));
        assert_eq!(map(NO_APPLICATIONS_FOUND), (Kind::NotFound, None, false));
        assert_eq!(
            map(0x8A15_0004_u32 as i32),
            (Kind::Failed, Some(0x8A15_0004_u32 as i32), false)
        );
        // An uninstall never reports an upgrade or a removal.
        for code in [
            0,
            REBOOT_REQUIRED,
            NO_APPLICATIONS_FOUND,
            UPDATE_NOT_APPLICABLE,
            1,
            -1,
        ] {
            let kind = map(code).0;
            assert!(![Kind::Removed, Kind::Installed, Kind::Upgraded].contains(&kind));
        }
    }

    #[test]
    fn the_action_is_kept_on_disk_and_a_legacy_request_is_an_install() {
        let dir = tempfile::tempdir().unwrap();
        let request = Request {
            id: ID.into(),
            ids: vec!["A.A".into()],
            uninstall: true,
            version: None,
            bootstrap: false,
        };
        std::fs::write(
            dir.path().join("request.json"),
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();
        // An Agent restart reads the file again.
        assert!(read_request(dir.path()).unwrap().uninstall);
        let legacy = format!(r#"{{"id": "{ID}", "ids": ["A.A"]}}"#);
        std::fs::write(dir.path().join("request.json"), legacy).unwrap();
        assert!(!read_request(dir.path()).unwrap().uninstall);
    }

    #[tokio::test]
    async fn an_uninstall_request_is_recorded_with_its_action_and_a_cancel_stops_between_ids() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        // Not Windows here, so it is recorded as failed, but its request keeps the action.
        let req = SoftwareInstallRequest {
            id: ID.into(),
            ids: vec!["A.A".into(), "B.B".into()],
            action: SoftwareInstallAction::Uninstall as i32,
            version: None,
            bundle: Vec::new(),
        };
        installer.clone().request(req, tx).await;
        assert!(read_request(&installer.task_dir(ID)).unwrap().uninstall);

        let task = dir.path().join("cancel-between");
        std::fs::create_dir_all(&task).unwrap();
        let request = Request {
            id: ID.into(),
            ids: vec!["A.A".into(), "B.B".into(), "C.C".into()],
            uninstall: true,
            version: None,
            bootstrap: false,
        };
        run_ids(&task, &request, None, |n, id| {
            let task = task.clone();
            async move {
                if n == 0 {
                    std::fs::File::create(cancel_marker(&task)).unwrap();
                }
                unrun(&id, Kind::NotInstalled)
            }
        })
        .await
        .unwrap();
        let got: Vec<i32> = kinds(&task).into_iter().map(|(_, k)| k).collect();
        let (not_installed, cancelled) = (Kind::NotInstalled as i32, Kind::Cancelled as i32);
        assert_eq!(got, [not_installed, cancelled, cancelled]);
        assert!(!got.contains(&(Kind::Removed as i32)));
    }

    #[test]
    fn a_cancel_for_an_unknown_or_finished_install_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        installer.cancel(ID);
        assert!(!installer.task_dir(ID).exists());
        assert!(installer.accepted.lock().unwrap().is_empty());
        let task = installer.task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        std::fs::write(task.join("outcome.bin"), b"").unwrap();
        installer.cancel(ID);
        assert!(!cancel_marker(&task).exists());
    }

    fn install_request(ids: &[&str]) -> SoftwareInstallRequest {
        SoftwareInstallRequest {
            id: ID.into(),
            ids: ids.iter().map(|&i| i.into()).collect(),
            action: 0,
            version: None,
            bundle: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_cancel_before_the_folder_exists_cancels_every_id() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        installer.accept(ID);
        installer.cancel(ID);
        assert!(!installer.task_dir(ID).exists());
        installer
            .clone()
            .request(install_request(&["a", "b", "c"]), tx)
            .await;
        let task = installer.task_dir(ID);
        assert!(cancel_marker(&task).exists());
        let unsent = installer.unsent();
        assert_eq!(unsent.len(), 1);
        assert!(unsent[0]
            .results
            .iter()
            .all(|r| r.kind == Kind::Cancelled as i32));
        // The task, had it started, runs no application.
        run_ids(&task, &request3(), None, |_, _| async {
            panic!("an application ran")
        })
        .await
        .unwrap();
        let lines = read_lines(&task);
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|r| r.kind == Kind::Cancelled as i32));
    }

    #[test]
    fn a_cancel_that_sees_the_folder_still_holds_the_flag_for_request() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        // `request` created the folder but has not yet removed the id and started the task.
        installer.accept(ID);
        let task = installer.task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        installer.cancel(ID);
        assert!(cancel_marker(&task).exists());
        assert!(installer.accepted.lock().unwrap()[ID]);
    }

    #[tokio::test]
    async fn a_bad_version_or_a_pinned_request_with_two_ids_runs_nothing() {
        for (ids, version) in [
            (vec!["A.A"], "1.0 --force"),
            (vec!["A.A"], "-1"),
            (vec!["A.A"], "1. 2"),
            (vec!["A.A"], ""),
            (vec!["A.A", "B.B"], "1.0"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let installer = SoftwareInstaller::new(dir.path());
            let (tx, _rx) = mpsc::channel(4);
            installer.accept(ID);
            let req = SoftwareInstallRequest {
                version: Some(version.into()),
                ..install_request(&ids)
            };
            installer.clone().request(req, tx).await;
            let unsent = installer.unsent();
            assert_eq!(unsent.len(), 1, "{ids:?} {version}");
            assert!(
                unsent[0]
                    .results
                    .iter()
                    .all(|r| r.kind == Kind::Failed as i32),
                "{ids:?} {version}"
            );
        }
    }

    #[tokio::test]
    async fn a_held_cancel_is_dropped_with_an_invalid_request() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        installer.accept(ID);
        installer.cancel(ID);
        installer
            .clone()
            .request(install_request(&["a;b"]), tx)
            .await;
        assert!(!cancel_marker(&installer.task_dir(ID)).exists());
        let unsent = installer.unsent();
        assert_eq!(unsent.len(), 1);
        assert!(unsent[0]
            .results
            .iter()
            .all(|r| r.kind == Kind::Failed as i32));
        assert!(installer.accepted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_held_cancel_is_kept_once_and_dropped_when_the_install_is_already_running() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        installer.accept(ID);
        installer.cancel(ID);
        installer.cancel(ID);
        assert_eq!(
            *installer.accepted.lock().unwrap(),
            HashMap::from([(ID.to_owned(), true)])
        );
        installer.accept(ID);
        assert!(
            installer.accepted.lock().unwrap()[ID],
            "a repeat keeps the cancel"
        );
        let task = installer.task_dir(ID);
        std::fs::create_dir_all(&task).unwrap();
        installer
            .clone()
            .request(install_request(&["A.A"]), tx)
            .await;
        assert!(installer.accepted.lock().unwrap().is_empty());
        assert!(!cancel_marker(&task).exists());
        installer.accept(ID);
        assert_eq!(
            *installer.accepted.lock().unwrap(),
            HashMap::from([(ID.to_owned(), false)])
        );
    }

    #[tokio::test]
    async fn a_request_the_machine_cannot_run_is_recorded_as_failed_and_resent_until_acknowledged()
    {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        let req = SoftwareInstallRequest {
            id: ID.into(),
            ids: vec!["Git.Git".into(), "a;b".into()],
            action: 0,
            version: None,
            bundle: Vec::new(),
        };
        installer.clone().request(req, tx).await;
        let unsent = installer.unsent();
        assert_eq!(unsent.len(), 1);
        assert!(unsent[0]
            .results
            .iter()
            .all(|r| r.kind == Kind::Failed as i32));
        assert_eq!(installer.unsent().len(), 1, "still unsent");
        installer.acknowledge(ID).await;
        assert!(installer.unsent().is_empty());
        assert!(!dir.path().join(format!("{DIR_PREFIX}{ID}")).exists());
    }

    const LISTED: &str = "Name  Id       Version  Source\n----------------------------\n\
                          Git   Git.Git  2.45.0   winget\n";

    #[test]
    fn a_missing_version_maps_only_for_a_pinned_run() {
        let missing = 0x8A15_0017_u32 as i32;
        assert_eq!(
            map_pinned_exit(missing, false),
            (Kind::VersionNotFound, None, false)
        );
        assert_eq!(map_pinned_exit(0, true), (Kind::Upgraded, None, false));
        assert_eq!(
            map_exit(missing, false),
            (Kind::Failed, Some(missing), false)
        );
    }

    #[test]
    fn versions_compare_by_numeric_parts_with_missing_parts_as_zero() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("1.2", "1.2.0"), Some(Equal));
        assert_eq!(compare_versions("1.10", "1.9"), Some(Greater));
        assert_eq!(compare_versions("2.44.0", "2.45.0"), Some(Less));
        assert_eq!(compare_versions("1.2.3.4", "1.2.3"), Some(Greater));
        for bad in ["", "1..2", "1.2-beta", "v1", "1.2.windows.1", ".1"] {
            assert_eq!(compare_versions(bad, "1.0"), None, "{bad}");
            assert_eq!(compare_versions("1.0", bad), None, "{bad}");
        }
    }

    #[test]
    fn the_installed_version_is_the_word_after_the_id() {
        assert_eq!(
            parse_installed_version(LISTED, "Git.Git").as_deref(),
            Some("2.45.0")
        );
        assert_eq!(parse_installed_version(LISTED, "Git.Gi"), None);
        assert_eq!(parse_installed_version("Git.Git\n", "Git.Git"), None);
        assert_eq!(parse_installed_version("", "Git.Git"), None);
    }

    #[test]
    fn a_pinned_install_never_downgrades_or_guesses() {
        let nc = Pinned::Skip(Kind::VersionNotComparable);
        let run = |installed_before| Pinned::Run { installed_before };
        let none = "No installed package found matching input criteria.\r\n";
        assert_eq!(decide_pinned(Some(none), "Git.Git", "2.0"), run(false));
        assert_eq!(
            decide_pinned(Some(LISTED), "Git.Git", "2.44"),
            Pinned::Skip(Kind::RefusedOlder)
        );
        assert_eq!(
            decide_pinned(Some(LISTED), "Git.Git", "2.45"),
            Pinned::Skip(Kind::AlreadyInstalled)
        );
        assert_eq!(
            decide_pinned(Some(LISTED), "Git.Git", "2.45.0"),
            Pinned::Skip(Kind::AlreadyInstalled)
        );
        assert_eq!(decide_pinned(Some(LISTED), "Git.Git", "2.46"), run(true));
        assert_eq!(decide_pinned(Some(LISTED), "Git.Git", "2.46-rc"), nc);
        let odd = LISTED.replace("2.45.0", "2.45.0.windows.1");
        assert_eq!(decide_pinned(Some(&odd), "Git.Git", "2.46"), nc);
        assert_eq!(decide_pinned(Some("garbage"), "Git.Git", "2.46"), nc);
        assert_eq!(decide_pinned(Some(""), "Git.Git", "2.46"), nc);
        assert_eq!(decide_pinned(None, "Git.Git", "2.46"), nc);
    }

    #[test]
    fn versions_are_checked_like_the_servers() {
        for ok in ["1.2.3", "2.45.0.windows.1", "1_0+b-2", &"1".repeat(64)] {
            assert!(valid_version(ok), "{ok}");
        }
        for bad in [
            "",
            "1.0 --force",
            "-1",
            "1 0",
            "1;2",
            "1\n2",
            &"1".repeat(65),
        ] {
            assert!(!valid_version(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn a_pinned_request_keeps_its_version_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        let req = SoftwareInstallRequest {
            version: Some("2.45.0".into()),
            ..install_request(&["Git.Git"])
        };
        installer.clone().request(req, tx).await;
        let read = read_request(&installer.task_dir(ID)).unwrap();
        assert_eq!(read.version.as_deref(), Some("2.45.0"));
    }
}
