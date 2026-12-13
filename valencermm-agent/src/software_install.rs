//! Software installs on Windows: winget installs or upgrades applications one at a time. The
//! Agent registers a one-shot scheduled task that runs as SYSTEM and runs this Agent's own
//! `software-install-run <id>` command, apart from the Session and the Agent service, so an Agent
//! restart never stops it. The task writes each result to `results.jsonl` as soon as it is known
//! and the outcome to `outcome.bin` when done; the Agent sends the outcome until the Server
//! acknowledges it. The exit-code mapping and the output parsing are plain logic, tested on every
//! OS. Everything is compiled everywhere, but only Windows runs it.
#![allow(dead_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;
use valencermm_proto::agent::v1::{agent_message, AgentMessage, SoftwareInstallStarted};
use valencermm_proto::common::v1::{
    SoftwareInstallOutcome, SoftwareInstallRequest, SoftwareInstallResult,
    SoftwareInstallResultKind as Kind,
};

use crate::update_install::valid_id as valid_install_id;
use crate::{updates, winget};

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

/// Whether `id` is a winget id that is safe to put on a command line (never led by `-`, which
/// winget could read as an option). The Server checks the same.
pub fn valid_id(id: &str) -> bool {
    !id.starts_with('-')
        && (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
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
}

/// One line of `results.jsonl`.
#[derive(Serialize, Deserialize)]
struct Line {
    winget_id: String,
    kind: i32,
    hresult: Option<i32>,
    reboot_required: bool,
}

impl From<&SoftwareInstallResult> for Line {
    fn from(r: &SoftwareInstallResult) -> Self {
        Self {
            winget_id: r.winget_id.clone(),
            kind: r.kind,
            hresult: r.hresult,
            reboot_required: r.reboot_required,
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
        }
    }
}

fn failed(winget_id: &str) -> SoftwareInstallResult {
    SoftwareInstallResult {
        winget_id: winget_id.into(),
        kind: Kind::Failed as i32,
        hresult: None,
        reboot_required: false,
    }
}

/// One result per requested id, in order: what was written, then failed for every id that never
/// got a result.
fn complete(ids: &[String], done: Vec<SoftwareInstallResult>) -> Vec<SoftwareInstallResult> {
    let mut results = done;
    results.truncate(ids.len());
    let known = results.len();
    results.extend(ids[known..].iter().map(|id| failed(id)));
    results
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

/// The outcome of an install that did not finish: the results written so far, the rest failed.
fn settled(request: &Request, dir: &Path) -> SoftwareInstallOutcome {
    SoftwareInstallOutcome {
        id: request.id.clone(),
        results: complete(&request.ids, read_lines(dir)),
        started_at: now(),
        finished_at: now(),
        updates: None,
    }
}

fn task_name(id: &str) -> Option<String> {
    valid_install_id(id).then(|| format!("valencermm-software-{id}"))
}

/// What a `winget` call for one application came to.
async fn install_one(winget_exe: &Path, logs: &Path, n: usize, id: &str) -> SoftwareInstallResult {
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
    // A failed check counts as not installed: `install` then says what is wrong.
    let installed_before = list().await == Some(true);
    let log = logs.join(format!("{n}-{id}.log"));
    let log = log.to_string_lossy();
    let verb = if installed_before {
        "upgrade"
    } else {
        "install"
    };
    let args = [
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
    let deadline = Instant::now() + PER_APP;
    let (kind, hresult, reboot_required) = match winget::run(winget_exe, &args, deadline).await {
        Some((code, _)) => match map_exit(code, installed_before) {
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
    }
}

/// The scheduled task's work: runs the requested ids one at a time, then re-checks the Software
/// updates and writes the outcome.
pub async fn run_task(dir: &Path, id: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let task_dir = dir.join(format!("{DIR_PREFIX}{id}"));
    let request = read_request(&task_dir).filter(|r| r.id == id);
    let request = request.ok_or_else(|| anyhow::anyhow!("no Software install {id}"))?;
    let logs = task_dir.join("logs");
    std::fs::create_dir_all(&logs)?;
    let started_at = now();
    let winget_exe = winget::locate();
    let mut results = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(task_dir.join("results.jsonl"))?;
    for (n, winget_id) in request.ids.iter().enumerate() {
        // The Server checks this too; ids end up on a command line.
        let result = match (&winget_exe, valid_id(winget_id)) {
            (Some(exe), true) => install_one(exe, &logs, n, winget_id).await,
            _ => failed(winget_id),
        };
        writeln!(results, "{}", serde_json::to_string(&Line::from(&result))?)?;
        results.flush()?;
    }
    let outcome = SoftwareInstallOutcome {
        id: request.id.clone(),
        results: complete(&request.ids, read_lines(&task_dir)),
        started_at,
        finished_at: now(),
        updates: winget::check().await,
    };
    Ok(write_outcome(&task_dir, &outcome)?)
}

/// The Agent's Software installs, shared across Sessions.
pub struct SoftwareInstaller {
    dir: PathBuf,
    /// Signalled when an outcome is recorded and should be sent.
    pub ready: Notify,
    /// Outcomes whose Installed software was already sent.
    reported: Mutex<HashSet<String>>,
}

impl SoftwareInstaller {
    pub fn new(dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.to_path_buf(),
            ready: Notify::new(),
            reported: Mutex::new(HashSet::new()),
        })
    }

    fn task_dir(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{DIR_PREFIX}{id}"))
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
            return; // Not one of ours, or already running.
        }
        let request = Request {
            id: req.id.clone(),
            ids: req.ids,
        };
        let valid = !request.ids.is_empty() && request.ids.iter().all(|i| valid_id(i));
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(dir.join("request.json"), serde_json::to_vec(&request)?));
        let started = valid && written.is_ok() && cfg!(windows) && self.start(&req.id).await;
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
        if let Some(name) = task_name(id) {
            // Best effort: a one-shot task stays registered after it ran.
            let _ = updates::output("schtasks", &["/Delete", "/TN", &name, "/F"]).await;
        }
    }

    /// Registers and runs the one-shot SYSTEM task.
    async fn start(&self, id: &str) -> bool {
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

    #[tokio::test]
    async fn a_request_the_machine_cannot_run_is_recorded_as_failed_and_resent_until_acknowledged()
    {
        let dir = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(dir.path());
        let (tx, _rx) = mpsc::channel(4);
        let req = SoftwareInstallRequest {
            id: ID.into(),
            ids: vec!["Git.Git".into(), "a;b".into()],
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
}
