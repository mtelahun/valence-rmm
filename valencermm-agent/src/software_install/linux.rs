//! Software installs on Linux: apt or dnf installs packages one at a time, by name. The task is
//! this Agent's own `software-install-run <id>` command in a transient systemd unit, apart from the
//! Session and the Agent service, so an Agent restart never stops it. An install never upgrades an
//! already installed package; an uninstall never purges, autoremoves or forces. The command lines
//! and the output parsing are plain logic; the `Host` is what the tests replace.

use std::path::Path;
use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use valencermm_proto::common::v1::{SoftwareInstallResult, SoftwareInstallResultKind as Kind};

use super::{run_ids, task_name, unrun, Request, PER_APP};
use crate::update_install::Manager;

/// How long the package metadata stays fresh: at most one refresh a day.
const REFRESH_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// The file in the state folder whose time is the last refresh.
const REFRESHED: &str = "software-install-refreshed";
/// The last lines of the package manager's output kept for a failure, and their size limit.
const TAIL_LINES: usize = 10;
const TAIL_BYTES: usize = 2000;

/// Whether `name` is a package name that is safe to put on a command line (never led by `-`,
/// which the package manager could read as an option, nor ending in it: `apt-get install x-`
/// removes x). The Server checks the same.
pub fn valid_name(name: &str) -> bool {
    !name.starts_with('-')
        && !name.ends_with('-')
        && (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'+' | b'-' | b'_'))
}

/// A package manager command: absolute program path comes from `system_tool` when it runs.
#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    pub program: &'static str,
    pub args: Vec<String>,
    pub env: Vec<(&'static str, &'static str)>,
}

/// The install command for one package: never upgrades what is installed, never asks.
pub fn install_command(manager: Manager, name: &str) -> Command {
    let (program, args, env): (_, &[&str], _) = match manager {
        Manager::Apt => (
            "apt-get",
            &[
                "install",
                "-y",
                "--no-upgrade",
                "--no-install-recommends",
                "--no-remove",
                "-o",
                "Dpkg::Options::=--force-confold",
                // The name is a package name, never a regular expression.
                "-o",
                "APT::Cmd::Pattern-Only=true",
            ],
            vec![("DEBIAN_FRONTEND", "noninteractive"), ("LC_ALL", "C")],
        ),
        // LC_ALL=C: `not_found` reads English output.
        _ => ("dnf", &["install", "-y"], vec![("LC_ALL", "C")]),
    };
    let args = args.iter().map(|a| a.to_string()).chain([name.into()]);
    Command {
        program,
        args: args.collect(),
        env,
    }
}

/// The uninstall command for one package: `remove`, never purge, never autoremove, never forced.
/// dnf is told to keep the dependencies nothing else needs (its default removes them). Both tools
/// also remove the packages that depend on `name`, so `uninstall_one` simulates first.
pub fn remove_command(manager: Manager, name: &str) -> Command {
    remove(manager, name, false)
}

/// The same command that changes nothing and lists what it would remove: `-s` (apt), `--assumeno`
/// (dnf, which then prints the transaction and exits 1 with `Operation aborted`).
pub fn simulate_command(manager: Manager, name: &str) -> Command {
    remove(manager, name, true)
}

fn remove(manager: Manager, name: &str, simulate: bool) -> Command {
    let (program, args, env): (_, &[&str], _) = match (manager, simulate) {
        (Manager::Apt, _) => (
            "apt-get",
            &["remove", "-y", "-o", "APT::Cmd::Pattern-Only=true", "--"],
            vec![("DEBIAN_FRONTEND", "noninteractive"), ("LC_ALL", "C")],
        ),
        // No `--`: dnf5 rejects it. The name never starts with `-`.
        (_, false) => (
            "dnf",
            &[
                "remove",
                "-y",
                "--setopt=clean_requirements_on_remove=False",
            ],
            vec![("LC_ALL", "C")],
        ),
        (_, true) => (
            "dnf",
            &[
                "remove",
                "--assumeno",
                "--setopt=clean_requirements_on_remove=False",
            ],
            vec![("LC_ALL", "C")],
        ),
    };
    let mut args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    if simulate && manager == Manager::Apt {
        args.insert(1, "-s".into());
    }
    args.push(name.into());
    Command { program, args, env }
}

/// The packages besides `name` that a simulated remove would change, or None when the output does
/// not clearly show `name` being removed (the caller then removes nothing). apt: the `Remv`,
/// `Inst` (it installs an alternative when an Essential package needs one) and `Purg` lines; `name`
/// must be removed and not installed or purged. dnf: the rows of every `Removing...:` section
/// (one space, then the name); `name` must be in them, and `Operation aborted` must follow.
pub fn dependents(manager: Manager, name: &str, out: &str) -> Option<Vec<String>> {
    let (removed, changed): (Vec<&str>, Vec<(&str, &str)>) = match manager {
        Manager::Apt => {
            let changed: Vec<(&str, &str)> = out
                .lines()
                .filter_map(|l| {
                    let (verb, rest) = l.split_once(' ')?;
                    let verb = ["Remv", "Inst", "Purg"].into_iter().find(|v| *v == verb)?;
                    // `libfoo:i386` is the same package for another architecture.
                    Some((verb, rest.split_whitespace().next()?.split(':').next()?))
                })
                .collect();
            let removed = changed.iter().filter(|(v, _)| *v == "Remv").map(|c| c.1);
            (removed.collect(), changed)
        }
        _ => {
            if !out.contains("Operation aborted") {
                return None;
            }
            let (mut rows, mut in_section) = (Vec::new(), false);
            for line in out.lines() {
                let t = line.trim();
                if t.starts_with("Removing") && t.ends_with(':') {
                    in_section = true;
                } else if t.is_empty() {
                    in_section = false;
                } else if in_section && line.starts_with(' ') && !line.starts_with("  ") {
                    rows.extend(t.split_whitespace().next());
                }
            }
            let changed = rows.iter().map(|r| ("Remv", *r)).collect();
            (rows, changed)
        }
    };
    let own_other_verb = changed.iter().any(|(v, n)| *n == name && *v != "Remv");
    (removed.contains(&name) && !own_other_verb).then(|| {
        let mut others: Vec<String> = changed
            .iter()
            .filter(|(_, n)| *n != name)
            .map(|(_, n)| n.to_string())
            .collect();
        others.dedup();
        others
    })
}

/// apt only: prints `<Essential>|<Protected>` for an installed package.
pub fn protected_command(name: &str) -> Command {
    Command {
        program: "dpkg-query",
        args: ["-W", "-f=${Essential}|${Protected}\n", name]
            .map(String::from)
            .into(),
        env: Vec::new(),
    }
}

/// Whether the output of `protected_command` (one line per installed architecture) allows a
/// removal: every line has both fields `no` or unset. Anything else, `yes` or unparseable, is
/// protected.
pub fn removable(out: &str) -> bool {
    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    !lines.is_empty()
        && lines.iter().all(|line| {
            let mut fields = line.split('|');
            let (a, b) = (fields.next(), fields.next());
            fields.next().is_none()
                && [a, b]
                    .iter()
                    .all(|f| matches!(f.map(str::trim), Some("" | "no")))
        })
}

/// Whether a run that exited with `code` was the package manager refusing to remove an essential
/// or protected package. Only apt's and dnf's refusal sentences count, never a package name that
/// contains `essential` (`build-essential`), and never a successful run. dnf's normal simulation
/// also exits 1, so its sentence alone decides.
pub fn refused_protected(code: i32, out: &str) -> bool {
    const PHRASES: [&str; 4] = [
        "essential packages were removed",
        "essential packages will be removed",
        "removing essential system-critical packages",
        "protected package",
    ];
    let out = out.to_lowercase();
    code != 0 && PHRASES.iter().any(|p| out.contains(p))
}

/// dnf only: lists the names of the packages `name` matches. dnf reads `openssl-3.5.10` as a
/// package and version, and an install of it would upgrade `openssl`, so `name` must be listed
/// as itself.
pub fn repoquery_command(name: &str) -> Command {
    Command {
        program: "dnf",
        args: ["repoquery", "--queryformat", "%{name}\n", name]
            .map(String::from)
            .into(),
        env: vec![("LC_ALL", "C")],
    }
}

/// The command whose exit code says whether `name` is installed.
pub fn installed_command(manager: Manager, name: &str) -> Command {
    let (program, args): (_, &[&str]) = match manager {
        Manager::Apt => ("dpkg-query", &["-W", "-f=${db:Status-Status}\n"]),
        _ => ("rpm", &["-q"]),
    };
    Command {
        program,
        args: args
            .iter()
            .map(|a| a.to_string())
            .chain([name.into()])
            .collect(),
        env: Vec::new(),
    }
}

/// Whether the output of the install command says no package has that name. dnf4 and dnf5 both
/// print `No match for argument`.
pub fn not_found(manager: Manager, out: &str) -> bool {
    match manager {
        Manager::Apt => {
            out.contains("Unable to locate package")
                || out.contains("has no installation candidate")
        }
        _ => out.contains("No match for argument"),
    }
}

/// The last lines of `out`, capped in size.
pub fn tail(out: &str) -> String {
    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(TAIL_LINES)..].join("\n");
    // Keep the end, on a character boundary.
    let start = tail.len().saturating_sub(TAIL_BYTES);
    let start = (start..=tail.len())
        .find(|&i| tail.is_char_boundary(i))
        .unwrap_or(0);
    tail[start..].to_owned()
}

/// Whether the metadata is due a refresh, given when it was last refreshed.
pub fn refresh_due(last: Option<SystemTime>, now: SystemTime) -> bool {
    last.is_none_or(|t| now.duration_since(t).is_ok_and(|age| age >= REFRESH_EVERY))
}

/// `dnf needs-restarting -r` exits 1 and says `Reboot is required` when a reboot is needed; where
/// `dnf` cannot run it, dnf5's `needs-restarting` (no `-r`) does the same, as in `update_install`.
/// Anything else says no.
async fn dnf_reboot_required<H: Host>(host: &H) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5 * 60);
    let command = |program, args: &[&str]| Command {
        program,
        args: args.iter().map(|a| a.to_string()).collect(),
        env: vec![("LC_ALL", "C")],
    };
    let mut run = host
        .run(&command("dnf", &["needs-restarting", "-r"]), deadline)
        .await;
    if matches!(run, Run::Failed) {
        run = host
            .run(&command("dnf5", &["needs-restarting"]), deadline)
            .await;
    }
    // Exit 1 is also what a plain error gives (a missing plugin: `No such command`), so the
    // sentence must be there too.
    matches!(run, Run::Exited(1, out) if out.contains("Reboot is required"))
}

/// What a package manager run came to.
pub enum Run {
    /// The exit code and the output (stdout, then stderr).
    Exited(i32, String),
    /// The deadline passed and the process was killed.
    TimedOut,
    /// It could not be started.
    Failed,
}

#[allow(async_fn_in_trait)]
pub trait Host {
    /// The package manager of this machine, if there is one.
    fn manager(&self) -> Option<Manager>;
    /// Whether something else holds the package manager's lock, or an Update Install runs.
    async fn busy(&self, manager: Manager) -> bool;
    /// Refreshes the package metadata, at most once a day.
    async fn refresh(&self, manager: Manager);
    async fn run(&self, command: &Command, deadline: Instant) -> Run;
    /// Whether the machine now needs a reboot: `/var/run/reboot-required` (apt) or
    /// `dnf needs-restarting -r` exiting 1. A check that cannot tell says no.
    async fn reboot_required(&self, manager: Manager) -> bool;
}

fn result(name: &str, kind: Kind, error_tail: String) -> SoftwareInstallResult {
    SoftwareInstallResult {
        error_tail,
        ..unrun(name, kind)
    }
}

/// Whether `name` is installed. dpkg-query also exits 0 for a package that is only known
/// (removed, config files left).
async fn installed<H: Host>(host: &H, manager: Manager, name: &str, deadline: Instant) -> bool {
    match host.run(&installed_command(manager, name), deadline).await {
        Run::Exited(0, out) => manager != Manager::Apt || out.lines().any(|l| l == "installed"),
        _ => false,
    }
}

/// `kind`, with whether the machine now needs a reboot.
async fn changed<H: Host>(
    host: &H,
    manager: Manager,
    name: &str,
    kind: Kind,
) -> SoftwareInstallResult {
    SoftwareInstallResult {
        reboot_required: host.reboot_required(manager).await,
        ..result(name, kind, String::new())
    }
}

/// One package: busy, already installed (never upgraded), not found, or installed.
async fn install_one<H: Host>(host: &H, manager: Manager, name: &str) -> SoftwareInstallResult {
    // The Server checks this too; names end up on a command line run as root.
    if !valid_name(name) {
        return result(name, Kind::Failed, "not a valid package name".into());
    }
    if host.busy(manager).await {
        return result(name, Kind::Busy, String::new());
    }
    let deadline = Instant::now() + Duration::from_secs(5 * 60);
    if installed(host, manager, name, deadline).await {
        return result(name, Kind::AlreadyUpToDate, String::new());
    }
    if manager == Manager::Dnf {
        let command = repoquery_command(name);
        match host.run(&command, deadline).await {
            Run::Exited(0, out) if out.lines().any(|l| l.trim() == name) => {}
            Run::Exited(0, _) => return result(name, Kind::NotFound, String::new()),
            Run::Exited(code, out) => {
                return result(name, Kind::Failed, format!("exit {code}\n{}", tail(&out)))
            }
            Run::TimedOut => return result(name, Kind::TimedOut, String::new()),
            Run::Failed => return result(name, Kind::Failed, "could not run dnf".into()),
        }
    }
    let command = install_command(manager, name);
    match host.run(&command, Instant::now() + PER_APP).await {
        Run::Exited(0, _) => changed(host, manager, name, Kind::Installed).await,
        Run::Exited(_, out) if not_found(manager, &out) => {
            result(name, Kind::NotFound, String::new())
        }
        Run::Exited(code, out) => {
            result(name, Kind::Failed, format!("exit {code}\n{}", tail(&out)))
        }
        Run::TimedOut => result(name, Kind::TimedOut, String::new()),
        Run::Failed => result(
            name,
            Kind::Failed,
            format!("could not run {}", command.program),
        ),
    }
}

/// One package: busy, not installed, protected, or uninstalled.
async fn uninstall_one<H: Host>(host: &H, manager: Manager, name: &str) -> SoftwareInstallResult {
    if !valid_name(name) {
        return result(name, Kind::Failed, "not a valid package name".into());
    }
    if host.busy(manager).await {
        return result(name, Kind::Busy, String::new());
    }
    let deadline = Instant::now() + Duration::from_secs(5 * 60);
    if !installed(host, manager, name, deadline).await {
        return result(name, Kind::NotInstalled, String::new());
    }
    // dnf has no cheap check: its own refusal is mapped below. Where apt cannot tell, it refuses.
    if manager == Manager::Apt {
        match host.run(&protected_command(name), deadline).await {
            Run::Exited(0, out) if removable(&out) => {}
            _ => return result(name, Kind::RefusedProtected, String::new()),
        }
    }
    // Nothing is removed that was not asked for: a simulation lists what else would go.
    match host.run(&simulate_command(manager, name), deadline).await {
        Run::Exited(code, out) if refused_protected(code, &out) => {
            return result(name, Kind::RefusedProtected, String::new())
        }
        // A failed apt simulation proves nothing, even when it printed some lines.
        Run::Exited(code, out) if manager == Manager::Apt && code != 0 => {
            return result(name, Kind::Failed, format!("exit {code}\n{}", tail(&out)))
        }
        Run::Exited(code, out) => match dependents(manager, name, &out) {
            Some(others) if others.is_empty() => {}
            Some(others) => {
                let list = format!("would also change: {}", others.join(", "));
                return result(name, Kind::RefusedDependents, tail(&list));
            }
            None => {
                let error = format!("exit {code}\n{}", tail(&out));
                return result(name, Kind::Failed, error);
            }
        },
        Run::TimedOut => return result(name, Kind::TimedOut, String::new()),
        Run::Failed => return result(name, Kind::Failed, "could not simulate the removal".into()),
    }
    let command = remove_command(manager, name);
    match host.run(&command, Instant::now() + PER_APP).await {
        Run::Exited(0, _) => changed(host, manager, name, Kind::Uninstalled).await,
        Run::Exited(code, out) if refused_protected(code, &out) => {
            result(name, Kind::RefusedProtected, String::new())
        }
        Run::Exited(code, out) => {
            result(name, Kind::Failed, format!("exit {code}\n{}", tail(&out)))
        }
        Run::TimedOut => result(name, Kind::TimedOut, String::new()),
        Run::Failed => result(
            name,
            Kind::Failed,
            format!("could not run {}", command.program),
        ),
    }
}

/// The task's work: refreshes the metadata once, then installs or uninstalls the requested names
/// in order, and writes the outcome.
pub async fn run_task<H: Host>(host: &H, task_dir: &Path, request: &Request) -> anyhow::Result<()> {
    let manager = host.manager();
    if let Some(manager) = manager {
        if !host.busy(manager).await {
            host.refresh(manager).await;
        }
    }
    let name = match manager {
        Some(Manager::Apt) => Some("apt"),
        Some(_) => Some("dnf"),
        None => None,
    };
    let uninstall = request.uninstall;
    run_ids(task_dir, request, name, |_, package| async move {
        match manager {
            Some(manager) if uninstall => uninstall_one(host, manager, &package).await,
            Some(manager) => install_one(host, manager, &package).await,
            None => result(&package, Kind::Failed, "no apt-get or dnf found".into()),
        }
    })
    .await
}

/// Starts the task in a transient systemd unit, collected when it ends. Never `--wait`: the Agent
/// must not be tied to the install.
pub async fn start(dir: &Path, id: &str) -> bool {
    // A test never starts a unit.
    let (Some(unit), Ok(exe), false) = (task_name(id), std::env::current_exe(), cfg!(test)) else {
        return false;
    };
    let args = [
        format!("--unit={unit}"),
        "--collect".into(),
        exe.display().to_string(),
        "--state-dir".into(),
        dir.display().to_string(),
        "software-install-run".into(),
        id.into(),
    ];
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    matches!(
        crate::updates::output("systemd-run", &args).await,
        Some((0, _))
    )
}

/// Whether the unit is running; true when that can't be told.
pub async fn task_active(id: &str) -> bool {
    let Some(unit) = task_name(id) else {
        return false;
    };
    let unit = format!("{unit}.service");
    let args = [
        "show",
        &unit,
        "-p",
        "LoadState",
        "-p",
        "ActiveState",
        "-p",
        "ExecMainStatus",
    ];
    match crate::updates::output("systemctl", &args).await {
        Some((0, out)) => {
            crate::update_install::parse_unit(&out) == crate::update_install::Unit::Active
        }
        _ => true,
    }
}

/// The real machine.
pub struct System {
    refreshed: std::path::PathBuf,
}

impl System {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            refreshed: state_dir.join(REFRESHED),
        }
    }
}

impl Host for System {
    fn manager(&self) -> Option<Manager> {
        let has = |tool| crate::system_tool::system_tool(tool).exists();
        if has("apt-get") {
            Some(Manager::Apt)
        } else {
            has("dnf").then_some(Manager::Dnf)
        }
    }

    async fn busy(&self, manager: Manager) -> bool {
        use crate::update_install::{Host as _, System};
        System.busy(manager).await.is_some() || System.may_be_running().await
    }

    async fn refresh(&self, _: Manager) {
        let last = std::fs::metadata(&self.refreshed).and_then(|m| m.modified());
        if refresh_due(last.ok(), SystemTime::now()) {
            // A failed refresh leaves no stamp, so the next install tries again.
            if crate::updates::refresh().await {
                let _ = std::fs::write(&self.refreshed, b"");
            }
        }
    }

    async fn run(&self, command: &Command, deadline: Instant) -> Run {
        let child = tokio::process::Command::new(crate::system_tool::system_tool(command.program))
            .args(&command.args)
            .envs(command.env.iter().copied())
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout_at(deadline, child).await {
            Ok(Ok(out)) => Run::Exited(
                out.status.code().unwrap_or(-1),
                format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            ),
            Ok(Err(_)) => Run::Failed,
            // The dropped future killed the process.
            Err(_) => Run::TimedOut,
        }
    }

    async fn reboot_required(&self, manager: Manager) -> bool {
        match manager {
            Manager::Apt => Path::new("/var/run/reboot-required").exists(),
            _ => dnf_reboot_required(self).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// What dnf4 and dnf5 print (stdout) when `needs-restarting -r` exits 1.
    const REBOOT_SAID: &str = "\nReboot is required to fully utilize these updates.\n";

    #[test]
    fn names_are_checked_like_the_servers() {
        for ok in ["libstdc++6", "python3.12", "gcc_12", "nginx-core", "htop"] {
            assert!(valid_name(ok), "{ok}");
        }
        let long = "a".repeat(129);
        for bad in [
            "Htop",
            "-y",
            "a/b",
            "http://x/y.rpm",
            "./x.deb",
            "a b",
            "nano-",
            "",
            "a:b",
            "a=1",
            &long,
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(valid_name(&"a".repeat(128)));
    }

    #[test]
    fn apt_and_dnf_command_lines() {
        let apt = install_command(Manager::Apt, "htop");
        assert_eq!(apt.program, "apt-get");
        assert_eq!(
            apt.args,
            [
                "install",
                "-y",
                "--no-upgrade",
                "--no-install-recommends",
                "--no-remove",
                "-o",
                "Dpkg::Options::=--force-confold",
                // The name is a package name, never a regular expression.
                "-o",
                "APT::Cmd::Pattern-Only=true",
                "htop"
            ]
        );
        assert_eq!(
            apt.env,
            [("DEBIAN_FRONTEND", "noninteractive"), ("LC_ALL", "C")]
        );
        let dnf = install_command(Manager::Dnf, "htop");
        assert_eq!(
            (dnf.program, dnf.args),
            (
                "dnf",
                vec!["install".to_owned(), "-y".into(), "htop".into()]
            )
        );
        assert_eq!(dnf.env, [("LC_ALL", "C")]);
        assert_eq!(installed_command(Manager::Dnf, "htop").args, ["-q", "htop"]);
    }

    #[test]
    fn output_says_not_found_and_the_tail_is_capped() {
        assert!(not_found(Manager::Apt, "E: Unable to locate package nope"));
        assert!(not_found(
            Manager::Dnf,
            "Error: No match for argument: nope"
        ));
        assert!(!not_found(Manager::Dnf, "Error: Failed to download"));
        let many: String = (0..50).map(|i| format!("line {i}\n")).collect();
        let t = tail(&many);
        assert_eq!(t.lines().count(), TAIL_LINES);
        assert!(t.ends_with("line 49"));
        assert!(tail(&"é".repeat(5000)).len() <= TAIL_BYTES);
    }

    #[test]
    fn the_metadata_is_refreshed_at_most_once_a_day() {
        let now = SystemTime::now();
        assert!(refresh_due(None, now));
        assert!(!refresh_due(Some(now - Duration::from_secs(3600)), now));
        assert!(refresh_due(Some(now - REFRESH_EVERY), now));
        assert!(!refresh_due(Some(now + Duration::from_secs(60)), now));
    }

    /// A fake machine: runs are answered in order of the command's program.
    struct Fake {
        manager: Option<Manager>,
        busy: bool,
        installed: bool,
        reboot: bool,
        /// The exit codes of `dnf needs-restarting -r` and `dnf5 needs-restarting`; None cannot run.
        restart: [Option<i32>; 2],
        /// What `needs-restarting` prints on exit 1.
        restart_out: &'static str,
        /// What `dpkg-query` says of the installed state.
        installed_out: &'static str,
        /// What a simulated remove would remove besides the package.
        dependents: Vec<&'static str>,
        /// What `dpkg-query` says of the Essential and Protected fields.
        protected: &'static str,
        install: Mutex<Option<Run>>,
        ran: Mutex<Vec<(&'static str, Vec<String>)>>,
        refreshed: Mutex<u32>,
    }

    impl Fake {
        fn new(manager: Manager) -> Self {
            Self {
                manager: Some(manager),
                busy: false,
                installed: false,
                reboot: false,
                restart: [Some(0), None],
                restart_out: REBOOT_SAID,
                installed_out: "installed",
                dependents: Vec::new(),
                protected: "|",
                install: Mutex::new(Some(Run::Exited(0, String::new()))),
                ran: Mutex::new(Vec::new()),
                refreshed: Mutex::new(0),
            }
        }

        fn installing(self, run: Run) -> Self {
            *self.install.lock().unwrap() = Some(run);
            self
        }

        fn removes(&self) -> Vec<Vec<String>> {
            let ran = self.ran.lock().unwrap();
            ran.iter()
                .filter(|(p, a)| matches!(*p, "apt-get" | "dnf") && a[0] == "remove")
                .filter(|(_, a)| !a.iter().any(|x| x == "-s" || x == "--assumeno"))
                .map(|(_, a)| a.clone())
                .collect()
        }

        /// The output of a simulated remove of `name` (dnf: `Operation aborted`, exit 1).
        fn simulation(&self, manager: Manager, name: &str) -> Run {
            let all = std::iter::once(name).chain(self.dependents.iter().copied());
            let mut out = String::new();
            if manager == Manager::Apt {
                all.for_each(|n| out += &format!("Remv {n} [1.0]\n"));
                return Run::Exited(0, out);
            }
            out += &format!("Removing:\n {name}  x86_64  1.0  @repo  1 k\n");
            if !self.dependents.is_empty() {
                out += "Removing dependent packages:\n";
                self.dependents
                    .iter()
                    .for_each(|n| out += &format!(" {n}  x86_64  1.0  @repo  1 k\n"));
            }
            out += "\nTransaction Summary\nOperation aborted.\n";
            Run::Exited(1, out)
        }

        fn installs(&self) -> Vec<Vec<String>> {
            let ran = self.ran.lock().unwrap();
            ran.iter()
                .filter(|(p, a)| matches!(*p, "apt-get" | "dnf") && a[0] == "install")
                .map(|(_, a)| a.clone())
                .collect()
        }
    }

    impl Host for Fake {
        fn manager(&self) -> Option<Manager> {
            self.manager
        }
        async fn busy(&self, _: Manager) -> bool {
            self.busy
        }
        async fn refresh(&self, _: Manager) {
            *self.refreshed.lock().unwrap() += 1;
        }
        async fn run(&self, command: &Command, deadline: Instant) -> Run {
            self.ran
                .lock()
                .unwrap()
                .push((command.program, command.args.clone()));
            if command.args.iter().any(|a| a == "-s" || a == "--assumeno") {
                return self.simulation(self.manager.unwrap(), command.args.last().unwrap());
            }
            if command.args[0] == "needs-restarting" {
                let code = self.restart[(command.program == "dnf5") as usize];
                let out = if code == Some(1) {
                    self.restart_out
                } else {
                    ""
                };
                return code.map_or(Run::Failed, |c| Run::Exited(c, out.into()));
            }
            if command.program == "dpkg-query" && command.args[1].contains("Essential") {
                return Run::Exited(0, self.protected.into());
            }
            if matches!(command.program, "dpkg-query" | "rpm") {
                let state = if self.installed {
                    self.installed_out
                } else {
                    "config-files"
                };
                return Run::Exited(if self.installed { 0 } else { 1 }, state.into());
            }
            if command.args[0] == "repoquery" {
                // dnf lists the package a `name-version` matches under its own name.
                let name = command.args.last().unwrap();
                let listed = name.split_once("-3").map_or(name.as_str(), |(n, _)| n);
                return Run::Exited(0, format!("{listed}\n"));
            }
            // The install gets the 30 minutes.
            assert!(deadline > Instant::now() + PER_APP - Duration::from_secs(60));
            self.install.lock().unwrap().take().unwrap_or(Run::Failed)
        }
        async fn reboot_required(&self, _: Manager) -> bool {
            self.reboot
        }
    }

    async fn one(host: &Fake, name: &str) -> SoftwareInstallResult {
        install_one(host, host.manager.unwrap(), name).await
    }

    #[tokio::test]
    async fn a_package_is_installed_with_the_managers_command() {
        for manager in [Manager::Apt, Manager::Dnf] {
            let host = Fake::new(manager);
            let r = one(&host, "htop").await;
            assert_eq!(r.kind, Kind::Installed as i32);
            assert_eq!(host.installs(), [install_command(manager, "htop").args]);
        }
    }

    async fn gone(host: &Fake, name: &str) -> SoftwareInstallResult {
        uninstall_one(host, host.manager.unwrap(), name).await
    }

    #[test]
    fn remove_commands_never_purge_autoremove_or_force() {
        for manager in [Manager::Apt, Manager::Dnf] {
            let c = remove_command(manager, "htop");
            assert_eq!(c.args[0], "remove");
            assert_eq!(c.args.last().unwrap(), "htop");
            for a in &c.args {
                assert!(
                    !a.contains("purge") && !a.contains("auto") && !a.contains("force"),
                    "{a}"
                );
            }
        }
        assert!(remove_command(Manager::Apt, "htop")
            .args
            .ends_with(&["--".into(), "htop".into()]));
        assert!(remove_command(Manager::Dnf, "htop")
            .args
            .contains(&"--setopt=clean_requirements_on_remove=False".to_owned()));
    }

    #[test]
    fn only_an_unmarked_package_is_removable_and_refusals_are_read() {
        assert!(removable("|") && removable("no|no") && removable("|no\n"));
        // One line per installed architecture (`Multi-Arch: same`): every one must allow it.
        assert!(removable("no|no\nno|no\n"));
        assert!(!removable("no|no\nyes|no\n"));
        for bad in [
            "yes|",
            "|yes",
            "yes|yes",
            "",
            "no",
            "a|b|c",
            "maybe|",
            "no|nono|no",
        ] {
            assert!(!removable(bad), "{bad}");
        }
        assert!(refused_protected(
            100,
            "E: Essential packages were removed and -y was used without --allow-remove-essential."
        ));
        assert!(refused_protected(
            100,
            "WARNING: The following essential packages will be removed."
        ));
        assert!(refused_protected(
            100,
            "E: Removing essential system-critical packages is not permitted"
        ));
        // dnf4 and dnf5, as captured.
        assert!(refused_protected(
            1,
            "Problem: The operation would result in removing the following protected packages: systemd"
        ));
        assert!(refused_protected(
            1,
            "Problem: The operation would result in broken dependencies for the following protected packages: yum"
        ));
        assert!(!refused_protected(
            100,
            "E: Unable to lock the administration directory"
        ));
    }

    // apt-get remove -s -y -- build-essential on Debian: a package name says "essential".
    const BUILD_ESSENTIAL: &str = "The following packages will be REMOVED:\n  build-essential\n\
         0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\nRemv build-essential [12.9]\n";

    #[test]
    fn a_package_name_with_essential_in_it_is_not_a_refusal() {
        assert!(!refused_protected(0, BUILD_ESSENTIAL));
        // Not as the named package, nor as an autoremovable one, nor as a dependent.
        assert_eq!(
            dependents(Manager::Apt, "build-essential", BUILD_ESSENTIAL),
            Some(vec![])
        );
        let dependent = "Remv gcc-dev [1]\nRemv build-essential [12.9]\n";
        assert_eq!(
            dependents(Manager::Apt, "gcc-dev", dependent),
            Some(vec!["build-essential".into()])
        );
    }

    #[tokio::test]
    async fn an_apt_package_named_build_essential_is_uninstalled() {
        let mut host = Fake::new(Manager::Apt);
        host.installed = true;
        let r = gone(&host, "build-essential").await;
        assert_eq!(r.kind, Kind::Uninstalled as i32);
    }

    // The reviewer's capture, Debian 12: an Essential package needs `svc-a | svc-b`.
    const APT_INSTALLS_AN_ALTERNATIVE: &str =
        "The following NEW packages will be installed:\n  svc-b\n\
         The following packages will be REMOVED:\n  svc-a\n\
         Inst svc-b (1.0 local [all])\nConf svc-b (1.0 local [all])\nRemv svc-a [1.0]\n";

    #[test]
    fn an_apt_simulation_that_installs_something_is_refused_with_it_named() {
        assert_eq!(
            dependents(Manager::Apt, "svc-a", APT_INSTALLS_AN_ALTERNATIVE),
            Some(vec!["svc-b".into()])
        );
        // Installing or purging the named package itself is not a removal either.
        assert_eq!(
            dependents(Manager::Apt, "x", "Inst x (1)\nRemv x [1]\n"),
            None
        );
        assert_eq!(
            dependents(Manager::Apt, "x", "Purg x [1]\nRemv x [1]\n"),
            None
        );
        // A package of another architecture is the same package.
        assert_eq!(
            dependents(
                Manager::Apt,
                "libfoo",
                "Remv libfoo [1]\nRemv libfoo:i386 [1]\n"
            ),
            Some(vec![])
        );
    }

    // dnf with `--assumeno` when the name carries a version: dnf resolves it to `vim-minimal`.
    const DNF4_NAME_WITH_VERSION: &str = "Dependencies resolved.\n\
         Removing:\n vim-minimal  x86_64  2:8.2.2637  @baseos  1.0 M\n\n\
         Transaction Summary\nRemove  1 Package\nOperation aborted.\n";
    const DNF5_APR: &str = "Package           Arch   Version       Repository      Size\n\
         Removing:\n apr              x86_64 1.7.5-1.fc41  fedora     302.3 KiB\n\
         Removing dependent packages:\n httpd            x86_64 2.4.65-3.fc41 updates     64.8 KiB\n\n\
         Transaction Summary:\n Removing:           2 packages\n\nOperation aborted by the user.\n";

    #[test]
    fn a_dnf_simulation_must_show_exactly_the_named_package_being_removed() {
        // `vim-minimal-8.2.2637` is another package's name: not the one asked for.
        assert_eq!(
            dependents(
                Manager::Dnf,
                "vim-minimal-2.8.2.2637",
                DNF4_NAME_WITH_VERSION
            ),
            None
        );
        assert_eq!(
            dependents(Manager::Dnf, "vim-minimal", DNF4_NAME_WITH_VERSION),
            Some(vec![])
        );
        // Aborted, but no `Removing:` rows at all (a reworded header): nothing is removed.
        assert_eq!(
            dependents(
                Manager::Dnf,
                "apr",
                "Transaction Summary\nOperation aborted.\n"
            ),
            None
        );
        assert_eq!(
            dependents(Manager::Dnf, "apr", DNF5_APR),
            Some(vec!["httpd".into()])
        );
        // A wrapped long name leaves a deeper-indented line, which is not a row.
        let wrapped = "Removing:\n a-very-long-package-name\n                x86_64  1.0  @repo  1 k\n\nOperation aborted.\n";
        assert_eq!(
            dependents(Manager::Dnf, "a-very-long-package-name", wrapped),
            Some(vec![])
        );
    }

    #[tokio::test]
    async fn a_package_installed_for_two_architectures_is_uninstalled() {
        // `${db:Status-Status}\n` and `${Essential}|${Protected}\n` print a line per architecture.
        let mut host = Fake::new(Manager::Apt);
        host.installed = true;
        host.installed_out = "installed\ninstalled\n";
        host.protected = "no|no\nno|no\n";
        assert_eq!(gone(&host, "libfoo").await.kind, Kind::Uninstalled as i32);
        assert!(installed_command(Manager::Apt, "x")
            .args
            .contains(&"-f=${db:Status-Status}\n".to_string()));
        assert!(protected_command("x")
            .args
            .contains(&"-f=${Essential}|${Protected}\n".to_string()));
    }

    #[tokio::test]
    async fn a_dnf_error_that_exits_1_is_not_a_reboot() {
        let host = Fake::new(Manager::Dnf);
        let mut host = host;
        host.restart_out = "No such command: needs-restarting\n";
        host.restart = [Some(1), None];
        assert!(!dnf_reboot_required(&host).await);
        host.restart_out = REBOOT_SAID;
        assert!(dnf_reboot_required(&host).await);
    }

    #[tokio::test]
    async fn an_installed_package_is_uninstalled_and_a_reboot_is_reported() {
        for manager in [Manager::Apt, Manager::Dnf] {
            let mut host = Fake::new(manager).installing(Run::Exited(0, String::new()));
            host.installed = true;
            host.reboot = true;
            let r = gone(&host, "htop").await;
            assert_eq!(r.kind, Kind::Uninstalled as i32);
            assert!(r.reboot_required);
            assert_eq!(host.removes(), [remove_command(manager, "htop").args]);
        }
    }

    #[tokio::test]
    async fn a_package_that_is_not_installed_or_a_busy_machine_runs_no_remove() {
        let host = Fake::new(Manager::Dnf);
        assert_eq!(gone(&host, "htop").await.kind, Kind::NotInstalled as i32);
        let mut host = Fake::new(Manager::Apt);
        host.busy = true;
        assert_eq!(gone(&host, "htop").await.kind, Kind::Busy as i32);
        assert_eq!(gone(&host, "-y").await.kind, Kind::Failed as i32);
        assert!(host.removes().is_empty());
    }

    #[tokio::test]
    async fn an_essential_or_unreadable_apt_package_is_refused_without_a_remove() {
        for protected in ["yes|", "|yes", "garbage"] {
            let mut host = Fake::new(Manager::Apt);
            host.installed = true;
            host.protected = protected;
            assert_eq!(
                gone(&host, "bash").await.kind,
                Kind::RefusedProtected as i32
            );
            assert!(host.removes().is_empty());
        }
    }

    #[tokio::test]
    async fn the_managers_own_refusal_is_protected_and_other_failures_are_failed() {
        let refusal =
            "Problem: The operation would result in removing the following protected packages: dnf";
        for (out, kind) in [(refusal, Kind::RefusedProtected), ("boom", Kind::Failed)] {
            let mut host = Fake::new(Manager::Dnf).installing(Run::Exited(1, out.into()));
            host.installed = true;
            assert_eq!(gone(&host, "dnf").await.kind, kind as i32);
        }
        let mut host = Fake::new(Manager::Apt).installing(Run::TimedOut);
        host.installed = true;
        assert_eq!(gone(&host, "htop").await.kind, Kind::TimedOut as i32);
    }

    #[tokio::test]
    async fn packages_that_would_go_with_it_refuse_the_uninstall_for_both_managers() {
        for manager in [Manager::Apt, Manager::Dnf] {
            let mut host = Fake::new(manager);
            host.installed = true;
            host.dependents = vec!["httpd", "mod_lua"];
            let r = gone(&host, "apr").await;
            assert_eq!(r.kind, Kind::RefusedDependents as i32);
            assert_eq!(r.error_tail, "would also change: httpd, mod_lua");
            assert!(host.removes().is_empty());
        }
    }

    #[test]
    fn simulations_are_read_for_the_packages_besides_the_one_named() {
        let apt = "Reading state...\nRemv curl [7.88]\nRemv libcurl4 [7.88]\n";
        assert_eq!(
            dependents(Manager::Apt, "libcurl4", apt),
            Some(vec!["curl".into()])
        );
        assert_eq!(dependents(Manager::Apt, "wget", apt), None);
        let dnf = "Removing:\n apr  x86_64  1.7\nRemoving dependent packages:\n httpd  x86_64  2.4\n mod_lua x86_64 2\n\nTransaction Summary\nOperation aborted.\n";
        assert_eq!(
            dependents(Manager::Dnf, "apr", dnf),
            Some(vec!["httpd".into(), "mod_lua".into()])
        );
        let leaf = "Removing:\n mod_lua  x86_64\n\nOperation aborted.\n";
        assert_eq!(dependents(Manager::Dnf, "mod_lua", leaf), Some(vec![]));
        // dnf's text without the abort is not a simulation: refuse to go on.
        assert_eq!(
            dependents(Manager::Dnf, "mod_lua", "Removing:\n mod_lua"),
            None
        );
        assert!(simulate_command(Manager::Apt, "x")
            .args
            .contains(&"-s".into()));
        assert!(simulate_command(Manager::Dnf, "x")
            .args
            .contains(&"--assumeno".into()));
        assert!(!simulate_command(Manager::Dnf, "x")
            .args
            .contains(&"-y".into()));
    }

    #[tokio::test]
    async fn dnf_needs_restarting_says_yes_on_exit_1_and_falls_back_to_dnf5() {
        let mut host = Fake::new(Manager::Dnf);
        for (restart, want) in [
            ([Some(1), None], true),
            ([Some(0), None], false),
            ([Some(2), None], false),
            // `dnf` cannot run it: dnf5's own `needs-restarting`.
            ([None, Some(1)], true),
            ([None, Some(0)], false),
            ([None, None], false),
        ] {
            host.restart = restart;
            assert_eq!(dnf_reboot_required(&host).await, want, "{restart:?}");
        }
    }

    #[tokio::test]
    async fn a_reboot_is_reported_after_an_install_only() {
        let mut host = Fake::new(Manager::Apt);
        host.reboot = true;
        assert!(one(&host, "htop").await.reboot_required);
        host.installed = true;
        assert!(!one(&host, "htop").await.reboot_required);
    }

    #[tokio::test]
    async fn an_installed_package_is_never_installed_again() {
        let mut host = Fake::new(Manager::Apt);
        host.installed = true;
        let r = one(&host, "htop").await;
        assert_eq!(r.kind, Kind::AlreadyUpToDate as i32);
        assert!(host.installs().is_empty());
    }

    #[tokio::test]
    async fn only_the_installed_state_counts_as_installed_for_apt() {
        // dpkg-query exits 0 and prints `config-files` for a removed package.
        struct Removed(Fake);
        impl Host for Removed {
            fn manager(&self) -> Option<Manager> {
                self.0.manager()
            }
            async fn busy(&self, m: Manager) -> bool {
                self.0.busy(m).await
            }
            async fn refresh(&self, m: Manager) {
                self.0.refresh(m).await
            }
            async fn run(&self, c: &Command, d: Instant) -> Run {
                if c.program == "dpkg-query" {
                    return Run::Exited(0, "config-files\n".into());
                }
                self.0.run(c, d).await
            }
            async fn reboot_required(&self, m: Manager) -> bool {
                self.0.reboot_required(m).await
            }
        }
        let host = Removed(Fake::new(Manager::Apt));
        let r = install_one(&host, Manager::Apt, "htop").await;
        assert_eq!(r.kind, Kind::Installed as i32);
    }

    #[tokio::test]
    async fn a_missing_package_is_not_found() {
        let host = Fake::new(Manager::Apt)
            .installing(Run::Exited(100, "E: Unable to locate package nope".into()));
        assert_eq!(one(&host, "nope").await.kind, Kind::NotFound as i32);
    }

    #[tokio::test]
    async fn a_failure_keeps_the_error_lines() {
        let host = Fake::new(Manager::Dnf).installing(Run::Exited(1, "boom\nbang\n".into()));
        let r = one(&host, "htop").await;
        assert_eq!(r.kind, Kind::Failed as i32);
        assert!(r.error_tail.contains("bang"));
        let host = Fake::new(Manager::Dnf).installing(Run::Failed);
        assert!(!one(&host, "htop").await.error_tail.is_empty());
    }

    #[tokio::test]
    async fn dnf_never_gets_a_name_with_a_version() {
        let host = Fake::new(Manager::Dnf);
        assert_eq!(
            one(&host, "openssl-3.5.10").await.kind,
            Kind::NotFound as i32
        );
        assert!(host.installs().is_empty());
        assert_eq!(one(&host, "openssl").await.kind, Kind::Installed as i32);
        assert_eq!(host.installs().len(), 1);
    }

    #[tokio::test]
    async fn a_run_over_the_deadline_times_out() {
        let host = Fake::new(Manager::Apt).installing(Run::TimedOut);
        assert_eq!(one(&host, "htop").await.kind, Kind::TimedOut as i32);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_real_process_past_its_deadline_is_killed() {
        let sys = System::new(Path::new("/nonexistent"));
        let sleep = Command {
            program: "sleep",
            args: vec!["30".into()],
            env: Vec::new(),
        };
        let started = Instant::now();
        let run = sys
            .run(&sleep, Instant::now() + Duration::from_millis(100))
            .await;
        assert!(matches!(run, Run::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_held_lock_or_a_running_update_install_is_busy_and_runs_nothing() {
        let mut host = Fake::new(Manager::Apt);
        host.busy = true;
        assert_eq!(one(&host, "htop").await.kind, Kind::Busy as i32);
        assert!(host.ran.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_invalid_name_runs_nothing() {
        let host = Fake::new(Manager::Apt);
        assert_eq!(one(&host, "-y").await.kind, Kind::Failed as i32);
        assert!(host.ran.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_task_refreshes_once_runs_each_name_and_names_the_manager() {
        let dir = tempfile::tempdir().unwrap();
        let host = Fake::new(Manager::Dnf);
        let request = Request {
            id: "0190d1a0-0000-7000-8000-000000000001".into(),
            ids: vec!["htop".into(), "-y".into()],
            uninstall: false,
            version: None,
            bootstrap: false,
        };
        run_task(&host, dir.path(), &request).await.unwrap();
        assert_eq!(*host.refreshed.lock().unwrap(), 1);
        let lines = super::super::read_lines(dir.path());
        let kinds: Vec<i32> = lines.iter().map(|r| r.kind).collect();
        assert_eq!(kinds, [Kind::Installed as i32, Kind::Failed as i32]);
        let outcome = prost::Message::decode(
            std::fs::read(dir.path().join("outcome.bin"))
                .unwrap()
                .as_slice(),
        )
        .map(|o: valencermm_proto::common::v1::SoftwareInstallOutcome| o)
        .unwrap();
        assert_eq!(outcome.package_manager.as_deref(), Some("dnf"));
        assert!(outcome.updates.is_none());
    }

    #[tokio::test]
    async fn a_cancel_before_the_first_name_cancels_every_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(super::super::cancel_marker(dir.path()), b"").unwrap();
        let host = Fake::new(Manager::Apt);
        let request = Request {
            id: "0190d1a0-0000-7000-8000-000000000001".into(),
            ids: vec!["htop".into(), "curl".into()],
            uninstall: false,
            version: None,
            bootstrap: false,
        };
        run_task(&host, dir.path(), &request).await.unwrap();
        assert!(host.ran.lock().unwrap().is_empty());
        let kinds: Vec<i32> = super::super::read_lines(dir.path())
            .iter()
            .map(|r| r.kind)
            .collect();
        assert_eq!(kinds, [Kind::Cancelled as i32; 2]);
    }
}
