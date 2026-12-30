//! Agent updates pushed by the Server. The Agent downloads the new binary from the Server over
//! its own mTLS port, checks its size, SHA-256 and `--version`, swaps it in for the installed
//! binary (keeping the old one beside it as `.old`) and restarts the service on it. The Server
//! sees the update succeed when the Agent says hello on the new version. Any error before the
//! restart is reported with `AgentUpdateFailed` and the Agent keeps running as it was.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tonic::transport::Channel;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::{
    agent_message, AgentMessage, AgentUpdateFailed, AgentUpdateRequest, DownloadAgentRequest,
};

use crate::service;

/// The Rust target triple this Agent was built for, sent in Hello.
pub const TARGET: &str = env!("VALENCERMM_TARGET");

/// One Agent update at a time.
#[derive(Default)]
pub struct Updater {
    running: AtomicBool,
}

impl Updater {
    /// Handles the Server's request: updates the installed binary and restarts the service,
    /// or sends `AgentUpdateFailed` on `tx`.
    pub async fn request(
        self: Arc<Self>,
        client: AgentServiceClient<Channel>,
        req: AgentUpdateRequest,
        tx: mpsc::Sender<AgentMessage>,
    ) {
        let id = req.id.clone();
        let result = if self.running.swap(true, Ordering::SeqCst) {
            Err(anyhow::anyhow!("an Agent update is already running"))
        } else {
            let r = update(client, &req).await;
            self.running.store(false, Ordering::SeqCst);
            r
        };
        if let Err(e) = result {
            eprintln!("Agent update {id}: {e:#}");
            let failed = AgentUpdateFailed {
                id,
                error: format!("{e:#}"),
            };
            let _ = tx
                .send(AgentMessage {
                    message: Some(agent_message::Message::AgentUpdateFailed(failed)),
                })
                .await;
        }
    }
}

async fn update(
    client: AgentServiceClient<Channel>,
    req: &AgentUpdateRequest,
) -> anyhow::Result<()> {
    // Only the service's own copy is replaced: never a binary a user ran from elsewhere.
    let exe = service::installed_binary();
    let running = std::env::current_exe()?;
    anyhow::ensure!(
        running.canonicalize().ok() == exe.canonicalize().ok(),
        "the Agent is not running as the installed service ({} is not {})",
        running.display(),
        exe.display()
    );
    // On Windows an earlier update may have swapped the binary but not restarted the service.
    if !(cfg!(windows) && already_installed(&exe, req).await) {
        install(client, req, &exe).await?;
    }
    restart().await
}

/// Whether `exe` is already the binary `req` asks for, by size, SHA-256 and `--version`.
async fn already_installed(exe: &Path, req: &AgentUpdateRequest) -> bool {
    let Ok(binary) = tokio::fs::read(exe).await else {
        return false;
    };
    let sha256 = hex::encode(Sha256::digest(&binary));
    verify(binary.len() as u64, &sha256, req).is_ok()
        && check_version(exe, &req.version).await.is_ok()
}

/// Downloads, checks and swaps in the new binary at `exe`. On error `exe` is unchanged.
pub async fn install(
    mut client: AgentServiceClient<Channel>,
    req: &AgentUpdateRequest,
    exe: &Path,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_version(&req.version),
        "invalid version {:?}",
        req.version
    );
    let new = staged_path(exe);
    let _ = std::fs::remove_file(&new);
    let result = async {
        download(&mut client, req, &new).await?;
        check_version(&new, &req.version).await?;
        swap(exe, &new)
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    result
}

/// Where the new binary is written: beside the installed one (so the swap is a rename on the
/// same filesystem), with the platform's executable suffix so Windows will run it.
pub fn staged_path(exe: &Path) -> PathBuf {
    exe.with_file_name(format!(
        "valencermm-agent-update{}",
        std::env::consts::EXE_SUFFIX
    ))
}

/// Where the replaced binary is kept, for a manual rollback.
pub fn old_path(exe: &Path) -> PathBuf {
    exe.with_file_name(format!(
        "valencermm-agent-old{}",
        std::env::consts::EXE_SUFFIX
    ))
}

fn is_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

async fn download(
    client: &mut AgentServiceClient<Channel>,
    req: &AgentUpdateRequest,
    dest: &Path,
) -> anyhow::Result<()> {
    let mut stream = client
        .download_agent(DownloadAgentRequest { id: req.id.clone() })
        .await?
        .into_inner();
    let mut file = tokio::fs::File::create(dest).await?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    while let Some(chunk) = stream.message().await? {
        size += chunk.data.len() as u64;
        anyhow::ensure!(
            size <= req.size,
            "the download is larger than the expected {} bytes",
            req.size
        );
        hasher.update(&chunk.data);
        file.write_all(&chunk.data).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    verify(size, &hex::encode(hasher.finalize()), req)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// The download must match the size and SHA-256 the Server sent with the request.
pub fn verify(size: u64, sha256: &str, req: &AgentUpdateRequest) -> anyhow::Result<()> {
    anyhow::ensure!(
        size == req.size,
        "the download is {size} bytes, expected {}",
        req.size
    );
    anyhow::ensure!(
        sha256.eq_ignore_ascii_case(&req.sha256),
        "the download's SHA-256 is {sha256}, expected {}",
        req.sha256
    );
    Ok(())
}

/// The new binary must run here and say it is `version`.
async fn check_version(new: &Path, version: &str) -> anyhow::Result<()> {
    let run = async {
        // A child another thread forks before it execs can briefly hold the file we just wrote
        // open for writing, and exec then fails with ETXTBSY; that clears in milliseconds.
        let mut tries = 0;
        loop {
            match tokio::process::Command::new(new)
                .arg("--version")
                .kill_on_drop(true)
                .output()
                .await
            {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                r => break r,
            }
        }
    };
    let out = tokio::time::timeout(std::time::Duration::from_secs(30), run)
        .await
        .map_err(|_| anyhow::anyhow!("the new Agent did not answer --version within 30 seconds"))?
        .map_err(|e| anyhow::anyhow!("cannot run the new Agent: {e}"))?;
    let said = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    anyhow::ensure!(
        out.status.success() && said == format!("valencermm-agent {version}"),
        "the new Agent says {said:?}, expected \"valencermm-agent {version}\""
    );
    Ok(())
}

/// Puts `new` in place of `exe`, keeping `exe` as the old binary. On Unix the old binary is
/// copied and `new` renamed over `exe` (atomic; the running process keeps its image). Windows
/// can rename but not replace a running executable, so `exe` is renamed away first and put
/// back if `new` can't take its place.
pub fn swap(exe: &Path, new: &Path) -> anyhow::Result<()> {
    let old = old_path(exe);
    if let Err(e) = std::fs::remove_file(&old) {
        anyhow::ensure!(
            e.kind() == std::io::ErrorKind::NotFound,
            "cannot remove the old binary {}: {e}",
            old.display()
        );
    }
    if cfg!(windows) {
        std::fs::rename(exe, &old)?;
        if let Err(e) = std::fs::rename(new, exe) {
            let _ = std::fs::rename(&old, exe);
            return Err(e.into());
        }
    } else {
        std::fs::copy(exe, &old)?;
        std::fs::rename(new, exe)?;
    }
    Ok(())
}

/// Restarts the service, which now runs the new binary.
async fn restart() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // --no-block: systemd queues the restart, which stops this process (and this command).
        crate::service::run_cmd(
            "systemctl",
            &["--no-block", "restart", service::SERVICE_NAME],
        )
    }
    #[cfg(target_os = "macos")]
    {
        // The launchd daemon is KeepAlive: it starts the new binary when this one exits.
        std::process::exit(0)
    }
    #[cfg(windows)]
    {
        windows_restart(&format!(
            "Restart-Service -Name {} -Force",
            service::SERVICE_NAME
        ))
        .await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    anyhow::bail!("restarting the service is not supported here")
}

/// Runs the restart `command`, waiting up to 5 minutes to report a failure: PowerShell can take
/// over 5 seconds just to start on a slow computer. A restart that works stops this process, so a
/// command still running after 5 minutes counts as a success.
#[cfg(windows)]
async fn windows_restart(command: &str) -> anyhow::Result<()> {
    use std::io::Read;

    let mut child = windows_restart_command(command)
        .map_err(|e| anyhow::anyhow!("cannot start PowerShell to restart the service: {e}"))?;
    for _ in 0..3000 {
        if let Some(status) = child.try_wait()? {
            // Read only now: a pending read would keep the runtime, and so the service, from
            // stopping.
            let mut stderr = Vec::new();
            if let Some(mut pipe) = child.stderr.take() {
                pipe.read_to_end(&mut stderr)?;
            }
            let stderr = String::from_utf8_lossy(&stderr);
            anyhow::ensure!(
                status.success() && stderr.trim().is_empty(),
                "restarting the service failed ({status}): {}",
                stderr.trim()
            );
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Ok(())
}

/// Starts PowerShell on `command`. The Service Control Manager leaves child processes running
/// when the service stops, so it can stop this service and start it again.
#[cfg(windows)]
fn windows_restart_command(command: &str) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;

    // A hidden console, not DETACHED_PROCESS: with no console at all, powershell.exe exits with
    // code 0 without running the command (seen on a Windows runner, PR #394).
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(crate::system_tool::system_tool("powershell"))
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(size: u64, sha256: &str) -> AgentUpdateRequest {
        AgentUpdateRequest {
            id: "x".into(),
            version: "1.0.0".into(),
            size,
            sha256: sha256.into(),
        }
    }

    #[test]
    fn the_download_must_match_size_and_sha256() {
        assert!(verify(3, "ABC", &req(3, "abc")).is_ok());
        let e = verify(4, "abc", &req(3, "abc")).unwrap_err().to_string();
        assert!(e.contains("4 bytes, expected 3"), "{e}");
        let e = verify(3, "abd", &req(3, "abc")).unwrap_err().to_string();
        assert!(e.contains("SHA-256"), "{e}");
    }

    #[test]
    fn versions_are_plain() {
        assert!(is_version("0.4.0"));
        assert!(is_version("0.4.0-rc.1+build"));
        assert!(!is_version(""));
        assert!(!is_version("0.4.0; rm -rf /"));
        assert!(!is_version("../x"));
    }

    #[test]
    fn swap_puts_the_new_binary_in_place_and_keeps_the_old_one() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("valencermm-agent");
        let new = staged_path(&exe);
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(old_path(&exe), "older").unwrap();
        std::fs::write(&new, "new").unwrap();
        swap(&exe, &new).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(old_path(&exe)).unwrap(), "old");
        assert!(!new.exists());
    }

    #[test]
    fn a_failed_swap_leaves_the_binary_alone() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("valencermm-agent");
        std::fs::write(&exe, "old").unwrap();
        assert!(swap(&exe, &staged_path(&exe)).is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    }

    #[test]
    fn an_old_binary_that_cannot_be_removed_stops_the_swap() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("valencermm-agent");
        let new = staged_path(&exe);
        let old = old_path(&exe);
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(&new, "new").unwrap();
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("file"), "").unwrap();
        let e = swap(&exe, &new).unwrap_err().to_string();
        assert!(e.contains(&old.display().to_string()), "{e}");
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn already_installed_needs_the_version_size_and_sha256() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("agent");
        let script = "#!/bin/sh\necho valencermm-agent 1.0.0\n";
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let size = script.len() as u64;
        let sha256 = hex::encode(Sha256::digest(script));
        assert!(already_installed(&bin, &req(size, &sha256)).await);
        assert!(!already_installed(&bin, &req(size + 1, &sha256)).await);
        assert!(!already_installed(&bin, &req(size, &"0".repeat(64))).await);
        let mut other = req(size, &sha256);
        other.version = "1.0.1".into();
        assert!(!already_installed(&bin, &other).await);
        assert!(!already_installed(&dir.path().join("missing"), &req(size, &sha256)).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_new_binary_must_say_its_version() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("agent");
        std::fs::write(&bin, "#!/bin/sh\necho valencermm-agent 1.0.0\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_version(&bin, "1.0.0").await.unwrap();
        let e = check_version(&bin, "1.0.1").await.unwrap_err().to_string();
        assert!(e.contains("valencermm-agent 1.0.0"), "{e}");
        assert!(check_version(&dir.path().join("missing"), "1.0.0")
            .await
            .is_err());
    }

    /// Other threads forking while we exec a file we just wrote must not fail the check.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_version_check_survives_concurrent_forks() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let forkers: Vec<_> = (0..4)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = std::process::Command::new(crate::system_tool::system_tool("true"))
                            .status();
                    }
                })
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..200 {
            let bin = dir.path().join(format!("agent{i}"));
            std::fs::write(&bin, "#!/bin/sh\necho valencermm-agent 1.0.0\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            check_version(&bin, "1.0.0").await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        forkers.into_iter().for_each(|f| f.join().unwrap());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_restart_command_that_fails_at_once_is_an_error() {
        let e = windows_restart("Restart-Service -Name valencermm-no-such-service -Force")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("exit code: 1"), "{e}");
        assert!(e.contains("valencermm-no-such-service"), "{e}");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_restart_command_that_fails_slowly_is_an_error() {
        let e = windows_restart(
            "Start-Sleep -Seconds 6; Restart-Service -Name valencermm-no-such-service -Force",
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(e.contains("exit code: 1"), "{e}");
        assert!(e.contains("valencermm-no-such-service"), "{e}");
    }

    /// A service has no console, so the test runs itself again in a process without one, and
    /// that process runs the restart command.
    #[cfg(windows)]
    #[test]
    fn the_restart_command_runs_without_a_console() {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        #[link(name = "kernel32")]
        extern "system" {
            fn GetConsoleWindow() -> *mut std::ffi::c_void;
        }
        const DIR: &str = "VALENCERMM_TEST_RESTART_DIR";
        // Gives the test process no console; the restart command is not started with this.
        const DETACHED_PROCESS: u32 = 0x0000_0008;

        if let Some(dir) = std::env::var_os(DIR) {
            let dir = PathBuf::from(dir);
            // SAFETY: GetConsoleWindow takes no arguments and has no preconditions.
            assert!(unsafe { GetConsoleWindow() }.is_null());
            let mut child = windows_restart_command(&format!(
                "Set-Content -LiteralPath '{}' -Value restarted",
                dir.join("marker").display()
            ))
            .unwrap();
            let start = Instant::now();
            let ended = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status.to_string();
                }
                if start.elapsed() > Duration::from_secs(60) {
                    child.kill().unwrap();
                    break "still running after 60 seconds".into();
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            std::fs::write(dir.join("ended"), ended).unwrap();
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "self_update::tests::the_restart_command_runs_without_a_console",
            ])
            .env(DIR, dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS)
            .status()
            .unwrap();
        assert!(status.success(), "the process without a console: {status}");
        let ended = std::fs::read_to_string(dir.path().join("ended")).unwrap();
        let marker = std::fs::read_to_string(dir.path().join("marker"));
        assert!(
            marker.as_ref().is_ok_and(|m| m.trim() == "restarted"),
            "PowerShell ended with {ended}, marker: {marker:?}"
        );
    }
}
