//! Install winget: provisions Microsoft's App Installer for the whole machine from the release
//! the Server holds. The Agent process decides whether anything is needed and downloads the files
//! (`prepare`); the SYSTEM task, which has no Server connection, unpacks the dependencies, checks
//! Microsoft's signatures and provisions (`provision`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tonic::transport::Channel;
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::DownloadWingetBundleRequest;
use valencermm_proto::common::v1::{
    SoftwareInstallResult, SoftwareInstallResultKind as Kind, WingetBundleFile, WingetSetup,
    WingetState,
};

use super::{cancel_marker, compare_versions, linux, unrun};
use crate::system_tool::system_tool;
use crate::winget;

/// The oldest winget tested; an older one is upgraded.
const MIN_WINGET: &str = "1.11.510";
/// The whole download of the release's files.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(30 * 60);
/// `winget --version`.
const VERSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Unpacking the dependencies, and reading signatures.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Provisioning; then the process tree is killed.
const PROVISION_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const DEPENDENCIES_JSON: &str = "DesktopAppInstaller_Dependencies.json";
const DEPENDENCIES_ZIP: &str = "DesktopAppInstaller_Dependencies.zip";
const SIGNER: &str = "O=Microsoft Corporation";
/// The arch this Agent was compiled for, as the dependencies zip names it.
const ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};

/// The folder in the install's directory that holds everything downloaded and unpacked.
pub(super) fn files_dir(task_dir: &Path) -> PathBuf {
    task_dir.join("bundle")
}

/// What the install asks of Windows.
pub(crate) trait Windows {
    /// The registry's `InstallationType` and `CurrentBuildNumber`.
    fn installation(&self) -> anyhow::Result<(String, u32)>;
    /// What `winget --version` of the winget found prints, or None.
    async fn winget_version(&self) -> Option<String>;
    /// Runs a PowerShell script and returns (exit code, stdout), or None when it could not run
    /// or was killed at the deadline.
    async fn powershell(&self, script: &str, deadline: Instant) -> Option<(i32, String)>;
}

pub(crate) struct System;

impl Windows for System {
    fn installation(&self) -> anyhow::Result<(String, u32)> {
        #[cfg(windows)]
        return crate::private_desktop_windows::installation();
        #[cfg(not(windows))]
        anyhow::bail!("Install winget is for Windows")
    }

    async fn winget_version(&self) -> Option<String> {
        let exe = winget::locate()?;
        let deadline = Instant::now() + VERSION_TIMEOUT;
        match winget::run(&exe, &["--version"], deadline).await? {
            (0, out) => Some(out),
            _ => None,
        }
    }

    async fn powershell(&self, script: &str, deadline: Instant) -> Option<(i32, String)> {
        let args = ["-NoProfile", "-NonInteractive", "-Command", script];
        winget::run(&system_tool("powershell"), &args, deadline).await
    }
}

/// Where the release's files come from.
pub(super) trait Source {
    /// Writes the file `name` to `dest`, giving up once it is longer than `size`.
    async fn fetch(&mut self, name: &str, size: u64, dest: &Path) -> anyhow::Result<()>;
}

/// The Server, over the Agent's own connection.
pub(super) struct Server {
    pub client: AgentServiceClient<Channel>,
    pub id: String,
}

impl Source for Server {
    async fn fetch(&mut self, name: &str, size: u64, dest: &Path) -> anyhow::Result<()> {
        let request = DownloadWingetBundleRequest {
            id: self.id.clone(),
            name: name.into(),
        };
        let mut stream = self
            .client
            .download_winget_bundle(request)
            .await?
            .into_inner();
        let mut file = tokio::fs::File::create(dest).await?;
        let mut got = 0u64;
        while let Some(chunk) = stream.message().await? {
            got += chunk.data.len() as u64;
            anyhow::ensure!(
                got <= size,
                "{name} is larger than the expected {size} bytes"
            );
            file.write_all(&chunk.data).await?;
        }
        file.flush().await?;
        file.sync_all().await?;
        Ok(())
    }
}

/// `winget` runs as SYSTEM on Windows 10 1809 and later, and on Windows Server 2022 and later
/// with a desktop; not on Server Core or older servers. Microsoft does not officially support it on
/// Server 2022; it worked there when tested.
fn supported(installation_type: &str, build: u32) -> bool {
    match installation_type {
        "Client" => build >= 17763,
        "Server" => build >= 20348,
        _ => false,
    }
}

/// Whether `winget --version` output (`v1.11.510`, perhaps `v1.12.0-preview`) is new enough.
fn new_enough(out: &str) -> bool {
    against_minimum(out).is_some_and(|o| o.is_ge())
}

/// How `winget --version` output compares with [`MIN_WINGET`]. None when it holds no version.
fn against_minimum(out: &str) -> Option<std::cmp::Ordering> {
    let version = out.trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    let version = version.split('-').next().unwrap_or(version);
    compare_versions(version, MIN_WINGET)
}

/// The winget setup reported with the Software updates, `found` saying whether there is a
/// winget at all. None when Windows or the winget found cannot say.
pub(crate) async fn setup<W: Windows>(windows: &W, found: bool) -> Option<WingetSetup> {
    let mut winget = missing(windows)?;
    if found {
        set_version(&mut winget, &windows.winget_version().await?);
    }
    Some(winget)
}

/// [`setup`] for a winget whose update check failed, which is reported whatever can be read.
pub(crate) async fn failed_check_setup<W: Windows>(windows: &W) -> WingetSetup {
    let Some(mut winget) = missing(windows) else {
        return WingetSetup {
            check_failed: true,
            ..Default::default()
        };
    };
    winget.check_failed = true;
    match windows.winget_version().await {
        Some(out) if against_minimum(&out).is_some() => set_version(&mut winget, &out),
        _ => winget.state = WingetState::Unusable as i32,
    }
    winget
}

/// The setup before winget is looked at. None when Windows cannot say what it is.
fn missing<W: Windows>(windows: &W) -> Option<WingetSetup> {
    let (installation_type, build) = windows.installation().ok()?;
    Some(WingetSetup {
        state: WingetState::Missing as i32,
        supported: supported(&installation_type, build),
        ..Default::default()
    })
}

/// Fills in the state and version from `winget --version` output.
fn set_version(winget: &mut WingetSetup, out: &str) {
    let state = if new_enough(out) {
        WingetState::NewEnough
    } else {
        WingetState::TooOld
    };
    winget.state = state as i32;
    let version = out.trim();
    winget.version = version.strip_prefix('v').unwrap_or(version).into();
}

/// [`setup`] for this machine.
pub(crate) async fn system_setup(found: bool) -> Option<WingetSetup> {
    setup(&System, found).await
}

fn result(kind: Kind, error_tail: String) -> SoftwareInstallResult {
    SoftwareInstallResult {
        error_tail,
        ..unrun("winget", kind)
    }
}

fn failed(error: impl std::fmt::Display) -> SoftwareInstallResult {
    result(Kind::Failed, linux::tail(&error.to_string()))
}

/// Everything before the task: decides whether Windows can run winget and whether one is needed,
/// and downloads the files. None when the task should now provision them.
pub(super) async fn prepare(
    windows: &impl Windows,
    source: &mut impl Source,
    task_dir: &Path,
    bundle: &[WingetBundleFile],
) -> Option<SoftwareInstallResult> {
    match windows.installation() {
        Err(e) => return Some(failed(format!("{e:#}"))),
        Ok((t, build)) if !supported(&t, build) => {
            return Some(result(Kind::NotSupported, String::new()))
        }
        Ok(_) => {}
    }
    if windows
        .winget_version()
        .await
        .is_some_and(|v| new_enough(&v))
    {
        return Some(result(Kind::AlreadyAvailable, String::new()));
    }
    let dir = files_dir(task_dir);
    let download = tokio::time::timeout(DOWNLOAD_LIMIT, download(source, &dir, bundle));
    // A cancel drops the download where it is.
    tokio::select! {
        done = download => match done {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(failed(format!("{e:#}"))),
            Err(_) => Some(failed("the download did not finish within 30 minutes")),
        },
        () = cancelled(task_dir) => Some(result(Kind::Cancelled, String::new())),
    }
}

/// Returns once an Operator's cancel is written.
async fn cancelled(task_dir: &Path) {
    while !cancel_marker(task_dir).exists() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Whether `name` is a plain file name: nothing that could leave the folder or end a quoted
/// string.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

async fn download(
    source: &mut impl Source,
    dir: &Path,
    bundle: &[WingetBundleFile],
) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    for file in bundle {
        anyhow::ensure!(plain(&file.name), "bad file name {:?}", file.name);
        let dest = dir.join(&file.name);
        source.fetch(&file.name, file.size, &dest).await?;
        let (size, sha256) = hash(&dest).await?;
        anyhow::ensure!(
            size == file.size && sha256.eq_ignore_ascii_case(&file.sha256),
            "{} does not have the expected size and SHA-256",
            file.name
        );
    }
    Ok(())
}

async fn hash(path: &Path) -> anyhow::Result<(u64, String)> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 1 << 16];
        let mut size = 0u64;
        loop {
            let n = std::io::Read::read(&mut file, &mut buffer)?;
            if n == 0 {
                return Ok((size, hex::encode(hasher.finalize())));
            }
            size += n as u64;
            hasher.update(&buffer[..n]);
        }
    })
    .await?
}

/// The release's files among the downloaded ones.
struct Bundle {
    msixbundle: PathBuf,
    license: PathBuf,
}

/// Picks them by name pattern: exactly one `.msixbundle` and exactly one license (32 lower-case
/// hex characters and `_License1.xml`; its name differs between releases).
fn bundle(dir: &Path) -> anyhow::Result<Bundle> {
    let names: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| plain(n))
        .collect();
    let one = |what: &str, is: &dyn Fn(&str) -> bool| {
        let mut found = names.iter().filter(|n| is(n));
        match (found.next(), found.next()) {
            (Some(name), None) => Ok(dir.join(name)),
            _ => Err(anyhow::anyhow!("not exactly one {what} in the download")),
        }
    };
    Ok(Bundle {
        msixbundle: one("msixbundle", &|n| n.ends_with(".msixbundle"))?,
        license: one("license", &is_license)?,
    })
}

fn is_license(name: &str) -> bool {
    name.strip_suffix("_License1.xml").is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Deserialize)]
struct Dependencies {
    #[serde(rename = "Dependencies")]
    dependencies: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Version")]
    version: String,
}

/// The zip entries of the dependencies the release's json lists, for this Agent's arch.
fn entries(json: &[u8]) -> anyhow::Result<Vec<String>> {
    let parsed: Dependencies = serde_json::from_slice(json)?;
    anyhow::ensure!(!parsed.dependencies.is_empty(), "no dependencies listed");
    let safe = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    parsed
        .dependencies
        .iter()
        .map(|d| {
            anyhow::ensure!(
                safe(&d.name) && safe(&d.version),
                "bad dependency {:?} {:?}",
                d.name,
                d.version
            );
            Ok(format!("{ARCH}/{}_{}_{ARCH}.appx", d.name, d.version))
        })
        .collect()
}

/// `s` as a PowerShell single-quoted string. PowerShell also ends one at the typographic quotes.
fn quoted(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

fn path(p: &Path) -> String {
    quoted(&p.display().to_string())
}

/// `body` with errors ending it, printed on stdout: stderr is not read.
fn script(body: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; \
         try {{ {body} }} catch {{ Write-Output $_.ToString(); exit 1 }}"
    )
}

/// Unpacks only the named entries, each to the file name given here.
fn extract_script(zip: &Path, wanted: &[(String, PathBuf)]) -> String {
    let extract: String = wanted
        .iter()
        .map(|(entry, dest)| format!("Expand-Entry {} {}; ", quoted(entry), path(dest)))
        .collect();
    script(&format!(
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
         $zip = [System.IO.Compression.ZipFile]::OpenRead({}); \
         function Expand-Entry($name, $dest) {{ \
         $e = @($zip.Entries | Where-Object {{ $_.FullName.Replace('\\', '/') -ceq $name }}); \
         if ($e.Count -ne 1) {{ throw ($name + ' is not in the dependencies zip') }}; \
         [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e[0], $dest) }}; \
         try {{ {extract}}} finally {{ $zip.Dispose() }}",
        path(zip)
    ))
}

/// One line per file, in order: `<status>|<signer's subject>`.
fn signature_script(files: &[PathBuf]) -> String {
    let files: Vec<String> = files.iter().map(|f| path(f)).collect();
    script(&format!(
        "foreach ($f in @({})) {{ $s = Get-AuthenticodeSignature -LiteralPath $f; \
         Write-Output ($s.Status.ToString() + '|' + $s.SignerCertificate.Subject) }}",
        files.join(", ")
    ))
}

fn provision_script(bundle: &Bundle, dependencies: &[PathBuf]) -> String {
    let dependencies: Vec<String> = dependencies.iter().map(|d| path(d)).collect();
    script(&format!(
        "Add-AppxProvisionedPackage -Online -PackagePath {} -LicensePath {} \
         -DependencyPackagePath @({}) | Out-Null",
        path(&bundle.msixbundle),
        path(&bundle.license),
        dependencies.join(", ")
    ))
}

/// Whether the subject of a certificate names Microsoft as its organization. Split at the commas
/// outside quotes, so a quoted value can't pose as one.
fn signed_by_microsoft(subject: &str) -> bool {
    let mut in_quotes = false;
    subject
        .split(|c| {
            in_quotes ^= c == '"';
            c == ',' && !in_quotes
        })
        .any(|part| part.trim() == SIGNER)
}

/// Runs a script, with its output as the error when it fails.
async fn ran(windows: &impl Windows, script: &str, limit: Duration) -> anyhow::Result<String> {
    match windows.powershell(script, Instant::now() + limit).await {
        Some((0, out)) => Ok(out),
        Some((_, out)) => Err(anyhow::anyhow!("{}", out.trim())),
        None => Err(anyhow::anyhow!("PowerShell did not run or did not finish")),
    }
}

/// Unpacks this arch's dependencies and checks every signature. Returns what to provision.
async fn verified(windows: &impl Windows, dir: &Path) -> anyhow::Result<(Bundle, Vec<PathBuf>)> {
    let bundle = bundle(dir)?;
    let json = std::fs::read(dir.join(DEPENDENCIES_JSON))?;
    let wanted: Vec<(String, PathBuf)> = entries(&json)?
        .into_iter()
        .enumerate()
        .map(|(n, entry)| (entry, dir.join(format!("dependency{n}.appx"))))
        .collect();
    let zip = dir.join(DEPENDENCIES_ZIP);
    ran(windows, &extract_script(&zip, &wanted), PREPARE_TIMEOUT).await?;
    let dependencies: Vec<PathBuf> = wanted.into_iter().map(|(_, dest)| dest).collect();
    let mut signed = vec![bundle.msixbundle.clone()];
    signed.extend(dependencies.iter().cloned());
    let out = ran(windows, &signature_script(&signed), PREPARE_TIMEOUT).await?;
    let lines: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    anyhow::ensure!(
        lines.len() == signed.len(),
        "could not read the signatures: {}",
        out.trim()
    );
    for (file, line) in signed.iter().zip(lines) {
        let good = line
            .split_once('|')
            .is_some_and(|(status, subject)| status == "Valid" && signed_by_microsoft(subject));
        let name = file.file_name().unwrap_or_default().to_string_lossy();
        anyhow::ensure!(good, "{name} is not signed by Microsoft: {line}");
    }
    Ok((bundle, dependencies))
}

/// The task's work: unpack, verify, provision, and see that winget is now there.
pub(super) async fn provision(windows: &impl Windows, task_dir: &Path) -> SoftwareInstallResult {
    let (bundle, dependencies) = match verified(windows, &files_dir(task_dir)).await {
        Ok(verified) => verified,
        Err(e) => return failed(format!("{e:#}")),
    };
    // The last moment a cancel can still stop it.
    if cancel_marker(task_dir).exists() {
        return result(Kind::Cancelled, String::new());
    }
    let deadline = Instant::now() + PROVISION_TIMEOUT;
    let script = provision_script(&bundle, &dependencies);
    match windows.powershell(&script, deadline).await {
        Some((0, _)) => match windows.winget_version().await {
            Some(v) if new_enough(&v) => result(Kind::Installed, String::new()),
            _ => failed("provisioned, but winget 1.11.510 or later was not found afterwards"),
        },
        Some((_, out)) => failed(out),
        None if Instant::now() >= deadline => result(Kind::TimedOut, String::new()),
        None => failed("PowerShell could not run"),
    }
}

#[cfg(test)]
mod tests;
