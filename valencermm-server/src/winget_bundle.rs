//! The winget release the Server holds for Install winget. `winget-bundle fetch` downloads it from
//! `microsoft/winget-cli` on GitHub into `<state-dir>/winget-bundle`: the files in a folder of
//! their own and a `manifest.json` naming them, replaced atomically, so the running Server reads
//! it per request and needs no restart. Only the published SHA-256s are checked here; the Agent
//! checks Microsoft's signature.

use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Position, Url};
use uuid::Uuid;

use crate::{agent_updates, audit, webhooks};

/// What an Operator reads when `stored` has none.
pub const NONE: &str = "no winget bundle on the Server; see doc/deploy.md";

/// The release fetched on a Server that has none: the tested one.
pub const DEFAULT_RELEASE: &str = "v1.30.320";
/// The oldest release accepted. The Agent has the same number as the oldest winget it keeps.
const MIN_VERSION: &str = "1.11.510";
const BUNDLE_DIR: &str = "winget-bundle";
const MANIFEST: &str = "manifest.json";
const STAGING_PREFIX: &str = "winget-download-";
/// Locked while a fetch runs; the system releases it when the process ends, however it ends.
const LOCK: &str = "winget-fetch.lock";

const MSIXBUNDLE: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle";
const MSIXBUNDLE_SHA256: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.txt";
const DEPENDENCIES_JSON: &str = "DesktopAppInstaller_Dependencies.json";
const DEPENDENCIES_ZIP: &str = "DesktopAppInstaller_Dependencies.zip";
const DEPENDENCIES_ZIP_SHA256: &str = "DesktopAppInstaller_Dependencies.txt";

/// GitHub is given this long to connect or answer, and then for each piece of a download.
const IDLE: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 5;
/// The asset list is read into memory.
const MAX_ASSET_LIST: usize = 8 * 1024 * 1024;

/// What the stored bundle holds.
pub struct Manifest {
    pub tag: String,
    /// The folder beside the manifest that holds the files.
    dir: String,
    pub files: Vec<File>,
}

pub struct File {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// The stored bundle, or None when there is none that can be read.
pub fn stored(state_dir: &Path) -> Option<Manifest> {
    let bytes = std::fs::read(state_dir.join(BUNDLE_DIR).join(MANIFEST)).ok()?;
    let manifest = parse_manifest(&serde_json::from_slice(&bytes).ok()?)?;
    check_tag(&manifest.tag).ok()?;
    Some(manifest)
}

fn parse_manifest(value: &Value) -> Option<Manifest> {
    let files = value["files"].as_array()?.iter().map(|f| {
        Some(File {
            name: f["name"].as_str()?.to_owned(),
            size: f["size"].as_u64()?,
            sha256: f["sha256"].as_str()?.to_owned(),
        })
    });
    Some(Manifest {
        tag: value["tag"].as_str()?.to_owned(),
        dir: value["dir"].as_str()?.to_owned(),
        files: files.collect::<Option<_>>()?,
    })
}

fn manifest_json(manifest: &Manifest) -> Value {
    let files: Vec<Value> = manifest
        .files
        .iter()
        .map(|f| json!({"name": f.name, "size": f.size, "sha256": f.sha256}))
        .collect();
    json!({"tag": manifest.tag, "dir": manifest.dir, "files": files})
}

/// Where the file of this name is, only if the manifest lists it: `name` is never used as a path
/// otherwise.
pub fn file_path(state_dir: &Path, name: &str) -> Option<PathBuf> {
    let manifest = stored(state_dir)?;
    let file = manifest.files.iter().find(|f| f.name == name)?;
    Some(
        state_dir
            .join(BUNDLE_DIR)
            .join(&manifest.dir)
            .join(&file.name),
    )
}

/// A release tag as published, `v<n>.<n>.<n>` or with `-preview`, no older than `MIN_VERSION`.
/// It goes into URLs and messages.
pub fn check_tag(tag: &str) -> Result<(), String> {
    let version = tag
        .strip_prefix('v')
        .map(|v| v.strip_suffix("-preview").unwrap_or(v))
        .filter(|v| {
            let parts: Vec<&str> = v.split('.').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        });
    let Some(version) = version else {
        return Err(format!(
            "{tag:?} is not a release tag: it must be v<n>.<n>.<n>, with -preview for a \
             pre-release, as in {DEFAULT_RELEASE}"
        ));
    };
    if agent_updates::compare_versions(version, MIN_VERSION).is_lt() {
        return Err(format!(
            "{tag} is too old: the oldest release accepted is {MIN_VERSION}"
        ));
    }
    Ok(())
}

/// What a release holds.
pub struct Release {
    pub assets: Vec<String>,
    pub prerelease: bool,
}

/// Where releases come from. `tag` has passed `check_tag`.
pub trait Source {
    /// The release of this tag, or None when there is none.
    fn release(&self, tag: &str) -> impl Future<Output = anyhow::Result<Option<Release>>>;
    /// Writes the asset `name` of the release to `dest`.
    fn download(
        &self,
        tag: &str,
        name: &str,
        dest: &Path,
    ) -> impl Future<Output = anyhow::Result<()>>;
}

/// `winget-bundle fetch`: stores `release`, else the release already stored, else
/// `DEFAULT_RELEASE`. Every failure leaves what was stored as it was.
pub async fn fetch(
    pool: &PgPool,
    state_dir: &Path,
    release: Option<&str>,
    source: &impl Source,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    if let Some(tag) = release {
        check_tag(tag).map_err(anyhow::Error::msg)?;
    }
    std::fs::create_dir_all(state_dir)?;
    // Windows locks only a file opened for reading or writing, not for appending.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(state_dir.join(LOCK))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "another winget-bundle fetch is running on {}",
            state_dir.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    let bundle_dir = state_dir.join(BUNDLE_DIR);
    let previous = stored(state_dir);
    let tag = match (release, &previous) {
        (Some(tag), _) => tag.to_owned(),
        (None, Some(previous)) => previous.tag.clone(),
        (None, None) => {
            anyhow::ensure!(
                !bundle_dir.try_exists()?,
                "cannot tell which release is in {}: name one with --release",
                bundle_dir.display()
            );
            DEFAULT_RELEASE.to_owned()
        }
    };
    if let Some(previous) = previous.as_ref().filter(|p| p.tag == tag) {
        if intact(&bundle_dir, previous) {
            writeln!(out, "winget bundle {tag} is already stored")?;
            return Ok(());
        }
        writeln!(
            out,
            "the stored winget bundle {tag} is damaged; downloading it again"
        )?;
    }

    // Left by a fetch that was killed: the lock says none is running.
    for entry in std::fs::read_dir(state_dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            std::fs::remove_dir_all(entry.path())?;
        }
    }
    let dir = Uuid::now_v7().to_string();
    let staging = state_dir.join(format!("{STAGING_PREFIX}{dir}"));
    std::fs::create_dir(&staging)?;
    let result = async {
        let (files, prerelease) = download(&tag, &staging, source)
            .await
            .with_context(|| format!("release {tag}"))?;
        let manifest = Manifest {
            tag: tag.clone(),
            dir,
            files,
        };
        // The entry is written first and committed once the bundle is in place; if it can't be,
        // the previous bundle is put back.
        let mut tx = pool.begin().await?;
        let sha256: serde_json::Map<String, serde_json::Value> = manifest
            .files
            .iter()
            .map(|f| (f.name.clone(), f.sha256.clone().into()))
            .collect();
        let previous = previous.as_ref().map(|p| p.tag.as_str());
        audit::record(
            &mut *tx,
            audit::Entry {
                actor: "server",
                action: audit::FETCH_WINGET_BUNDLE,
                environment_id: None,
                target_id: None,
                target_name: &tag,
                detail: json!({"tag": tag, "previous_tag": previous, "sha256": sha256}),
            },
        )
        .await?;
        let existed = bundle_dir.try_exists()?;
        let old = std::fs::read(bundle_dir.join(MANIFEST)).ok();
        replace(&bundle_dir, &staging, &manifest)?;
        if let Err(e) = tx.commit().await {
            restore(&bundle_dir, existed, old.as_deref(), &manifest.dir).with_context(|| {
                format!("the Audit entry failed ({e}) and {tag} is stored all the same")
            })?;
            return Err(anyhow::Error::new(e).context("writing the Audit entry"));
        }
        prune(&bundle_dir, &manifest.dir)?;
        if prerelease {
            writeln!(out, "{tag} is a pre-release")?;
        }
        match previous {
            Some(previous) => writeln!(out, "Stored winget bundle {tag}, replacing {previous}")?,
            None => writeln!(out, "Stored winget bundle {tag}")?,
        }
        anyhow::Ok(())
    }
    .await;
    // Gone already when it became the bundle.
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Downloads and checks the release's files into `dir`; returns those to keep and whether it is a
/// pre-release.
async fn download(
    tag: &str,
    dir: &Path,
    source: &impl Source,
) -> anyhow::Result<(Vec<File>, bool)> {
    let release = source
        .release(tag)
        .await?
        .context("there is no such release")?;
    let has = |name: &str| release.assets.iter().any(|a| a == name);
    let mut missing: Vec<&str> = [
        MSIXBUNDLE,
        MSIXBUNDLE_SHA256,
        DEPENDENCIES_JSON,
        DEPENDENCIES_ZIP,
        DEPENDENCIES_ZIP_SHA256,
    ]
    .into_iter()
    .filter(|name| !has(name))
    .collect();
    let licenses: Vec<&String> = release.assets.iter().filter(|a| is_license(a)).collect();
    let license = match licenses[..] {
        [license] => Some(license.as_str()),
        [] => {
            missing.push("the license (*_License1.xml)");
            None
        }
        _ => anyhow::bail!("it has more than one license file"),
    };
    let (Some(license), true) = (license, missing.is_empty()) else {
        anyhow::bail!("it lacks {}", missing.join(", "));
    };

    let mut files = Vec::new();
    for name in [MSIXBUNDLE, license, DEPENDENCIES_JSON, DEPENDENCIES_ZIP] {
        let dest = dir.join(name);
        source
            .download(tag, name, &dest)
            .await
            .with_context(|| format!("downloading {name}"))?;
        // Windows flushes only through a handle that may write.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&dest)?
            .sync_all()?;
        let (size, sha256) = hash(&dest)?;
        files.push(File {
            name: name.into(),
            size,
            sha256,
        });
    }
    for (name, published) in [
        (MSIXBUNDLE, MSIXBUNDLE_SHA256),
        (DEPENDENCIES_ZIP, DEPENDENCIES_ZIP_SHA256),
    ] {
        let dest = dir.join(published);
        source
            .download(tag, published, &dest)
            .await
            .with_context(|| format!("downloading {published}"))?;
        let expected = std::fs::read_to_string(&dest)?;
        std::fs::remove_file(dest)?;
        anyhow::ensure!(
            files
                .iter()
                .any(|f| f.name == name && f.sha256.eq_ignore_ascii_case(expected.trim())),
            "{name} does not match the SHA-256 in {published}"
        );
    }

    let json: Value = serde_json::from_slice(&std::fs::read(dir.join(DEPENDENCIES_JSON))?)
        .with_context(|| format!("{DEPENDENCIES_JSON} is not JSON"))?;
    let listed = json["Dependencies"].as_array().is_some_and(|d| {
        !d.is_empty()
            && d.iter()
                .all(|d| d["Name"].is_string() && d["Version"].is_string())
    });
    anyhow::ensure!(listed, "{DEPENDENCIES_JSON} is not a list of dependencies");
    Ok((files, release.prerelease))
}

/// 32 lower-case hex characters and `_License1.xml`; the Agent picks it the same way.
fn is_license(name: &str) -> bool {
    name.strip_suffix("_License1.xml").is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn hash(path: &Path) -> std::io::Result<(u64, String)> {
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
}

/// Whether every file in the manifest is there with its recorded size and SHA-256.
fn intact(bundle_dir: &Path, manifest: &Manifest) -> bool {
    !manifest.files.is_empty()
        && manifest.files.iter().all(|f| {
            hash(&bundle_dir.join(&manifest.dir).join(&f.name))
                .is_ok_and(|(size, sha256)| size == f.size && sha256 == f.sha256)
        })
}

/// Puts `manifest` in place with one rename.
fn write_manifest(bundle_dir: &Path, manifest: &[u8]) -> std::io::Result<()> {
    let tmp = bundle_dir.join("manifest.tmp");
    let written = std::fs::File::create(&tmp)
        .and_then(|mut file| {
            file.write_all(manifest)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, bundle_dir.join(MANIFEST)));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Moves `staging` in as the bundle. The rename of the manifest is what replaces the old one, whose
/// files stay until `prune`.
fn replace(bundle_dir: &Path, staging: &Path, manifest: &Manifest) -> anyhow::Result<()> {
    let created = !bundle_dir.try_exists()?;
    std::fs::create_dir_all(bundle_dir)?;
    let files = bundle_dir.join(&manifest.dir);
    let moved = std::fs::rename(staging, &files)
        .and_then(|()| write_manifest(bundle_dir, manifest_json(manifest).to_string().as_bytes()));
    if let Err(e) = moved {
        let _ = std::fs::remove_dir_all(&files);
        if created {
            let _ = std::fs::remove_dir(bundle_dir);
        }
        return Err(e.into());
    }
    Ok(())
}

/// Undoes a `replace` of `dir`: `old` is the manifest there was, `existed` whether the folder was.
fn restore(bundle_dir: &Path, existed: bool, old: Option<&[u8]>, dir: &str) -> std::io::Result<()> {
    match old {
        Some(old) => write_manifest(bundle_dir, old)?,
        None => std::fs::remove_file(bundle_dir.join(MANIFEST))?,
    }
    std::fs::remove_dir_all(bundle_dir.join(dir))?;
    if !existed {
        std::fs::remove_dir(bundle_dir)?;
    }
    Ok(())
}

/// Removes all but the manifest and `dir`: only the release fetched last is kept.
fn prune(bundle_dir: &Path, dir: &str) -> std::io::Result<()> {
    for entry in std::fs::read_dir(bundle_dir)?.flatten() {
        let name = entry.file_name();
        if name != MANIFEST && name != dir {
            let path = entry.path();
            let _ = std::fs::remove_dir_all(&path).or_else(|_| std::fs::remove_file(&path));
        }
    }
    Ok(())
}

/// What one request answered.
enum Reply<B> {
    Ok(B),
    NotFound,
    Redirect(String),
}

/// Redirects are followed only to GitHub's own hosts, over TLS.
fn redirect_allowed(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|h| h == "github.com" || h.ends_with(".githubusercontent.com"))
}

/// Sends a GET for `url` and follows its redirects. None for a 404.
async fn follow<B, F>(mut url: Url, send: impl Fn(Url) -> F) -> anyhow::Result<Option<B>>
where
    F: Future<Output = anyhow::Result<Reply<B>>>,
{
    for _ in 0..=MAX_REDIRECTS {
        match send(url.clone()).await? {
            Reply::Ok(body) => return Ok(Some(body)),
            Reply::NotFound => return Ok(None),
            Reply::Redirect(to) => {
                url = url.join(&to)?;
                anyhow::ensure!(
                    redirect_allowed(&url),
                    "refused a redirect to {}",
                    &url[..Position::BeforeQuery]
                );
            }
        }
    }
    anyhow::bail!("too many redirects")
}

/// One HTTPS GET.
async fn send(url: Url) -> anyhow::Result<Reply<Incoming>> {
    let host = url.host_str().context("no host")?.to_owned();
    let response = tokio::time::timeout(IDLE, async {
        let tcp = TcpStream::connect((host.as_str(), 443)).await?;
        let tls = TlsConnector::from(webhooks::client_config())
            .connect(ServerName::try_from(host.clone())?, tcp)
            .await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        let request = hyper::Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .header(hyper::header::HOST, &host)
            .header(hyper::header::USER_AGENT, "valencermm-server")
            .body(Empty::<Bytes>::new())?;
        anyhow::Ok(sender.send_request(request).await?)
    })
    .await
    .with_context(|| format!("{host} did not answer"))??;
    let status = response.status();
    if status.is_success() {
        return Ok(Reply::Ok(response.into_body()));
    }
    if status == hyper::StatusCode::NOT_FOUND {
        return Ok(Reply::NotFound);
    }
    let location = response
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(|l| l.to_str().ok());
    match location.filter(|_| status.is_redirection()) {
        Some(location) => Ok(Reply::Redirect(location.to_owned())),
        None => anyhow::bail!("{host} answered {status}"),
    }
}

/// The next piece of a body, None at its end.
async fn next_chunk(body: &mut Incoming) -> anyhow::Result<Option<Bytes>> {
    loop {
        let frame = tokio::time::timeout(IDLE, body.frame())
            .await
            .context("the download stalled")?;
        match frame {
            None => return Ok(None),
            Some(frame) => {
                if let Ok(data) = frame?.into_data() {
                    return Ok(Some(data));
                }
            }
        }
    }
}

/// GitHub's description of a release.
fn parse_release(list: &[u8]) -> anyhow::Result<Release> {
    let value: Value = serde_json::from_slice(list).context("reading the asset list")?;
    let assets = value["assets"]
        .as_array()
        .context("the asset list has no assets")?;
    Ok(Release {
        assets: assets
            .iter()
            .filter_map(|a| a["name"].as_str().map(str::to_owned))
            .collect(),
        prerelease: value["prerelease"] == true,
    })
}

/// `microsoft/winget-cli` on GitHub. Every URL is built from constants and the checked tag and
/// asset names, never taken from a response.
pub struct GitHub;

impl Source for GitHub {
    async fn release(&self, tag: &str) -> anyhow::Result<Option<Release>> {
        let url = Url::parse(&format!(
            "https://api.github.com/repos/microsoft/winget-cli/releases/tags/{tag}"
        ))?;
        let Some(mut body) = follow(url, send).await? else {
            return Ok(None);
        };
        let mut list = Vec::new();
        while let Some(data) = next_chunk(&mut body).await? {
            list.extend_from_slice(&data);
            anyhow::ensure!(list.len() <= MAX_ASSET_LIST, "the asset list is too large");
        }
        parse_release(&list).map(Some)
    }

    async fn download(&self, tag: &str, name: &str, dest: &Path) -> anyhow::Result<()> {
        // `name` is one of the fixed names or a license name, so it needs no escaping.
        let url = Url::parse(&format!(
            "https://github.com/microsoft/winget-cli/releases/download/{tag}/{name}"
        ))?;
        let mut body = follow(url, send).await?.context("not found")?;
        let mut file = tokio::fs::File::create(dest).await?;
        while let Some(data) = next_chunk(&mut body).await? {
            file.write_all(&data).await?;
        }
        file.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
