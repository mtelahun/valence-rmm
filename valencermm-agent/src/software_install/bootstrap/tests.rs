use std::sync::Mutex;

use super::*;

/// The release's own file.
const JSON: &[u8] = include_bytes!("dependencies-v1.30.320.json");
const LICENSE: &str = "e53e159d00e04f729cc2180cffd1c02e_License1.xml";
const MSIXBUNDLE: &str = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle";
/// As `Get-AuthenticodeSignature` reported it.
const SUBJECT: &str =
    "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
struct Fake {
    installation: (&'static str, u32),
    unreadable_installation: bool,
    /// What `winget --version` says, one per call.
    versions: Mutex<Vec<Option<&'static str>>>,
    signature: String,
    provision: Option<(i32, String)>,
    scripts: Mutex<Vec<String>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            installation: ("Server", 26100),
            unreadable_installation: false,
            versions: Mutex::new(vec![Some("v1.30.320\r\n")]),
            signature: format!("Valid|{SUBJECT}"),
            provision: Some((0, String::new())),
            scripts: Mutex::new(Vec::new()),
        }
    }

    fn provisioned(&self) -> bool {
        self.scripts
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("Add-AppxProvisionedPackage"))
    }
}

impl Windows for Fake {
    fn installation(&self) -> anyhow::Result<(String, u32)> {
        anyhow::ensure!(!self.unreadable_installation, "unreadable");
        Ok((self.installation.0.into(), self.installation.1))
    }

    async fn winget_version(&self) -> Option<String> {
        let mut versions = self.versions.lock().unwrap();
        versions.pop().flatten().map(str::to_owned)
    }

    async fn powershell(&self, script: &str, _: Instant) -> Option<(i32, String)> {
        self.scripts.lock().unwrap().push(script.to_owned());
        if script.contains("Add-AppxProvisionedPackage") {
            self.provision.clone()
        } else if script.contains("Get-AuthenticodeSignature") {
            // The msixbundle and the three dependencies.
            Some((0, format!("{}\r\n", self.signature).repeat(4)))
        } else {
            Some((0, String::new()))
        }
    }
}

/// Serves each file's name as its content, and remembers what was asked for.
#[derive(Default)]
struct Files {
    fetched: Vec<String>,
}

impl Source for Files {
    async fn fetch(&mut self, name: &str, _: u64, dest: &Path) -> anyhow::Result<()> {
        self.fetched.push(name.into());
        Ok(std::fs::write(dest, name)?)
    }
}

fn listed(name: &str) -> WingetBundleFile {
    WingetBundleFile {
        name: name.into(),
        size: name.len() as u64,
        sha256: hex::encode(Sha256::digest(name)),
    }
}

fn release() -> Vec<WingetBundleFile> {
    [MSIXBUNDLE, LICENSE, DEPENDENCIES_JSON, DEPENDENCIES_ZIP]
        .map(listed)
        .to_vec()
}

/// A task directory holding the downloaded release.
fn downloaded(dir: &Path, json: &[u8]) {
    let files = files_dir(dir);
    std::fs::create_dir_all(&files).unwrap();
    for name in [MSIXBUNDLE, LICENSE, DEPENDENCIES_ZIP] {
        std::fs::write(files.join(name), name).unwrap();
    }
    std::fs::write(files.join(DEPENDENCIES_JSON), json).unwrap();
}

#[test]
fn windows_10_1809_and_server_2022_with_a_desktop_are_supported() {
    for (installation_type, build, expected) in [
        ("Client", 17762, false),
        ("Client", 17763, true),
        ("Client", 26100, true),
        ("Server", 14393, false),
        ("Server", 17763, false),
        ("Server", 20348, true),
        ("Server", 26100, true),
        ("Server Core", 20348, false),
        ("Server Core", 26100, false),
    ] {
        assert_eq!(
            supported(installation_type, build),
            expected,
            "{installation_type} {build}"
        );
    }
}

#[tokio::test]
async fn the_reported_setup_says_missing_too_old_or_new_enough_and_whether_supported() {
    use WingetState::{Missing, NewEnough, TooOld};
    for (installation, found, version, expected) in [
        (("Client", 26100), false, None, Some((Missing, "", true))),
        (
            ("Server Core", 26100),
            false,
            None,
            Some((Missing, "", false)),
        ),
        (
            ("Client", 26100),
            true,
            Some("v1.10.0\r\n"),
            Some((TooOld, "1.10.0", true)),
        ),
        (
            ("Server", 17763),
            true,
            Some("v1.10.0"),
            Some((TooOld, "1.10.0", false)),
        ),
        (
            ("Client", 26100),
            true,
            Some("v1.11.510\r\n"),
            Some((NewEnough, "1.11.510", true)),
        ),
        (
            ("Server", 17763),
            true,
            Some("v1.30.320"),
            Some((NewEnough, "1.30.320", false)),
        ),
        (("Client", 26100), true, None, None),
    ] {
        let fake = Fake {
            installation,
            versions: Mutex::new(vec![version]),
            ..Fake::new()
        };
        let expected = expected.map(|(state, version, supported)| WingetSetup {
            state: state as i32,
            version: version.into(),
            supported,
            check_failed: false,
        });
        assert_eq!(
            setup(&fake, found).await,
            expected,
            "{installation:?} {version:?}"
        );
    }
}

#[tokio::test]
async fn a_new_enough_winget_or_an_unsupported_windows_downloads_nothing() {
    let already = Some(Kind::AlreadyAvailable);
    let unsupported = Some(Kind::NotSupported);
    for (installation, version, expected) in [
        (("Client", 26100), Some("v1.11.510\r\n"), already),
        (("Client", 26100), Some("v1.12.0-preview"), already),
        (("Server Core", 26100), None, unsupported),
        (("Server", 17763), Some("v1.30.320"), unsupported),
        (("Client", 26100), Some("v1.10.0"), None),
        (("Client", 26100), Some("something else"), None),
        (("Client", 26100), None, None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake {
            installation,
            versions: Mutex::new(vec![version]),
            ..Fake::new()
        };
        let mut files = Files::default();
        let done = prepare(&fake, &mut files, dir.path(), &release()).await;
        assert_eq!(done.map(|r| r.kind()), expected, "{version:?}");
        assert_eq!(files.fetched.len(), if expected.is_some() { 0 } else { 4 });
    }
}

#[tokio::test]
async fn a_wrong_hash_size_or_name_fails_the_download() {
    let cases: [fn(&mut WingetBundleFile); 4] = [
        |f| f.sha256 = hex::encode(Sha256::digest("other")),
        |f| f.size += 1,
        |f| f.name = "../evil".into(),
        |f| f.name = "a'b".into(),
    ];
    for spoil in cases {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake {
            versions: Mutex::new(vec![None]),
            ..Fake::new()
        };
        let mut bundle = release();
        spoil(&mut bundle[0]);
        let done = prepare(&fake, &mut Files::default(), dir.path(), &bundle).await;
        assert_eq!(done.unwrap().kind(), Kind::Failed);
        assert!(!fake.provisioned());
        assert!(!dir.path().join("evil").exists());
    }
}

#[tokio::test]
async fn a_verified_release_is_provisioned() {
    let dir = tempfile::tempdir().unwrap();
    downloaded(dir.path(), JSON);
    let fake = Fake::new();
    let done = provision(&fake, dir.path()).await;
    assert_eq!(done.kind(), Kind::Installed, "{}", done.error_tail);
    let scripts = fake.scripts.lock().unwrap();
    for entry in [
        "Microsoft.VCLibs.140.00_14.0.33519.0",
        "Microsoft.VCLibs.140.00.UWPDesktop_14.0.33728.0",
        "Microsoft.WindowsAppRuntime.1.8_8000.616.304.0",
    ] {
        let entry = format!("Expand-Entry '{ARCH}/{entry}_{ARCH}.appx' ");
        assert!(scripts[0].contains(&entry), "{}", scripts[0]);
    }
    let provision = &scripts[2];
    assert_eq!(provision.matches("-DependencyPackagePath @(").count(), 1);
    assert_eq!(provision.matches("dependency").count(), 3);
    assert!(provision.contains("-Online"));
    assert!(provision.contains("-LicensePath "));
    assert!(provision.contains(&format!("{LICENSE}'")));
    assert!(!provision.to_lowercase().contains("restart"));
}

#[test]
fn the_dependencies_come_from_the_releases_list() {
    let json = br#"{"Dependencies":[{"Name":"Other.Lib","Version":"2.0"}]}"#;
    assert_eq!(
        entries(json).unwrap(),
        [format!("{ARCH}/Other.Lib_2.0_{ARCH}.appx")]
    );
    for bad in [
        br#"{"Dependencies":[]}"#.as_slice(),
        br#"{"Dependencies":[{"Name":"../x","Version":"1"}]}"#,
        br#"{"Dependencies":[{"Name":"a","Version":"1'; calc"}]}"#,
        br#"{"Dependencies":[{"Name":"","Version":"1"}]}"#,
        b"not json",
    ] {
        assert!(entries(bad).is_err());
    }
}

#[tokio::test]
async fn nothing_is_provisioned_without_microsofts_signature() {
    for signature in [
        "NotSigned|".to_owned(),
        format!("HashMismatch|{SUBJECT}"),
        "Valid|CN=Someone, O=Someone Else, C=US".to_owned(),
        r#"Valid|CN="x, O=Microsoft Corporation", O=Someone Else"#.to_owned(),
        "Valid|O=Microsoft Corporation Ltd".to_owned(),
    ] {
        let dir = tempfile::tempdir().unwrap();
        downloaded(dir.path(), JSON);
        let fake = Fake {
            signature,
            ..Fake::new()
        };
        assert_eq!(provision(&fake, dir.path()).await.kind(), Kind::Failed);
        assert!(!fake.provisioned());
    }
}

#[tokio::test]
async fn a_release_with_two_licenses_or_none_is_not_provisioned() {
    let other = "0123456789abcdef0123456789abcdef_License1.xml";
    for licenses in [&[][..], &[LICENSE, other]] {
        let dir = tempfile::tempdir().unwrap();
        downloaded(dir.path(), JSON);
        std::fs::remove_file(files_dir(dir.path()).join(LICENSE)).unwrap();
        for name in licenses {
            std::fs::write(files_dir(dir.path()).join(name), "x").unwrap();
        }
        let fake = Fake::new();
        assert_eq!(provision(&fake, dir.path()).await.kind(), Kind::Failed);
        assert!(!fake.provisioned());
    }
}

/// A download that never ends.
struct Stalled;

impl Source for Stalled {
    async fn fetch(&mut self, name: &str, _: u64, dest: &Path) -> anyhow::Result<()> {
        std::fs::write(dest, name)?;
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn a_cancel_stops_the_download_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake {
        versions: Mutex::new(vec![None]),
        ..Fake::new()
    };
    let started = Instant::now();
    let (release, mut source) = (release(), Stalled);
    let (done, ()) = tokio::join!(prepare(&fake, &mut source, dir.path(), &release), async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        std::fs::write(cancel_marker(dir.path()), "").unwrap();
    });
    assert_eq!(done.unwrap().kind(), Kind::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(62));
}

/// Provisioning that never ends.
struct Slow(Fake);

impl Windows for Slow {
    fn installation(&self) -> anyhow::Result<(String, u32)> {
        self.0.installation()
    }

    async fn winget_version(&self) -> Option<String> {
        None
    }

    async fn powershell(&self, script: &str, deadline: Instant) -> Option<(i32, String)> {
        if script.contains("Add-AppxProvisionedPackage") {
            tokio::time::sleep_until(deadline).await;
            return None;
        }
        self.0.powershell(script, deadline).await
    }
}

#[tokio::test(start_paused = true)]
async fn failure_timeout_and_cancel_have_their_kinds() {
    let dir = tempfile::tempdir().unwrap();
    downloaded(dir.path(), JSON);

    let fake = Fake {
        provision: Some((1, "Deployment failed with HRESULT: 0x80073CF3\r\n".into())),
        ..Fake::new()
    };
    let done = provision(&fake, dir.path()).await;
    assert_eq!(done.kind(), Kind::Failed);
    assert!(done.error_tail.contains("0x80073CF3"));

    // Provisioned, but no winget to be found afterwards.
    let fake = Fake {
        versions: Mutex::new(vec![None]),
        ..Fake::new()
    };
    assert_eq!(provision(&fake, dir.path()).await.kind(), Kind::Failed);

    let done = provision(&Slow(Fake::new()), dir.path()).await;
    assert_eq!(done.kind(), Kind::TimedOut);

    std::fs::write(cancel_marker(dir.path()), "").unwrap();
    let fake = Fake::new();
    assert_eq!(provision(&fake, dir.path()).await.kind(), Kind::Cancelled);
    assert!(!fake.provisioned());
}

/// The whole task and request, where nothing of Windows can run.
#[cfg(not(windows))]
mod off_windows {
    use prost::Message as _;
    use valencermm_proto::common::v1::{
        SoftwareInstallAction, SoftwareInstallOutcome, SoftwareInstallRequest,
    };

    use super::super::super::{run_task, SoftwareInstaller};
    use super::*;

    const ID: &str = "0198c0de-0000-7000-8000-000000000001";

    fn outcome(dir: &Path) -> SoftwareInstallOutcome {
        let bytes = std::fs::read(dir.join("outcome.bin")).unwrap();
        SoftwareInstallOutcome::decode(bytes.as_slice()).unwrap()
    }

    /// There is no PowerShell to unpack with: the task fails, and leaves no files.
    #[tokio::test]
    async fn the_task_removes_the_files_after_it() {
        let state = tempfile::tempdir().unwrap();
        let task = state.path().join(format!("software-install-{ID}"));
        downloaded(&task, JSON);
        let request = serde_json::json!({"id": ID, "ids": ["winget"], "bootstrap": true});
        std::fs::write(task.join("request.json"), request.to_string()).unwrap();
        for (cancelled, kind) in [(false, Kind::Failed), (true, Kind::Cancelled)] {
            downloaded(&task, JSON);
            let _ = std::fs::remove_file(task.join("outcome.bin"));
            let _ = std::fs::remove_file(task.join("results.jsonl"));
            if cancelled {
                std::fs::write(cancel_marker(&task), "").unwrap();
            }
            run_task(state.path(), ID).await.unwrap();
            let results = outcome(&task).results;
            assert_eq!(results[0].winget_id, "winget");
            assert_eq!(results[0].kind(), kind);
            assert!(!files_dir(&task).exists());
        }
    }

    #[tokio::test]
    async fn another_os_fails_a_bootstrap_without_running_anything() {
        let state = tempfile::tempdir().unwrap();
        let installer = SoftwareInstaller::new(state.path());
        let channel = Channel::from_static("http://[::1]:1").connect_lazy();
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let request = SoftwareInstallRequest {
            id: ID.into(),
            ids: vec!["winget".into()],
            action: SoftwareInstallAction::BootstrapWinget as i32,
            version: None,
            bundle: release(),
        };
        installer.accept(ID);
        installer
            .clone()
            .bootstrap(request, tx, AgentServiceClient::new(channel))
            .await;
        let task = state.path().join(format!("software-install-{ID}"));
        let results = outcome(&task).results;
        assert_eq!(results[0].kind(), Kind::Failed);
        assert!(results[0].error_tail.contains("Windows"));
        assert!(!files_dir(&task).exists());
    }
}

#[tokio::test]
async fn a_failed_check_is_reported_with_the_winget_state() {
    use valencermm_proto::common::v1::SoftwareUpdatesState;
    use WingetState::{NewEnough, TooOld, Unspecified, Unusable};
    for (unreadable_installation, version, state, reported, supported) in [
        (false, Some("v1.10.0\r\n"), TooOld, "1.10.0", true),
        (false, Some("v1.11.510\r\n"), NewEnough, "1.11.510", true),
        (false, None, Unusable, "", true),
        (false, Some(""), Unusable, "", true),
        (false, Some("Unknown error\r\n"), Unusable, "", true),
        (true, Some("v1.10.0"), Unspecified, "", false),
    ] {
        // No result (could not run or timed out), a non-zero exit and unreadable output.
        for upgrade in [None, Some((1, String::new())), Some((0, "?".to_owned()))] {
            let fake = Fake {
                unreadable_installation,
                versions: Mutex::new(vec![version]),
                ..Fake::new()
            };
            let report = crate::winget::report(&fake, upgrade.clone()).await;
            assert_eq!(
                report.state(),
                SoftwareUpdatesState::Unspecified,
                "{upgrade:?}"
            );
            assert!(report.items.is_empty());
            let expected = WingetSetup {
                state: state as i32,
                version: reported.into(),
                supported,
                check_failed: true,
            };
            assert_eq!(report.winget, Some(expected), "{upgrade:?}");
        }
    }
}

#[test]
fn a_timed_out_check_and_the_version_read_end_within_five_minutes() {
    // The Server waits 6 minutes for Check now, which also collects the Inventory.
    assert!(crate::winget::TIMEOUT + VERSION_TIMEOUT <= Duration::from_secs(5 * 60));
}
