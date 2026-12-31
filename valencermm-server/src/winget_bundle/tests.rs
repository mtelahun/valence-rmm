use std::cell::RefCell;
use std::collections::BTreeMap;

use super::*;

const LICENSE: &str = "e53e159d00e04f729cc2180cffd1c02e_License1.xml";
const OTHER_LICENSE: &str = "4df037184d634a28b13051a797a25a16_License1.xml";
/// What the release's own file lists.
const JSON: &str = r#"{"Dependencies":[{"Name":"Microsoft.VCLibs.140.00","Version":"14.0.33519.0"},{"Name":"Microsoft.VCLibs.140.00.UWPDesktop","Version":"14.0.33728.0"},{"Name":"Microsoft.WindowsAppRuntime.1.8","Version":"8000.616.304.0"}]}"#;

/// Releases held in memory, keeping what was asked of them.
#[derive(Default)]
struct Fake {
    releases: BTreeMap<String, BTreeMap<String, String>>,
    prerelease: bool,
    /// A download that breaks off.
    broken: Option<&'static str>,
    calls: RefCell<Vec<String>>,
}

fn upper_sha256(content: &str) -> String {
    // As published: upper-case, without a newline.
    hex::encode_upper(Sha256::digest(content))
}

fn files(tag: &str, license: &str) -> BTreeMap<String, String> {
    let msixbundle = format!("msixbundle of {tag}");
    let zip = format!("dependencies of {tag}");
    [
        (MSIXBUNDLE_SHA256, upper_sha256(&msixbundle)),
        (DEPENDENCIES_ZIP_SHA256, upper_sha256(&zip)),
        (MSIXBUNDLE, msixbundle),
        (DEPENDENCIES_ZIP, zip),
        (DEPENDENCIES_JSON, JSON.to_owned()),
        (license, "license".to_owned()),
    ]
    .into_iter()
    .map(|(n, c)| (n.to_owned(), c))
    .collect()
}

impl Fake {
    fn with(tags: &[(&str, &str)]) -> Self {
        Self {
            releases: tags
                .iter()
                .map(|(tag, license)| (tag.to_string(), files(tag, license)))
                .collect(),
            ..Self::default()
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.take()
    }
}

impl Source for Fake {
    async fn release(&self, tag: &str) -> anyhow::Result<Option<Release>> {
        self.calls.borrow_mut().push(tag.into());
        Ok(self.releases.get(tag).map(|files| Release {
            assets: files.keys().cloned().collect(),
            prerelease: self.prerelease,
        }))
    }

    async fn download(&self, tag: &str, name: &str, dest: &Path) -> anyhow::Result<()> {
        anyhow::ensure!(self.broken != Some(name), "connection reset");
        Ok(std::fs::write(dest, &self.releases[tag][name])?)
    }
}

async fn run(
    pool: &PgPool,
    dir: &Path,
    release: Option<&str>,
    source: &Fake,
) -> (anyhow::Result<()>, String) {
    let mut out = Vec::new();
    let result = fetch(pool, dir, release, source, &mut out).await;
    (result, String::from_utf8(out).unwrap())
}

/// Every file under the state directory and its content.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with(LOCK) {
            continue;
        }
        if path.is_dir() {
            found.extend(tree(&path));
            found.insert(path, Vec::new());
        } else {
            let content = std::fs::read(&path).unwrap();
            found.insert(path, content);
        }
    }
    found
}

async fn audits(pool: &PgPool) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT actor, detail FROM audit_log WHERE action = $1 ORDER BY id")
        .bind(audit::FETCH_WINGET_BUNDLE)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// A stored bundle for the tests of what serves and sends it.
pub(crate) fn store_bundle(state_dir: &Path) {
    let staging = state_dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let files = [MSIXBUNDLE, LICENSE, DEPENDENCIES_JSON, DEPENDENCIES_ZIP]
        .map(|name| {
            std::fs::write(staging.join(name), name).unwrap();
            File {
                name: name.into(),
                size: name.len() as u64,
                sha256: hex::encode(Sha256::digest(name)),
            }
        })
        .into();
    let manifest = Manifest {
        tag: DEFAULT_RELEASE.into(),
        dir: "files".into(),
        files,
    };
    replace(&state_dir.join(BUNDLE_DIR), &staging, &manifest).unwrap();
}

#[sqlx::test]
async fn a_fetch_stores_the_release_and_another_replaces_it(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let mut source = Fake::with(&[
        (DEFAULT_RELEASE, LICENSE),
        ("v1.29.380", OTHER_LICENSE),
        ("v1.30.140-preview", LICENSE),
    ]);

    let (result, out) = run(&pool, dir.path(), None, &source).await;
    result.unwrap();
    assert_eq!(out, "Stored winget bundle v1.30.320\n");
    assert_eq!(source.calls(), ["v1.30.320"]);
    let manifest = stored(dir.path()).unwrap();
    assert_eq!(manifest.tag, "v1.30.320");
    let mut names: Vec<&str> = manifest.files.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    let mut expected = [MSIXBUNDLE, LICENSE, DEPENDENCIES_JSON, DEPENDENCIES_ZIP];
    expected.sort_unstable();
    assert_eq!(names, expected);
    for name in expected {
        let path = file_path(dir.path(), name).unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            source.releases[DEFAULT_RELEASE][name]
        );
    }
    assert!(file_path(dir.path(), "manifest.json").is_none());
    assert!(file_path(dir.path(), MSIXBUNDLE_SHA256).is_none());

    // Older, with another license.
    let (result, out) = run(&pool, dir.path(), Some("v1.29.380"), &source).await;
    result.unwrap();
    assert_eq!(out, "Stored winget bundle v1.29.380, replacing v1.30.320\n");
    assert!(file_path(dir.path(), OTHER_LICENSE).is_some());
    assert!(file_path(dir.path(), LICENSE).is_none());
    // The manifest, one folder and its four files.
    assert_eq!(tree(dir.path()).len(), 7);

    // Intact: nothing is asked for, named or not.
    source.calls();
    let before = tree(dir.path());
    for release in [None, Some("v1.29.380")] {
        let (result, out) = run(&pool, dir.path(), release, &source).await;
        result.unwrap();
        assert_eq!(out, "winget bundle v1.29.380 is already stored\n");
    }
    assert!(source.calls().is_empty());
    assert_eq!(tree(dir.path()), before);
    assert_eq!(audits(&pool).await.len(), 2);

    // Damaged: the stored release again, never the default.
    for damage in [
        |path: &Path| std::fs::remove_file(path).unwrap(),
        |path: &Path| std::fs::write(path, "altered").unwrap(),
    ] {
        damage(&file_path(dir.path(), MSIXBUNDLE).unwrap());
        let (result, out) = run(&pool, dir.path(), None, &source).await;
        result.unwrap();
        assert!(out.starts_with("the stored winget bundle v1.29.380 is damaged"));
        assert_eq!(source.calls(), ["v1.29.380"]);
        let path = file_path(dir.path(), MSIXBUNDLE).unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            "msixbundle of v1.29.380"
        );
    }

    source.prerelease = true;
    let (result, out) = run(&pool, dir.path(), Some("v1.30.140-preview"), &source).await;
    result.unwrap();
    assert!(
        out.starts_with("v1.30.140-preview is a pre-release\n"),
        "{out}"
    );

    let audits = audits(&pool).await;
    assert_eq!(audits.len(), 5);
    assert_eq!(audits[0].0, "server");
    assert_eq!(audits[0].1["tag"], "v1.30.320");
    assert_eq!(audits[0].1["previous_tag"], Value::Null);
    assert_eq!(
        audits[0].1["sha256"][LICENSE],
        hex::encode(Sha256::digest("license"))
    );
    assert_eq!(audits[1].1["tag"], "v1.29.380");
    assert_eq!(audits[1].1["previous_tag"], "v1.30.320");
    assert_eq!(audits[2].1["previous_tag"], "v1.29.380");
}

#[sqlx::test]
async fn an_unreadable_bundle_needs_a_named_release(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let source = Fake::with(&[(DEFAULT_RELEASE, LICENSE), ("v1.29.380", LICENSE)]);
    run(&pool, dir.path(), Some("v1.29.380"), &source)
        .await
        .0
        .unwrap();
    source.calls();
    let manifest = dir.path().join(BUNDLE_DIR).join(MANIFEST);
    for spoil in [
        None,
        Some("not json"),
        Some(r#"{"tag":"latest","dir":"x","files":[]}"#),
    ] {
        match spoil {
            None => std::fs::remove_file(&manifest).unwrap(),
            Some(content) => std::fs::write(&manifest, content).unwrap(),
        }
        let before = tree(dir.path());
        let (result, _) = run(&pool, dir.path(), None, &source).await;
        assert!(result.unwrap_err().to_string().contains("--release"));
        assert_eq!(tree(dir.path()), before);
    }
    assert!(source.calls().is_empty());
    run(&pool, dir.path(), Some(DEFAULT_RELEASE), &source)
        .await
        .0
        .unwrap();
    assert_eq!(stored(dir.path()).unwrap().tag, DEFAULT_RELEASE);
    assert_eq!(tree(dir.path()).len(), 7);
}

#[sqlx::test]
async fn a_failed_fetch_changes_nothing(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let good = Fake::with(&[(DEFAULT_RELEASE, LICENSE)]);
    let next = "v1.29.380";
    type Spoil = fn(&mut BTreeMap<String, String>);
    let cases: [(Spoil, &str); 11] = [
        (|f| drop(f.remove(MSIXBUNDLE)), MSIXBUNDLE),
        (|f| drop(f.remove(LICENSE)), "license"),
        (|f| drop(f.remove(DEPENDENCIES_JSON)), DEPENDENCIES_JSON),
        (|f| drop(f.remove(DEPENDENCIES_ZIP)), DEPENDENCIES_ZIP),
        (|f| drop(f.remove(MSIXBUNDLE_SHA256)), MSIXBUNDLE_SHA256),
        (
            |f| drop(f.remove(DEPENDENCIES_ZIP_SHA256)),
            DEPENDENCIES_ZIP_SHA256,
        ),
        (
            |f| drop(f.insert(OTHER_LICENSE.into(), String::new())),
            "more than one license",
        ),
        (
            |f| drop(f.insert(MSIXBUNDLE.into(), "other".into())),
            "does not match the SHA-256",
        ),
        (
            |f| drop(f.insert(DEPENDENCIES_ZIP.into(), "other".into())),
            "does not match the SHA-256",
        ),
        (
            |f| drop(f.insert(DEPENDENCIES_JSON.into(), r#"{"Dependencies":[]}"#.into())),
            "not a list of dependencies",
        ),
        (
            |f| drop(f.insert(DEPENDENCIES_JSON.into(), "<html>".into())),
            "not JSON",
        ),
    ];

    // With no bundle yet: no folder is left either.
    let (result, _) = run(&pool, dir.path(), Some(next), &good).await;
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(error, "release v1.29.380: there is no such release");
    assert!(tree(dir.path()).is_empty());

    run(&pool, dir.path(), None, &good).await.0.unwrap();
    let before = tree(dir.path());
    for (spoil, said) in cases {
        let mut source = Fake::with(&[(next, LICENSE)]);
        spoil(source.releases.get_mut(next).unwrap());
        let (result, _) = run(&pool, dir.path(), Some(next), &source).await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains(next) && error.contains(said),
            "{said}: {error}"
        );
        assert_eq!(tree(dir.path()), before, "{said}");
    }
    for name in [MSIXBUNDLE, DEPENDENCIES_ZIP_SHA256] {
        let source = Fake {
            broken: Some(name),
            ..Fake::with(&[(next, LICENSE)])
        };
        let (result, _) = run(&pool, dir.path(), Some(next), &source).await;
        assert!(format!("{:#}", result.unwrap_err()).contains("connection reset"));
        assert_eq!(tree(dir.path()), before);
    }
    assert_eq!(audits(&pool).await.len(), 1);
}

#[sqlx::test]
async fn only_a_new_enough_release_tag_reaches_the_source(pool: PgPool) {
    for tag in ["v1.30.320", "v1.11.510", "v1.30.140-preview"] {
        assert_eq!(check_tag(tag), Ok(()), "{tag}");
    }
    let dir = tempfile::tempdir().unwrap();
    let source = Fake::default();
    for tag in [
        "1.30.320",
        "latest",
        "v1.30",
        "v1.11.430",
        "v1.30.320/../x",
        "v1.30.320?a=b",
        "v1.30.320-rc",
        "v1.30.320000",
        "",
    ] {
        let (result, _) = run(&pool, dir.path(), Some(tag), &source).await;
        assert!(result.is_err(), "{tag}");
    }
    assert!(source.calls().is_empty());
    assert!(tree(dir.path()).is_empty());
}

#[tokio::test]
async fn redirects_are_followed_only_to_github_over_tls() {
    let start = || Url::parse("https://github.com/a").unwrap();
    for (to, allowed) in [
        ("https://release-assets.githubusercontent.com/f?sig=1", true),
        ("https://objects.githubusercontent.com/f", true),
        ("/b", true),
        ("https://evil.example/f", false),
        ("https://githubusercontent.com.evil.example/f", false),
        ("https://evilgithubusercontent.com/f", false),
        ("http://github.com/f", false),
        ("https://github.com:8443/f", false),
        ("https://user@github.com/f", false),
        ("//evil.example/f", false),
    ] {
        let asked = RefCell::new(Vec::new());
        let got = follow(start(), |url| {
            asked.borrow_mut().push(url.to_string());
            let first = asked.borrow().len() == 1;
            async move {
                Ok(if first {
                    Reply::Redirect(to.into())
                } else {
                    Reply::Ok(())
                })
            }
        })
        .await;
        assert_eq!(got.is_ok(), allowed, "{to}");
        assert_eq!(asked.borrow().len(), if allowed { 2 } else { 1 }, "{to}");
    }
    let endless = follow(start(), |_| async {
        Ok(Reply::<()>::Redirect("/a".into()))
    })
    .await;
    assert!(endless.is_err());
}

#[test]
fn githubs_release_names_its_assets() {
    let release = parse_release(
        br#"{"tag_name":"v1.30.140-preview","prerelease":true,
             "assets":[{"name":"a.txt","browser_download_url":"https://evil.example/a"}]}"#,
    )
    .unwrap();
    assert_eq!(release.assets, ["a.txt"]);
    assert!(release.prerelease);
    assert!(parse_release(br#"{"message":"rate limited"}"#).is_err());
}

/// Runs another fetch in the middle of this one's download.
struct During<'a> {
    pool: &'a PgPool,
    dir: &'a Path,
    source: Fake,
    second: RefCell<Option<String>>,
}

impl Source for During<'_> {
    async fn release(&self, tag: &str) -> anyhow::Result<Option<Release>> {
        self.source.release(tag).await
    }

    async fn download(&self, tag: &str, name: &str, dest: &Path) -> anyhow::Result<()> {
        self.source.download(tag, name, dest).await?;
        if name == MSIXBUNDLE {
            let (second, _) = run(self.pool, self.dir, None, &self.source).await;
            *self.second.borrow_mut() = second.err().map(|e| e.to_string());
        }
        Ok(())
    }
}

#[sqlx::test]
async fn a_second_fetch_is_refused_while_one_runs_and_a_killed_ones_files_are_removed(
    pool: PgPool,
) {
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join(format!("{STAGING_PREFIX}killed"));
    std::fs::create_dir(&left).unwrap();
    let source = During {
        pool: &pool,
        dir: dir.path(),
        source: Fake::with(&[(DEFAULT_RELEASE, LICENSE)]),
        second: RefCell::new(None),
    };
    let mut out = Vec::new();
    fetch(&pool, dir.path(), None, &source, &mut out)
        .await
        .unwrap();
    let second = source.second.take().unwrap();
    assert!(second.contains("another winget-bundle fetch"), "{second}");
    assert!(!left.exists());
    assert!(stored(dir.path()).is_some());
}

#[sqlx::test]
async fn a_fetch_whose_audit_entry_is_not_committed_keeps_the_previous_release(pool: PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let source = Fake::with(&[(DEFAULT_RELEASE, LICENSE), ("v1.29.380", LICENSE)]);
    // The insert succeeds and the commit fails.
    for statement in [
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'commit refused'; END $$",
        "CREATE CONSTRAINT TRIGGER refuse AFTER INSERT ON audit_log
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse()",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    // With no bundle yet, none is left.
    let (result, _) = run(&pool, dir.path(), None, &source).await;
    assert!(format!("{:#}", result.unwrap_err()).contains("commit refused"));
    assert!(!dir.path().join(BUNDLE_DIR).exists());

    sqlx::query("ALTER TABLE audit_log DISABLE TRIGGER refuse")
        .execute(&pool)
        .await
        .unwrap();
    run(&pool, dir.path(), None, &source).await.0.unwrap();
    sqlx::query("ALTER TABLE audit_log ENABLE TRIGGER refuse")
        .execute(&pool)
        .await
        .unwrap();
    let before = tree(dir.path());
    let (result, out) = run(&pool, dir.path(), Some("v1.29.380"), &source).await;
    assert!(result.is_err());
    assert_eq!(out, "");
    assert_eq!(stored(dir.path()).unwrap().tag, DEFAULT_RELEASE);
    assert_eq!(tree(dir.path()), before);
    assert_eq!(audits(&pool).await.len(), 1);
}
