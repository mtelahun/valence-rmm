//! Software updates from winget, for the machine-wide applications on a Windows Endpoint. winget
//! lives in a per-version folder under `WindowsApps` that SYSTEM has no alias for, so it is found
//! by scanning, and always run by its absolute path.
// The resolver and the parser are compiled and unit-tested everywhere, but only Windows runs them.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::software_install::{failed_check_setup, setup, winget_setup, System, Windows};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::Instant;
use valencermm_proto::agent::v1::{CatalogSearchOutcome, CatalogSearchReply};
use valencermm_proto::common::v1::{
    CatalogPackage, SoftwareUpdate, SoftwareUpdates, SoftwareUpdatesState,
};

/// For the update check. `winget --version` follows it with 60 s of its own, and both must leave
/// part of the Server's 6 minute Check now wait for the rest.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(4 * 60);
/// A catalog search gives up after this long.
pub const SEARCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Most rows of one catalog search.
const MAX_ROWS: usize = 50;
/// winget's exit code when a search matches nothing.
const NO_MATCH: i32 = 0x8A15_0014_u32 as i32;

/// The Software updates, or the failed check with winget's state (see [`report`]). None without
/// `ProgramW6432`. Only meaningful on Windows.
pub async fn check() -> Option<SoftwareUpdates> {
    let collected_at = || Some(prost_types::Timestamp::from(SystemTime::now()));
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    let apps = Path::new(&std::env::var_os("ProgramW6432")?).join("WindowsApps");
    let Some(winget) = resolve(&apps, arch) else {
        return Some(SoftwareUpdates {
            state: SoftwareUpdatesState::NotAvailable as i32,
            items: Vec::new(),
            collected_at: collected_at(),
            winget: winget_setup(false).await,
        });
    };
    let deadline = Instant::now() + TIMEOUT;
    // A stale source is better than no report, so this one's result doesn't matter.
    run(&winget, &["source", "update"], deadline).await;
    let upgrade = run(
        &winget,
        &[
            "upgrade",
            "--source",
            "winget",
            "--accept-source-agreements",
            "--disable-interactivity",
        ],
        deadline,
    )
    .await;
    Some(report(&System, upgrade).await)
}

/// The report for what `winget upgrade` gave. A failed check (no result, a non-zero exit or
/// unreadable output) has an UNSPECIFIED state, so a Server that doesn't know it ignores it.
pub(crate) async fn report<W: Windows>(
    windows: &W,
    upgrade: Option<(i32, String)>,
) -> SoftwareUpdates {
    let items = match upgrade {
        Some((0, out)) => parse_upgrade(&out),
        _ => None,
    };
    let (state, items, winget) = match items {
        Some(items) => (
            SoftwareUpdatesState::Known,
            items,
            setup(windows, true).await,
        ),
        None => (
            SoftwareUpdatesState::Unspecified,
            Vec::new(),
            Some(failed_check_setup(windows).await),
        ),
    };
    SoftwareUpdates {
        state: state as i32,
        items,
        collected_at: Some(prost_types::Timestamp::from(SystemTime::now())),
        winget,
    }
}

/// The absolute path of this machine's `winget.exe`, if it has one.
pub fn locate() -> Option<PathBuf> {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    resolve(
        &Path::new(&std::env::var_os("ProgramW6432")?).join("WindowsApps"),
        arch,
    )
}

/// Runs winget with stdout captured, and returns (exit code, stdout). On the deadline the whole
/// process tree is killed (winget starts helpers) and the result is None.
pub(crate) async fn run(winget: &Path, args: &[&str], deadline: Instant) -> Option<(i32, String)> {
    let mut child = Command::new(winget)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let pid = child.id();
    let mut stdout = child.stdout.take()?;
    let mut buf = Vec::new();
    let finished = tokio::time::timeout_at(deadline, async {
        stdout.read_to_end(&mut buf).await?;
        child.wait().await
    })
    .await;
    match finished {
        Ok(Ok(status)) => Some((
            status.code().unwrap_or(-1),
            String::from_utf8_lossy(&buf).into_owned(),
        )),
        Ok(Err(_)) => None,
        Err(_) => {
            if let Some(pid) = pid {
                crate::commands::kill_tree(pid).await;
            }
            None
        }
    }
}

/// The `winget.exe` of the highest-versioned `Microsoft.DesktopAppInstaller_<version>_<arch>__8wekyb3d8bbwe`
/// folder in `apps` (the `WindowsApps` folder) that has one.
pub fn resolve(apps: &Path, arch: &str) -> Option<PathBuf> {
    let suffix = format!("_{arch}__8wekyb3d8bbwe");
    std::fs::read_dir(apps)
        .ok()?
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            let version = name
                .strip_prefix("Microsoft.DesktopAppInstaller_")?
                .strip_suffix(&suffix)?;
            let version = version
                .split('.')
                .map(|n| n.parse::<u64>().ok())
                .collect::<Option<Vec<_>>>()?;
            let exe = apps.join(&name).join("winget.exe");
            exe.is_file().then_some((version, exe))
        })
        .max()
        .map(|(_, exe)| exe)
}

/// The table `winget upgrade` prints. Column starts come from the header line, which is the line
/// above the line of dashes; everything before it (agreements, spinner, progress) and after the
/// table (the "N upgrades available." footer) is ignored. Rows whose installed version is
/// unknown are dropped, as are rows with a truncated id. None if there is no table and winget
/// did not say that nothing needs upgrading.
pub fn parse_upgrade(out: &str) -> Option<Vec<SoftwareUpdate>> {
    let lines = redrawn(out);
    let Some(dashes) = dashes_line(&lines) else {
        let none = out.contains("No installed package found matching input criteria");
        return none.then(Vec::new);
    };
    let starts = column_starts(&lines[dashes - 1]);
    // Name, Id, Version, Available, and Source unless it was left out with `--source`.
    if starts.len() < 4 {
        return None;
    }
    let mut items = Vec::new();
    for row in &lines[dashes + 1..] {
        if row.is_empty() {
            break; // Anything after a blank line is another table or text.
        }
        let (id, installed, available) = (
            cell(row, starts[1], Some(starts[2])),
            cell(row, starts[2], Some(starts[3])),
            cell(row, starts[3], starts.get(4).copied()),
        );
        let footer = row.iter().collect::<String>().ends_with(" available.");
        let unusable = id.is_empty() || id.ends_with('…') || installed.is_empty();
        if footer || unusable || installed.eq_ignore_ascii_case("unknown") {
            continue;
        }
        items.push(SoftwareUpdate {
            id,
            name: cell(row, 0, Some(starts[1])),
            installed,
            available,
            source: "winget".into(),
        });
    }
    Some(items)
}

/// What is left of each line on screen: a spinner or progress bar redraws it with `\r`.
fn redrawn(out: &str) -> Vec<Vec<char>> {
    out.lines()
        .map(|l| {
            let last = l.rsplit('\r').find(|s| !s.trim().is_empty());
            last.unwrap_or("")
                .trim_end()
                .trim_start_matches('\u{feff}')
                .chars()
                .collect()
        })
        .collect()
}

/// The line of dashes under a table's header.
fn dashes_line(lines: &[Vec<char>]) -> Option<usize> {
    lines
        .iter()
        .position(|l| l.len() >= 10 && l.iter().all(|&c| c == '-'))
        .filter(|&d| d > 0)
}

fn column_starts(header: &[char]) -> Vec<usize> {
    (0..header.len())
        .filter(|&i| header[i] != ' ' && (i == 0 || header[i - 1] == ' '))
        .collect()
}

fn cell(row: &[char], from: usize, to: Option<usize>) -> String {
    let end = to.unwrap_or(row.len()).min(row.len());
    let from = from.min(end);
    row[from..end].iter().collect::<String>().trim().to_owned()
}

/// winget pads its columns by display width, where East Asian wide characters take two.
fn is_wide(c: char) -> bool {
    matches!(c, '\u{1100}'..='\u{115F}' | '\u{2E80}'..='\u{A4CF}' | '\u{AC00}'..='\u{D7A3}'
        | '\u{F900}'..='\u{FAFF}' | '\u{FE30}'..='\u{FE4F}' | '\u{FF00}'..='\u{FF60}'
        | '\u{FFE0}'..='\u{FFE6}' | '\u{1F300}'..='\u{1F9FF}' | '\u{20000}'..='\u{3FFFD}')
}

/// The table `winget search` prints (Name, Id, Version and sometimes Match): its rows, at most
/// [`MAX_ROWS`], and whether there were more. Rows with a cut or empty id are dropped. None if
/// there is no readable table.
fn parse_search(out: &str) -> Option<(Vec<CatalogPackage>, bool)> {
    // A wide character gets a filler after it, so that an index is a screen column.
    let lines: Vec<Vec<char>> = redrawn(out)
        .into_iter()
        .map(|l| {
            l.into_iter()
                .flat_map(|c| [Some(c), is_wide(c).then_some('\0')])
                .flatten()
                .collect()
        })
        .collect();
    let dashes = dashes_line(&lines)?;
    let starts = column_starts(&lines[dashes - 1]);
    if starts.len() < 3 {
        return None;
    }
    let text = |row: &[char], from, to| cell(row, from, to).replace('\0', "");
    let (mut rows, mut more) = (Vec::new(), false);
    for row in &lines[dashes + 1..] {
        if row.is_empty() {
            break;
        }
        if row.iter().collect::<String>() == "<additional entries truncated due to result limit>" {
            more = true;
            continue;
        }
        // A row that does not line up with the header would give part of an id.
        let aligned = row.get(starts[1] - 1) == Some(&' ') && row.get(starts[1]) != Some(&' ');
        let id = text(row, starts[1], Some(starts[2]));
        if !aligned || id.is_empty() || id.ends_with('…') {
            continue;
        }
        if rows.len() == MAX_ROWS {
            more = true;
            break;
        }
        rows.push(CatalogPackage {
            id,
            name: text(row, 0, Some(starts[1])),
            version: text(row, starts[2], starts.get(3).copied()),
            source: "winget".into(),
        });
    }
    Some((rows, more))
}

/// The reply, without its request id, to what `run` returned for a search.
fn search_reply(ran: Option<(i32, String)>, timed_out: bool) -> CatalogSearchReply {
    let (rows, more) = match ran {
        Some((0, out)) => match parse_search(&out) {
            Some(table) => table,
            None => return failed("unreadable winget output".into()),
        },
        Some((NO_MATCH, _)) => (Vec::new(), false),
        Some((code, _)) => return failed(format!("winget exited with code 0x{:08X}", code as u32)),
        None if timed_out => return outcome(CatalogSearchOutcome::TimedOut),
        None => return failed("could not run winget".into()),
    };
    CatalogSearchReply {
        rows,
        more,
        ..outcome(CatalogSearchOutcome::Ok)
    }
}

fn outcome(outcome: CatalogSearchOutcome) -> CatalogSearchReply {
    CatalogSearchReply {
        outcome: outcome as i32,
        ..Default::default()
    }
}

fn failed(reason: String) -> CatalogSearchReply {
    CatalogSearchReply {
        reason,
        ..outcome(CatalogSearchOutcome::Failed)
    }
}

/// Searches the winget catalog with the `winget` found on this machine, giving up after
/// `timeout`. The reply's request id is left to the caller.
pub async fn search(winget: Option<&Path>, query: &str, timeout: Duration) -> CatalogSearchReply {
    // The Server checks this too.
    if !valencermm_proto::valid_catalog_query(query) {
        return failed("query refused".into());
    }
    let Some(winget) = winget else {
        return outcome(CatalogSearchOutcome::NotAvailable);
    };
    let deadline = Instant::now() + timeout;
    let args = [
        "search",
        "--query",
        query,
        "--source",
        "winget",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--count",
        "50",
    ];
    let ran = run(winget, &args, deadline).await;
    search_reply(ran, Instant::now() >= deadline)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real capture, as piped: a spinner before the table, agreement text, no Source column
    // (`--source winget`), and the footer.
    const SAMPLE: &str = "\r   - \r   \\ \r   | \rThe `msstore` source requires that you view the following agreements before using.\r\nTerms of Transaction: https://aka.ms/microsoft-store-terms-of-transaction\r\nThe source requires the current machine's 2-letter geographic region to be sent to the backend service to function properly (ex. \"US\").\r\n\r\nName                                                               Id                                    Version       Available\r\n------------------------------------------------------------------------------------------------------------------------------------\r\nMicrosoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211 Microsoft.VCRedist.2015+.x64          14.44.35211.0 14.52.37029.0\r\nMicrosoft Visual C++ 2015-2022 Redistributable (x86) - 14.44.35211 Microsoft.VCRedist.2015+.x86          14.44.35211.0 14.52.37029.0\r\nVisual Studio Community 2022                                       Microsoft.VisualStudio.2022.Community 17.14.45      17.14.46\r\nSome Tool                                                          Vendor.Tool                           Unknown       2.0\r\n3 upgrades available.\r\n";

    fn row(id: &str, name: &str, installed: &str, available: &str) -> SoftwareUpdate {
        SoftwareUpdate {
            id: id.into(),
            name: name.into(),
            installed: installed.into(),
            available: available.into(),
            source: "winget".into(),
        }
    }

    #[test]
    fn parses_the_table_and_ignores_everything_around_it() {
        assert_eq!(
            parse_upgrade(SAMPLE).unwrap(),
            [
                row(
                    "Microsoft.VCRedist.2015+.x64",
                    "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211",
                    "14.44.35211.0",
                    "14.52.37029.0"
                ),
                row(
                    "Microsoft.VCRedist.2015+.x86",
                    "Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.44.35211",
                    "14.44.35211.0",
                    "14.52.37029.0"
                ),
                row(
                    "Microsoft.VisualStudio.2022.Community",
                    "Visual Studio Community 2022",
                    "17.14.45",
                    "17.14.46"
                ),
            ],
            "full ids, the Unknown-version row dropped"
        );
    }

    #[test]
    fn a_source_column_is_not_part_of_the_available_version() {
        let out = format!(
            "{:7}{:14}{:8}{:10}Source\n{}\n{:7}{:14}{:8}{:10}winget\n",
            "Name",
            "Id",
            "Version",
            "Available",
            "-".repeat(45),
            "WinFsp",
            "WinFsp.WinFsp",
            "2.1",
            "2.2"
        );
        assert_eq!(
            parse_upgrade(&out).unwrap(),
            [row("WinFsp.WinFsp", "WinFsp", "2.1", "2.2")]
        );
    }

    #[test]
    fn an_empty_table_is_an_empty_list() {
        let out = "Name Id Version Available\n-------------------------\n";
        assert_eq!(parse_upgrade(out).unwrap(), []);
        let none = "\r  - \rNo installed package found matching input criteria.\r\n";
        assert_eq!(parse_upgrade(none).unwrap(), []);
    }

    #[test]
    fn unreadable_output_is_not_a_list() {
        assert_eq!(parse_upgrade("winget: something broke\n"), None);
        assert_eq!(parse_upgrade(""), None);
    }

    #[test]
    fn resolves_the_highest_version_that_has_a_winget_exe() {
        let tmp = tempfile::tempdir().unwrap();
        let make = |dir: &str, exe: bool| {
            let d = tmp.path().join(dir);
            std::fs::create_dir(&d).unwrap();
            if exe {
                std::fs::write(d.join("winget.exe"), b"").unwrap();
            }
        };
        make(
            "Microsoft.DesktopAppInstaller_1.9.0.0_x64__8wekyb3d8bbwe",
            true,
        );
        make(
            "Microsoft.DesktopAppInstaller_1.10.0.0_x64__8wekyb3d8bbwe",
            true,
        );
        make(
            "Microsoft.DesktopAppInstaller_1.30.0.0_x64__8wekyb3d8bbwe",
            false,
        );
        make(
            "Microsoft.DesktopAppInstaller_1.20.0.0_arm64__8wekyb3d8bbwe",
            true,
        );
        make("Other_9.0.0.0_x64__8wekyb3d8bbwe", true);
        assert_eq!(
            resolve(tmp.path(), "x64").unwrap(),
            tmp.path()
                .join("Microsoft.DesktopAppInstaller_1.10.0.0_x64__8wekyb3d8bbwe")
                .join("winget.exe")
        );
        assert_eq!(resolve(&tmp.path().join("missing"), "x64"), None);
    }

    // `winget search` as SYSTEM on real Endpoints; rows from the middle of each are left out.
    // win2025, winget 1.11.510: `--query "visual studio"`.
    const OLD_VISUAL_STUDIO: &str = concat!(
        "\r   - \r                                                                                                                        \r\r  ███▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒  1024 KB / 9.44 MB\r  ██████▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒  2.00 MB / 9.44 MB\r  █████████▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒  3.00 MB / 9.44 MB\r  ████████████▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒  4.00 MB / 9.44 MB\r  ███████████████▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒  5.00 MB / 9.44 MB\r  ███████████████████▒▒▒▒▒▒▒▒▒▒▒  6.00 MB / 9.44 MB\r  ██████████████████████▒▒▒▒▒▒▒▒  7.00 MB / 9.44 MB\r  █████████████████████████▒▒▒▒▒  8.00 MB / 9.44 MB\r  ████████████████████████████▒▒  9.00 MB / 9.44 MB\r  ██████████████████████████████  9.44 MB / 9.44 MB\r                                                                                                                        \rName                                                       Id                                           Version\r\n",
        "-----------------------------------------------------------------------------------------------------------------------\r\n",
        "Visual D - Visual Studio Integration of the D Programming… Dlang.VisualD                                1.5.0\r\n",
        "Microsoft Visual Studio/.NET Log Collection Tool           Microsoft.VSDotNetLogCollect                 18.0.12127.99\r\n",
        "Microsoft Visual Studio 2010 Tools for Office Runtime      Microsoft.VSTOR                              10.0.60917\r\n",
        "Microsoft Visual Studio Code                               Microsoft.VisualStudioCode                   1.151.1\r\n",
        "Microsoft Visual Studio Code CLI                           Microsoft.VisualStudioCode.CLI               1.151.1\r\n",
        "Microsoft Visual Studio Code Insiders                      Microsoft.VisualStudioCode.Insiders          1.152.0\r\n",
        "Remote Tools for Visual Studio 2026                        Microsoft.VisualStudio.RemoteTools           18.13.0\r\n",
        "Remote Tools for Visual Studio 2022                        Microsoft.VisualStudio.2022.RemoteTools      17.14.46\r\n",
    );
    // win2025, winget 1.30.320: `--query 7zip`.
    const SEVENZIP: &str = concat!(
        "Name                               Id                        Version         Match\r\n",
        "------------------------------------------------------------------------------------------\r\n",
        "7-Zip                              7zip.7zip                 26.06           Moniker: 7zip\r\n",
        "Advanced Archive Password Recovery Elcomsoft.ArchivePassword 4.66.266.6965   Tag: 7zip\r\n",
        "NanaZip                            M2Team.NanaZip            7.0.1935.0      Tag: 7zip\r\n",
        "NanaZip Preview                    M2Team.NanaZip.Preview    7.0.1800.0      Tag: 7zip\r\n",
        "7-Zip ZS Non Darkmode              mcmilk.7zip-zstd-ndm      26.05-v1.5.7-R1 Tag: 7zip\r\n",
        "7-Zip ZS                           mcmilk.7zip-zstd          26.02-v1.5.7-R2 Tag: 7zip\r\n",
        "Cram                               Nexalit.Cram              2.0.0           Tag: 7zip\r\n",
        "Dark7zip                           ozone10.7zip.Dark         26.02-0.70.0    Tag: 7zip\r\n",
        "SunPack                            Qinjingxue.SunPack        v1.5.7          Tag: 7zip\r\n",
        "Hatchling                          LempereurTom.Hatchling    0.2.0           Tag: 7zip\r\n",
        "Py7Zip                             Gabtyss.Py7z              2.0.0           \r\n",
        "QNapi                              QNapi.QNapi               0.2.3           Tag: p7zip\r\n",
    );
    // win11arm, winget 1.30.320: `--query git`.
    const GIT: &str = concat!(
        "Name                                  Id                              Version     Match\r\n",
        "------------------------------------------------------------------------------------------\r\n",
        "Git                                   Git.Git                         2.56.1.2    \r\n",
        "Git                                   Microsoft.Git                   2.56.1.0.1  \r\n",
        "OpenCherry Desktop                    4nrry.OpenCherryDesktop         0.0.1       Tag: git\r\n",
        "DevMate                               ADELA.Devmate                   0.1.6       Tag: git\r\n",
        "git-crypt                             AGWA.git-crypt                  0.7.0       Tag: git\r\n",
        "GitNodes                              AndreaBozzo.GitNodes            0.2.0       Tag: git\r\n",
        "OffGitx64                             Andrea.OffGitx64                1.1         Tag: git\r\n",
        "RepoZ                                 AndreasWascher.RepoZ            5.5         Tag: git\r\n",
        "Araxis Merge                          Araxis.Merge                    2026.1      Tag: git\r\n",
        "Sourcetree                            Atlassian.Sourcetree            3.4.33      Tag: git\r\n",
        "Bitbucket CLI                         AvivSinai.Bitbucket-CLI         0.47.1      Tag: git\r\n",
        "GitKraken                             Axosoft.GitKraken               12.8.0      Tag: git\r\n",
        "GitTower GitFlowNext                  GitTower.GitFlowNext            2.1.0       Tag: git\r\n",
        "<additional entries truncated due to result limit>\r\n",
    );

    fn package(id: &str, name: &str, version: &str) -> CatalogPackage {
        CatalogPackage {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            source: "winget".into(),
        }
    }

    #[test]
    fn search_reads_the_header_behind_a_progress_bar_and_keeps_a_cut_name() {
        let (rows, more) = parse_search(OLD_VISUAL_STUDIO).unwrap();
        assert!(!more);
        assert_eq!(
            rows[0],
            package(
                "Dlang.VisualD",
                "Visual D - Visual Studio Integration of the D Programming…",
                "1.5.0"
            )
        );
        assert_eq!(rows.len(), 8);
        assert_eq!(rows[7].version, "17.14.46");
    }

    #[test]
    fn search_leaves_the_match_column_out_of_the_version() {
        let (rows, more) = parse_search(SEVENZIP).unwrap();
        assert!(!more);
        assert_eq!(rows[0], package("7zip.7zip", "7-Zip", "26.06"));
        // A name as wide as its column, and a version as wide as its own.
        assert_eq!(
            rows[1],
            package(
                "Elcomsoft.ArchivePassword",
                "Advanced Archive Password Recovery",
                "4.66.266.6965"
            )
        );
        assert_eq!(rows[4].version, "26.05-v1.5.7-R1");
    }

    #[test]
    fn search_flags_the_truncated_line_and_makes_no_row_of_it() {
        let (rows, more) = parse_search(GIT).unwrap();
        assert!(more);
        assert!(rows.iter().all(|r| !r.id.contains(' ')));
        assert_eq!(rows[0].id, "Git.Git");
    }

    fn table(rows: &[String]) -> String {
        format!(
            "Name      Id        Version\r\n---------------------------\r\n{}",
            rows.join("\r\n")
        )
    }

    #[test]
    fn search_drops_a_cut_or_empty_id_and_returns_at_most_50_rows() {
        let out = table(&[
            "Cut       Vendor.T… 1".into(),
            "No id".into(),
            "Kept      A.B       2".into(),
        ]);
        assert_eq!(
            parse_search(&out).unwrap(),
            (vec![package("A.B", "Kept", "2")], false)
        );
        let many: Vec<String> = (0..51).map(|i| format!("n         id{i:<8}1")).collect();
        let (rows, more) = parse_search(&table(&many)).unwrap();
        assert_eq!((rows.len(), more), (50, true));
    }

    #[test]
    fn search_counts_a_wide_character_as_two_columns() {
        // "微信" is four columns, so six spaces reach the Id column; a row padded by characters
        // instead does not line up and is dropped rather than giving part of an id.
        let out = table(&[
            "微信      T.WeChat  3".into(),
            "微信        T.Shifted 3".into(),
        ]);
        assert_eq!(
            parse_search(&out).unwrap().0,
            [package("T.WeChat", "微信", "3")]
        );
    }

    #[test]
    fn search_outcomes_follow_the_exit_code_and_the_output() {
        let ok = search_reply(Some((0, SEVENZIP.into())), false);
        assert_eq!(ok.outcome(), CatalogSearchOutcome::Ok);
        assert!(!ok.rows.is_empty());
        let none = search_reply(
            Some((0x8A15_0014_u32 as i32, "No package found".into())),
            false,
        );
        assert_eq!(none, outcome(CatalogSearchOutcome::Ok));
        assert_eq!(
            search_reply(Some((0x8A15_000F_u32 as i32, String::new())), false),
            failed("winget exited with code 0x8A15000F".into())
        );
        assert_eq!(
            search_reply(Some((0, "something broke".into())), false),
            failed("unreadable winget output".into())
        );
        assert_eq!(
            search_reply(None, false),
            failed("could not run winget".into())
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_search_that_outlasts_its_deadline_times_out() {
        let slow = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/slow-winget.sh");
        let reply = search(Some(&slow), "git", Duration::from_millis(200)).await;
        assert_eq!(reply.outcome(), CatalogSearchOutcome::TimedOut);
    }

    #[tokio::test]
    async fn a_search_checks_the_query_before_winget_runs() {
        let missing = Path::new("/no/such/winget");
        let long = "a".repeat(65);
        for bad in ["a", &long, "-h", "a;b", "a\"b", "a\nb", "café"] {
            let reply = search(Some(missing), bad, SEARCH_TIMEOUT).await;
            assert_eq!(reply, failed("query refused".into()), "{bad:?}");
        }
        for good in ["ab", "notepad++", "visual studio"] {
            let reply = search(None, good, SEARCH_TIMEOUT).await;
            assert_eq!(
                reply.outcome(),
                CatalogSearchOutcome::NotAvailable,
                "{good:?}"
            );
        }
    }
}
