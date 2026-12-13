//! Software updates from winget, for the machine-wide applications on a Windows Endpoint. winget
//! lives in a per-version folder under `WindowsApps` that SYSTEM has no alias for, so it is found
//! by scanning, and always run by its absolute path.
// The resolver and the parser are compiled and unit-tested everywhere, but only Windows runs them.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::Instant;
use valencermm_proto::common::v1::{SoftwareUpdate, SoftwareUpdates, SoftwareUpdatesState};

/// The whole check (source update and upgrade list) gives up after this long.
const TIMEOUT: Duration = Duration::from_secs(300);

/// The Software updates, or None when the check failed (it could not run, timed out, exited
/// non-zero or printed something unreadable). Only meaningful on Windows.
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
        });
    };
    let deadline = Instant::now() + TIMEOUT;
    // A stale source is better than no report, so this one's result doesn't matter.
    run(&winget, &["source", "update"], deadline).await;
    let (0, out) = run(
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
    .await?
    else {
        return None;
    };
    Some(SoftwareUpdates {
        state: SoftwareUpdatesState::Known as i32,
        items: parse_upgrade(&out)?,
        collected_at: collected_at(),
    })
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
    // A spinner or progress bar redraws the line with `\r`; the last redraw is what is left.
    let lines: Vec<Vec<char>> = out
        .lines()
        .map(|l| {
            let last = l.rsplit('\r').find(|s| !s.trim().is_empty());
            last.unwrap_or("")
                .trim_end()
                .trim_start_matches('\u{feff}')
                .chars()
                .collect()
        })
        .collect();
    let dashes = lines
        .iter()
        .position(|l| l.len() >= 10 && l.iter().all(|&c| c == '-'));
    let Some(dashes) = dashes.filter(|&d| d > 0) else {
        let none = out.contains("No installed package found matching input criteria");
        return none.then(Vec::new);
    };
    let header = &lines[dashes - 1];
    let starts: Vec<usize> = (0..header.len())
        .filter(|&i| header[i] != ' ' && (i == 0 || header[i - 1] == ' '))
        .collect();
    // Name, Id, Version, Available, and Source unless it was left out with `--source`.
    if starts.len() < 4 {
        return None;
    }
    let cell = |row: &[char], from: usize, to: Option<usize>| {
        let end = to.unwrap_or(row.len()).min(row.len());
        let from = from.min(end);
        row[from..end].iter().collect::<String>().trim().to_owned()
    };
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
}
