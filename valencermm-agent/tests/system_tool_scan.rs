//! Every process the Agent spawns is named by `system_tool`, never by a bare name that the OS
//! looks up in PATH or the Agent's own folder.

use std::path::Path;

const SPAWN: &str = "Command::new(";
/// How portable-pty names the program of a Remote Shell.
const SPAWN_PTY: &str = "CommandBuilder::new(";
/// (file name, argument): `self_update.rs` runs the downloaded Agent by its own path, and its
/// test runs the test binary again; `winget.rs` runs the `winget.exe` it resolved to an absolute
/// path.
const ALLOWED: &[(&str, &str)] = &[
    ("self_update.rs", "new)"),
    ("self_update.rs", "std::env::current_exe()"),
    ("winget.rs", "winget)"),
    // The test client, by the absolute path CI gives.
    ("private_desktop_real_windows.rs", "client)"),
];

/// `<file>:<line>` of each spawn in `source` whose program doesn't come from `system_tool`.
fn bare_spawns(file: &str, source: &str) -> Vec<String> {
    let mut spawns: Vec<_> = source.match_indices(SPAWN).collect();
    spawns.extend(source.match_indices(SPAWN_PTY));
    spawns
        .into_iter()
        .filter(|(at, spawn)| {
            let arg = source[at + spawn.len()..].trim_start();
            let named = ["system_tool(", "crate::system_tool::system_tool("]
                .iter()
                .any(|p| arg.starts_with(p));
            let allowed = ALLOWED
                .iter()
                .any(|(f, a)| file.ends_with(f) && arg.starts_with(a));
            !named && !allowed
        })
        .map(|(at, _)| format!("{file}:{}", source[..at].matches('\n').count() + 1))
        .collect()
}

fn scan(dir: &Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            scan(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let source = std::fs::read_to_string(&path).unwrap();
            found.extend(bare_spawns(&path.display().to_string(), &source));
        }
    }
}

#[test]
fn every_command_uses_system_tool() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    scan(&src, &mut found);
    assert!(
        found.is_empty(),
        "spawn these through system_tool: {found:?}"
    );
}

#[test]
fn system_tool_scan_flags_a_bare_name() {
    let source = "fn f() {\n    let _ = std::process::Command::new(\"ls\");\n}\n";
    assert_eq!(
        bare_spawns("src/telemetry.rs", source),
        ["src/telemetry.rs:2"]
    );
    assert_eq!(
        bare_spawns("src/x.rs", "CommandBuilder::new(\"sh\")").len(),
        1
    );
    // The allowlist names one file.
    assert_eq!(bare_spawns("src/x.rs", "Command::new(new)").len(), 1);
}

#[test]
fn system_tool_scan_accepts_system_tool() {
    let source = "Command::new(system_tool(\"sh\"));\nCommand::new(\n    crate::system_tool::system_tool(\"sc\"),\n);";
    assert!(bare_spawns("src/a.rs", source).is_empty());
    assert!(bare_spawns("src/self_update.rs", "Command::new(new)").is_empty());
}
