# Catalog search output: winget, apt, dnf, brew

Research for issue #314 (map #293). Question: is search output from each package manager stable and parseable enough to offer catalog search from the Server?

Method: primary docs and source (cited inline) plus `apt-cache` sampled on Ubuntu (apt 3.2.2, 81,514 package names). winget, dnf and brew were not run; their rows rest on docs and source only.

## Summary

| | JSON? | Fields available | Needs network / refreshed index | Run as root/SYSTEM |
|---|---|---|---|---|
| winget | No (open request, [winget-cli#184](https://github.com/microsoft/winget-cli/issues/184)); PowerShell module returns objects | Name, Id, Version, Source (table columns) | Sources are fetched/updated by winget itself | Unreliable: [#4422](https://github.com/microsoft/winget-cli/issues/4422), [#2748](https://github.com/microsoft/winget-cli/issues/2748) |
| apt | No; text records (deb822 style) | name, short description; `show` gives Version, Depends, etc.; `policy` gives Installed/Candidate/origin | No network; reads local lists, stale until `apt-get update` | Fine |
| dnf | No; custom text via `repoquery --qf` | Any `repoquery --querytags` tag (name, arch, version, reponame...) | Cache synced only when expired; `-C` forbids sync | Fine |
| brew | `info --json` yes; `search` is plain text | name/token, version, desc, tap | Auto-update may hit network; API data in `formulae.brew.sh` | Refused as root (outside containers) |

## winget

- No JSON output. The `search` command page lists no output-format option ([search](https://learn.microsoft.com/en-us/windows/package-manager/winget/search)); the settings page documents none either ([Settings.md](https://github.com/microsoft/winget-cli/blob/master/doc/Settings.md)). JSON output is an open feature request since 2020 ([#184](https://github.com/microsoft/winget-cli/issues/184)).
- Useful options: `--id`, `--name`, `--moniker`, `--tag`, `--command`, `-s/--source`, `-n/--count` (1-1000), `-e/--exact`, `--accept-source-agreements`, `--disable-interactivity`. Default match is a case-insensitive substring over name, ID and moniker; no wildcards. Listing everything needs `--query ""`.
- Output is a text table, so parsing means column offsets and localized headers. This is not a documented stable format. Inference: scrape cautiously and verify a pick with `--id <id> -e`.
- The official scripting route is the `Microsoft.WinGet.Client` PowerShell module ([winget docs](https://learn.microsoft.com/en-us/windows/package-manager/winget/)), which returns objects. It does not work as SYSTEM per [#4422](https://github.com/microsoft/winget-cli/issues/4422) (open).
- SYSTEM: winget ships inside the App Installer (an MSIX app), and the CLI "will not be available until you have logged into Windows as a user" ([docs](https://learn.microsoft.com/en-us/windows/package-manager/winget/)). Running it as SYSTEM from `C:\Program Files\WindowsApps\...` is reported to give no output ([#2748](https://github.com/microsoft/winget-cli/issues/2748), open), and `Repair-WinGetPackageManager` has SYSTEM problems ([#4271](https://github.com/microsoft/winget-cli/issues/4271)). The WindowsApps path changes with each version, which conflicts with a fixed absolute path; the Agent would have to resolve it.
- Network: search queries the configured sources (winget community source, msstore). Not measured.
- Speed: not measured (no Windows host).

## apt (Debian/Ubuntu)

Sampled locally.

- `apt-cache search <POSIX regex>` matches names and descriptions; `-n/--names-only` limits to names; `-f/--full` prints full records, identical to `show` ([apt-cache(8)](https://manpages.debian.org/unstable/apt/apt-cache.8.en.html)). Default output is one line per package: `name - short description`.
  - Sample: `apt-cache search --names-only '^curl$'` printed `curl - command line tool for transferring data with URL syntax`.
- `apt-cache policy <pkg>` prints `Installed:`, `Candidate:` and a version table with priorities and origins. Indented text; the man page says only that it helps debug the preferences file.
- `apt-cache show <pkg>` prints deb822-style `Field: value` records (Package, Version, Architecture, Depends, Filename, Size, ...), the easiest to parse. `dumpavail` is documented as suitable for dpkg.
- No JSON. The man page gives no output-stability guarantee for `search` or `policy`.
- Network: none. `apt-cache` "works independently of the availability of the configured sources (e.g. offline)". Data is as old as the last `apt-get update` (lists in `/var/lib/apt/lists/`); the cache is rebuilt implicitly if missing. Index age is visible from the mtime of files there. Refreshing is `apt-get update` (network, takes locks), a separate decision.
- Speed (sampled): `apt-cache search .` over all 81,514 names took 1.27 s wall. Narrow queries are faster.

## dnf (Fedora/RHEL)

From docs only ([dnf command reference](https://dnf.readthedocs.io/en/latest/command_ref.html)); not run.

- `dnf search`: case-insensitive substring, globbing supported, keywords ANDed (`--all` for OR). `dnf info` lists description and summary for installed and available packages. Both are human text with no documented stable format.
- No JSON. The only JSON on the page is stored transactions, "considered unstable". For machine use, `dnf repoquery --queryformat '%{name}|%{version}|%{arch}|%{reponame}\n'` gives a caller-controlled format; tags come from `dnf repoquery --querytags`.
- Index: search and info "by default do not force a sync of expired metadata", so results can be stale; `--refresh` marks metadata expired; `dnf makecache` downloads it (network); `-C/--cacheonly` never syncs. `metadata_expire` controls staleness.
- This page is the dnf4 reference; Fedora 41+ ships dnf5, where option names may differ. Verify on target before shipping.

## brew (Homebrew)

From docs and source ([Manpage](https://docs.brew.sh/Manpage), [API docs](https://formulae.brew.sh/docs/api/), [brew.sh](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/brew.sh)); not run.

- `brew search <text>` is plain text; `--formula`/`--cask` restrict type; `--desc` matches descriptions; `/regex/` is supported. No JSON.
- `brew info --json=v2 <name>` gives JSON for formulae and casks (`v1`, the default, is formulae only); `--installed` lists installed. Formula fields include name, full_name, tap, desc, homepage, versions; cask fields include token, name, desc, version, homepage. Flow: `search` for names, then `info --json=v2` for fields.
- The same data is public JSON at `https://formulae.brew.sh/api/formula.json` and `cask.json` (whole catalog), so the Server could search without an Agent. It covers only the core and cask taps, not what is tapped on an Endpoint.
- Root: `brew.sh` runs `odie` with "Running Homebrew as root is extremely dangerous and no longer supported" when `EUID == 0`, except in containers and for `as-brew-user`, `as-console-user`, `setup-sandbox`, `services` and `--prefix`. The Agent runs as root on macOS, so it must run brew as the prefix owner.
- Index/network: `brew update` runs automatically before some commands (every `HOMEBREW_AUTO_UPDATE_SECS`, default 86400); API data refreshes every `HOMEBREW_API_AUTO_UPDATE_SECS` (default 450); `HOMEBREW_NO_AUTO_UPDATE=1` disables both ([env_config.rb](https://github.com/Homebrew/brew/blob/main/Library/Homebrew/env_config.rb)). Speed not measured.
- brew has no fixed path: Apple silicon `/opt/homebrew/bin/brew`, Intel `/usr/local/bin/brew`, Linux `/home/linuxbrew/.linuxbrew/bin/brew` (from memory of the installer convention, not verified here).

## Implications for the Server

1. Only brew `info --json` gives JSON. winget has none; apt and dnf are text. Each platform needs its own parser, and winget's is the most fragile.
2. Most parseable route per manager: apt `show`/`dumpavail` (deb822), dnf `repoquery --qf`, brew `info --json=v2`, winget table scrape.
3. All four can serve stale data. Report index age with results, and decide separately whether to refresh (`apt-get update`, `dnf makecache`).
4. Biggest risks are environmental: winget as SYSTEM, and brew refusing root.

## Not verified

winget, dnf and brew were not run, so there are no timings for them. dnf5 differences, winget column format and brew paths need a test on real hosts.
