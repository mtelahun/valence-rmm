# Package manager commands on real machines

Results for issue #380 (map #293). The design decisions in #322, #323, #324 and #326 rested on documentation and source only. Here is what the commands did in December 2026.

**Where:** winget and brew on GitHub's hosted runners, `dnf` in containers. winget ran as SYSTEM from a scheduled task, brew as root from a LaunchDaemon, `dnf` as root. The scripts and the workflow are in this branch's history. Runs: [Windows](https://github.com/mtelahun/valence-rmm/actions/runs/52686904234), [macOS](https://github.com/mtelahun/valence-rmm/actions/runs/52688891791).

## What changes in the design

1. **Homebrew on Intel Macs (#322):** `brew as-brew-user` refuses to run, because `/usr/local` belonged to root. The decision treats a root-owned prefix as "not available", which would rule out this Intel Mac. `sudo -H -u <owner of /usr/local/Homebrew> /usr/local/bin/brew …` worked there.
2. **Homebrew needs `HOME` (#322):** a LaunchDaemon has none, and brew then stops with "$HOME must be set to run brew."
3. **`brew outdated` lists casks that update themselves (#322):** 3 of the 4 it listed (Firefox, Chrome, Edge) are marked `auto_updates` in Homebrew's catalog. The decision relies on it skipping them. `brew info --json=v2` has the mark.
4. **dnf 5 (#323):** `--qf` needs a `\n` at the end, or all rows come out as one line. dnf 4 adds a line break itself, so there the same format gives an empty line after each row.
5. **dnf 5, two at once (#323):** an install that finishes while another is still downloading makes the first one fail.

Everything else worked as decided.

## winget search as SYSTEM (#324): works

`winget search --query <q> --source winget --accept-source-agreements --disable-interactivity --count 50`

| | Windows 11 arm64 | Server 2022 | Server 2025 |
|---|---|---|---|
| winget | 1.30.320 | 1.30.320 | 1.11.510, 1.30.320 |
| Result | works | works | works |

- About a second, exit code 0, nothing on stderr.
- A table: `Name`, `Id`, `Version` and sometimes `Match`.
- Nothing found: exit code `0x8A150014`.
- More than 50: the last line is `<additional entries truncated due to result limit>`.
- 1.11.510 redraws progress with `\r` on the header's line and cuts long names with `…`. 1.30 did neither. No id was cut.

The failures in winget-cli#4422 and #2748 did not appear with the absolute path.

## Installing winget as SYSTEM (#326): works

`Add-AppxProvisionedPackage -Online` with release v1.30.320, its license and the dependencies in its zip.

| Machine | Before | Result |
|---|---|---|
| Server 2022 | no App Installer | 14 s, no restart; winget worked for SYSTEM at once |
| Server 2025 | 1.11.510 | 8 s, no restart; upgraded, both folders stay in `WindowsApps` |
| Windows 11 arm64 | 1.30.320 (its folder says 1.30.319.0) | 2 s, no restart; nothing changed, as it had this version |

- A second run succeeds, in 2 to 4 seconds.
- The `.msixbundle` and each dependency have a valid Microsoft signature. The published SHA-256s matched.
- Windows refused to remove App Installer from Windows 11 and Server 2025, so "missing" was only tried on Server 2022.

## Homebrew as root (#322)

Homebrew 7.0.21 on macOS 26 and 15 (Apple Silicon); macOS 15 on Intel, where brew reported only ">=4.3.0".

| | Apple Silicon, `as-brew-user` | Intel, `sudo -H -u <owner>` |
|---|---|---|
| `outdated --json=v2` | valid JSON, 2 s | valid JSON |
| `search`, `info --json=v2` | works | works |
| install, uninstall a formula | works | works |
| install a cask without sudo | works | works |

- **Probing:** `brew help as-brew-user` fails as root ("Running Homebrew as root is extremely dangerous"), so it cannot tell whether the command exists. `brew as-brew-user --version` can.
- **Already installed:** exit 0, with "is already installed and up-to-date" on stderr.
- **`install` also upgrades** a formula that is installed but outdated, with its dependencies. On Intel it built some from source, as Homebrew has no ready-made packages for them there.
- **Unknown name:** exit 1. `info` with one unknown name among known ones fails as a whole.
- **Uninstalling what is not installed:** exit 1, "No such keg".
- **A cask that needs sudo:** works when the owner may use sudo without a password. Otherwise it fails within a second: "sudo: a terminal is required to read the password". It does not hang. That is the *needs administrator* result.
- **Locked:** exit 1, "Error: A `brew uninstall wget` process has already locked /usr/local/Cellar/wget." Two overlapping installs can also fail without that text: "Bottle destination already exists". The lock was seen on Intel only; on Apple Silicon the first install finished too soon.
- **Uninstalling a cask can take 4 minutes:** Rectangle removes login items through System Events, which nobody could allow, and each of two tries waited 2 minutes. It still succeeded.

## dnf 4 and 5 (#323)

AlmaLinux 9 (dnf 4.14) and Fedora 41 (dnf 5.2.17).

| | dnf 4 | dnf 5 |
|---|---|---|
| `repoquery -q --latest-limit=1 --qf '…\n'` | works, with empty lines | works |
| Without `\n` | one row a line | all rows on one line |
| An unknown tag in `--qf` | exit 1 | exit 0, prints the tag itself |
| Install, already installed | exit 0 | exit 0 |
| Install, unknown name or version | exit 1, "No match for argument" on stdout | exit 1, the same on stderr |
| Install one known and one unknown | exit 1, installs nothing | exit 1, installs nothing |
| Remove, not installed | exit 0 | exit 0 |
| `remove --assumeno` | exit 1 | exit 1 |
| Remove a protected package | exit 1 | exit 1 (tried with `rpm`) |
| `needs-restarting -r`, nothing needed | exit 0 | exit 0 |

- Without `--latest-limit=1` every version in every repository is listed.
- The search ignores case on both.
- Without `--noautoremove`, `remove` takes unused dependencies too. With it, only the package and those that need it.
- **Two at once on dnf 5:** `dnf install tree` finished while `dnf install gcc` was downloading. gcc then failed: "Transaction failed: Signature verification failed … Problem occurred when opening the package." All three tries did this. Probably the second run emptied the shared package cache. dnf 4 was fine. The Agent runs one install at a time, so this needs someone else's `dnf` alongside.

## Not tested

- Windows 10, and Windows 11 on x64.
- winget where nobody has signed in yet: someone was signed in on every machine.
- App Installer missing on Windows 11 or Server 2025.
- A Windows whose display language is not English.
- An Intel Mac set up by a person: the runner's `/usr/local` belongs to root, but whether every Intel Mac's does was not checked.
- `needs-restarting -r` when a restart is needed: a container has no kernel of its own.
