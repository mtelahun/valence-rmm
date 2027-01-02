# Changelog

## Unreleased

### Added

- An Admin can require a Prompt before Private Desktops for a whole Environment, on its page in the
  web UI.

### Changed

- The Windows install command works with the PowerShell 3 of Windows Server 2012. It no longer
  leaves a copy of the Agent in `.cargo\bin` or changes `PATH`.
- The Agent is meant to run on Windows Server 2012 and 2012 R2, as best effort. It was not tried on
  a real one yet. Remote Shell, Private Desktop and winget need newer Windows.

## 0.7.0 - 2027-01-02

### Upgrading

- Where a Prompt is required, Remote Shell needs the Agent at this version. Other Agents keep
  working with this Server.
- The Prompt was checked by hand on Windows 11 only, with one person signed in. On macOS only
  automated tests ran: try it on one before you require it there.
- Console Takeover needs the Agent at this version. It was checked by hand on Windows 11 only.
  Its web page was not tried on a real Windows computer: it was tested against a stand-in.

### Added

- A warning on the Endpoint's page and in `valencermm endpoint software`, `software updates` and
  `updates list` when a newer software or Update list was too large, so the one shown is old. For a
  list over 1 MiB it needs the Agent at this version; for a list over 20,000 entries it does not.
  See [the guide](doc/guide/software.md#installed-software).
- Search the winget catalog live on a Windows Endpoint, from **Search catalog** on its Software tab
  or `valencermm software catalog`, and pick the id to install. It needs the Agent at this version.
  See [the guide](doc/guide/software.md#search-catalog).
- Install winget on a Windows Endpoint that lacks it, with `valencermm software
  bootstrap-winget`, from a release that `valencermm-server winget-bundle fetch` keeps on the
  Server. Needs the Agent at this version. Agent protocol 14. See
  [the guide](doc/guide/software.md#install-winget).
- Install winget on every Endpoint of an Environment, from **Install winget** on its page or with
  `valencermm software bootstrap-winget --environment`. The Server sends to 5 Endpoints at a time;
  the rest wait for their turn and can be cancelled. See
  [the guide](doc/guide/software.md#install-winget-across-an-environment).
- macOS Endpoints report outdated Homebrew formulae and casks as Software updates. They are only
  listed: nothing installs or upgrades them. Needs the Agent at this version. See
  [the guide](doc/guide/software.md#software-updates-on-macos).
- An Endpoint's **Software** tab and `valencermm software updates` say when winget is missing or
  too old, and whether this Windows version supports installing it. The tab has an **Install
  winget** button. Needs the Agent at this version to report. See
  [the guide](doc/guide/software.md#software-updates).
- The **Software** tab and `valencermm software updates` say when the last check for Software
  updates failed, and offer the upgrade for a too old or unusable winget. The last good list is
  kept. Needs the Agent at this version to report. See
  [the guide](doc/guide/software.md#software-updates).
- A Prompt before a Remote Shell starts: someone signed in must agree within 30 seconds. Off by
  default. Admins turn it on per Environment, and any Operator per Endpoint, which only an Admin
  can turn off again. Linux Endpoints cannot ask yet, so there a required Prompt refuses the shell
  while anyone is signed in. See [the guide](doc/guide/remote-shell.md#ask-the-person-first).
- Console Takeover in the Server and the Windows Agent: an Operator sees and controls the screen of
  the person signed in, who must agree first and sees a banner with a Stop button throughout. Admins
  can turn the question off per Environment, not the banner.
- A Console Takeover page in the web UI, opened with **Take over screen** on the Endpoint's page,
  and the Environment setting **Ask the person before a Console Takeover**. See
  [the guide](doc/guide/console-takeover.md).
- Private Desktop: a desktop of the Operator's own over Windows Remote Desktop, opened from the
  Endpoint's page in the web UI. The page removes the Windows password from what the Server can
  read, and closes the connection if it cannot. See [the guide](doc/guide/private-desktop.md).
- The Server side of Private Desktop, and Agent protocol 12.
- Agents on Windows Server 2022 and 2025 now offer Private Desktop. Remote Desktop must be on, and
  its port blocked from other computers: the Agent connects on loopback only. It was tested on
  GitHub's Windows Server 2022 and 2025 machines, not by hand.

### Fixed

- `h2`, `lettre`, `serde_json` and `url` are updated to versions without their published security
  advisories.
- A process list or **Check now** that is waiting fails at once when the Endpoint's Session ends,
  instead of waiting for its time limit.
- The Server no longer stores the first 20,000 entries of a longer installed software or Software
  updates list as if they were the whole list: it keeps the last list and logs one line. No Agent
  update is needed.
- A software or Update list too large for the Server no longer ends the Session again and again,
  taking the Endpoint Offline: the Agent does not send a list over 1 MiB, and the Server keeps the
  last one. Endpoints get this once their Agent is updated.
- Windows restarts the Agent's service when its process dies unexpectedly, after 5 seconds, then
  30, then 60 for each later crash within a day. Before, the Endpoint stayed Offline until a
  reboot. Installed Endpoints get this once their Agent is updated.
- Hold matches, notes, tags and the Private Desktop account now refuse more characters that show
  as nothing or as a blank, such as the blank Braille pattern, and the desktop user name an Agent
  reports has them removed. Text already stored is not changed.
- The Agent now removes the same invisible characters as the Server from names shown to the person
  at the computer, and refuses Private Desktop account names that contain them.

## 0.6.0 - 2026-12-26

### Upgrading

- Remote Shell needs the Agent at this version, and on Windows also Windows 10 1809 or Server
  2019, or later. Other Agents keep working with this Server.
- After the upgrade, every Operator who may run Commands on an Endpoint may also open a Remote
  Shell on it. No setting turns this off.
- Nobody has checked Remote Shell by hand on Windows or macOS Endpoints; only automated tests ran
  there. Try it on one first, and check that the person signed in sees the notice. Its page has
  not been tried in Safari.
- A reverse proxy in front of the Operator port must pass WebSocket upgrades and keep the
  browser's `Host` header for Remote Shell to work: see [doc/deploy.md](doc/deploy.md).

### Added

- Remote Shell: an interactive shell as root or SYSTEM on an Online Endpoint, in a browser tab.
  **Remote shell** on the Endpoint's page opens it; the CLI has none. See
  [the guide](doc/guide/remote-shell.md).
- Everyone signed in to the Endpoint gets a notice when a Remote Shell starts and ends. If
  someone cannot be told, it does not start. [doc/security.md](doc/security.md) lists who is not
  told, such as people connected to a Windows Endpoint over SSH.
- The Audit log records who opened a Remote Shell, from which address, how long it lasted and why
  it ended. What is typed and shown is not recorded.

### Changed

- The Operator port also speaks HTTP/1.1, which WebSockets need. gRPC still needs HTTP/2.

## 0.5.0 - 2026-12-20

### Upgrading

- Upgrade the Server before the CLI. An older Server ignores `--version` and `--hold` on
  `valencermm software install` and installs the newest version.
- Required applications, pinned installs, and Linux Software installs and uninstalls need Agents
  at this version.
- Windows Agents at 0.4.5 or older may swap in the new binary without restarting. If one stays
  on its old version after an update, run `Restart-Service valencermm-agent -Force` on it once,
  in PowerShell as an administrator.

### Added

- Required applications: list winget ids for an Environment on its policy tab or with
  `valencermm env required-apps <env> --app <id>`. Windows Agents report each one as present,
  missing or unknown, shown on the Endpoint's Software tab and in `valencermm endpoint show`.
- Install missing Required applications in the Update window, together with the Software
  updates, when Software updates is on, unless held or excluded. An Endpoint excludes ids on its
  Software tab or with `valencermm endpoint required-apps <endpoint> --exclude <id>`. A missing
  Required application makes an Endpoint Behind (reason *required application missing*) and can
  open a *behind* Alert straight away, whatever the Software updates setting.
- The Environment's Overview tab shows how many Endpoints are missing a Required application.
- Install one exact version of a winget application, on an Endpoint or across an Environment:
  the Version field in the web UI, or `valencermm software install <endpoint> <id> --version <v>`.
  The Agent never downgrades. **Hold this application afterwards**, or `--hold`, holds it once
  the install succeeds.
- Install packages by name on Linux Endpoints with apt or dnf:
  `valencermm software install <endpoint> <name>...`. Installs only; upgrades are still Updates.
- Uninstall packages on Linux Endpoints with apt or dnf: `valencermm software uninstall <endpoint> <name>...`.
  Essential and protected packages end **refused: protected**, and an uninstall that would also
  remove or install other packages is refused and lists them. Linux installs and uninstalls report
  **reboot required** on the result and mark the Endpoint. The Agent never reboots.
- Linux Software installs in the web UI and across an Environment: a Linux Endpoint's Software tab has
  Install application, Uninstall application and Software installs, and an Environment's Install
  software and uninstall include Linux Endpoints. Upgrade all, a Version and ids that are not package
  names show **not available** for them, and the other Endpoints still run.

### Fixed

- The Windows Agent restarts its service after an Agent update. A restart that fails at once is
  reported, and retrying an update that is already installed only restarts the service.
- The next Update window shown for an Endpoint or an Environment skips a date that already had a
  run.
- An Endpoint whose Agent stopped taking messages keeps its offline Alert across a Server restart.
- Update Installs on dnf no longer mark an Endpoint for reboot when the `needs-restarting` check fails (a missing plugin or unreachable repositories); only its "Reboot is required" answer does.
- An Endpoint no longer shows Offline because the Server took longer than the silence limit to store one of its Agent's messages.

## 0.4.5 - 2026-12-18

### Upgrading

- Upgrade the Server before the CLI. An older CLI's `env policy set` turns the new Software
  updates setting off.
- Uninstalls need Agents at this version: the Server refuses an uninstall to an older Agent.

### Added

- Per-Endpoint CPU, memory and disk Alert thresholds, which override the Environment's: the
  Endpoint's Alerts tab, or `valencermm endpoint alerts <endpoint> [--cpu N] [--clear cpu]`.
- Install and upgrade winget applications from the Endpoint's Software tab, and on every
  Endpoint of an Environment: the Environment overview, or
  `valencermm software install --environment <env>`.
- Uninstall winget applications on one Endpoint or an Environment: the Software tab and the
  Environment overview, or `valencermm software uninstall [<endpoint> | --environment <env>]`.
- Cancel a running Software install: the application already running finishes and the rest end
  Cancelled (`valencermm software cancel <endpoint> <install-id>`, or the web UI).
- Search Software updates across Endpoints: a Software updates view on the Software page, or
  `valencermm software search <text> --updates [--by-application]`.
- Hold a winget application by its id: `valencermm updates hold add --winget-id <id>`. Installs
  and upgrades skip it and show it as held.
- Install Software updates automatically in the Update window: `--software-updates on` on
  `env policy set`, or the policy form (off by default). On Windows Endpoints they run before
  the Update Install, and one still running when the window closes is cancelled.
- Software updates count toward Compliance: `--software-behind-days <S|off>` on `env policy set` (and a field in the policy form) makes an Endpoint Behind when a non-held Software update has been pending more than S days. A new application removed Alert, with two Notifications, opens when an automatic Software install leaves an application removed.
- Installs the Agent has no record of end as Lost: the Agent reports its installs on each
  connection (protocol 7), and the Server ends the unlisted Running Software installs and
  Requested or Running Update Installs of an earlier connection.
- Software updates on Windows Endpoints: the Agent reports what winget can upgrade (web UI
  Software tab, `valencermm software updates <endpoint>`). Read-only.
- Install or upgrade winget applications on one Windows Endpoint:
  `valencermm software install <endpoint> (<id>... | --all) [--wait]` and
  `valencermm software installs <endpoint>`. Never reboots.
- Upgrade one application on every Endpoint with a Software update for it: **Upgrade on these
  Endpoints** in a Software updates search grouped by application, or
  `valencermm software install --upgrade <winget-id> (--environment <env> | --everywhere)`.
  Install across an Environment now shows **held** for an Endpoint where a Hold covers every id.
- An Operator guide (`doc/guide/`), a security document (`doc/security.md`), a
  documentation index (`doc/README.md`) and `SECURITY.md` for reporting vulnerabilities.
- `compose.yaml` runs the Server with its own Postgres 17 container
  (`docker compose up -d --build`); `doc/deploy.md` covers setup, backups and upgrades.

### Fixed

- An Endpoint whose Agent stays connected but stops reading now goes Offline, and its offline
  Alert does not open and resolve repeatedly: after the Server ends such a connection, the Alert
  resolves only once the Endpoint has stayed connected for an hour.
- A Software install cancel that was accepted but never reached the Endpoint, because its
  connection had just dropped, is sent again when its Agent reconnects, while the install is
  still Running.
- One Agent that stays connected but stops reading no longer delays scheduled work for other
  Endpoints. Installs, cancels and Agent updates for it are handled as if the Endpoint were
  Offline.
- A Software install cancel that reaches the Agent before the install has started is no longer
  dropped: it is applied as the install starts, so no application runs.
- Commands, process lists and update checks no longer wait for an Agent that has stopped
  reading: that Endpoint counts as Offline, and a batch sends to the others.
- An Update policy opens at most one run per Endpoint per local date, even when the Endpoint's
  reported timezone changes. A start time changed on a day that already had a run applies from
  the next day.
- The Agent no longer starts an Update Install when it cannot read its install record. A damaged
  record is set aside once nothing can still be running, and the old install ends as Lost.
- A long run of installs, upgrades, uninstalls, Commands or Agent updates across many Endpoints
  stops when the Operator loses access during it. The Endpoints not sent are listed in the result.
- The Install and Upgrade flows keep keyboard focus at the confirm step and on the results, and
  announce how many Endpoints were sent or skipped to screen readers.

## 0.4.2 - 2026-12-11

### Web UI

- The Endpoint page is split into tabs. Overview shows Monitoring, with
  Compliance and Agent side by side.
- The Environments and Operators pages are split into tabs. The selected
  Environment and tab are in the URL, so links and Back work.
- Edit the whole Update policy in the web UI. An Edit policy link opens the
  Environment's Update policy tab.

### Added

- A `Dockerfile` that builds the Server, with the web UI, into a non-root image;
  `doc/deploy.md` says how to run it.

### Fixed

- A revoked or deleted Endpoint can no longer keep a Session by holding back its Hello.
- A Command that leaves a background process running reports the output it wrote, within
  5 seconds of ending, instead of empty output after its whole timeout.
- Failed logins lock a username only for the IP address they came from, so nobody can lock
  an Operator out from elsewhere.
- Cancelled process-list and check-updates requests no longer leave an entry behind on
  the Server.
- `SMTP_FROM` is quoted in `server.env.example`, so sourcing the file no longer fails.

### Documentation

- A README and LICENSE (BSD 2-Clause) for the project. The Agent README
  describes the Agent's commands, and the Update policy entry in `CONTEXT.md`
  says the Server starts Update Installs in each window.

## 0.4.0 - 2026-12-07

### Breaking

- The project is renamed from RustyRMM to ValenceRMM. Crates, binaries,
  installers, proto packages, service and unit names, install and state paths,
  environment variables, the session cookie and the webhook header all change.
  A 0.3.0 Server or Agent cannot upgrade in place: install the 0.4.0 Server
  fresh by `doc/deploy.md`, then install and pair each Agent again.

### Patching

- Enforce Holds in Update Installs.
- Update policy scheduler starts Update Installs in each window, defers late
  scheduled reboots and retries scheduled installs when the Agent is busy.
- An Endpoint is Behind after missing K scheduled windows in a row or when its
  last scheduled run failed; update window rollups, and each Endpoint's next
  window and last scheduled result in the web UI and CLI.
- Reboot Windows Endpoints after Update Installs per the reboot policy.
- Push Agent updates from the Server.

### Monitoring and alerts

- Alerts on high CPU, high memory and almost-full disks.
- Service down alerts for watched services (systemd, Windows and macOS), with a
  per-Endpoint override of the watched services list.
- Webhook Notifications for Slack, Teams and generic JSON, configurable in the
  CLI and in the web Environment page.

### Endpoints and software

- Installed software inventory, searchable across Endpoints and grouped by
  package and version (CLI and web Software page).
- Endpoint Tags, search and filters (including compliance state) in
  ListEndpoints, the CLI and the web UI.
- Run a Command across an Environment as a batch, from the CLI or the web.
- Saved Scripts, run with `run --script`.
- Delete an empty Environment.

### Operators and audit

- Change and reset Operator passwords (CLI and web).
- Disable and enable Operators (CLI and web Operators table).
- Limit failed logins per username and per IP.
- Audit log of Operator actions, covering every Operator action including
  disable/enable, Endpoint tags and watched services; web Audit page and
  Environment Audit section.
- CLI commands for alerts, notifications and installed software.

### Security and fixes

- Harden the webhook SSRF guard, add a DNS timeout and escape Slack text.
- The Agent runs every system tool by absolute path.
- The Windows Agent service binary is installed in an admin-only folder.
- The Windows install one-liner runs in the current PowerShell.
- Retry the new Agent's `--version` check on ETXTBSY during self-update.
- Fix the Agent build (tokio `fs`) and check it in CI.
- Web UI fixes: phone-width layout, stale Operators messages, "1 Endpoint".
