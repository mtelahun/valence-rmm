# ValenceRMM Feature List

## Pairing
Download client installer from specially crafted url to associate an endpoint with a specific environment

## Tunneling (planned, not built yet)
Create local or remote tunnels through an endpoint. A local tunnel talks to a port on the endpoint. A remote tunnel talks to a host on a network reachable by the endpoint but not directly accessable from the management server.

## Endpoint Information
Get information about the Endpoint:
- id/uuid
- hostname
- Timezone
- OS - full name, family, version, OS Virtualization system, OS Virtualization Role
- CPU - family, model, core count, thread count
- Memory - total, usage
- Per Disk - total, usage, io usage
- IP addresses
- Update status - normal updates, security updates
- Update Install (Linux: apt, dnf; Windows) - install all pending or security Updates on one Endpoint, with a reboot policy (never, if required or always) that reboots with `shutdown -r +1` (Windows: `shutdown /r /t 60`) once the outcome is stored; the web install form offers the choice and shows each install's reboot state and whether an Endpoint needs a reboot
- Run a Command on an Environment from the web Environments page - on all Endpoints or the ones you choose, after a confirm step; Offline and Revoked Endpoints are skipped; a batch view shows each Command's result and the skipped Endpoints with reasons, only right after the run
- Holds are enforced by Update Install - the Server sends the pending Updates an active Hold matches as `held`; the Agent leaves them out (result *held*), also leaves out Updates that would pull in a held package (result *blocked by hold*, found with a dry run), and a request to an Agent older than protocol 2 is refused while a Hold matches
- Delete an empty Environment (Admins only; `valencermm env delete <name> --confirm <name>`, or the Delete button on the web UI Environments page, which asks for the name); refused while it has any Endpoint, revoked ones included. Its Pairing Tokens, Holds, Update policy, alert settings and memberships go with it; Notifications stay, showing the Environment's name
- Update policy per Environment - days, start time, length, selection, reboot policy and compliance thresholds (`behind_days` 14, `behind_windows` 2, the missed scheduled windows in a row that make an Endpoint Behind, `stale_days` 7, `software_behind_days` off or 1 to 3650); set with `valencermm env policy show|set` (a one-minute sweep starts one Update Install per Online Endpoint in each open window, as requester `policy`; busy Endpoints are retried every 15 minutes); the Environment's next window, last window rollup (succeeded, failed, interrupted, missed counts) and window in progress show above the form in the web UI settings and in `env policy show`; the web settings edit the full policy (on/off, days, start time, length, selection, reboot, timezone and thresholds)
- Compliance - each Linux and Windows Endpoint is Compliant, Behind or Unknown, computed by the Server from stored Update data: Behind when a non-held security Update has been pending longer than `behind_days`, or the Update list is older than `stale_days`, or a non-held Software update has been listed longer than `software_behind_days`, or a Required application is missing (not excluded or held); Unknown when never reported or the last check failed with no reason. Shown as a column with a filter in the Endpoints list and a section on the Endpoint page
- Scheduled patching on the Endpoint - the next update window (and the open one, if any) in the Endpoint's own timezone, and the last scheduled run with its Update Install result; a section on the Endpoint page and `next window` / `last scheduled result` in `valencermm endpoint show`
- client version
- Agent updates from the Server - an Admin puts Agent release binaries in the Server's Agent releases folder (`<version>/<target>/valencermm-agent`); an Operator updates one Endpoint's Agent or every Online Agent of an Environment (`valencermm agent update`, or the Agent section of the Endpoint page). The Agent downloads it over its mTLS port, checks size, SHA-256 and `--version`, swaps it in (keeping the old binary) and restarts its service; the update succeeds when it reconnects on the new version, fails on the Agent's error or after 30 minutes. History with `valencermm agent updates`
- Watched services per Endpoint - add services to or exclude them from the Environment's watch list for one Endpoint, applied when its Agent reconnects; `valencermm endpoint watch <endpoint> [--add <name>]... [--exclude <name>]...` replaces both lists, and `endpoint show` prints them and the effective list
- Tags - free-text labels on an Endpoint (32 characters, 20 per Endpoint); `valencermm endpoint tag <endpoint> add|rm <tag>`, and `valencermm endpoint list` filters by `--search` (hostname), `--online`/`--offline`, `--os`, `--tag` and `--compliance`
- Remote Shell - an interactive shell as root or SYSTEM on an Online Endpoint, from the web UI; everyone signed in to the Endpoint is told when it starts and ends, and can be asked first (a setting per Environment and Endpoint; Linux cannot ask yet); the Audit log keeps who opened it and why it ended, not what was typed ([guide](guide/remote-shell.md))
- Console Takeover - see and control the screen of the person signed in to a Windows Endpoint, from the web UI; they are asked first by default (a setting per Environment and Endpoint), see a banner with the Operator's username and a Stop button throughout; the Audit log keeps who opened it and why it ended, not what was seen or done ([guide](guide/console-takeover.md))
- Private Desktop - a desktop of the Operator's own on Windows Server 2022 and 2025, over Windows' own Remote Desktop, from the web UI; the Operator signs in with a Windows account, whose password the page keeps from the Server; everyone signed in to the Endpoint is told when it starts and ends, and can be asked first; End signs out, and a session left behind is signed out after 1 hour; the Audit log keeps who opened it and why it ended, not what was done ([guide](guide/private-desktop.md))

## Installed Software
- the last software list an Agent reported - name, version, publisher, architecture; `valencermm endpoint software <endpoint> [--name <text>]`
- search across Endpoints - which Endpoints have a package whose name contains some text (any case; `%`, `_` and `\` match literally), optionally at one exact version or in one Environment; Administrators search every Environment, other Operators only their own, and an Environment they cannot reach is reported as not found; results are paged and ordered by name, version and Endpoint; `valencermm software search <name> [--version <v>] [--environment <env>]`; grouping by package and version (the web page's "Group by version" checkbox, or `valencermm software search <name> --by-version`, not combinable with `--version`) lists each package name and version with the number of distinct Endpoints that have that package at it, and clicking a row in the page shows its rows (searching that package name as a substring at that version)
- Software updates (Windows) - the machine-wide applications winget can upgrade, from the winget source: id, name, installed and available version; the Agent checks hourly and on Check now, and sends the list only when it changes; shown on the Software tab above the installed software, `valencermm software updates <endpoint>`; read-only
- Software updates (macOS) - outdated Homebrew formulae and casks (not self-updating casks or pinned ones), read by running `brew` as the owner of Homebrew, never as root; `brew update` at most daily; checked hourly and on Check now; reporting only: no installs or upgrades, and never Behind
- Catalog search (Windows) - search the winget catalog live on one Endpoint, from the web UI or `valencermm software catalog`, and pick an id to install; nothing is stored
- Software install (Windows) - install or upgrade winget applications on one Endpoint by id, or `--all` Software updates; one at a time as SYSTEM, 30 minutes each, never reboots (Reboot required is set instead); results installed, upgraded, already up to date, not found, failed, timed out or removed; refused when Offline, not available or busy (also with a running Update Install); `valencermm software install <endpoint> (<id>... | --all) [--wait]`, `valencermm software installs <endpoint>`; audited; CLI only
- Install winget - provision winget on one Windows Endpoint, or every one of an Environment, that lacks it or has one older than 1.11.510 (Windows 10 1809 or later, Server 2022 or later with a desktop), from the release `valencermm-server winget-bundle fetch [--release <tag>]` keeps on the Server; `valencermm software bootstrap-winget <endpoint> [--wait]` or **Install winget** on the Endpoint's **Software** tab; for an Environment, `--environment <name>` or **Install winget** on its page, with an outcome per Endpoint; 5 Endpoints at a time, the rest wait for their turn and can be cancelled; audited
- Software upgrade across Endpoints (Windows) - one application on every Endpoint with a Software update for it: the **Upgrade on these Endpoints** button of a search grouped by application, or `valencermm software install --upgrade <winget-id> (--environment <env> | --everywhere)`; one Software install per Endpoint, each with its outcome (started, skipped (offline), not available, rejected (busy), held, or refused without access)
- Required applications (Windows) - winget ids an Environment lists (`valencermm env required-apps`); the Agent reports each as present, missing or unknown, and the Update window's Software install (Software updates on) also installs those missing, with the Software updates in one install and unless held or excluded; an Endpoint excludes ids with `valencermm endpoint required-apps <endpoint> --exclude <id>`; a missing one makes the Endpoint Behind

## Monitoring
real-time monitoring:
- CPU usage
- Memory usage
- Network usage
- process list - PID, name, PPID, state, memory usage, cpu usage, disk usage, net usage, command line
- Webhook Notifications - an Environment's webhooks (Slack, Teams or signed generic JSON) get one post per check run's digest, retried for 24 hours (`valencermm env webhook add|list|rm|test`; Admins only; needs `--public-url`; also a Webhooks section on the web Environment page, Admins only, with the signing secret shown once)
- Alerts and Notifications from the CLI - `valencermm alert list|resolve|snooze|note` and `valencermm notification list|read [--all]`
- Audit log of Operator actions - one Audit entry per successful Command, Update Install, Agent update, Hold, Pairing Token, Webhook, Revoke and delete, and one per Environment, member, alert setting, update policy, Alert (resolve, snooze), Operator, Admin, password and sign-in change (actor, action, Environment, target, details; scripts cut at 1,024 characters; no secrets), kept a year; `valencermm audit list [--env <name or id>]` shows the latest 50; the web has an Admin-only Audit page (filter by Environment) and an Audit section on each Environment, Operators see only their own Environments' entries

## Security

- Operators change their own password (`valencermm operator password`, or the Change your password form on the web UI Operators page; ends their other sign-in sessions) and Admins reset another Operator's password (`valencermm operator reset-password <username>`, or Reset password in the web UI Operators table; ends all of that Operator's sign-in sessions)
- Operator logins are locked for 15 minutes after 5 failures per username from one IP address (for that IP address only) or 20 per IP address
