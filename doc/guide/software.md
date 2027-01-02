# Software

What is installed on an Endpoint, on Windows and macOS which of it has a newer version available, and installing or upgrading winget applications.

## Installed software

The software list the Agent last reported: name, version, publisher, architecture.

The Agent does not send a list over 1 MiB (encoded), whether of installed software, Software updates or pending Updates. The Server keeps the last list, and the Agent's log names the skipped one and its size.

Nor does the Server store an installed software or Software updates list of more than 20,000 entries, not even in part: it keeps the last list and logs the Endpoint and the number of entries.

In both cases the Endpoint's page and the CLI (`valencermm endpoint software`, `valencermm software updates`, `valencermm updates list`) show a warning beside the list:

- "The Agent's last list was too large to send (over 1 MiB)."
- "The Agent's last list was too large to store (over 20,000 entries)."

When there is an earlier list, the warning adds "This one is from <date>." (or "from an earlier check", for pending Updates without a refresh time). With no earlier list, it stands in place of the list, and nothing says that the list is empty or that winget or Homebrew is missing. A winget that is too old is still noted. The warning clears when the Server next stores that list, and for Software updates also when winget or Homebrew is no longer available or a check fails. In `--json`, `endpoint software` and `software updates` have a `too_large` key: null, or an object with `limit` (`"agent_size"` or `"server_entries"`) and `reported_at`; for pending Updates see [Patching](patching.md).

A Software install whose fresh Software updates were too large keeps the last list, so the updated program still shows as having an update.

**Web UI:** the Endpoint's **Software** tab, under **Installed software**, filtered by name or publisher. To search across Endpoints, go to **Software** in the top bar: type part of a package name, optionally pick an Environment, and tick **Group by version** to count Endpoints per version.

**CLI:**

```sh
valencermm endpoint software web-01 --name openssl
valencermm software search openssl                     # every Endpoint with a matching package
valencermm software search openssl --version 3.0.13-1
valencermm software search openssl --by-version        # Endpoints counted per version
```

The search matches any part of the name, in any case. Admins search every Environment; other Operators only their own.

## Software updates

On Windows Endpoints the Agent asks winget (the Windows Package Manager) which installed applications have a newer version in the winget source, and reports the list: winget id, name, installed and available version. It checks every hour and sends the list when it changes. **Check now** on the Updates tab, or `valencermm updates check`, also re-checks it ([Patching](patching.md)). A [list over 1 MiB](#installed-software) is not sent, so the last one stays, with a warning.

Only machine-wide applications from the winget source are listed. Applications pending longer than `software_behind_days` make the Endpoint Behind ([Compliance](patching.md#compliance)), and an application removed by an automatic install opens an [Alert](monitoring-and-alerts.md). To install or upgrade them, see below. Linux Endpoints have no Software updates; macOS Endpoints report Homebrew's, [below](#software-updates-on-macos).

**Web UI:** the Endpoint's **Software** tab, above **Installed software**. It shows nothing until the Agent has reported. **Check now** there re-checks the list. On a Windows Endpoint it also says when winget cannot be used:

| Note | What it means | Button |
|---|---|---|
| winget not available on this Endpoint | it has no winget | [**Install winget**](#install-winget) |
| winget too old (version X) | its winget is older than 1.11.510; the list and the install forms still show | **Install winget** |
| winget not available on this Endpoint: not supported on this Windows version | it has no winget and cannot be given it | none |
| winget too old (version X): not supported on this Windows version | its winget is old and cannot be upgraded here | none |
| winget too old (version X). The last check for Software updates failed. | the check failed, and its winget is older than 1.11.510 | **Install winget** |
| winget too old (version X): not supported on this Windows version. The last check for Software updates failed. | the same, and winget cannot be upgraded here | none |
| winget cannot be used on this Endpoint. The last check for Software updates failed. | winget is there but does not say its version | **Install winget** |
| winget cannot be used on this Endpoint: not supported on this Windows version. The last check for Software updates failed. | the same, and winget cannot be upgraded here | none |
| The last check for Software updates failed. | its winget is new enough (a timeout or no network, for example), or the Agent could not read the Windows version | none |

An Agent older than this version does not say why, so only "winget not available on this Endpoint" shows, without a button.

A check fails when winget is there but cannot list updates: it could not run, took too long, exited with an error or printed something unreadable. It changes only the note, and removes a [too-large warning](#installed-software). A list from an earlier check stays, with its own date and its install controls, and [Compliance](patching.md#compliance) and installs are as before. The next successful check removes the note. A list too large to send or store removes it too, and drops a "not available" or "cannot be used" note, since it proves that winget works. An Agent older than this version reports nothing when a check fails.

**CLI:**

```sh
valencermm software updates web-01
```

It prints the winget id, name, installed and available version. If winget is not available it says so, and if nothing needs updating it prints "No Software updates.". For a missing winget, or one that is too old (printed with its version, above the list), it also names the `valencermm software bootstrap-winget` command, or says that this Windows version is not supported. After a failed check it instead prints, one per line, what is wrong with a too old or unusable winget (with the command, or that this Windows version is not supported), "The last check for Software updates failed.", and the earlier list if there is one ("No Software updates, as of <time>." when that list was empty). `--json` has winget's state in `winget_setup`, which is null when the Agent did not report it: `check_failed` says whether the last check failed, and `fix_command` is the `bootstrap-winget` command where it would help, else null.

### Software updates on macOS

On a macOS Endpoint with [Homebrew](https://brew.sh), the Agent reports the outdated formulae and casks: id, name, installed and available version. It checks every hour and sends the list when it changes, and **Check now** re-checks it. At most once a day it first runs `brew update`; otherwise it works from what Homebrew already has. It runs `brew` as the account that owns Homebrew's files, never as root ([Security](../security.md#software-updates-on-macos)), and never installs Homebrew.

- Homebrew must be where it installs itself: `/opt/homebrew` on Apple silicon, `/usr/local` on Intel. Without it, or if root owns it, the Software tab says "Homebrew not available on this Endpoint" (`valencermm software updates` says the same).
- A failed check (`brew` busy, an error, or more than 5 minutes) keeps the last list, and so does a [list over 1 MiB](#installed-software), which is not sent and is warned about.
- Left out: casks that update themselves, and pinned formulae and casks.
- A formula from a third-party tap is listed by its full name, such as `azure/bicep/bicep`. A cask is listed with `cask/` in front, such as `cask/firefox`, so that it is never taken for a formula of the same name.

The list is only reported: there is no installing, upgrading, uninstalling or holding of Homebrew software yet, no **Upgrade on these Endpoints**, and nothing on it makes an Endpoint Behind.

### Search Software updates across Endpoints

Find which Endpoints have an update for an application, from the lists the Agents last reported. Nothing is sent to the Endpoints.

**Web UI:** **Software** in the top bar, then **Software updates** (the other choice is **Installed software**). Type part of an id or name, in any case, or leave it empty for every application. Optionally pick an Environment. Tick **Group by application** for one row per application with the number of Endpoints and the newest available version, newest first; otherwise there is one row per Endpoint and application. **Load more** shows further rows.

With **Group by application**, each winget row has an **Upgrade on these Endpoints** button. It asks first, for example "Upgrade Git.Git on 37 Endpoints?", then starts one Software install of that id on exactly the Endpoints the search found, without searching again, and lists each Endpoint with its outcome. **Back to results** returns to the search. The outcomes are explained in [Upgrade an application everywhere it is behind](#upgrade-an-application-everywhere-it-is-behind).

Keyboard and screen reader use: focus moves to the confirm button when the question appears, then to the results heading after you confirm, and a one-line summary (for example "Sent to 3 Endpoints. Skipped 2: 1 skipped (offline), 1 access to the Environment was lost.") is announced to screen readers. **Back to results** returns focus to the table.

**CLI:**

```sh
valencermm software search git --updates                      # one row per Endpoint and application
valencermm software search git --updates --by-application     # one row per application
valencermm software search "" --updates --environment lab    # empty text matches everything
```

The table shows hostname, Environment, id, name, installed -> available version and when the Endpoint reported. Grouped, it shows id, name, Endpoints and the newest available version; winget and Homebrew software are never grouped together. Admins search every Environment; other Operators only their own.

The last line says how many Endpoints were left out because they have no known list: no winget or Homebrew, or never reported. An Endpoint that reported an empty list is not counted. The count ignores the search text.

## Install or upgrade software

On a Windows Endpoint you can install winget applications, or upgrade the ones already installed, by winget id (the id in the Software updates list, such as `Git.Git`). The Endpoint must be Online and have winget. To install on every Endpoint of an Environment, see [Install across an Environment](#install-across-an-environment).

**Web UI:** on the Endpoint's **Software** tab, when the Software updates list is known, tick the rows you want and click **Install selected**, or click **Upgrade all** for every row. To install an application that is not in the list, type its winget id into **Install application** (several ids separated by spaces or commas) and click **Install**. The Server's message appears under the field if an id is refused. The **Software installs** list below **Installed software** shows each request, newest first: who asked, when, its state (Running, Finished, or a refusal) and the result for each application, with a **Reboot required** badge where winget asked for a restart. It refreshes every 5 seconds while a request is running. Next to a **removed** result, **Install again** requests that application again.

**CLI:**

```sh
valencermm software install web-01 Git.Git 7zip.7zip
valencermm software install web-01 --all           # every application with a Software update
valencermm software install web-01 Git.Git --wait
valencermm software installs web-01                # the history, newest first
```

An id is 1 to 128 letters, digits, `.`, `_`, `+` or `-`, and does not start with `-`; a request has at most 50 ids, and repeated ids count once. Give ids or `--all`, not both. `--all` installs exactly what the Software updates list shows at that moment.

The Agent runs the applications one at a time, in order, as SYSTEM, and gives each 30 minutes before it stops it. Each application ends in one of these results:

- **installed**: it was not installed before.
- **upgraded**: it was, and is now newer.
- **already up to date**: nothing to do.
- **not found**: winget has no application with that id.
- **failed**: winget failed; the result shows its HRESULT.
- **timed out**: it did not finish in 30 minutes.
- **removed**: an upgrade failed and the application is now gone. Install it again with the same command.
- **cancelled**: it was never started because an Operator cancelled the install. It is not a failure, but it counts as not installed.

It never reboots the Endpoint. If winget says a restart is needed to finish, the result says **reboot required** and the Endpoint's Reboot required is set to yes.

Without `--wait` the command prints the request and exits 0 if the Server accepted it. With `--wait` it waits for the end, prints the results, and exits 0 only if every application is installed, upgraded or already up to date.

The Server refuses, and the command exits non-zero, when the Endpoint is **skipped (offline)**, **not available** (not Windows, or no winget), **rejected (busy)** (a Software install or an Update Install is running there), or, with `--all`, there is **nothing to install**. **Skipped (offline)** also covers an Endpoint that is connected but is not taking messages. A refusal starts nothing and is shown in the history. Every accepted request is in the Audit log.

### Search catalog

To find the winget id of an application, search the winget catalog on a Windows Endpoint. The search runs live on that Endpoint, which must be Online and have winget, and nothing is stored.

**Web UI:** on the Endpoint's **Software** tab, click **Search catalog** beside **Install application** (the link shows where that form does), type a name or id and click **Search**. **Use** on a row puts its id into **Install application**, replacing what was there; **Version** and **Hold** are left as they are. Nothing is installed until you click **Install**.

**CLI:**

```sh
valencermm software catalog web-01 "visual studio"
```

It prints the id, name, latest version and source of each match.

A search is 2 to 64 characters of ASCII letters, digits, space and `.`, `-`, `_` or `+`, and does not start with `-`. It returns at most 50 rows and searches only the `winget` source; "more results, refine your search" says there were more. winget may cut a long name short (ending in `…`). The Agent stops a search after 30 seconds. It is for Windows Endpoints only, is not in the Audit log, and runs while a Software install or an Update Install does. It needs the same right as installing software.

The messages, apart from **no results**:

- **catalog search is only for Windows Endpoints**
- **Endpoint offline**
- **Agent too old for catalog search**: update the Agent.
- **winget not available**
- **search timed out**
- **search failed**, followed by the reason: winget could not be run, exited with an error, or printed something unreadable.

It has not been tested on Windows 10, or on a Windows whose display language is not English.

### Install a pinned version

To install exactly one version of one application, give a **Version**. On the Endpoint's **Software** tab, type one winget id into **Install application**, type the version into **Version (optional)** and click **Install**. On an Environment, use **Version (optional)** beside the ids under **Install software**. The form stops you when a Version goes with more than one id or with **Upgrade all**.

```sh
valencermm software install web-01 Git.Git --version 2.45.0
valencermm software install --environment prod Git.Git --version 2.45.0
```

To hold the application once the install succeeds, tick **Hold this application afterwards** (it needs a Version) or add `--hold`, on an Endpoint or with `--environment`:

```sh
valencermm software install web-01 Git.Git --version 2.45.0 --hold
valencermm software install --environment prod Git.Git --version 2.45.0 --hold
```

The Hold is created when a result is **installed**, **upgraded** or **already installed**; no other result creates one. It holds the Endpoint for an install on one Endpoint and the whole Environment for an install across an Environment, matches the exact winget id, never expires, and has the note "After the pinned install of ID VERSION". It is made by you, appears in the Audit log as a created Hold, and is made once: with `--wait` it exists when the command returns. Across an Environment the Hold follows the first success after every Endpoint was asked, so it never holds part of its own install; installs already sent are not affected. A Hold that already exists at the same scope is kept and no second one is made, and none is made when you no longer have access to the Environment. Remove it like any [Hold](#held-applications) with `valencermm updates hold remove <id>`.

A version is 1 to 64 letters, digits, `.`, `_`, `+` or `-`, and does not start with `-`. A Version needs exactly one id, an install (not an uninstall) and no `--all`; the Server refuses it otherwise. The Agent reads the installed version with winget first and compares only the numeric dot parts, where a missing trailing part counts as 0 (1.2 equals 1.2.0). It never downgrades and never guesses. The result is one of:

- **installed** or **upgraded**: the application was not installed, or an older version was, and the requested version is now installed.
- **already installed**: that version is already there. Nothing ran.
- **refused (older than installed)**: a newer version is installed. Nothing ran.
- **version not comparable**: the requested or installed version is not purely numeric (such as `2.45.0-rc1`), or the installed version could not be read. Nothing ran.
- **version not found**: winget has no such version. This is a failure.

Already installed and the two refusals are not failures. An Endpoint whose Agent is too old for pinned installs is refused with "Agent too old for pinned installs": nothing is stored or sent. Across an Environment such an Endpoint gets no entry and the others still run. A [Hold](#held-applications) on the id works as for any install: the result is **held** and nothing is sent. The Version is in the Audit log and in `valencermm software installs`.

### Held applications

A winget Hold (`valencermm updates hold add --winget-id <id> ...`, see [Hold packages back](patching.md#hold-packages-back)) keeps one application out of installs and upgrades on an Endpoint or a whole Environment. The Server checks the Holds when it accepts the request, by hand, with **Upgrade all** or across an Environment: a held id is not sent to the Endpoint and its result is **held**, which is not a failure. **Upgrade all** simply skips held applications. When every id is held, the request is Finished at once and nothing runs. With `--wait`, the command exits 0 when every result is a success or held. A Hold added after a request was accepted does not stop it, and Holds do not stop an uninstall.

## Install winget

A Windows Endpoint without winget, with one older than 1.11.510, or with one that cannot say its version, can be given it.

**Web UI:** on the Endpoint's **Software** tab, **Install winget** appears next to the note that
winget is missing, too old or cannot be used. It asks you to confirm, naming the Endpoint, and sends nothing if you
cancel. The button is disabled, with the reason beside it, while the Endpoint is revoked or Offline,
a Software install is running on it, or an Update Install is requested or running. While an install
[requested for the Environment](#install-winget-across-an-environment) waits for its turn here, the
button still works and its install starts at once; the page says so beside it. A refusal from
the Server is shown under it. The note goes away when the install succeeds; if the Agent's check
after it failed, the tab says so, and the note goes at the next successful check, hourly or with
**Check now** (where the Software tab has no such button, use the one on the **Updates** tab).

**CLI:**

```bash
valencermm software bootstrap-winget <endpoint> [--wait]
```

The Server must hold a winget release first (see
[Winget release for Endpoints](../deploy.md#winget-release-for-endpoints)). It works on Windows 10
1809 or later, Windows 11, and Windows Server 2022 or later with a desktop. It does not work on
Server Core or on Windows Server 2019 and older. Microsoft does not officially support winget on
Server 2022; it worked there when tested. The Agent installs Microsoft's App Installer for
the whole machine, as SYSTEM, after checking the files and Microsoft's signature. It never reboots.
It appears in the Software installs list as **Install winget**.

An Endpoint whose winget is already 1.11.510 or later is left as it is: the release the Server
holds never downgrades it, and fetching a newer one does not upgrade it.

The result is one of:

- **installed**: winget is there now.
- **already available**: it was there; nothing was downloaded.
- **not supported on this Windows version**: nothing was downloaded or changed.
- **failed**, with the last error lines, or **timed out** (provisioning takes at most 10 minutes,
  the download at most 30).
- **cancelled**: cancelled before provisioning started. A download in progress stops at once.

With `--wait` it exits 0 only for installed and already available.

The request is refused, and nothing is sent, when the Server holds no release
(`no winget bundle on the Server; see doc/deploy.md`), the Endpoint is Offline or not Windows, its
Agent is too old (`Agent too old for Install winget`), or an Update Install or another Software
install is running. It needs the same right as installing software.

### Install winget across an Environment

You can request it for every Endpoint of an Environment. You need access to the Environment.

**Web UI:** open the Environment's overview and find **Install winget**. Select **Install winget…**,
check the Environment and the number of Endpoints, and confirm. The result lists each Endpoint with
its outcome; the hostname of a waiting one links to its Software tab, where you can follow the
install. The list does not update itself.

**CLI:**

```bash
valencermm software bootstrap-winget --environment <name or id> [--wait]
```

Without a release on the Server the whole request is refused and nothing is stored. Otherwise each
Endpoint has its own outcome:

- **waiting for its turn**: accepted, with an entry in the Audit log. Nothing was sent yet.
- **skipped (offline)**, **not available** (not Windows) or **Agent too old**: refused.
- **rejected (busy)**: an Update Install or another Software install is running, or an Install
  winget already waits on the Endpoint.
- **access to the Environment was lost**: you lost access while the request ran. This Endpoint and
  the ones after it are listed by id, and nothing was stored for them.

**Waiting.** The Server lets 5 Endpoints at a time have a turn, oldest request first, so that it can
send the files to each in time. A turn lasts until the install ends, the Endpoint goes Offline, or
60 minutes have passed since it was sent. An install of one Endpoint (`bootstrap-winget <endpoint>`)
takes a turn too but never waits for one. Waiting uses up none of the download and provisioning
limits, survives a Server restart, and blocks nothing else on the Endpoint: Updates and other
installs run as usual, and the Endpoint gets its turn after them. When the turn comes, an Endpoint
that is Offline ends **skipped (offline)** (in the first 5 minutes after a Server start it waits for
the Agent to reconnect), and one whose Agent is now too old ends **Agent too old**. If the Server
holds no release any more, the install ends **failed**. Your access is checked again as well: if you
lost access to the Environment, or your account was disabled or deleted, before the turn came,
nothing is sent and the install ends **failed** with "access to the Environment was lost". You can
[cancel a waiting install](#cancel-a-running-install). Do so if an Endpoint keeps waiting behind
another install that never ends.

Without `--wait` the command prints each Endpoint's outcome, with the install id of a waiting one,
and exits 0 once the Server handled the request, even with refusals. With `--wait` it waits until
every accepted install ended, which can take hours in a large Environment, and then prints how each
one ended. It keeps trying while the Server cannot be reached, for example during a restart. Any
other error, such as an expired sign-in, ends the wait for that Endpoint only: its row shows
**result unknown** with the error and the install id, and the exit code is non-zero. Otherwise it
exits 0 only if all of them ended installed, upgraded or already available. Endpoints
refused at the request are shown but do not change the exit code; a loss of access makes it
non-zero. Stopping the command does not stop the installs.

## Linux

On a Linux Endpoint with apt or dnf you can install and uninstall packages by name. Installs use the repositories the Endpoint already uses, and a package that is already installed is never upgraded (upgrades are Updates, see [Patching](patching.md)). The Endpoint must be Online and its Agent at protocol version 9 or later.

**Web:** a Linux Endpoint's **Software** tab has **Install application** and **Uninstall application** (package names such as `htop`, separated by spaces or commas) and the **Software installs** list. There is no Software updates panel, **Upgrade all**, version or Hold, or Required applications; a note says "upgrades are Updates; see Patching" and links to the Endpoint's Patching tab. Uninstall asks you to confirm. The Server's rules below apply, and its error is shown under the form.

**CLI:**

```sh
valencermm software install web-01 htop curl
valencermm software install web-01 htop --wait
valencermm software installs web-01                # the history, newest first
valencermm software uninstall web-01 htop
valencermm software cancel web-01 <install-id>
```

A name is 1 to 128 lowercase letters, digits, `.`, `+`, `-` or `_`, and does not start or end with `-`; uppercase letters, `/`, `:`, `=`, spaces, URLs and file paths are refused. `--all` is refused with "upgrades are Updates; see Patching". `--upgrade` does not cover Linux Endpoints (upgrades are Updates, see Patching): with `--environment` or `--everywhere` it skips them as not available. Software updates do not need to be known for a Linux Endpoint.

The Agent refreshes the package metadata (at most once a day), then runs `apt-get install` or `dnf install` (`apt-get remove` or `dnf remove` for an uninstall) as root for one name at a time, in order, giving each 30 minutes. The record shows which package manager ran. Each name ends in one of these results:

- **installed**: it was installed.
- **already installed**: it was installed before; nothing ran.
- **not found**: none of the Endpoint's repositories has a package with that name.
- **failed**: the package manager failed; the last lines of its output are shown.
- **timed out**: it did not finish in 30 minutes.
- **busy**: another package manager run holds the lock, or an Update Install is running; nothing ran for that name. Run it again later.
- **cancelled**: it was never started because an Operator cancelled the install.

An uninstall adds four results:

- **uninstalled**: the package was removed.
- **not installed**: it was not installed; nothing ran.
- **refused: would change other packages**: other packages would be removed or installed with it (packages that depend on it, or an alternative apt would install); they are listed and nothing was changed.
- **refused: protected**: the package is essential or protected, so it was not removed. On apt the Agent reads the package's `Essential` and `Protected` fields first and refuses when either is `yes` or it cannot tell; on apt and dnf the package manager's own refusal also ends this way. It is never retried with a force flag, and `--wait` exits non-zero.

An uninstall is `apt-get remove` or `dnf remove`: it never purges configuration files and never runs autoremove, and the Agent tells dnf to keep the dependencies nothing else needs. Both tools would also remove the packages that depend on the one named, so the Agent first simulates the removal (`apt-get remove -s`, or `dnf remove --assumeno`). If it would remove anything besides the named package, nothing is removed and the name ends **refused: would change other packages**, with those packages listed under it; uninstall them by name too if that is what you want, dependents first. If the simulation cannot be read (it must show exactly the named package being removed), the name ends **failed** and nothing is removed. The simulation is made just before the removal; nothing locks the package database in between.

After an install or uninstall that changed the Endpoint, the result says **reboot required** when `/var/run/reboot-required` exists (apt) or `dnf needs-restarting -r` (dnf5: `dnf5 needs-restarting`) exits 1 and says `Reboot is required` (dnf), and the Endpoint is marked as needing a reboot, as on Windows. A reboot is never done. The Server also refuses (**rejected (busy)**) while a Software install or an Update Install is running on the Endpoint. `--wait` exits 0 only if every name is installed, already installed, uninstalled or not installed. Uninstalls take explicit names (never `--all`) and need the same Agent version as installs. Environment-wide installs and uninstalls do not cover Linux Endpoints yet.

dnf5 (Fedora 41 and later): checked on dnf5 5.2.17 (Fedora 41) and on dnf 4.14 (AlmaLinux 9): `dnf repoquery` accepts a plain package name only, `dnf install -y <name>` installs it, and an unknown name says `No match for argument`.

## Uninstall applications

You can uninstall winget applications from one Windows Endpoint, one at a time, by exact winget id. It needs the same role as an install, and the Endpoint must be Online with an Agent recent enough to uninstall (protocol version 6). The Server must be upgraded before the CLI is used to uninstall: an older Server would install the ids, and the CLI then stops with an error.

**Web:** on the Endpoint's Software page, type the winget ids (separated by spaces or commas) into **Uninstall application** and press **Uninstall**. The page asks you to confirm the ids before anything starts. The Software installs list has an **Action** column showing Install or Uninstall, and a running uninstall has the same **Cancel** button as an install.

**CLI:**

```sh
valencermm software uninstall web-01 Git.Git Notepad++.Notepad++ --wait
```

Ids follow the install rules (up to 50, repeats count once); there is no `--all`. The command never reboots the Endpoint. The result of each application is one of: **uninstalled**, **not installed** (the application was not there, which is not a failure), **not found** (winget could not match the id), **failed** (with winget's HRESULT), **timed out** (30 minutes), or **cancelled** (see below). A result that needs a reboot says so. Uninstalls appear in `valencermm software installs`, whose **action** column shows install or uninstall. A running uninstall can be cancelled like an install. After it ends the Agent re-checks the Software updates and sends a fresh Installed software list.

With `--wait`, the command exits 0 only if every application is **uninstalled** or **not installed**; failed, not found, timed out and cancelled exit non-zero. Without `--wait` it exits 0 when the Server accepted the request.

The Server refuses, and the command exits non-zero, when the Endpoint is **skipped (offline)**, **not available** (not Windows, no winget, or an Agent older than protocol version 6, which would install the ids instead), or **rejected (busy)** (a Software install or an Update Install is running there). While an uninstall runs, installs there are rejected as busy. A refusal starts nothing and is not in the Audit log; every accepted uninstall is, under the same action as an install, with the detail showing `uninstall`.

### Uninstall across an Environment

**Web:** on the Environment's page, in **Install software**, choose **Uninstall**, type the winget ids and press **Uninstall…**. The page names the Environment and the number of Endpoints and asks you to confirm. The result lists each Endpoint's outcome.

**CLI:**

```sh
valencermm software uninstall --environment prod Git.Git Notepad++.Notepad++
```

This starts the same uninstall on every Endpoint of the Environment (name or id) and prints a table with each Endpoint's outcome: **started** with its install id, or the refusal (**skipped (offline)**, **not available**, **rejected (busy)**). Every positional is an id, and at least one is needed; the id rules above apply. There is no `--all` or `--wait`. The command exits 0 whenever the Server handled the request, even if some Endpoints were refused. To follow or cancel one Endpoint's uninstall, use `valencermm software installs <endpoint>` and `valencermm software cancel <endpoint> <install-id>` with the id from the table. Each started uninstall is in the Audit log.

Linux Endpoints are included, by package name, as for an install across an Environment: an Online Linux Endpoint at protocol version 9 or later starts the uninstall, an older one shows **not available**, and a Windows Endpoint is unchanged.

A Server too old to uninstall across an Environment refuses the command (invalid argument or unimplemented) and starts nothing on any Endpoint; the command then prints the Server's message and a hint to upgrade the Server. That is different from the one-Endpoint command above, where an older Server installs the ids.

## Cancel a running install

You can cancel a Software install that is **Running**. The application running at that moment is never stopped: it finishes and records its normal result. Every application not yet started ends **cancelled**, and the install then ends **Finished**. The Endpoint must be Online, and its Agent recent enough to cancel.

An install that is **Waiting for its turn** (see [Install winget across an Environment](#install-winget-across-an-environment)) ends **cancelled** at once, even when its Endpoint is Offline: nothing was sent to it. Cancel it the same way.

**Web UI:** in the **Software installs** list, click **Cancel** on a Running row and confirm that the current application finishes first. The row then shows "cancel requested by <Operator> at <time>" until the install ends; afterwards the Finished row shows who cancelled and when, and **cancelled** results.

**CLI:**

```sh
valencermm software cancel web-01 <install-id>     # the id shown by `software installs`
```

It prints the install like `software installs` does. With `software install --wait`, a cancelled install exits non-zero, as **cancelled** counts as not installed.

The Server refuses, and the command exits non-zero with its message, when the install is neither Running nor waiting (already Finished, or it was refused), when the Endpoint of a Running install is Offline (or is connected but is not taking messages), or when its Agent is too old to cancel. An Operator's cancel that is refused is not kept for later, so cancel again once the Endpoint is back, if the install is still Running. Cancelling an install that already has a cancel requested changes nothing. A cancel that is accepted is in the Audit log (`cancel_software_install`); a refusal is not. An accepted cancel that did not reach the Endpoint (its connection had just dropped) is sent again when its Agent reconnects, while the install is still Running; it is in the Audit log once. The Agent keeps the cancel on disk, so an Agent restart or a reconnect does not lose it. A cancel that reaches the Agent before the install has started is applied as the install starts, so no application runs; until then the Agent holds it in memory only, so if the Agent restarts in that moment, the Server's resend at reconnect covers it.

## Lost installs

Each time an Agent connects it reports the installs it knows. A Running Software install that the Agent does not list, and that was requested over an earlier connection, ends as **Lost**: the Agent has no record of it, so it never ran it (the request was dropped) or its outcome is unknown. Lost is never shown as finished or succeeded. It frees the Endpoint, so a new install is accepted. If the Agent later sends the real outcome, that replaces Lost and is stored once. The Server does not resend a lost install. Nothing else ends an install: not a timer, a restart, or the Endpoint going Offline. An Agent older than protocol 7 sends no report, so its installs are never ended this way; update the Agent to a version that reports, and an install stuck as Running ends the next time it connects.

## Required applications

An Environment can list winget ids that its Windows Endpoints should have. The Update window installs the ones reported missing.

```sh
valencermm env required-apps prod --app Git.Git --app 7zip.7zip
valencermm env required-apps prod
valencermm env required-apps prod --clear
```

With `--app` the command replaces the whole list and prints it; with neither `--app` nor `--clear` it only shows the list, and `--clear` empties it. You need access to the Environment. A list has at most 50 ids, each 1 to 128 characters of letters, digits, `.`, `_`, `+` and `-`, not starting with `-`; duplicates count once. A refused change stores nothing. Each change has an entry in the Audit log, and the stored state of an id you drop is deleted.

The Agent learns the list when it connects, so a change applies once the Agent reconnects. A Windows Endpoint with winget checks each id at every Inventory check (hourly) and on **Check now**, and reports the answers; other Endpoints do not check. `valencermm endpoint show <endpoint>` lists each application with its state:

- **present**: `winget list` shows the application.
- **missing**: winget says nothing matches.
- **unknown**: winget failed, timed out or printed something unexpected. Each id gets at most 1 minute, so one hung id does not hide the ones after it; the whole check stops after 5 minutes, and ids it did not reach keep their earlier state.
- **not yet checked**: the id is on the list but the Endpoint has not reported it yet.

**Installing missing applications.** With **Software updates** on in the Update policy, the window's automatic Software install also installs the applications reported *missing*, in the same install as the Software updates (requested by `policy`, each id once). A missing application alone is enough to start it, even when the Software updates list is empty; the other conditions of the Software install still apply. Holds apply: a held application is not sent and ends *held*. *Unknown*, *present* and *not yet checked* ids are never installed, and neither are the applications of an install you start yourself (`--all`, across an Environment or an upgrade); only **Install missing** (see [In the web UI](#required-applications-in-the-web-ui)) installs them on request. Only the Agent's next check (hourly or **Check now**) changes the state, so an application stays *missing* until then, and one that fails to install is tried again in every window.

**Behind.** An Endpoint with a missing application (not excluded, not held by a winget Hold, winget known) is Behind with the reason *required application missing*, at once, whether or not **Software updates** is on.

**Exclusions.** An Endpoint can exclude ids from the window install (and from the Behind reason), matched in any letter case:

```sh
valencermm endpoint required-apps <endpoint> --exclude Git.Git --exclude 7zip.7zip
valencermm endpoint required-apps <endpoint>
valencermm endpoint required-apps <endpoint> --clear
```

`--exclude` replaces the Endpoint's exclusions, `--clear` empties them and without either flag the command only shows them (`--json` works as for `env required-apps`). The same limits as for the list apply, and each change has an entry in the Audit log. A change counts at once, with no Agent reconnect. The Agent still checks excluded ids, and `valencermm endpoint show` lists them as **required applications excluded**.

### Required applications in the web UI

**Environment list:** on the Environment's page, **Policy** tab, **Required applications** shows the list. Edit the winget ids (separated by spaces or commas) and press **Save**; the limits above apply and the Server's error shows under the field. Saving an empty field clears the list.

**Overview:** when the Environment has a list, its **Overview** tab shows how many Endpoints are missing a Required application (for example "3 Endpoints missing a Required application"). An Endpoint missing several counts once, and applications the Endpoint excluded or that an active Hold covers do not count: it is the same rule as the *Behind* reason. Linux Endpoints are not counted. The line is not shown when there is no list.

**Endpoint:** a Windows Endpoint whose Environment has a list shows **Required applications** on its Software tab, with each id's state (*present*, *missing*, *unknown* or *not yet checked*) and the marks *excluded* and *held* (an active winget Hold on the Endpoint or its Environment). **Install missing** asks you to confirm, then starts one install of the ids that are *missing*, not excluded and not held; it is off when there are none or the Endpoint is offline or revoked. It is the only way an install you start yourself touches Required applications, and it shows in the Software installs list. **Excluded applications** edits the Endpoint's exclusions the same way as the list; **Save** with an empty field clears them.

**Uninstall warning:** when an id you uninstall, from the Endpoint's Software tab or across an Environment, is on the Environment's list (in any letter case), the confirmation says it is a Required application and will be reinstalled in the next window when **Software updates** is on.

## Automatic Software updates

An Update policy with **Software updates** on (see [Patching](patching.md)) installs each Windows Endpoint's Software updates, and its Required applications reported missing and not excluded (see [Required applications](#required-applications)), at the start of its window, before the Updates. The install is requested by `policy`, Holds apply, and it shows in the same lists and in the Audit log as any other. Failures, including *removed*, show only in the install's history. When the window closes first, the Server cancels the install (a cancel the Endpoint could not take is tried again once it can, and an accepted one that did not reach it is sent again when its Agent reconnects, as above), and what was cancelled is tried in the next window.

## Install across an Environment

You can start the same install on every Endpoint of an Environment. You need access to the Environment, as for Run on Environment.

In the web UI, open the Environment's overview and find **Install software**. Enter winget ids (one per line, or separated by spaces or commas), or tick **Upgrade all** to install what each Endpoint's Software updates list shows. Select **Install…**, check the Environment and the number of Endpoints, and confirm. The result lists each Endpoint with its outcome. A started Endpoint's hostname links to its Software tab. **Install another** starts over.

The same applies here: focus moves to the **Install** or **Uninstall** confirm button, then to the results heading after you confirm, and the sent and skipped summary is announced to screen readers. **Cancel** returns focus to the ids field.

```sh
valencermm software install --environment prod Git.Git 7zip.7zip
valencermm software install --environment prod --all
```

With `--environment` (a name or id) every argument is an id, so give ids or `--all`, not both. The same id rules and the 50-id limit apply, and are checked once before any Endpoint is touched: a bad id starts nothing. There is no `--wait`; follow a started install with `valencermm software installs <endpoint>`.

Each Endpoint has its own outcome: **started**, **skipped (offline)**, **not available**, **rejected (busy)**, **held** (a Hold covers every id, so nothing was sent), or, with `--all`, **nothing to install**. The command prints a table with the Endpoint, its outcome and, for a started install, the install id. A refusal is not an error: the command exits 0 whenever the Server handled the request. Every started install has its own entry in the Audit log.

Linux Endpoints are included, so an Environment can mix both. What each Endpoint shows:

- **Linux, valid package names** (such as `htop`): **started** when Online, at protocol version 9 or later and not busy; **not available** with an older Agent, **skipped (offline)** when Offline, **rejected (busy)** while an Update Install runs.
- **Linux, an id that is not a package name** (such as `Git.Git` or one with uppercase letters), **Upgrade all**, or a **Version** (with or without Hold): **not available**. The record is stored and nothing is sent; the other Endpoints still run. Upgrades are Updates, see [Patching](patching.md).
- **Windows**: as above, whatever the ids. A Linux-style name such as `htop` is sent as a winget id, and the Agent reports it not found.

Linux installs never read or create Required applications or Holds.

## Upgrade an application everywhere it is behind

Upgrade one application on every Endpoint that has a Software update for it. In the web UI, use **Upgrade on these Endpoints** in a [grouped search](#search-software-updates-across-endpoints). In the CLI:

```sh
valencermm software install --upgrade Git.Git --environment prod   # in one Environment
valencermm software install --upgrade Git.Git --everywhere         # in every Environment you can access
```

`--upgrade` takes one exact winget id (upper and lower case matter) and either `--environment` or `--everywhere`. It picks the Endpoints whose last reported winget list has that id, and starts without asking. It cannot be combined with other ids, `--all` or `--wait`. If no Endpoint you can access lists the id, it says so. A Server too old for `--upgrade` refuses and starts nothing.

The outcomes are the same as for [Install across an Environment](#install-across-an-environment), with the same table and exit code, and:

- **held**: a [Hold](patching.md#hold-packages-back) covers the id on that Endpoint. Nothing was sent.
- **access to the Environment was lost**: you lost access (your role, your membership of the Environment, or your account) while the run was in progress. The Server reads your access again before each Endpoint and, from the first loss, sends to no more Endpoints. They are shown by id, and nothing is recorded, audited or sent for them. Endpoints already sent keep their results.
- **refused (no access or deleted)**: only from the web UI's list. You lost access to the Endpoint after the search, or it was deleted. It is shown by id, and nothing is recorded or sent for it.

"Already up to date" is not an outcome here: if the update has gone since the last report, the install still starts, and its result on the Endpoint's **Software** tab (or in `valencermm software installs <endpoint>`) says already up to date. An application removed since then is installed again.
