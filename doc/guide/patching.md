# Patching

Pending Updates, installing them by hand or on a schedule, keeping packages back with Holds, and Compliance. Patching works on Linux (apt, dnf) and Windows Endpoints; macOS Endpoints report no Updates (their [Homebrew Software updates](software.md#software-updates-on-macos) are reported, not installed, and never count towards Behind).

## See pending Updates

The Agent reports its pending Updates, security ones marked. A [list over 1 MiB](software.md#installed-software) is not sent: the last list stays, and the Updates tab and `valencermm updates list` warn "The Agent's last list was too large to send (over 1 MiB).", with the date of the list shown. `valencermm updates list --json` still prints its array on stdout, and prints the warning to stderr. **Check now** then reports that the check did not work; on macOS, which has no pending Updates, it does so for an oversized Homebrew list.

**Check now** fails at once as Offline if the Endpoint disconnects or its Agent reconnects during the wait.

**Web UI:** the Endpoint's **Updates** tab.

**CLI:**

```sh
valencermm updates list web-01      # security Updates first
valencermm updates check web-01     # refresh package metadata and re-check now (Online only)
```

On Windows, Check now also re-checks the Software updates ([Software](software.md)). On macOS it re-checks Homebrew's Software updates and says that macOS reports no Updates; on a Mac without Homebrew, or when the Homebrew check fails, it reports that the check did not work.

## Install Updates on one Endpoint

Installing a package by name on a Linux Endpoint is a Software install, not an Update; see [Linux](software.md#linux).

**Web UI:** on the **Updates** tab, click **Install**, choose **All pending Updates** or **Security Updates only**, and a reboot choice:

- **Don't reboot**
- **Reboot if required**: only when the Endpoint reports it needs one.
- **Always reboot**: about a minute after the install, even if nothing was installed.

The **Update Installs** list below shows each install's state, results and reboot state.

**CLI:**

```sh
valencermm updates install web-01 --security --reboot if-required --wait
valencermm updates installs web-01
```

`--wait` waits for the end and exits 0 only if the install succeeded. If an Endpoint does not come back within 30 minutes of a reboot, a *not back after reboot* Alert opens.

Each time an Agent connects it reports the installs it knows. An Update Install that is Requested or Running, that the Agent does not list and that was requested over an earlier connection, ends as **Lost** (`lost` on the command line): the Agent has no record of it, so it never ran it or its outcome is unknown. It is never shown as succeeded, it frees the Endpoint, and a real outcome the Agent sends later replaces it. In a scheduled window it counts as *interrupted*, and the window then runs normally rather than as *missed (busy)*. While an Agent cannot read its install record it refuses new Update Installs as busy. A damaged record clears at a later connection, and its install then ends as Lost; a record that cannot be read at all, for example because of a permission problem, needs the file fixed on the Endpoint. An Agent older than protocol 7 sends no report: update it to a version that reports, and an install stuck as Requested or Running ends the next time it connects.

## Schedule installs with an Update policy

Each Environment can have one Update policy: on which days, from what time and for how long Updates may install. During each window the Server starts one Update Install on every Online Endpoint of the Environment, retrying busy ones every 15 minutes. It skips an Endpoint that is connected but is not taking messages, like an Offline one, and tries again on the next pass (every minute) while the window is open. Times are in each Endpoint's own timezone; the policy's timezone is used for Endpoints that report none. The Server opens at most one scheduled run per Endpoint per local date, whatever timezone the Endpoint reports; a start time changed on a day that already had a run applies from the next day.

**Web UI:** the Environment's **Update policy** tab shows the next window (the earliest window that will run for at least one Endpoint, skipping for each Endpoint a date it already ran on), the last window's results and the one in progress, above a form for the whole policy: on or off, days, start time, length (1 to 8 hours), all or security Updates, reboot (never or if required), timezone, **Software updates** and the Compliance thresholds. From an Endpoint, **Edit policy** on its **Scheduled patching** tab opens this tab.

**CLI:**

```sh
valencermm env policy show "Home"
valencermm env policy set "Home" --days tue,thu --start 02:00 --length 3 --security --reboot if-required
valencermm env policy set "Home" --days tue,thu --start 02:00 --length 3 --software-updates on
valencermm env policy set "Home" --days tue,thu --start 02:00 --length 3 --off   # keep it, but off
```

`set` replaces the days, start, length, selection and reboot, and turns the policy on unless `--off`. The timezone, `--software-updates on|off` and the Compliance thresholds keep their stored values unless you give them.

**Endpoint's next window.** An Endpoint runs at most once per local date, so its next window (Scheduled patching on the Endpoint page, `next window` in `valencermm endpoint show`) skips a date that already has a run. After you move the start time later on a day that already had a run, it shows the first window on a later date. The Environment's next window (Update policy tab, `next window` in `valencermm env policy show`) applies the same rule to every Endpoint and shows the earliest window that will run for at least one of them.

**Software updates.** With **Software updates** on (off by default), the Server first installs the Endpoint's [Software updates](software.md) and its [Required applications](software.md#required-applications) reported missing and not excluded in each window, in one install requested by `policy` (Holds apply), and starts the Update Install on the first pass after that install ends, whatever its results. It starts only when at least 30 minutes of the window are left, the Endpoint is Windows with a known, Software updates list or a missing Required application (so the Software updates list may be empty) and its Agent can cancel an install; otherwise the Update Install starts as usual. A busy Endpoint is tried again after 15 minutes. The setting is read when the window opens. When the window closes while the Software install is still running, the Server cancels it (the application running finishes; the rest is tried in the next window), and the Update Install is not started. A window used up by the Software install counts as *missed (busy)*, so choose a longer window.

## Hold packages back

A Hold keeps matching Updates from being installed, by hand or by the policy, on one Endpoint or a whole Environment, until it is removed or expires. Installs report held Updates as *held*, and Updates that would pull in a held package as *blocked by hold*; neither counts as a failure.

Holds are managed from the CLI, except that a pinned install can create one of a winget application once it succeeds (see [Install a pinned version](software.md#install-a-pinned-version)):

```sh
valencermm updates hold add --environment "Home" --os apt --match 'linux-image-*' --note "kernel freeze until the 20th" --until 2026-12-20
valencermm updates hold add --endpoint web-01 --os windows --match KB5034441 --note "breaks the recovery partition"
valencermm updates hold add --environment "Home" --winget-id Mozilla.Firefox --note "wait for the 2.0 review"
valencermm updates holds --environment "Home"
valencermm updates hold remove <id>
```

`--match` is a glob (`*`, `?`) for apt and dnf, or a KB number for Windows. `--winget-id` holds one winget application by its exact id (any case, no wildcards) and replaces `--os` and `--match`; `updates holds` lists it with os `winget`. A winget Hold only affects Software installs (see [Install or upgrade software](software.md#install-or-upgrade-software)), never Updates, and the other Holds never affect Software installs.

## Compliance

The Server rates each Linux and Windows Endpoint:

- **Compliant**: up to date by the policy's thresholds.
- **Behind**: a security Update (not held) has been pending longer than `behind_days` (default 14), the Update list is older than `stale_days` (default 7), or the Endpoint missed `behind_windows` scheduled windows in a row (default 2), or its last scheduled run failed, or a [Software update](software.md#software-updates) (not held by a winget Hold) has been pending longer than `software_behind_days` (default off), or a [Required application](software.md#required-applications) is missing (not excluded, not held by a winget Hold; no grace period, whatever the policy's Software updates setting).
- **Unknown**: it never reported Updates, or its last check failed without a reason.

Compliance is a column and filter on **Endpoints**, a section on each Endpoint's **Overview**, and `--compliance` on `valencermm endpoint list`. A Behind Endpoint opens a *behind* Alert. Change the thresholds with the policy (`--behind-days`, `--behind-windows`, `--stale-days`, `--software-behind-days`, or the policy form).

**Software updates and Compliance.** `--software-behind-days <S|off>` (1 to 3650, or `off`, the default; the policy form's *Days a Software update may stay pending before the Endpoint is Behind*, empty is off) makes an Endpoint Behind when one of its Software updates has been listed for more than S days. The Server counts from the first report that listed the application; a newer available version of the same application does not restart the count, but an application that leaves the list and returns starts again. Applications under a winget [Hold](#hold-packages-back) do not count. Only Windows Endpoints with a known Software updates list can be Behind for this reason (Homebrew's never count), and it does not depend on the **Software updates** install setting. Behind then opens the usual *behind* Alert. Updates that are listed when you upgrade the Server count from the upgrade.
