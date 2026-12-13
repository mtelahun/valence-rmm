# Cancelling a running winget install cleanly

Research for issue #313 (map: #293). Question: when the Agent kills a running
`winget install` / `winget upgrade` process tree, what state is the app left in,
does it differ by installer type, does winget offer a clean stop, and what does
Windows Installer do with an interrupted MSI transaction?

Each claim is marked **[verified]** (read in the cited primary source) or
**[unverified]** (my understanding; no primary source read, test on a real
machine before relying on it).

## Short answer

- **No clean stop exists for a tree kill.** Killing the tree bypasses every
  cancellation path winget has. The result depends on how far the installer got.
- **Plain install, killed:** the app is untouched, half-installed, or fully
  installed, depending on timing and installer type. Nothing guarantees a
  clean outcome.
- **Upgrade that uninstalls first, killed or failed after the uninstall step:
  the app is left removed.** winget has no rollback or reinstall of the old
  version. This is the failure already seen.
- **MSI** is the only type with documented transactional rollback, and only for
  an install that fails inside Windows Installer. What a hard kill of the
  client does to it is not documented in the sources I could read.

## winget behaviour

- Cancellation (Ctrl-C) is reported as `0x8A150005`
  `APPINSTALLER_CLI_ERROR_CTRL_SIGNAL_RECEIVED`; `0x8A15006A`
  `APPTERMINATION_RECEIVED` means a shutdown signal; `0x8A15010C`
  `INSTALL_CANCELLED_BY_USER`. [verified:
  [returnCodes.md](https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md)]
- On cancel, winget stops waiting for the installer and does not terminate it.
  `InvokeShellExecuteEx` polls `WaitForSingleObject(process, 250)` until
  cancelled, then returns an empty result; there is no `TerminateProcess`. The
  caller prints "install abandoned" and terminates with `E_ABORT`. So even
  winget's own Ctrl-C can leave the installer running. [verified:
  [ShellExecuteInstallerHandler.cpp](https://github.com/microsoft/winget-cli/blob/master/src/AppInstallerCLICore/Workflows/ShellExecuteInstallerHandler.cpp)]
  Consistent with user reports of installers surviving Ctrl-C:
  [#346](https://github.com/microsoft/winget-cli/issues/346),
  [#4961](https://github.com/microsoft/winget-cli/issues/4961).
- MSI packages installed by winget go through `MsiInstallProductW`, a blocking
  call with no cancellation handling (progress callback unused, marked TODO).
  [verified:
  [MsiInstallFlow.cpp](https://github.com/microsoft/winget-cli/blob/master/src/AppInstallerCLICore/Workflows/MsiInstallFlow.cpp)]
  Uninstalls use `msiexec.exe /x<ProductCode>`. [verified: ShellExecuteInstallerHandler.cpp]
- winget takes a `CrossProcessInstallLock` around the install. [verified:
  [InstallFlow.cpp](https://github.com/microsoft/winget-cli/blob/master/src/AppInstallerCLICore/Workflows/InstallFlow.cpp)]
  Whether a surviving installer child is covered by it is not established.
  [unverified]
- I found no documented winget "stop" or "abort" switch. The `upgrade` page
  lists none. [verified:
  [upgrade](https://learn.microsoft.com/en-us/windows/package-manager/winget/upgrade)]

## Why an upgrade can leave the app removed

- When the manifest sets `uninstallPrevious`, or `--uninstall-previous` is
  given, winget uninstalls the old version and then runs the new installer.
  [verified: upgrade docs above]
- In the code the uninstall runs before the installer for the EXE family and
  Portable types (`UninstallPreviousPackage`, then `ShellExecuteInstall`).
  MSIX, MSStore, Zip and Font have no uninstall-previous step in that switch.
  If the install then fails, `ReportInstallerResult` just terminates; nothing
  restores the removed package. [verified: InstallFlow.cpp]
- Field reports match: winget-cli
  [#3060](https://github.com/microsoft/winget-cli/issues/3060) (SDK removed,
  new version failed), winget-pkgs
  [#92373](https://github.com/microsoft/winget-pkgs/issues/92373) (uninstall
  not silent; cancelling left two entries), and this repo's #302.
- A kill during the new installer's run, after the uninstall, has the same end
  state as a failure there: old version gone, new one missing or partial.

## By installer type

| Type | After a tree kill |
|---|---|
| MSI | Windows Installer keeps a rollback script and copies of deleted files and, if an install fails, rolls back to the original state by default. Packages can disable rollback. Custom actions that change the system directly may not be reversible. [verified: [Rollback Installation](https://learn.microsoft.com/en-us/windows/win32/msi/rollback-installation), [Rollback Custom Actions](https://learn.microsoft.com/en-us/windows/win32/msi/rollback-custom-actions)] Whether a killed `msiexec` client triggers rollback, or the service finishes or rolls back on its own, is not stated there. [unverified] A leftover in-progress install can make the next one fail with 1618 "another installation is already in progress". [verified: [MsiExec error codes](https://learn.microsoft.com/en-us/windows/win32/msi/error-codes)] |
| EXE (Inno, NSIS, others) | No documented transaction. I read no primary source on rollback for these; assume a kill leaves files and registry half-written. [unverified] |
| MSIX | Not established. The MSIX docs I read cover layout and uninstall, not interrupted deployment. [unverified] |

## Implications for the Agent

1. winget offers no graceful stop, so the timeout kill stays a last resort and
   its outcome must be treated as "state unknown".
2. After any kill or timeout, re-inspect the installed state (for example
   `winget list --id <id>`) before reporting; do not assume "unchanged".
3. For upgrades: avoid `--uninstall-previous` unless needed, since it is the
   one mode that can turn a cancel into a removal. If used, report a failed or
   killed upgrade as possibly-removed and offer a reinstall of the old version.
4. Expect a stale MSI transaction (1618) on the next attempt after a kill, and
   treat it as retryable.
5. To close the [unverified] rows, test on a Windows VM: kill the tree mid-run
   for one MSI, one Inno and one MSIX package, and record the resulting state.
