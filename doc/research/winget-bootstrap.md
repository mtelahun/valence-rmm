# Bootstrapping winget on Windows Server 2016/2019 and Server Core

Research for issue #315 (map #293). Earlier finding: winget ships on Windows 10 1809+/11/Server 2025 desktop, not Server 2016 or Core.

## Answer

- **Server 2016: not possible.** winget needs Windows 10 1809 (build 17763) or later, and MSIX is supported only on Windows 10 1709+ and Server 2019 LTSC+. Server 2016 is build 14393.
- **Server 2019 desktop: works but unsupported.** The App Installer MSIX bundle can be provisioned machine-wide, but Microsoft says winget is "not currently supported on Windows Server" (before 2025).
- **Server Core: no Microsoft support, no reliable path.** Microsoft publishes nothing for Core. A community compatibility table reports Server 2019 Core did not work, and Server 2022 Core needed an unendorsed workaround.
- **SYSTEM: the `winget` CLI is not supported as SYSTEM.** Only the `Microsoft.WinGet.Client` PowerShell module is documented for the system context, and then only with applications installed machine-wide. Issue #4422 (SYSTEM support for the module) is open.
- **Offline: possible in principle.** Microsoft publishes the bundle, license and a dependencies zip as release assets, so they can be staged and provisioned without internet. Not documented as a supported scenario.

## Sources and evidence

### Supported platforms (Microsoft Learn)

- winget is documented for "Windows 10, Windows 11, and Windows Server 2025"; "only supported on Windows 10 version 1809 (build 17763) or later". [winget overview](https://learn.microsoft.com/en-us/windows/package-manager/winget/)
- On Server 2025 it ships in App Installer and updates "via Updates". Same page.
- MSIX is supported on Windows 10 1709+ and Windows Server 2019 LTSC and later; Server 2016 is not listed. Without the App Installer app, packages "can be installed via PowerShell". [MSIX supported platforms](https://learn.microsoft.com/en-us/windows/msix/supported-platforms)
- The same page's Server table marks "Force provisioning" as unsupported on Server 2019 and 2022. Its effect on `Add-AppxProvisionedPackage` here is untested.

### Maintainer position (winget-cli)

- denelon (maintainer), Jul 2023: "WinGet is not currently supported on Windows Server"; Store-based servicing "just isn't a reality on Windows Server today" (Jan 2024); winget was in Server 2025 Insider builds by Jul 2024. [Discussion #2361](https://github.com/microsoft/winget-cli/discussions/2361)
- Same thread: `Repair-WinGetPackageManager` (Microsoft.WinGet.Client) can install App Installer and its dependencies. florelis (maintainer): `Add-AppxPackage` registers for the current user, `Add-AppxProvisionedPackage` for all users; App Installer allows one version per device.
- Dec 2021: LTSC 1809/21H2 and Server 2022 "experimental only", not officially supported, because of the long support tail. Server 2016, 2019 and Core not addressed. [Issue #1781](https://github.com/microsoft/winget-cli/issues/1781)

### SYSTEM context

- "As packages can be registered for any user except NT AUTHORITY\SYSTEM ..., the WinGet CLI is not supported in the system context. The Microsoft.WinGet.Client PowerShell module can be used in the system context with applications that are installed machine wide." [Troubleshooting, System Context](https://learn.microsoft.com/en-us/windows/package-manager/winget/troubleshooting)
- Issue #4422 "Add support for SYSTEM account when using Winget PowerShell Module": open, no assignee or milestone; a contributor says winget "was not originally built for use in the SYSTEM context". [#4422](https://github.com/microsoft/winget-cli/issues/4422)
- Machine-wide provisioning is documented: `Add-AppxProvisionedPackage -online -PackagePath <msixbundle> -LicensePath <license> -DependencyPackagePath <VCLibs>`. "After the package is provisioned, the users need to log into their Windows account to get the package registered." So a user must log on once before `winget` exists for that user. [winget-cli troubleshooting README](https://github.com/microsoft/winget-cli/tree/master/doc/troubleshooting#machine-wide-provisioning)

### What to download (winget-cli release v1.30.320, 2026-12-08, via GitHub API)

| Asset | Size |
|---|---|
| `Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.msixbundle` | 219 MB |
| `e53e159d00e04f729cc2180cffd1c02e_License1.xml` | 2.7 KB |
| `DesktopAppInstaller_Dependencies.zip` | 98 MB |
| `DesktopAppInstaller_Dependencies.json` | lists required versions |

`DesktopAppInstaller_Dependencies.json` for this release requires `Microsoft.VCLibs.140.00` 14.0.33519.0, `Microsoft.VCLibs.140.00.UWPDesktop` 14.0.33728.0 and `Microsoft.WindowsAppRuntime.1.8` 8000.616.304.0. The dependency set changes between releases (the repo README mentions only VCLibs), so read the json for the pinned release rather than hard-coding it. The Windows App SDK documents support from "Windows 10, version 1809"; it does not list Server, so the runtime on Server 2019 is unverified. [Windows App SDK](https://learn.microsoft.com/en-us/windows/apps/windows-app-sdk/)

### Recommended bootstrap (Server 2019 desktop, best effort)

1. Stage the release assets and extract the dependencies zip (x64) on the Server via the Agent or a share. This is the offline path.
2. As SYSTEM or admin, run `Add-AppxProvisionedPackage -Online -PackagePath ... -LicensePath ... -DependencyPackagePath <each dependency>`.
3. Because the CLI is not supported as SYSTEM, the Agent should run winget through a logged-on user or use `Microsoft.WinGet.Client`, and treat #4422 as a known gap. The module path needs verifying on a real Server 2019 host.
4. `Repair-WinGetPackageManager -AllUsers` (shown on Microsoft Learn for Windows Sandbox, which also lacks the Store) is the online alternative and needs PSGallery access.

### Not verified (no first-party source found)

- Whether provisioning succeeds on Server 2019 with the current WindowsAppRuntime 1.8 dependency. Third-party reports of `Add-AppxProvisionedPackage` error 0xc1570118 exist (asheroto/winget-install issue #80), not Microsoft sources.
- Server Core behavior; only the community table in Discussion #2361 (jantari, not a maintainer) speaks to it.
- Nothing was tested on a Windows host.

## Implication for the map

Treat winget as available on Server 2025 desktop and Windows 10 1809+/11 only. Server 2016 and Server Core have no supported winget path, so those hosts need another install mechanism or are out of scope. Server 2019 desktop provisioning is a best-effort option with the SYSTEM caveat.
