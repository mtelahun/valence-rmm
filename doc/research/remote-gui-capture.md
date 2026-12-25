# Screen capture and separate desktops, per OS

Research date: 2026-12-25. Agent source read at `valence-rmm` `origin/main` `1e2127a` (0.5.0).

Tags: **[verified]** the page, source file or command output was opened this session. **[inference]** follows from verified facts but no source states it. **[estimate]** judgement, not measured. **[unverified]** from search summaries, blocked pages or general knowledge. Nothing here was prototyped. Licence readings are engineering readings, not legal advice.

Modes: **Console Takeover** shows the signed-in person's real desktop. **Private Desktop** is a separate desktop that leaves their screen alone. A signed-in person is always notified in both.

## Summary

1. **Build Console Takeover first, on Windows.** It has a documented path from Windows 10 / Server 2016 up: a helper in the target session using DXGI Desktop Duplication. It gives dirty rectangles, and a SYSTEM process may read the logon and UAC desktops.
2. **The Agent service cannot capture by itself on any OS.** Windows services sit in Session 0, where the output enumeration that capture needs fails. macOS daemons may not use the window server. Wayland capture goes through the user's session. Every OS needs a per-session helper, which the Agent does not have today.
3. **macOS and Wayland put an OS approval in front of Console Takeover.** On macOS a person must grant Screen Recording; a management profile cannot grant it. On Wayland the portal shows its own dialog. "Notify only" therefore cannot be promised there.
4. **Private Desktop is not one feature across OSes.** Supported routes exist on Windows Server (an RDP session, normally two at most) and on Linux (a headless session). No supported route was found for Windows client editions with someone signed in, or for a third-party product on macOS.
5. **A Private Desktop is a separate sign-in session on every route found.** Whose account it runs as, and where the credentials come from, is the main open product decision.
6. **When nobody is signed in,** Windows can show the logon screen. Linux and macOS have no proven general route to the login screen.

### The Agent today

- Windows service `valencermm-agent`: `OWN_PROCESS`, auto-start, LocalSystem. It accepts only STOP and SHUTDOWN controls. [verified: `valencermm-agent/src/service.rs`]
- Linux: a systemd system unit with no `User=`, so root. macOS: a LaunchDaemon in the `system` domain. [verified: `service.rs`]
- Work that must outlive the Agent already runs apart from it: `systemd-run` transient units on Linux, `schtasks` tasks as SYSTEM on Windows, and a hidden `software-install-run <id>` subcommand of the same binary. [verified: `software_install.rs`, `software_install/linux.rs`, `update_install.rs`, `update_install_windows.rs`, `main.rs`]
- No code launches a process into a user's session. [inference: searches for session, token and LaunchAgent calls found none]

**What to reuse:** a hidden subcommand of the same binary (for example `desktop-helper`) fits the existing pattern. New work is launching it in the right session, a local channel between Agent and helper, and session-change events. The `windows-service` crate already in use has a `SESSION_CHANGE` control flag. [verified]

## Capability table

"Yes" means a documented mechanism exists, not that it was tested.

| OS | Mode | Someone signed in | Nobody signed in |
|---|---|---|---|
| Windows 10/11 | Console | **Yes.** Desktop Duplication from a helper in their session. | **Yes, prototype first.** Logon desktop, SYSTEM helper in the console session. |
| Windows 10/11 | Private | **No supported option for this product.** See "Private Desktop on Windows". | Not needed; use Console on the logon screen. |
| Windows Server, Desktop Experience | Console | **Yes**, for the console session. Capture inside a connected RDP session is [unverified]. | **Yes, prototype first**, if the machine has a display output. |
| Windows Server, Desktop Experience | Private | **Yes, with limits.** Loopback RDP session, valid account, two sessions without the RDS role. | Same. |
| Windows Server Core | Both | No standard GUI installed; use the remote shell. | Same. |
| Linux, X11 session | Console | **Yes.** X11 capture with XDamage. | Display-manager dependent; not recommended. |
| Linux, Wayland session | Console | **Yes, after the OS dialog.** Portal plus PipeWire. | **No supported general option** for the greeter. |
| Linux, GNOME with GDM (recent) | Private | **Yes, prototype first.** Headless GNOME session for a named user. | Same. |
| Linux, other desktops | Private | **Partly.** Xvfb or xrdp with an X11 desktop, or a wlroots compositor. | Same. |
| Linux, no desktop installed | Both | Nothing to show; use the remote shell. | Same. |
| macOS | Console | **Yes, after a person grants Screen Recording.** ScreenCaptureKit. | **Unproven.** Pre-login agents are documented; capture from one is not confirmed. |
| macOS | Private | **No supported third-party option found.** Apple's own Remote Desktop has one. | Same. |

## Windows

### Services, Session 0 and the helper

- Services run in Session 0 and cannot interact with a user directly since Windows Vista. [verified: S1]
- Microsoft documents two routes: `WTSSendMessage` for a dialog in the user's session, and `CreateProcessAsUser` to run a GUI helper there, talking to the service over IPC such as named pipes with a tight ACL. [verified: S1]
- `WTSQueryUserToken` returns the signed-in user's token for a session. The caller must be LocalSystem with `SE_TCB_NAME`. [verified: S2]
- `CreateProcessAsUser` starts the process in the session named in the token. For a visible window, set `lpDesktop` to `winsta0\default`. [verified: S3]
- `IDXGIAdapter::EnumOutputs` returns `DXGI_ERROR_NOT_CURRENTLY_AVAILABLE` in a Session 0 process, so the service itself cannot start Desktop Duplication. [verified: S4]

**Use two helpers in the target session** [inference]:

| Helper | Runs as | Does |
|---|---|---|
| Notice | The signed-in user (`WTSQueryUserToken`) | Prompt, banner, "End session" button |
| Capture | SYSTEM, token moved to the session with `SetTokenInformation(TokenSessionId)` | Capture and encode, including logon and UAC desktops |

`TokenSessionId` can be set by a caller with the "act as part of the operating system" privilege. [verified: S5] Microsoft warns against LocalSystem processes creating windows on the interactive desktop, because any program there can interact with them. [verified: S1] So the capture helper must create no windows, and all UI belongs to the user-level helper.

### Choosing a capture API

| | DXGI Desktop Duplication | Windows.Graphics.Capture (WGC) |
|---|---|---|
| Minimum | Windows 8 / Server 2012 [verified: S6] | Capture by monitor handle: Windows 10 1903 [verified: S8]. Excludes Server 2016 and 2019 [inference] |
| Consent UI | None described on the pages read; none expected [inference] | System picker is the standard flow [verified: S7] |
| Indicator | None described on the pages read, so our banner is the only one [inference] | Yellow border drawn by the system [verified: S7] |
| Border removal | n/a | Needs user consent, a package capability and build 20348 or later [verified: S9] |
| Changes | Dirty rectangles and move rectangles [verified: S10] | Dirty regions, documented for build 26100 and later [verified: S11] |
| Cursor | Separate position and shape, or already drawn in; both must be handled [verified: S10] | In or out of the image, switchable from Windows 10 2004 [verified: S12] |
| Monitors | One duplication per output, no built-in sync [verified: S6] | One item per monitor or window |
| Secure desktop | LOCAL_SYSTEM only [verified: S6] | Not documented on the pages read |

**Choose Desktop Duplication.** It is the only one of the two that covers the whole supported range. WGC's border fits the product's "always a notice" rule and is a reasonable later option; if it is used, leave the border on.

Behaviour to handle:

- At most four processes per session may duplicate at once by default (`NOT_CURRENTLY_AVAILABLE`). [verified: S6]
- A disconnected session returns `SESSION_DISCONNECTED`. [verified: S6]
- Desktop switches and mode changes need the duplication to be recreated; Microsoft names `EVENT_SYSTEM_DESKTOPSWITCH` and `WM_DISPLAYCHANGE` as the signals. [verified: S6]
- Rotated displays deliver an un-rotated surface; the client must rotate it. [verified: S10]
- GDI `BitBlt` is a documented fallback for whole-screen images [verified: S13]. It reports no changes, so the helper must compare tiles, at a higher CPU cost [estimate].

### Secure desktop and logon screen

- The interactive window station has three default desktops: Default, ScreenSaver and Winlogon. Only one is active. Windows switches to Winlogon for sign-in, Ctrl+Alt+Del and UAC prompts. [verified: S14]
- Winlogon's access list includes LocalSystem but not ordinary applications. [verified: S14]
- `OpenInputDesktop` and `SetThreadDesktop` are the documented calls to follow the active desktop. [verified: S15] Using them from a SYSTEM helper to follow switches is an [inference] to prototype.
- Leave the UAC secure desktop on. Microsoft recommends it. [verified: S16]
- The notice helper cannot show its banner on Winlogon, because it runs as the user. The banner disappears during UAC and lock. [inference]

### Headless servers

- With no output, `EnumOutputs` reports `DXGI_ERROR_NOT_FOUND` and there is nothing to duplicate. [inference from S4]
- Virtual machines normally present a virtual display; physical servers without a monitor may present none. [unverified]
- An Indirect Display Driver could add a monitor, at the driver cost below. Until then report "no display available" and offer Private Desktop or the shell.

### Private Desktop on Windows

**1. Loopback RDP session: supported on Server, recommended there.** The Agent acts as an RDP client to the machine's own Remote Desktop service and relays the result.

- Without the RD Session Host role, the default connection allows two simultaneous remote connections. [verified: S17, a 2008 R2-era page] That these need no RDS CAL is [unverified]; current sources were search summaries only.
- With the role, each user or device needs an RDS CAL, with a 120-day grace period. [verified: S18] Routing many Operators through one relay should not be assumed to reduce that count. [inference]
- Signing in as the person already signed in may reconnect to their session instead of making a new one. [unverified] If so, a separate account is a requirement, not a preference.
- It needs a real Windows account with permission to sign in through Remote Desktop, and Remote Desktop must be enabled. That is a customer setting; the Agent should not switch it on silently.
- Whether loopback works on every supported Server version is [unverified].

**2. Windows 10/11 with someone signed in: no supported option.**

- Remote Desktop hosting exists on Pro and Enterprise; Home is excluded. [verified: S19]
- The Windows 11 OEM terms license the software "for use by one person at a time". [verified: S20] Volume licensing terms also allow only one user at a time. [verified: S21] An Operator working beside the signed-in person conflicts with both. [inference]
- That an RDP sign-in displaces the console user on client editions is widely known but was not opened here. [unverified]
- Patching the session limit is out of scope and unsupported.

The same OEM terms permit remote assistance to share an active session without extra licences, but restrict other remote access by people who are not the licensed user. [verified: S20] Console Takeover fits the first clause. Unattended access to a client PC may fall under the second, so **ask for a licence review**.

**3. Child sessions: documented, but a poor fit.** Windows 8 / Server 2012 and later support one loopback child session per machine. It is created from inside the user's session with the Remote Desktop ActiveX control, signs in as the *same user*, cannot be locked, and ends with the parent session. [verified: S22] The Operator would hold the person's own identity and files. Do not build on this without a separate product decision.

**4. Indirect Display Driver (IddCx): another monitor, not another session.**

- A normal (console) driver adds a monitor to the existing desktop. The signed-in person's windows and pointer can move onto it. [verified for the monitor: S23; consequence inference]
- A remote-session driver exists, but Windows only loads it for a session created by the remote desktop stack, and it must be part of a full Remote Desktop protocol provider. [verified: S24] That is a large product in itself.
- Signing: a shipped driver should pass HLK testing. Microsoft offers attestation signing for testing only, on Windows 10 and later desktops, and Server 2016 and later load only HLK-tested drivers. An EV certificate and Partner Center account are needed. [verified: S25]

**5. `CreateDesktop`: not a Private Desktop.** It creates a desktop object in the caller's window station, within the same session. [verified: S26] Only the active input desktop is visible and receives input. [verified: S14] No documented way was found to capture or drive an inactive desktop as a full session. Do not use it.

## Linux

### Where distributions are

- Ubuntu 25.10 removed the "Ubuntu on Xorg" session. [verified: S27] The Ubuntu 26.04.1 machine used for this research has GNOME Shell 50.1, only a Wayland session, and no `/usr/share/xsessions`. [verified locally]
- Fedora has an approved change, targeting Fedora 43, that removes the GNOME X11 packages. [verified: S28] Mutter's changelog records the X11 backend being dropped. [verified: S29]
- Red Hat announced removal of Xorg and all other X servers except Xwayland from RHEL 10. [verified: S30]
- Plasma 6.8 no longer starts X11 sessions; KDE supports the older Plasma X11 session into early 2027. [verified: S31]
- Debian 13 ships GNOME 48 and Plasma 6.3 [verified: S32], both before those removals. X11 also remains on Xfce, Cinnamon, MATE and older LTS releases. [unverified]

X11 is simple and shrinking. **Wayland support is required for a useful Linux release.**

### Console Takeover on X11

- MIT-SHM moves images through shared memory instead of the X connection. [verified: S33] DAMAGE reports changed regions at several levels of detail. [verified: S34] XFixes returns the current cursor image and its changes. [verified: S35]
- RandR gives the monitor layout. [unverified]
- X11 has no consent dialog or indicator, so ours are the only ones. [inference]
- The helper should run as the session's user, with that session's `DISPLAY` and authority file. [inference]

### Console Takeover on Wayland

- The ScreenCast portal's `Start` normally shows a dialog where the person picks what to share. Streams arrive through PipeWire. [verified: S36] The RemoteDesktop portal does the same for keyboard and pointer. [verified: S37]
- Persistence can be requested: none, while the application runs, or until revoked. A restore token works once and is replaced each time. If it cannot be restored, the person is asked again. [verified: S36, S37]
- Several monitors can be requested. The cursor can be hidden, embedded or sent as metadata. [verified: S36]
- PipeWire buffers define video-damage and cursor metadata. [verified: S38] Whether each compositor fills in damage is [unverified]; keep a tile comparison as fallback.

**Product constraint:** the first session on a Wayland machine always needs the person to answer the OS dialog. "Notify only" can apply only after they chose to let the permission persist. The portal dialog can stand in for the first prompt, but our notice must still name the Operator.

**Mechanisms not to use for this:**

- Mutter's own ScreenCast D-Bus API is marked private, with no compatibility promise. [verified: S39]
- KMS capture reads the scanout buffer and needs DRM master or `CAP_SYS_ADMIN`. [verified: S40] A root Agent could do it, but it goes around the compositor's consent and indicator, gives no change events, and may return buffers the CPU cannot read. Do not use it in a signed-in session.

### Nobody signed in

- logind reports each session's class, including `greeter`, and its type (`x11`, `wayland`, `tty`). [verified: S41] The Agent can use this to decide whether anyone is signed in.
- No supported, display-manager-independent way to capture a Wayland greeter was found. GNOME's answer is Remote Login, which gives a *remote* GDM sign-in screen rather than the physical one. [verified: S42]
- KRDP needs a signed-in session. [verified: S43]

So on Linux, offer Private Desktop when nobody is signed in, not Console Takeover.

### Private Desktop on Linux

| Option | What it gives | Notes |
|---|---|---|
| `gnome-headless-session@<user>.service` | A headless GNOME session through GDM | Shipped by GDM and present on Ubuntu 26.04. [verified: S44, locally] GNOME 50 improved remote login to it. [verified: S45] |
| gnome-remote-desktop | RDP access to assistance, single-user headless and GDM remote-login modes | GPL-2.0-or-later. [verified: S46] Use only as a separate process over RDP. |
| xrdp with xorgxrdp | New X11 sessions over RDP | xrdp is Apache-2.0, xorgxrdp X11 licence. [verified: S47] Needs an X server, so not RHEL 10. |
| Xvfb with an X11 desktop | A framebuffer X server with no display hardware | [verified: S48] Same X11 limit. Easy to capture with the X11 code above. |
| wlroots compositor, headless backend | A Wayland session with virtual outputs | The backend is documented. [verified: S49] `ext-image-copy-capture-v1` captures outputs and cursors. [verified: S50] Bare window manager, not the user's usual desktop. |
| KWin `--virtual` | Plasma compositor on a virtual framebuffer | The option exists in source. [verified: S51] Full Plasma sessions this way are [unverified]. |

**Recommended:** start the headless GNOME session and connect to it through gnome-remote-desktop on loopback; use Xvfb or xrdp where an X11 desktop is installed. Two cautions:

- gnome-remote-desktop closes the connection unless the client supports the RDP Graphics Pipeline. [verified: S52] IronRDP offers those codecs as library parts rather than as finished client decoding. [verified: S53] This may be real work.
- Ubuntu 26.04's `grdctl` offers RDP only, so VNC is not a way around that there. [verified locally]

A headless session runs as a named local user. Root can start the GDM unit; whether a second session works for someone already signed in graphically is [unverified]. Prefer a dedicated support account.

## macOS

### Console Takeover

- ScreenCaptureKit is Apple's capture framework, from macOS 12.3. [verified: S54, S55] The person must grant screen recording first, and Apple recommends its own content picker. [verified: S54]
- Each frame carries dirty rectangles covering redrawn and moved areas. [verified: S56] `showsCursor` puts the cursor in the image. [verified: S57] No separate cursor-shape feed was found, so browser-side cursor drawing is [unverified]. Displays are listed individually. [verified: S58]
- `CGDisplayStream` is deprecated. [verified: S59] Apple's notes warn that it causes extra consent alerts (macOS 14) and system alerts (macOS 15). [verified: S60] Do not use it.
- A LaunchDaemon may not connect to the window server; a LaunchAgent may. [verified: S61] The capture helper must therefore be a LaunchAgent.

### Permission and management profiles

| Question | Answer |
|---|---|
| Can a profile grant Screen Recording? | **No.** It can only deny it. [verified: S62] |
| What can a profile do? | Let a standard user approve it without an administrator (`AllowStandardUserToSetSystemService`). [verified: S62] |
| Is approval periodic? | Press reports describe a monthly reminder since macOS 15. [unverified] Apple's 15.1 notes say people see fewer dialogs for apps they use regularly and have accepted. [verified: S60] Behaviour on macOS 26 and 27 was not confirmed. |
| Can an organization change the reminder? | Apple documents a management restriction for it, macOS 15.1 and later, delivered only by device management. [verified: S63] That is the customer's decision. The Agent must not set it, and our own notice stays. |
| Is there an entitlement for this kind of product? | **Persistent Content Capture**, for VNC-style apps, granted by Apple on request. [verified: S64] Its effect on reminders is [unverified]. |

**Product constraint:** the first session on each Mac needs a person at the Mac to approve. Unattended Macs that were never approved cannot be viewed. Show "Screen Recording not granted" as an Endpoint state. The helper should be a signed app with a stable identity, so that approval survives updates. [unverified]

### Login window

- A LaunchAgent with `LimitLoadToSessionType` set to `LoginWindow` runs before sign-in. With both `LoginWindow` and `Aqua`, the first instance ends at sign-in and a second starts. [verified: S61] Apple published a sample for this, now archived. [verified: S65]
- Whether ScreenCaptureKit works there, and how permission is evaluated, is [unverified]. Apple's forum threads on the subject are behind a bot check and were not opened. **Prototype this before promising it.**

### Private Desktop

- Apple Remote Desktop can connect to a **virtual display** showing the desktop of the account used to authenticate, while another signed-in person continues uninterrupted. [verified: S66] This is Apple's product; no public API for third parties was found.
- Apple's High Performance screen sharing does not fit. When authenticated as the signed-in user it blanks the Mac's displays and nobody else can use the Mac. It needs Apple silicon and macOS 14. [verified: S67]
- `CGVirtualDisplay` is not a public API, according to search summaries of Apple's forums and a package that wraps it. [unverified: threads not opened] It would add a display, not a session. [inference] Do not use it.

**Result: no supported Private Desktop on macOS.** Administrators can use Apple's own tool.

## Showing the prompt and banner

### What the OS itself shows

| OS and method | Consent the OS requires | Indicator the OS draws |
|---|---|---|
| Windows, Desktop Duplication | None [inference] | None [inference] |
| Windows, WGC | System picker in the standard flow [verified: S7] | Yellow border [verified: S7] |
| Linux, X11 | None [inference] | None [inference] |
| Linux, Wayland portal | Dialog, unless a persisted permission is restored [verified: S36] | GNOME and KDE sharing indicators [unverified]. Mutter's interface has an `is-recording` hint for visual feedback [verified: S39] |
| macOS, ScreenCaptureKit | Screen Recording permission [verified: S54] | Menu bar recording indicator [unverified] |

These belong to the OS and stay on. They do not name the Operator, so our own notice is needed everywhere.

### What the Agent shows

The Agent must know the notice is on screen before any frame is sent, and must end the session if the notice helper exits.

| OS | Prompt | Banner | Limits |
|---|---|---|---|
| Windows | Notice helper window; `WTSSendMessage` with Yes/No and a timeout as fallback [verified: S68] | Topmost window from the notice helper | Not visible on the lock, logon or UAC desktop [inference] |
| Linux X11 | Helper window in the user's session | Always-on-top window | Window managers can override stacking [inference] |
| Linux Wayland | Helper window, then the portal dialog | Layer-shell surface where supported; otherwise a persistent notification | Layer shell is a compositor extension [verified: S69]; GNOME is not known to support it [unverified] |
| macOS | LaunchAgent window | Floating window or menu bar item from the LaunchAgent | Not shown over the login window by the Aqua agent [inference] |

- Desktop notifications support action buttons, and critical ones should not expire automatically. [verified: S70] That suits a GNOME Wayland banner, but a person can dismiss them, so repeat the notice or keep a visible helper window.
- On Linux, root can reach a user's service manager with `--user --machine=<user>@.host`. [verified: S71]
- On Private Desktop, the notice goes to the signed-in person's session, not the separate one.
- `WTSSendMessage` is enough for a first prompt but cannot provide a banner.

**Edge cases the current rules leave open:**

1. **Signed in but locked, away or disconnected.** The person is still signed in, so the session cannot go unseen, but they cannot answer. Suggested: refuse when the prompt times out, and always show a notice when they return.
2. **Several people signed in** (fast user switching, session hosts). Suggested: the Operator picks a session, and the person in that session is asked. Decide whether others are told.
3. **UAC or lock during a session.** The banner cannot be shown there. Accept this, or pause frames until it returns.

## Rust crates

Version, licence and date are from crates.io on 2026-12-25. [verified] Transitive licences were not audited. Maturity is a judgement from release dates and downloads. [estimate]

| Crate | Version | Licence | Use | Maturity |
|---|---|---|---|---|
| `windows` / `windows-sys` | 0.101.0 | MIT OR Apache-2.0 | DXGI, WTS and token calls | High; by Microsoft |
| `windows-capture` | 2.0.1 (2026-08) | MIT | WGC and Desktop Duplication | Good |
| `dxgi-capture-rs` | 1.2.2 (2026-04) | MIT | Desktop Duplication only | Low use |
| `x11rb` | 0.14.0 (2026-07) | MIT OR Apache-2.0 | SHM, DAMAGE, XFixes, RandR | High |
| `ashpd` | 0.14.3 (2026-11) | MIT | Portals | High |
| `pipewire` | 0.10.1 (2026-08) | MIT | Portal streams; links the system library | Good |
| `reis` | 0.7.1 (2026-07) | MIT | libei input after the portal | Moderate |
| `libwayshot` | 0.10.0 (2026-11) | BSD-2-Clause | wlroots capture | Moderate |
| `screencapturekit` | 12.0.2 (2026-12) | MIT OR Apache-2.0 | ScreenCaptureKit | Active, frequent major versions |
| `objc2-screen-capture-kit` | 0.3.2 (2025-10) | Zlib OR Apache-2.0 OR MIT | Raw bindings | Good |
| `ironrdp` | 0.19.0 (2026-12) | MIT OR Apache-2.0 | Loopback RDP client | Active, pre-1.0 |
| `zbus` | 6.8.0 (2026-12) | MIT | logind and D-Bus | High |
| `tray-icon` | 0.29.0 (2026-12) | MIT OR Apache-2.0 | Tray or menu bar item | High |
| `xcap` | 0.11.0 (2026-12) | Apache-2.0 | Cross-platform; its README marks Wayland recording unsupported [verified: S72] | Screenshots, not streaming |
| `scap` | 0.1.0-beta.1 (2025-08) | MIT | Cross-platform capture | Beta, slow releases |

**Do not link:** `captrs` (AGPL-3.0, last release 2020). Avoid `user-notify` (LGPL-3.0-or-later) in a statically linked binary. Keep gnome-remote-desktop out of process.

No cross-platform crate covers dirty rectangles, sessions and Wayland streaming together. Use the platform crates behind one small internal frame type.

### Relative cost

All [estimate]; none measured.

| Method | Capture CPU cost | Changes from the OS |
|---|---|---|
| Desktop Duplication | Low; the copy from GPU to CPU dominates | Yes |
| WGC | Low | Build 26100 and later |
| GDI `BitBlt` | Medium to high | No |
| X11 SHM with DAMAGE | Low to medium | Yes |
| Portal and PipeWire | Low with DMA-BUF, medium with shared memory | If the compositor supplies it |
| ScreenCaptureKit | Low | Yes |
| Loopback RDP | Medium; decode then re-encode | Yes, as protocol updates |

For JPEG/WebP tiles, encoding will usually cost more than capture, so dirty rectangles matter most. Cap the frame rate and drop stale frames when the relay is slow.

## Recommendation per OS and mode, with phasing

| Phase | Deliver | Why |
|---|---|---|
| 0 | Prototypes 1 to 4 below; request Apple's entitlement; ask for the Windows licence review | External approvals and unknowns set the schedule |
| 1 | **Windows Console Takeover**: notice helper, SYSTEM capture helper, Desktop Duplication with GDI fallback, one monitor at a time | Documented, no driver, covers servers and clients |
| 2 | **Linux Console Takeover**: portal and PipeWire, plus X11 | Same helper pattern; current distributions are Wayland |
| 2 | **macOS Console Takeover**: ScreenCaptureKit LaunchAgent | Needs signing, approval state in the UI, perhaps the entitlement |
| 3 | **Linux Private Desktop**: headless GNOME, then X11 options | Depends on the RDP client prototype |
| 3 | **Windows Server Private Desktop**: loopback RDP | Shares the RDP client with Linux |
| Not planned | Private Desktop on Windows client and macOS; custom display driver | No supported option, or cost out of proportion |

- The UI should show Private Desktop only where the Endpoint reports it can do it. The Agent should report capability with a reason: no display, permission missing, no desktop installed, unsupported edition.
- If Private Desktop must launch on every OS at once, it cannot. Decide this before the GUI tickets are written.

## Unknowns and what needs a prototype

**Prototypes, in order:**

1. **Windows:** a SYSTEM helper that follows Default, Winlogon and UAC desktops with Desktop Duplication, on Windows 10, 11 and Server 2016, including the logon screen with nobody signed in.
2. **Windows:** behaviour on a physical server with no monitor, and in an RDP session.
3. **RDP client:** IronRDP against gnome-remote-desktop and against Windows Server on loopback. Pass only if it works **without H.264 (AVC)**: gnome-remote-desktop source handles both AVC and RemoteFX Progressive [verified: S52], and the project allows no H.264 dependency.
4. **macOS:** ScreenCaptureKit from a LaunchAgent in Aqua and in LoginWindow, on macOS 15, 26 and 27; what happens to approval after an Agent update.
5. **Wayland:** restore tokens across reboot and Agent update on GNOME and KDE; behaviour at screen lock; whether damage metadata is filled in.
6. **GNOME Wayland banner:** what stays visible reliably.
7. **CPU cost** of capture and tile encoding on a small VM.

**Product decisions:**

1. Which account does a Private Desktop use, and who supplies the credentials? A dedicated local support account per Endpoint is simplest to audit.
2. What happens when a signed-in person is locked, away or disconnected?
3. Is it acceptable that "notify only" is not available for a first session on macOS and Wayland?
4. Is Private Desktop on Server and Linux only worth building?
5. Who signs the macOS app and any driver? Approvals and Apple's entitlement attach to a signed identity, so builds from source will not carry them. [inference]

**Legal:** Windows client remote-access terms for unattended Operators; RDS CAL needs for relayed Operators.

**Could not verify:** Apple forum threads (bot check); whether administrative RDP sessions need no CAL, from a current Microsoft page; RDP displacing the console user on client editions; the macOS reminder schedule and its state on 26 and 27; WGC on the secure desktop; GNOME's layer-shell support; the sharing indicators drawn by GNOME, KDE and macOS.

## Sources

Opened this session.

**Windows**
- S1 Interactive services: https://learn.microsoft.com/en-us/windows/win32/services/interactive-services
- S2 WTSQueryUserToken: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken
- S3 CreateProcessAsUserW: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw
- S4 EnumOutputs: https://learn.microsoft.com/en-us/windows/win32/api/dxgi/nf-dxgi-idxgiadapter-enumoutputs
- S5 TOKEN_INFORMATION_CLASS: https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class
- S6 DuplicateOutput: https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/nf-dxgi1_2-idxgioutput1-duplicateoutput
- S7 Screen capture (WGC): https://learn.microsoft.com/en-us/windows/apps/develop/media-authoring-processing/screen-capture
- S8 CreateForMonitor: https://learn.microsoft.com/en-us/windows/win32/api/windows.graphics.capture.interop/nf-windows-graphics-capture-interop-igraphicscaptureiteminterop-createformonitor
- S9 IsBorderRequired: https://learn.microsoft.com/en-us/uwp/api/windows.graphics.capture.graphicscapturesession.isborderrequired
- S10 Desktop Duplication API: https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/desktop-dup-api
- S11 DirtyRegionMode: https://learn.microsoft.com/en-us/uwp/api/windows.graphics.capture.graphicscapturesession.dirtyregionmode
- S12 GraphicsCaptureSession: https://learn.microsoft.com/en-us/uwp/api/windows.graphics.capture.graphicscapturesession
- S13 Capturing an image (GDI): https://learn.microsoft.com/en-us/windows/win32/gdi/capturing-an-image
- S14 Desktops: https://learn.microsoft.com/en-us/windows/win32/winstation/desktops
- S15 OpenInputDesktop: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop ; SetThreadDesktop: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setthreaddesktop
- S16 How UAC works: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works
- S17 Remote Desktop for Administration: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc770759(v=ws.11)
- S18 RDS CALs: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license
- S19 Remote Desktop supported configuration: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-supported-config
- S20 Windows 11 OEM licence terms (April 2024): https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-(pre-installed)/UseTerms_OEM_Windows_11_English.pdf
- S21 Windows volume licensing product terms: https://www.microsoft.com/licensing/terms/en-US/productoffering/WindowsDesktopOperatingSystem/EAEAS
- S22 Child sessions: https://learn.microsoft.com/en-us/windows/win32/termserv/child-sessions
- S23 Indirect display driver overview: https://learn.microsoft.com/en-us/windows-hardware/drivers/display/indirect-display-driver-model-overview
- S24 IddCx 1.4: https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iddcx1.4-updates and https://learn.microsoft.com/en-us/windows-hardware/drivers/display/iddcx1.4-updates-for-remote-idds
- S25 Driver signing options: https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings ; policy: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-
- S26 CreateDesktopW: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-createdesktopw
- S68 WTSSendMessageW: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtssendmessagew
- Server Core compared with Desktop Experience: https://learn.microsoft.com/en-us/windows-server/get-started/install-options-server-core-desktop-experience

**Linux**
- S27 Ubuntu 25.10 release notes: https://discourse.ubuntu.com/t/questing-quokka-release-notes/59220
- S28 Fedora Wayland-only GNOME: https://fedoraproject.org/wiki/Changes/WaylandOnlyGNOME
- S29 Mutter NEWS: https://gitlab.gnome.org/GNOME/mutter/-/raw/main/NEWS
- S30 Red Hat on RHEL 10 and Xorg (a plan, published before release): https://www.redhat.com/en/blog/rhel-10-plans-wayland-and-xorg-server
- S31 Plasma 6.8: https://kde.org/announcements/plasma/6/6.8.0/ ; KDE on X11: https://blogs.kde.org/2025/11/26/going-all-in-on-a-wayland-future/
- S32 Debian 13: https://www.debian.org/releases/trixie/release-notes/whats-new.en.html
- S33 MIT-SHM: https://www.x.org/releases/current/doc/xextproto/shm.html
- S34 DAMAGE: https://www.x.org/releases/current/doc/damageproto/damageproto.txt
- S35 XFixes: https://www.x.org/releases/current/doc/fixesproto/fixesproto.txt
- S36 ScreenCast portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html
- S37 RemoteDesktop portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html
- S38 PipeWire buffer metadata: https://docs.pipewire.org/group__spa__buffer.html
- S39 Mutter ScreenCast interface: https://gitlab.gnome.org/GNOME/mutter/-/raw/main/data/dbus-interfaces/org.gnome.Mutter.ScreenCast.xml
- S40 FFmpeg kmsgrab: https://ffmpeg.org/ffmpeg-devices.html
- S41 sd-login: https://www.freedesktop.org/software/systemd/man/latest/sd_session_is_active.html
- S42 gnome-remote-desktop configuration: https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/raw/main/docs/configuration.md
- S43 KRDP: https://raw.githubusercontent.com/KDE/krdp/master/README.md
- S44 GDM headless session unit: https://gitlab.gnome.org/GNOME/gdm/-/raw/main/data/gnome-headless-session@.service.in
- S45 GNOME 50: https://release.gnome.org/50/
- S46 gnome-remote-desktop: https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/raw/main/README.md
- S47 xrdp: https://github.com/neutrinolabs/xrdp ; xorgxrdp: https://github.com/neutrinolabs/xorgxrdp (README and COPYING files)
- S48 Xvfb: https://www.x.org/releases/X11R7.7/doc/man/man1/Xvfb.1.xhtml
- S49 wlroots backends: https://gitlab.freedesktop.org/wlroots/wlroots/-/raw/master/docs/env_vars.md
- S50 ext-image-copy-capture-v1: https://wayland.app/protocols/ext-image-copy-capture-v1
- S51 KWin source: https://invent.kde.org/plasma/kwin/-/raw/master/src/main_wayland.cpp
- S52 gnome-remote-desktop source: https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/raw/main/src/grd-session-rdp.c and https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/raw/main/src/grd-rdp-render-context.c
- S69 wlr-layer-shell: https://wayland.app/protocols/wlr-layer-shell-unstable-v1
- S70 Notification specification: https://specifications.freedesktop.org/notification/latest-single/
- S71 systemd-run: https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html

**macOS**
- S54 ScreenCaptureKit: https://developer.apple.com/documentation/screencapturekit
- S55 SCStream platform data (macOS 12.3): https://developer.apple.com/documentation/screencapturekit/scstream
- S56 dirtyRects: https://developer.apple.com/documentation/screencapturekit/scstreamframeinfo/dirtyrects
- S57 SCStreamConfiguration: https://developer.apple.com/documentation/screencapturekit/scstreamconfiguration
- S58 SCShareableContent: https://developer.apple.com/documentation/screencapturekit/scshareablecontent
- S59 CGDisplayStreamCreate (marked deprecated in the page data): https://developer.apple.com/documentation/coregraphics/cgdisplaystreamcreate
- S60 Release notes for macOS 14, 15 and 15.1: https://developer.apple.com/documentation/macos-release-notes
- S61 TN2083, Daemons and Agents (archived): https://developer.apple.com/library/archive/technotes/tn2083/_index.html
- S62 Privacy preferences profile schema: https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.TCC.configuration-profile-policy.yaml
- S63 Restrictions profile schema: https://github.com/apple/device-management/blob/release/mdm/profiles/com.apple.applicationaccess.yaml
- S64 Persistent Content Capture: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.persistent-content-capture
- S65 PreLoginAgents sample (archived): https://developer.apple.com/library/archive/samplecode/PreLoginAgents/Introduction/Intro.html
- S66 Apple Remote Desktop, control and observe: https://support.apple.com/guide/remote-desktop/apd4f46319e/mac
- S67 High Performance screen sharing: https://support.apple.com/guide/mac-help/mchl1883115d/mac and https://support.apple.com/guide/remote-desktop/apdf8e09f5a9/mac

**Crates**
- S53 IronRDP: https://github.com/Devolutions/IronRDP
- S72 xcap: https://github.com/nashaofu/xcap
- Crate metadata: https://crates.io (API, one request per crate)
