# Remote desktop: keyboard, pointer and session control per OS

Research date: 2026-12-25. Agent facts are from `valence-rmm` `origin/main` at `1e2127a`.

Tags: **[verified]** the source was opened this session and says this; **[inference]** follows from verified facts but no source states it; **[estimate]** a judgement of effort; **[unverified]** believed or reported, not confirmed. Numbers like [W1] refer to Sources. Nothing here was tested: no input was injected on any machine.

Scope: documented, supported mechanisms only. Where an OS restricts input, that is recorded as a product limit.

## Summary

1. **Every OS needs a helper process in the person's own session.** The service cannot do this work itself. Windows services cannot interact with a user directly [W3], and macOS daemons may not connect to the window server [M8]. On Wayland the consent API is a user-session D-Bus portal. The helper also owns the prompt, the banner and the Stop button. [inference]
2. **Windows is the best first target for Console Takeover.** `SendInput` from a helper in the signed-in session is documented. It cannot reach windows at a higher integrity level, UAC prompts on the secure desktop, or the lock and logon screens. Since January 2026, Windows credential dialogs also ignore remote typing. Those are product limits, not bugs to work around.
3. **Linux Console Takeover should use the RemoteDesktop portal with libei.** GNOME and KDE both implement it. It shows its own consent dialog, which fits the product rule. XTEST covers X11 sessions, but GNOME has dropped its X11 session and Plasma 6.8 drops its own.
4. **macOS is the riskiest target, and it is changing now.** macOS 27 deprecates the PPPC Accessibility grant. macOS 27.3 moves apps like ours under "System & App Protection Override", with stronger warnings and a permanent on-screen indicator. Prototype on 27.3 before promising a date.
5. **Private Desktop is a different product on each OS.** It is natural on Linux (a headless session). On Windows Server it means a second RDP session. On macOS it means Apple's own Screen Sharing virtual display. On Windows 10/11 no supported way was found to give an Operator a second desktop while someone is signed in.
6. **When nobody is signed in there is no desktop to inject into, only a login screen.** The documented routes are RDP (Windows), GNOME Remote Login or a headless session (Linux), and Apple Remote Management (macOS). RDP and Apple's service need a protocol client inside the Agent, plus real OS credentials from the Operator.
7. **Send physical keys and text as separate messages.** Use `KeyboardEvent.code` for keys and shortcuts, and Unicode text for typing, IME output and paste.
8. **Stop must work locally**, in the helper, without the Server. The Agent must never block the local keyboard or mouse.

## Capability table

"OS consent" is what the operating system itself shows. The product's own notice always applies when a person is signed in.

| OS | Mode | Someone signed in | Nobody signed in |
|---|---|---|---|
| Windows | Console Takeover | **Yes.** Helper in the user session, `SendInput`. OS consent: none, so our prompt and banner are the only notice. Blocked: elevated windows, credential dialogs, UAC on the secure desktop, lock screen. | **RDP sign-in with real credentials**, through a loopback RDP client we would have to build. Not on Home editions. Direct control of the logon screen is not planned. |
| Windows Server | Private Desktop | **Possible as a second RDP session** under a separate Windows account, through the same loopback client. RDS licensing applies. | **Possible**, same route. |
| Windows 10/11 | Private Desktop | **No supported route found.** Child sessions exist but belong to the signed-in user (see Windows). | Same as Console Takeover: one RDP session. |
| Linux, Wayland | Console Takeover | **Yes on GNOME and KDE** through the portal. OS consent: portal dialog, or a restored earlier grant. Not on released wlroots or Hyprland portals. | **Not planned** at the greeter. Use GNOME Remote Login (RDP client needed) or Private Desktop. |
| Linux, X11 | Console Takeover | **Yes**, XTEST. OS consent: none, so our prompt and banner are the only notice. | Not recommended (greeter). Use Private Desktop. |
| Linux | Private Desktop | **Yes.** Xvfb with XTEST, or a headless Wayland session. The X server and a desktop must be installed on the endpoint. | **Yes**, same. |
| macOS | Console Takeover | **Yes, after a permission is granted.** Signed helper app, `CGEvent`. OS consent: System Settings grant, plus a persistent indicator on 27.3. Secure input fields may not work. | **No** documented way for our own helper on current macOS. Apple Remote Management instead, through a VNC-type client [unverified]. |
| macOS | Private Desktop | **Apple's virtual display only**, for a different account from the signed-in one. One search found no public API to make our own. | Apple shows the normal screen, not a virtual display. That this is the login window is [inference]. |

## Windows

### Injecting input

- `SendInput` inserts events serially into the input stream, not interspersed with the user's own events. [verified] [W1]
- It is subject to UIPI: input may be injected only into applications at an equal or lower integrity level. On a UIPI block the function fails, but neither the return value nor `GetLastError` says UIPI was the cause. [verified] [W1]
  - **Product effect:** a helper with the user's normal token cannot type into an elevated Administrator window. The Operator needs a clear message, because the API gives no reason. [inference]
- It does not reset keys that are already down. Microsoft advises checking with `GetAsyncKeyState`. [verified] [W1]
- `KEYEVENTF_SCANCODE` simulates a physical key regardless of layout. `KEYEVENTF_UNICODE` sends a character and requires `wVk` to be 0. [verified] [W2]
- `MOUSEEVENTF_ABSOLUTE` uses 0 to 65535 coordinates. On its own it maps to the primary monitor. With `MOUSEEVENTF_VIRTUALDESK` it maps to the whole virtual desktop. [verified] [W4]

### Running the helper

- Services cannot directly interact with a user since Windows Vista. Microsoft's documented pattern is a separate GUI application started with `CreateProcessAsUser` in the interactive user's context, talking to the service over IPC such as named pipes. Microsoft warns that the IPC needs a proper ACL. [verified] [W3]
- For multi-user systems Microsoft suggests one instance per session, with a pipe name based on the session ID. [verified] [W3]
- `WTSQueryUserToken` returns the primary token of the user logged on to a session. [verified] [W5]
- The process runs in the token's session, and `lpDesktop` must be `winsta0\default` to be interactive. [verified] [W6]
- `WTSGetActiveConsoleSessionId` gives the session attached to the physical console. [verified] [W7]
- `WTSSendMessage` can show a simple dialog with a timeout from the service. [verified] [W3][W8] It could carry a prompt before the helper exists, but it cannot be the banner. [inference]

**Agent today:** `valencermm-agent/src/service.rs` installs an own-process service as LocalSystem and accepts only `STOP` and `SHUTDOWN`. It has no session-change handling, and there is no per-session helper. [verified, repo] The service would need to accept session-change events. Windows delivers lock, unlock, logoff and console connect or disconnect codes. [verified] [W9]

### UAC, secure desktop, lock and logon

- Windows switches to the Winlogon desktop when the user presses Ctrl+Alt+Del or when a UAC dialog is open. That desktop's security descriptor admits a very restricted set of accounts, including LocalSystem. Applications generally cannot access it. [verified] [W10]
- UI running at system integrity is reachable only by a process started on the UAC desktop as SYSTEM. UIAccess has no effect there. [verified] [W11]
- **UAC position:** the helper does not operate UAC prompts. The person at the machine, or a real administrator sign-in, answers them.
- **Lock and logon position:** not in version 1. LocalSystem is on that desktop's access list, but one targeted search found no official Microsoft document offering a supported remote-input route there. A Microsoft Q&A moderator also found no documented path, in a thread read through a summarizing tool. [unverified] [W24]
- **Credential dialogs reject remote typing.** Since the January 13, 2026 updates, Windows authentication dialogs accept input only from trusted local sources. Those are physical keyboards, UIAccess accessibility applications, and elevated applications. Credential dialogs may ignore virtual keyboard input from remote desktop or screen sharing tools. It covers Windows 10, Windows 11 and Server 2016 to 2025. [verified] [W23]
  - Microsoft tells vendors to avoid keyboard entry into credential interfaces and to use supported Windows authentication interfaces. It describes running elevated as a temporary mitigation only. [verified] [W23] We should not depend on it.
  - **Product effect:** an Operator cannot expect to type a password into a Windows sign-in or credential prompt, even in an ordinary session. Say so in the UI and docs. [inference]
  - This makes control of the real sign-in screen a poor plan. Use RDP, which authenticates through Windows' own interface. [inference]
- **UIAccess is not for us.** Microsoft says it should not be used by applications that are not assistive technologies. [verified] [W11]
- Windows has a policy that lets UIAccess programs, including Remote Assistance, show elevation prompts off the secure desktop. It weakens a protection, is disabled by default [verified] [W12], and the product should neither set nor require it.
- **During a UAC prompt or lock, the Operator should see "Waiting for the person at the computer".** The person answers their own prompt. For administrative work the Operator uses the Agent's existing audited commands, or signs in with RDP. [inference]

### SendSAS (Ctrl+Alt+Del)

- `SendSAS` works only from a service or a UIAccess application, and only if policy allows it. The policy is "Disable or enable software Secure Attention Sequence". [verified] [W13]
- If the policy is not configured, only Ease of Access applications on the secure desktop may simulate it, so a service may not. [verified] [W14]
- **Position:** offer a "Send Ctrl+Alt+Del" button only where the customer's own policy already allows services. Show it disabled with the reason otherwise. The Agent must not change the policy. It has little value in version 1, because the screen it opens is one the helper cannot control. [inference]

### RDP as the alternative

**What it costs us.** Operator input arrives by WebSocket and gRPC, not RDP. The Agent would have to run an RDP *client* to the machine's own RDP service and translate both ways. [inference]

- The Operator must supply a Windows account. Microsoft recommends Network Level Authentication, which authenticates before the session starts. [verified] [W15] So the credentials would pass through the product. That needs its own security decision.
- RDP must be enabled on the machine. That is the customer's setting, not one the Agent should switch on silently.
- `ironrdp` is a permissively licensed Rust implementation (see Rust crates).

- Pro, Enterprise, Education and Server editions can host RDP. Home cannot. [verified] [W15]
- RDP gives a real sign-in with Windows' own authentication, logon and UAC handling. It is the supported path for "nobody signed in". [inference]
- **Windows Server:** several users share a session host, and each user or device needs an RDS CAL. [verified] [W16][W17] The allowance for a small number of administrative sessions without CALs is [unverified].
- **Windows 10/11:** Microsoft says concurrent interactive sessions were "previously" possible only on Windows Server, and that Enterprise multi-session is not allowed in production outside Azure Virtual Desktop. [verified] [W18] So an ordinary client PC has no second simultaneous desktop. [inference] An RDP sign-in there is expected to displace the console user. [unverified]
- **Child sessions** (Windows 8 and later) are loopback RDP sessions tied to the user's existing session. They can only be created from inside that session, only one can be active, and they end with the parent. [verified] [W19] They run as the signed-in person, so they are not a separate Operator identity. Treat as a later experiment only.
- **Shadowing** is Microsoft's own way to view or control another session. Policy chooses view or full control, with or without the user's permission. If the policy is disabled, the user's consent is required. [verified] [W20] `mstsc` has matching switches, including one that skips consent. [verified] [W21] Unattended shadowing conflicts with our always-notice rule, so the product must not use or recommend it. Shadowing adds little over our helper. [inference]

## Linux

### Console Takeover on Wayland: the portal

- `org.freedesktop.portal.RemoteDesktop` (version 2) runs CreateSession, SelectDevices, then Start. Start normally shows a dialog. Devices are keyboard, pointer and touchscreen. [verified] [L1]
- The recommended input path is `ConnectToEIS`, called once after Start. It returns a file descriptor for a libei sender context. After that, the portal's `Notify*` input methods return errors. [verified] [L1]
- `ei_keyboard` carries key codes against a keymap supplied by the compositor. [verified] [L2] `ei_text` can send XKB keysyms, but the client must announce support for it. [verified] [L3] Which compositors offer `ei_text` is [unverified].
- **Restore tokens** let a user's earlier grant be reused. Each token works once and is replaced at each start. If the permission was withdrawn or a monitor is missing, the user is prompted again. [verified] [L1]
  - A restore token skips the desktop's dialog, not our notice. In "prompt first" mode our own prompt must still appear every time. [inference]
  - KDE also has a user-controlled standing grant. It shows a notification instead of a dialog. [verified, source] [L4] The Agent must not write such grants itself.
- The helper must run as the signed-in user in their session, because the portal is on the user's session bus. A root service is not. [inference]

| Compositor | RemoteDesktop portal | Status |
|---|---|---|
| GNOME | Listed in the portal backend's build file and implemented in source | [verified] [L5] |
| KDE Plasma | Listed in `kde.portal`; source connects to KWin's EIS | [verified] [L4][L6] |
| wlroots (sway and others) | On the `master` branch, but **not in release v0.9.0** (2026-11-12) | [verified] [L7] |
| Hyprland | Its portal lists Screenshot, ScreenCast, GlobalShortcuts and InputCapture, not RemoteDesktop | [verified] [L8] |

wlroots compositors also have `virtual-keyboard-unstable-v1` and `wlr-virtual-pointer-unstable-v1`. The keyboard protocol has an `unauthorized` error, so a compositor may refuse. [verified] [L9][L10] These protocols have no consent dialog of their own that we found, so our prompt would be the only one. Wait for the portal release rather than build on them. [inference]

### Console Takeover on X11

- XTEST fakes key, button and motion events "almost as if" a user had moved the device. [verified] [L11] X11 shows no consent dialog, so our prompt and banner carry the whole duty. [inference]
- X11 is shrinking. gnome-session 50 dropped support for X11 sessions. [verified] [L12] GDM 50 removed X11 support, except launching other desktops' X11 sessions. [verified] [L13] KDE says Plasma 6.8 will be Wayland-only, with the Plasma X11 session supported into early 2027. [verified] [L14]
- XTEST still matters for older LTS distributions, and for Xvfb.

### uinput

- `/dev/uinput` lets a process create a virtual input device in the kernel. [verified] [L15] A root Agent could do this, and the events would go to whatever is on the active seat. [inference]
- **Not recommended.** It bypasses the desktop's consent model, cannot target one session, and would type into a lock screen or another person's session after a switch. [inference]

### Private Desktop

- **Xvfb** is an X server with no display hardware or physical input devices. [verified] [L16] Run a light X11 desktop in it as a chosen account, and inject with XTEST. The endpoint needs an X server package and a window manager or desktop; many servers have neither. This is the simplest version and does not touch the signed-in person's seat. [inference]
- **Headless Wayland** is the longer-term route. Mutter has a `--headless` option, and KWin has `--virtual`. [verified, source] [L17][L18] wlroots documents a headless backend [L19], but the copy read is an old mirror, so current behaviour is [unverified]. GDM 50 adds `gnome-headless-session@<username>.service`. [verified] [L13]
- gnome-session enforces one active graphical session per user. [verified] [L12] So a Private Desktop needs a different account from the signed-in person on GNOME. [inference]

### Login screen

- GNOME Remote Desktop has a "remote login" mode. The remote user authenticates with a system-wide password, reaches the GDM login screen, then signs in with their own credentials. It is RDP only. [verified] [L20]
- It is GPL-2.0-or-later. [verified] [L20] Using it as a separately installed service, over RDP, avoids linking. Confirm that with the licensing ticket.
- KRDP needs a logged-in user session. [verified] [L21]
- Driving other greeters directly was not researched. Private Desktop avoids the need.

## macOS

### Posting events

- `CGEvent.post(tap:)` posts events into the event stream. [verified] [M1] Text can be attached with `keyboardSetUnicodeString`, but Apple warns that application frameworks may ignore the string and translate the key code themselves. [verified] [M2]
- `CGPreflightPostEventAccess` and `CGRequestPostEventAccess` exist from macOS 10.15. [verified] [M3] The page has no description. They are understood to check and request the permission. [inference]
- `AXIsProcessTrustedWithOptions` reports whether the process is a trusted accessibility client and can prompt the user. [verified] [M4]
- The helper is a per-user launchd agent, because daemons may not connect to the window server. [verified, archived 2000s-era document] [M8]

### Who can grant the permission

| Route | What Apple publishes | Tag |
|---|---|---|
| User or local admin | Turned on in System Settings, Privacy & Security, with a password | [verified] [M6] |
| PPPC profile, `PostEvent` | "Specifies the policies for the application to use CoreGraphics APIs to send CGEvents". No deny-only restriction is stated | [verified] [M5] |
| PPPC profile, `Accessibility` | Can allow. **Deprecated in macOS 27.0** | [verified] [M5] |
| PPPC profile, `ScreenCapture` and `ListenEvent` | "A profile can't grant access … it can only deny it". `AllowStandardUserToSetSystemService` can let a standard user approve them | [verified] [M5] |
| Declarative `app.settings`, macOS 27 | `Accessibility: Allow` sets a permission *default*. It applies in the user scope. It requires justification text, which macOS shows in a **consent prompt when the app launches**. No PostEvent key is in the schema | [verified] [M7] |

- PPPC profiles need user-approved MDM and cannot be installed by hand. The declarative form needs supervision. [verified] [M5][M7] **Macs without MDM need someone at the machine once.** The Agent cannot grant this itself and must not try.
- Each PPPC entry needs a code requirement from `codesign`. Non-bundled binaries are identified by path, and helpers inside an app bundle inherit its permissions. [verified] [M5] The macOS Agent is a bare binary, and no signing or notarization step was found in the repo. [verified, repo search] **A signed app bundle is therefore a prerequisite.** [inference]

### What macOS 27 changes

- **27.0:** applying the PPPC Accessibility key notifies the user once per app, and the user can switch it off. **27.3:** the setting is locked in System Settings. [verified] [M5][M9]
- **27.3:** for apps without an assistive-technology entitlement, Accessibility access is renamed "System & App Protection Override". Apps actively using it show a persistent Live Activity indicator, even when device management granted the access. [verified] [M9]
- A user may choose specific apps to be controlled ("Ask First" or "At Any Time"), or bypass protections entirely after a strong warning and a password. [verified] [M6] Full remote control probably needs the full bypass. [inference]
- Permissions granted before the change stay in effect. [verified] [M10]
- The release notes tie CoreGraphics input posting to the same live indicator. [verified] [M10] So `PostEvent` seems to fall under the new setting. [inference]
- Developers report that a managed Accessibility grant does not cover PostEvent. In the thread that could be read, Apple staff did not answer that point. [unverified] [M11]
- The notes describe these features as arriving in "macOS 27.3 beta 2". Whether final 27.3 has shipped was not confirmed.

**Product fit:** Apple's indicator supports our rule that a signed-in person always knows. We should not request the assistive-technology entitlement, because a remote desktop is not one. [inference]

### Secure input fields

- Password fields can enable secure event input, which stops other processes from intercepting keystrokes. [verified, archived] [M12] That document covers *reading* keys. It does not say whether *posted* events reach such a field.
- **Limitation to publish:** typing into password fields may not work, and the person at the Mac may need to type. Actual behaviour is [unverified] and needs a prototype. We do not work around it.

### Login window

- Apple's archived note describes "pre-login" launchd agents that run in the login window context and end at login, with "significant gotchas". [verified, archived] [M8] Whether a third-party agent may post events there on current macOS is [unverified]. Do not plan on it.

### Apple Screen Sharing and Remote Management

- An administrator may share the current display, or connect to a **virtual display** when a different account is signed in. The signed-in person continues uninterrupted. If nobody is signed in, the administrator sees the normal screen. [verified] [M13]
- It can require the person's permission first. [verified] [M13] That is a client setting outside our control, so the product must still show its own notice. [inference]
- Controlling normally blocks the local keyboard and mouse unless "share control" is on. [verified] [M14] **Our Stop rule requires share control.** [inference]
- Enabling it: the `kickstart` tool gives view-only access from macOS 10.14, and cannot enable Screen Sharing from 12.1. Apple points to MDM. [verified] [M15] The MDM command `EnableRemoteDesktop` needs supervision and turns on access for **all users** with observe and control. [verified] [M16] That is broad, so it should be the customer's choice.
- A declarative setting limits virtual displays to between 0 and 2 (macOS 14 and later). [verified] [M17] Whether a third-party VNC client can request a virtual display is [unverified].

## Keyboard, pointer and clipboard from the browser

### Keys and text

- `code` identifies the physical key, independent of layout. `key` is the character the current layout produces. [verified] [B1]
- `isComposing` is true during dead-key sequences and IME composition. [verified] [B1]

**Proposed wire messages** [inference]:

| Message | Source | Use |
|---|---|---|
| `KeyDown` / `KeyUp` with `code` | Physical key | Shortcuts, navigation, games, and default typing |
| `Text` with a Unicode string | `compositionend`, `beforeinput`, or a paste-as-text button | IME, dead keys, emoji, layout mismatch |
| `ReleaseAll` | Blur, hidden tab, disconnect | Stuck-key recovery |

- While `isComposing` is true, send no keys. Send the finished text once.
- **Layout mismatch is the main usability problem.** With `code`, the remote layout decides the character. A French-keyboard Operator on a US machine gets US positions. Offer "Match keyboard position" (default) and "Match typed characters".
- Text delivery: Windows has `KEYEVENTF_UNICODE` [W2]. macOS has a Unicode string on the event, which apps may ignore [M2]. Wayland needs a keysym path [L1][L3]. X11 sends key codes only [L11], so characters missing from the remote layout need a keymap change. [inference]

### Keys the browser or OS keeps

- `navigator.keyboard.lock()` delivers keys such as Alt+Tab and Escape to the page. It applies only when an element is fullscreen, and it is best-effort. It never covers Ctrl+Alt+Del. Holding Escape for 2 seconds leaves fullscreen. [verified] [B2]
- Chrome 68 and later and Edge support it. **Firefox and Safari do not.** [verified] [B3] `getLayoutMap()` has the same support. [verified] [B3]
- So provide a "Send keys" menu for all browsers: Alt+Tab, Windows/Command key, Escape, Ctrl+W, Print Screen, and Ctrl+Alt+Del where allowed.

### Pointer

- Send positions as a fraction of the captured monitor, plus a monitor ID. The helper converts them using live geometry. This avoids DPI errors in the browser. [inference]
- Windows: make the helper per-monitor DPI aware (v2) [W22], and map to the virtual desktop [W4]. Portal: absolute motion takes a stream ID, so it is already per monitor. [verified] [L1] macOS uses a global point space, so Retina scaling needs care. [unverified]
- Relative mouse (games, CAD, 3D): use the Pointer Lock API. `unadjustedMovement` turns off OS acceleration. [verified] [B4] Windows scales relative motion again by its own mouse settings [W4], so movement may not match. Make this a later, optional mode.
- Merge pointer moves to the latest position under load. Never drop or reorder buttons and keys. [inference]

### Clipboard (text only)

- Treat it as its own permission, separate from control and **off by default**. Name it in the notice, and audit direction, size and time but not content. [inference]
- Prefer explicit "Send clipboard" and "Get clipboard" buttons over continuous sync. The person's clipboard may hold a password. [inference]
- `readText()` works in Chrome 66, Firefox 125 and Safari 13.1 or later. [verified] [B3] Browsers gate reads by a permission or user action. [verified] [B5]
- Linux: request the clipboard through the portal before Start. The result says whether it was enabled. [verified] [L1] Wayland's `ext-data-control` is for privileged clients. [verified] [L22]
- Windows blocks pasting onto the secure desktop on newer versions. [verified] [W12] Cap the size, and strip nothing silently.

## Session lifecycle and the Stop button

### Rules for the helper [inference throughout]

1. **Stop is local.** The helper stops injecting first, then tells the service, then the Server. A dead network, busy Server or stalled Operator browser cannot delay it.
2. **Never block local input.** Windows' `BlockInput` and Apple's non-shared control both lock out the person. Do not use either.
3. **Local input wins.** While the person is typing or moving the mouse, pause Operator input for about a second. [estimate] This makes the banner reachable. Input from both sides otherwise mixes, since they share one cursor and one keyboard state.
4. **The Operator cannot press Stop or the prompt's Allow.** The helper ignores injected events aimed at its own windows. Portal and macOS behaviour here needs a prototype.
5. **Fail closed.** If the banner cannot be shown or its process dies, control ends. If the helper loses the service for a few seconds, it releases everything and ends.
6. **One session per seat.** A second Operator is refused or view-only.

### Stuck keys

The helper tracks every key and button it pressed. It releases them on Stop, disconnect, heartbeat loss, browser blur, lock, or a mode change. It releases only its own, never keys the person is holding. The browser also sends `ReleaseAll` on blur and visibility change, because the matching key-up may never arrive.

### Events mid-session

| Event | Signal | Proposed behaviour |
|---|---|---|
| Lock | Windows session-change code [W9]; logind `LockedHint`, set by the desktop [L23] | Pause input, since the banner is no longer visible. GNOME already closes remote assistance on lock [verified] [L20] |
| Unlock | Same | Resume with the banner. Whether to prompt again is a product decision |
| Fast user switch | Windows console disconnect and connect codes [W9]; logind active session [L23] | **End the session.** A different person needs a new notice and, by default, a new prompt |
| Sign-out | Windows logoff code [W9]; helper exits | End. Do not follow to the login screen |
| UAC or other secure screen | Input stops working | Show "Waiting for the person at the computer" |
| Someone signs in during a "nobody signed in" session | Session created | Notify them at once. Private Desktop may go on; console use ends |
| Portal session closed | Portal `Closed` signal | End. The desktop's own stop control must count as Stop |
| Agent restart or update | Service stop | End and release keys. Block updates during a session, or warn |

Audit the start, mode, prompt answer, pauses, end and end reason. Do not log keystrokes.

## Rust crates

From crates.io on 2026-12-25 [verified] [C1]. Licences are each crate's own; **transitive licences were not checked**. No GPL or AGPL appears in this table. Maturity is a judgement from release dates and READMEs.

| Crate | Version (date) | Licence | Use | Verdict |
|---|---|---|---|---|
| `windows` / `windows-sys` | 0.101.0 (2026-11-30) | MIT OR Apache-2.0 | All Win32 calls | **Use.** Microsoft-maintained |
| `windows-service` | 0.8.1 (2026-05-08) | MIT OR Apache-2.0 | Service events | **Already in the Agent** |
| `ashpd` | 0.14.3 (2026-11-21) | MIT | Portal client | **Use.** Active |
| `reis` | 0.7.1 (2026-07-30) | MIT | Pure-Rust libei protocol | **Use, pin it.** README says the API may change and it lacks some of libei's checks [C3] |
| `x11rb` | 0.14.0 (2026-07-16) | MIT OR Apache-2.0 | XTEST, RandR | **Use** |
| `xkbcommon` | 0.9.0 (2025-08-09) | MIT | Keymaps | Use if needed. Needs the C library |
| `core-graphics` | 0.25.0 (2025-05-27) | MIT OR Apache-2.0 | `CGEvent` | Works; slower releases |
| `objc2-core-graphics` | 0.3.2 (2025-10-04) | Zlib OR Apache-2.0 OR MIT | `CGEvent` | **Prefer for new code**, with `objc2-app-kit` for the banner |
| `arboard` | 3.7.0 (2026-10-15) | MIT OR Apache-2.0 | Clipboard text | **Use.** Wayland support is an opt-in feature [C4] |
| `keycode` | 1.0.0 (2025-03-19) | MIT | `code` to native key map | Evaluate. A checked-in table may be enough |
| `enigo` | 0.6.1 (2025-08-28) | MIT | Cross-platform input | **Prototype only.** Wayland and libei are "experimental", with known bugs [C2]. Release 0.6.1 still pins older `reis` 0.5, `ashpd` 0.12 and `x11rb` 0.13; the README describes newer `main` |
| `ironrdp` | 0.19.0 (2026-12-19) | MIT OR Apache-2.0 | Loopback RDP client | Evaluate in Phase 4. Pre-1.0 but active |
| `vnc-rs` | 0.6.1 (2026-11-12) | MIT OR Apache-2.0 | VNC client for Apple Screen Sharing | Evaluate only. Fit with Apple's authentication is [unverified] |
| `evdev` | 0.13.2 (2025-09-15) | Apache-2.0 OR MIT | uinput | Not needed |
| `rdev` | 0.5.3 (2023-06-26) | MIT | Listen and send | **Avoid.** Stale; X11 only on Linux; calls itself a "pet project" [C5] |
| `uinput` | 0.1.3 (2018-01-29) | WTFPL | uinput | **Avoid.** Abandoned |
| `autopilot`, `tfc`, `mouce` | 2024 to 2025 | MIT, or MIT OR Apache-2.0 | Input | Low use; no advantage |

**Recommendation:** call each platform directly rather than adopt `enigo`. We need key release tracking, per-monitor mapping, portal sessions shared with capture, and exact error reporting. The input code itself is small. [estimate]

## Recommendation per OS and mode, with phasing

**Phase 0: prototypes** (see the next section). Decide macOS after them.

**Phase 1: Windows Console Takeover and the shared foundation.**
- Session helper, IPC with an ACL, prompt, banner, local Stop, key release, input messages.
- `SendInput` with scan codes and Unicode text. Helper runs at the user's normal integrity level.
- Documented limits: elevated windows, credential dialogs, UAC, lock and logon screens.

**Phase 2: Linux.**
- Private Desktop on Xvfb with XTEST. It has no compositor dependency and covers "nobody signed in".
- Console Takeover through the portal and EIS for GNOME and KDE. XTEST for remaining X11 sessions.
- wlroots when its portal release includes RemoteDesktop.

**Phase 3: macOS Console Takeover**, if the 27.3 prototype succeeds.
- Signed, notarized app bundle with a per-user agent. A guided permission screen for unmanaged Macs, and a published profile example for managed ones.

**Phase 4: a loopback RDP client in the Agent.** It enables Private Desktop on Windows Server and sign-in on Windows when nobody is signed in. Start only after the credential decision below. An Apple Screen Sharing gateway for macOS is a similar project, and is [unverified].

**Do not build:**
- Private Desktop on Windows 10/11 while someone is signed in.
- Operating UAC prompts from the helper.
- Input through uinput.
- Any setting that hides the notice or blocks the person's own keyboard and mouse.

## Unknowns and what needs a prototype

**Prototypes, in order of risk**

1. **macOS 27.3:** does a signed helper need `PostEvent`, Accessibility, or both? Does a managed grant cover posting? Does "Choose Apps" work for full control? How long does the indicator stay?
2. **macOS secure input:** do posted keys reach a password field and Terminal's secure keyboard entry?
3. **Portal and EIS:** one session providing both video and input on current GNOME and KDE; restore token after a reboot and a monitor change; `ei_text` availability.
4. **Windows helper:** start on sign-in, switch, and RDP reconnect; detection of a UIPI block; what the Operator sees during UAC.
5. **Operator clicks on our own prompt or banner:** can the helper reject them reliably on each OS?
6. **Keyboard:** AltGr, dead keys, Japanese and Chinese IME, and a French Operator on a US machine.
7. **Headless GNOME and KDE** sessions as an alternative to Xvfb.

**Product decisions needed**

- May an Operator's Windows or macOS credentials pass through the product? RDP and Apple Screen Sharing both depend on it.
- Confirm that the Windows lock and sign-in screens are out of scope. If not, ask Microsoft before any prototype.
- **Several people signed in at once** (RDS host, background user sessions, multi-seat): does everyone get the notice, or only the person whose session is viewed? For a Private Desktop, every signed-in person seems the safest reading of the rule. Its notice needs the same per-session helper.
- Which account does a Private Desktop run under on each OS? This affects credentials, audit and file access.
- Prompt-first when the person is signed in but locked or away: wait, time out and refuse, or allow with a notice? This document assumes refuse.
- After unlock, resume or prompt again?
- Is the Windows 10/11 Private Desktop gap acceptable?
- Will the project fund code signing for Windows and an Apple Developer account?

**Could not verify**

- Nothing here was tested on a real machine.
- Some long pages were first read through automated summaries. The lines behind the main claims were re-read directly, but not every line of every page.
- libei's own site and GitLab README were behind a bot check. Its licence was not confirmed. The protocol pages were readable. Using `reis` avoids linking libei.
- Four Apple developer forum threads on 27.3 could not be read (bot check or rate limit).
- Final release status of macOS 27.3, and the entitlement details Apple says are coming.
- RDS administrative-session allowance, and what RDP does to a console user on Windows 10/11.
- Current behaviour of login-window agents. Apple's document is archived.

## Sources

All opened 2026-12-25.

**Windows**
- [W1] SendInput: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-sendinput
- [W2] KEYBDINPUT: https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-keybdinput
- [W3] Interactive Services: https://learn.microsoft.com/en-us/windows/win32/services/interactive-services
- [W4] MOUSEINPUT: https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-mouseinput
- [W5] WTSQueryUserToken: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken
- [W6] CreateProcessAsUserW: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw
- [W7] WTSGetActiveConsoleSessionId: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid
- [W8] WTSSendMessage: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtssendmessagew
- [W9] WM_WTSSESSION_CHANGE: https://learn.microsoft.com/en-us/windows/win32/termserv/wm-wtssession-change and HandlerEx: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nc-winsvc-lphandler_function_ex
- [W10] Desktops: https://learn.microsoft.com/en-us/windows/win32/winstation/desktops
- [W11] UI Automation security (UIAccess): https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-securityoverview
- [W12] UAC settings: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration and how UAC works: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works
- [W13] SendSAS: https://learn.microsoft.com/en-us/windows/win32/api/sas/nf-sas-sendsas
- [W14] SoftwareSASGeneration policy: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-winlogon
- [W15] Remote Desktop hosts: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access
- [W16] RDS roles: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-roles
- [W17] RDS CALs: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license
- [W18] Windows Enterprise multi-session FAQ: https://learn.microsoft.com/en-us/azure/virtual-desktop/windows-multisession-faq
- [W19] Child Sessions: https://learn.microsoft.com/en-us/windows/win32/termserv/child-sessions
- [W20] Terminal Server policies (remote control rules): https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver
- [W21] mstsc: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/mstsc
- [W22] High DPI desktop development: https://learn.microsoft.com/en-us/windows/win32/hidpi/high-dpi-desktop-application-development-on-windows
- [W23] KB5080542, credential dialogs and remote input: https://support.microsoft.com/help/5080542
- [W24] Microsoft Q&A, remote interaction with Winlogon: https://learn.microsoft.com/en-us/answers/questions/6092977/supported-api-for-remote-interaction-with-windows
- BlockInput: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-blockinput

**Linux**
- [L1] RemoteDesktop portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html
- [L2] ei_keyboard: https://libinput.pages.freedesktop.org/libei/interfaces/ei_keyboard/index.html
- [L3] ei_text: https://libinput.pages.freedesktop.org/libei/interfaces/ei_text/index.html
- [L4] KDE portal source: https://raw.githubusercontent.com/KDE/xdg-desktop-portal-kde/master/src/remotedesktop.cpp
- [L5] GNOME portal: https://raw.githubusercontent.com/GNOME/xdg-desktop-portal-gnome/main/data/meson.build and `src/remotedesktop.c`
- [L6] KDE portal list: https://raw.githubusercontent.com/KDE/xdg-desktop-portal-kde/master/data/kde.portal
- [L7] wlroots portal, v0.9.0 and master: https://raw.githubusercontent.com/emersion/xdg-desktop-portal-wlr/v0.9.0/wlr.portal and https://raw.githubusercontent.com/emersion/xdg-desktop-portal-wlr/master/wlr.portal
- [L8] Hyprland portal: https://raw.githubusercontent.com/hyprwm/xdg-desktop-portal-hyprland/master/hyprland.portal
- [L9] Virtual keyboard protocol: https://wayland.app/protocols/virtual-keyboard-unstable-v1
- [L10] Virtual pointer protocol: https://wayland.app/protocols/wlr-virtual-pointer-unstable-v1
- [L11] XTEST library: https://www.x.org/releases/current/doc/libXtst/xtestlib.html
- [L12] gnome-session NEWS: https://raw.githubusercontent.com/GNOME/gnome-session/main/NEWS
- [L13] GDM NEWS: https://raw.githubusercontent.com/GNOME/gdm/main/NEWS
- [L14] KDE, Wayland future (2025-11-26): https://blogs.kde.org/2025/11/26/going-all-in-on-a-wayland-future/
- [L15] uinput: https://docs.kernel.org/input/uinput.html
- [L16] Xvfb: https://www.x.org/releases/current/doc/man/man1/Xvfb.1.xhtml
- [L17] Mutter options: https://raw.githubusercontent.com/GNOME/mutter/main/src/core/meta-context-main.c
- [L18] KWin options: https://raw.githubusercontent.com/KDE/kwin/master/src/main_wayland.cpp
- [L19] wlroots environment variables (a GitHub copy of the docs): https://raw.githubusercontent.com/swaywm/wlroots/master/docs/env_vars.md
- [L20] GNOME Remote Desktop: https://raw.githubusercontent.com/GNOME/gnome-remote-desktop/master/README.md
- [L21] KRDP: https://invent.kde.org/plasma/krdp/-/raw/master/README.md
- [L22] ext-data-control: https://wayland.app/protocols/ext-data-control-v1
- [L23] logind D-Bus API: https://raw.githubusercontent.com/systemd/systemd/main/man/org.freedesktop.login1.xml

**macOS**
- [M1] CGEvent post: https://developer.apple.com/documentation/coregraphics/cgevent/post(tap:)
- [M2] keyboardSetUnicodeString: https://developer.apple.com/documentation/coregraphics/cgevent/keyboardsetunicodestring(stringlength:unicodestring:)
- [M3] CGPreflightPostEventAccess: https://developer.apple.com/documentation/coregraphics/cgpreflightposteventaccess() and CGRequestPostEventAccess: https://developer.apple.com/documentation/coregraphics/cgrequestposteventaccess()
- [M4] AXIsProcessTrustedWithOptions: https://developer.apple.com/documentation/applicationservices/1459186-axisprocesstrustedwithoptions
- [M5] PPPC schema: https://raw.githubusercontent.com/apple/device-management/release/mdm/profiles/com.apple.TCC.configuration-profile-policy.yaml
- [M6] System & App Protection Override (2026-11-16): https://support.apple.com/en-us/149699
- [M7] Declarative app settings schema: https://raw.githubusercontent.com/apple/device-management/release/declarative/declarations/configurations/app.settings.yaml
- [M8] TN2083, Daemons and Agents (archived): https://developer.apple.com/library/archive/technotes/tn2083/_index.html
- [M9] macOS 27 enterprise notes: https://support.apple.com/en-us/148830
- [M10] macOS 27.3 release notes: https://developer.apple.com/documentation/macos-release-notes/macos-27_3-release-notes
- [M11] Developer forum thread (user reports, read through a summarizing tool): https://developer.apple.com/forums/thread/858535
- [M12] TN2150, Secure Event Input (archived, 2007): https://developer.apple.com/library/archive/technotes/tn2150/_index.html
- [M13] Remote Desktop, choose how to control and observe: https://support.apple.com/guide/remote-desktop/choose-how-to-control-and-observe-apd4f46319e/mac
- [M14] Remote Desktop, control one client: https://support.apple.com/guide/remote-desktop/control-or-observe-one-client-computer-apd2450a787/mac
- [M15] Remote Desktop, enable remote management: https://support.apple.com/guide/remote-desktop/enable-remote-management-apd8b1c65bd/mac
- [M16] EnableRemoteDesktop command: https://raw.githubusercontent.com/apple/device-management/release/mdm/commands/remotedesktop.enable.yaml
- [M17] Screen Sharing host settings: https://raw.githubusercontent.com/apple/device-management/release/declarative/declarations/configurations/screensharing.host.settings.yaml

**Browser**
- [B1] UI Events: https://www.w3.org/TR/uievents/
- [B2] Keyboard Lock: https://wicg.github.io/keyboard-lock/
- [B3] MDN browser compatibility data: https://raw.githubusercontent.com/mdn/browser-compat-data/main/api/Keyboard.json and https://raw.githubusercontent.com/mdn/browser-compat-data/main/api/Clipboard.json
- [B4] requestPointerLock: https://raw.githubusercontent.com/mdn/content/main/files/en-us/web/api/element/requestpointerlock/index.md
- [B5] Clipboard API: https://www.w3.org/TR/clipboard-apis/

**Crates and repository**
- [C1] crates.io API: `https://crates.io/api/v1/crates/<name>`
- [C2] enigo: https://raw.githubusercontent.com/enigo-rs/enigo/main/README.md
- [C3] reis: https://raw.githubusercontent.com/ids1024/reis/master/README.md
- [C4] arboard: https://raw.githubusercontent.com/1Password/arboard/master/README.md
- [C5] rdev: https://raw.githubusercontent.com/Narsil/rdev/main/README.md
- Agent service: `valence-rmm` `origin/main` `1e2127a`, `valencermm-agent/src/service.rs`
