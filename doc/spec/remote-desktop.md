# Remote desktop: specification

Remote desktops on Windows, in two parts:

- **Part A: Console Takeover**, for a computer someone is using, with the **Prompt** and its settings.
- **Part B: Private Desktop**, for a computer nobody is using, signed out or locked, and for Windows Server.

Each part is ready to build once its prototype passes; Part B also waits for [advice on Windows licences](#licences). Linux and macOS are outlined at the end and need their own detail first.

Part B is step 5 of [#416](https://github.com/mtelahun/valence-rmm/issues/416), brought forward and widened: #416 offered it on Windows Server only. [#417](https://github.com/mtelahun/valence-rmm/issues/417) counts a locked person as signed in; that still holds here, so they always get the Notice.

- Decisions: [the map](https://github.com/mtelahun/valence-rmm/issues/409), mainly [the method](https://github.com/mtelahun/valence-rmm/issues/416) and [notices](https://github.com/mtelahun/valence-rmm/issues/417). Research: [capture](https://github.com/mtelahun/valence-rmm/blob/research/remote-gui-capture/doc/research/remote-gui-capture.md), [input](https://github.com/mtelahun/valence-rmm/blob/research/remote-gui-input/doc/research/remote-gui-input.md), [viewers](https://github.com/mtelahun/valence-rmm/blob/research/remote-oss-stacks/doc/research/remote-oss-stacks.md).
- Builds on [Remote Shell](remote-shell.md). Whatever this document does not mention works as it does there.
- Written against `origin/main` at `8b71e48` (v0.6.0). Released in 0.7.0.

## What it does

| The Windows Endpoint is | The Operator uses | The person |
|---|---|---|
| In use at its screen | **Console Takeover**: sees and controls that screen | Is asked first by default. A banner with the Operator's name and a **Stop** button stays on their screen |
| Locked | **Private Desktop**: signs in with a Windows account and gets a desktop of their own | Gets a Notice. Their programs keep running, unseen by the Operator |
| Signed out | **Private Desktop** | Nobody to tell |

**In scope:** both modes on Windows, the Prompt for them and for Remote Shell, its settings, the relay, the web pages, audit, docs.

**Not in this step**

| Left out | Why |
|---|---|
| Linux and macOS desktops | [Later steps](#later-steps) |
| Private Desktop on Windows Home | Windows Home cannot host Remote Desktop |
| Seeing or unlocking a locked person's own desktop | It needs their password, and nobody is there to agree |
| In a Console Takeover: the sign-in and lock screens, UAC prompts, windows running as administrator | See [Limits](#part-a-limits-the-operator-must-be-told) |
| Console Takeover of people connected with Remote Desktop | Capture inside an RDP session is not verified |
| Clipboard, file transfer, sound, recording, view-only mode | Not asked for |
| VP9, AV1, H.264, WebRTC | JPEG first; the Server does not know the format, so it can change later |

## Decided for this spec

The earlier decisions left these open. The maintainer accepted these answers on 2026-12-26.

| # | Question | Answer | Why |
|---|---|---|---|
| 1 | How does an Operator reach a PC nobody is using? | **By signing in through Windows' own Remote Desktop**, not by typing on the sign-in screen | See [Why not the sign-in screen](#why-not-the-sign-in-screen). The customer must turn Remote Desktop on, the Operator needs a Windows account there, and Windows Home stays out of reach |
| 2 | What happens at a lock or UAC prompt during a takeover? | Picture and input **pause** until it is over, then resume without a new Prompt | The banner cannot be shown there. The same person has to unlock |
| 3 | Who answers the Prompt for a Remote Shell when several people are signed in? | Everyone at a desktop is asked at once. **The first answer decides**; later clicks do nothing | Nobody "owns" a shell, and waiting for all would refuse every shell on a computer with a forgotten sign-in |
| 4 | And when only people on SSH or a text terminal are signed in? | The shell is **refused** | They can be told, but not asked, and no answer means no |
| 5 | Is a person who locked their PC asked before a Private Desktop starts there? | **No, only told**, unless an Admin turns that Prompt on. With it on, a locked PC is refused | #417's rule for Private Desktop. The Operator does not see that person's desktop |
| 6 | Can an Operator take over the desktop of someone connected by Remote Desktop? | **Not yet.** Only the computer's own screen. On a Server, use a Private Desktop | Not verified; the prototype checks it |
| 7 | May the Operator's input reach our own Notice boxes on that screen? | **No.** Their input is dropped while one is in front, until the person closes it | Otherwise they could dismiss a Notice meant for the person. The cost is that an ignored box holds up the Operator |
| 8 | What happens to the Operator's Windows session at the end of a Private Desktop? | **End signs it out.** After any other end it stays, locked, and the same Operator can return to it for **1 hour**; then the Agent signs it out | A dropped line should not lose work, but a forgotten session would block the account and, on a Server, one of two places |

## Terms

Add to `CONTEXT.md`:

- **Console Takeover**: an Operator seeing and controlling the actual screen of the person signed in at one Online Endpoint, from the web UI. _Avoid_: remote desktop (it also covers Private Desktop), screen sharing, session.
- **Prompt**: the question a signed-in person must agree to before remote control of their Endpoint starts. No answer within 30 seconds means no. _Avoid_: Notice (that only informs), consent, approval.
- **Private Desktop**: a desktop of an Operator's own on one Online Endpoint, under an account of that computer, that never shows a signed-in person's desktop. On Windows 10 and 11, only while nobody is using the computer. _Avoid_: remote desktop, RDP, virtual desktop.

In **Notice**, drop "prompt" from the words to avoid, now that it is a term, and add: "During a Console Takeover, the person at the screen has a banner instead of the start Notice."

# Part A: Console Takeover

## Part A: prototype

Throwaway code on Windows 10, Windows 11, Server 2016 and Server 2025, with a physical PC and a VM. Build only if 1 to 4 pass.

| # | Question | Passes when | If not |
|---|---|---|---|
| 1 | Can the service start a helper as the signed-in user, and does it work at the console? | Capture and input work with a standard user and with an administrator, over inherited pipes, and the job object ends it with the service | Stop: the design rests on it |
| 2 | Does Desktop Duplication work on all of them, including the VM? | Changed areas arrive on each | Add the slower `BitBlt` where it fails, for those systems only |
| 3 | Is it usable? 1080p, office work and scrolling, 50 ms round trip | A typed letter shows within 250 ms, scrolling gives at least 8 pictures a second, the helper stays under one CPU core on a 2-core VM | Try ZRLE for text, then RFB fences (see [Pictures](#pictures)) |
| 4 | Is the picture reliably gone at lock and UAC, and back afterwards? | Nothing of either screen is sent; the picture returns within 2 seconds | Recreate the capture; if that fails, end the takeover |
| 5 | Does `WTSSendMessageW` with a reply work as the Prompt? | Yes, No and 30 seconds without an answer are told apart, also when the person is locked or disconnected | Show it from the helper |
| 6 | Can the helper capture and control a connected Remote Desktop session? | For information only: it decides question 6 under "Decided for this spec" | Leave it out |
| 7 | Do antivirus products flag the helper? The Agent is not code-signed | Defender on default settings does not | Sign the Agent before release |

### Results so far

Run on 2026-12-26 on a Windows 11 Home VM (build 26300, one 2-core processor, 4 GB, 1920×1080, QXL display), with noVNC 1.7.0 in headless Chrome and 50 ms of round trip added. The code is on the throwaway branch `prototype/console-takeover-windows`.

| # | Result on Windows 11 | Measured |
|---|---|---|
| 1 | **Passes** | Capture, keyboard and pointer worked as an administrator with a normal token; capture and keyboard as a standard user. Stopping the service ended the helper with it |
| 2 | **Passes** | Changed areas arrived. Capture also started on GitHub's Windows Server 2022 and 2025 runners, where only one picture was taken |
| 3 | **Passes, after changes** | 20 typed letters showed within 106 to 225 ms. Scrolling a long page gave 9.7 pictures a second at about 60% of one core. The first design gave 3.8, see [Pictures](#pictures) |
| 4 | **Passes, after a change** | The first version sent the Windows 11 lock screen, see [While it runs](#while-it-runs). After the change nothing was sent while locked or at UAC, and the picture was back within 0.4 seconds of the unlock |
| 5 | **Passes, except disconnected** | Yes, No and no answer (30 seconds) told apart; no answer also while locked. Not tried with a disconnected person |
| 6 | Not tested | Windows Home cannot be reached by Remote Desktop |
| 7 | **Passes** | Defender with real-time protection on: no detections |

**Not tested yet:** Windows 10, Server 2016, Server 2025 beyond that one picture, any physical PC, more than one monitor, and scaled or rotated screens. Questions 1 to 4 need those before Console Takeover itself is built.

Also learned:

- **An Operator cannot answer the Prompt:** two remote clicks on its buttons did nothing. The same probably holds for Notices, which use the same call, but was not tried.
- **The Prompt sometimes takes the keyboard focus** and sometimes does not. A later test of the Remote Shell Prompt showed that a typed Y then answers a Yes/No box, so it needs OK and Cancel, which have no letter keys.
- **Prompts wait for each other:** a second one shows only after the first is closed, and its 30 seconds start then. The Agent needs its own 30-second limit from the moment it asks.
- **The Prompt also appears over a UAC prompt.**
- **With an administrator's window in front, all remote input is ignored**, even the Windows key and clicks on the taskbar, and `SendInput` reports no error. Only the person can move that window away.
- After a change of screen size the capture reports a lost keyed mutex (`0x887A0026`), not only `ACCESS_LOST`. Recreate it for both.

## Part A: flow

1. The Operator opens the Console Takeover page and clicks **Ask and start** (or **Start**, when no Prompt is needed).
2. `StartConsoleTakeover` checks access, writes the audit entry and returns a ticket. The page opens a WebSocket with it. The Server sends `RemoteDesktopRequest`, and the Agent opens the `RemoteDesktop` RPC on its own connection.
3. The Agent finds the person at the console. Nobody there: `NOBODY_AT_SCREEN`.
4. If a Prompt is required, the Agent reports `Asking` and shows it.
5. The Agent sends the start Notice to everyone else signed in, then starts the helper. The helper shows the banner **before it captures anything**.
6. The Agent checks that the same person is still at the console, and reports `Started`. Pictures and input flow.
7. One side ends it. The helper releases the keys it holds, the banner goes, and everyone who was told gets the end Notice.

If any Notice or the banner cannot be shown, nothing starts.

## The Prompt

> **Allow `<username>` to see and control this screen?**
> They will see everything on it. You can stop them at any time.
>
> **Yes** / **No**

For a Remote Shell: "Allow `<username>` to open a remote shell on this computer? They can run commands and read files on it."

- **Windows:** `WTSSendMessageW` from the service, once per person, with `bWait` true, a 30-second timeout and `MB_OKCANCEL | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST`, with a line that says OK allows it. Not `MB_YESNO`: the box sometimes takes the keyboard focus, and then a typed Y answered Yes. Cancel is the default, so a stray Enter or Space refuses.
- **An open Notice hides the Windows Prompt**, because Windows shows one `WTSSendMessageW` box at a time per session. The Prompt then runs out of time, which is a no. Kept as it is ([#467](https://github.com/mtelahun/valence-rmm/issues/467)): a box shown by the helper instead was tried once, in December 2026 on GitHub's `windows-latest` runner. It had the keyboard focus, but the open Notice was ahead of it in window order. Not tried on Windows 10 or 11. Such a box would also run as the person, so their other programs could answer it.
- **macOS, Remote Shell only:** the existing `osascript` dialog, but waiting for the button, with `giving up after 30`.
- **Linux, Remote Shell only:** cannot ask yet (step 4). A required Prompt with someone signed in is refused with `CANNOT_ASK`; the setting's help text says so, and that a locked or disconnected Windows computer will refuse too, because nobody can answer.
- Any result other than Yes is a no: refusal, timeout, error, or the person signing out.
- **Nobody signed in:** a Remote Shell needs no Prompt and starts.
- **Locked:** counts as signed in, so the Prompt normally times out. With notify only, the takeover starts paused, and the picture and the banner appear together when they unlock.
- Clean the username with the existing `shown_name`.
- **The helper drops the Operator's input while a Prompt is on screen or one of our Notice boxes is in front.** Otherwise an Operator in a takeover could allow their own Remote Shell, or dismiss a Notice. The page says "Waiting for the person to answer a message". The service tells the helper when a Prompt opens and closes. The prototype has to find out how the helper recognizes a Notice box, which belongs to another process.
- The Prompt is a rule in the product, not a barrier against an Operator who means harm: they can already run Commands as SYSTEM. `doc/security.md` must say so.

## Settings

| Setting | Default | Who changes it |
|---|---|---|
| Environment: Prompt for Console Takeover | On | Admins |
| Environment: Prompt for Private Desktop (Part B) | Off | Admins |
| Environment: Prompt for Remote Shell | Off | Admins |
| Endpoint: always prompt | Off | Any Operator with access turns it on; **only Admins turn it off** |

A Prompt is required when the Environment's setting for that mode is on **or** the Endpoint always prompts. The Server decides at the start and sends the result. Changes apply to the next start.

Migration `0054`:

```sql
ALTER TABLE environments
    ADD COLUMN prompt_console_takeover boolean NOT NULL DEFAULT true,
    ADD COLUMN prompt_remote_shell boolean NOT NULL DEFAULT false;
ALTER TABLE endpoints ADD COLUMN always_prompt boolean NOT NULL DEFAULT false;
```

`0054` was merged with the Remote Shell's Prompt and without `prompt_console_takeover`, which `0055` adds.

**An Agent older than protocol 11 would ignore the request for a Prompt.** When one is required, refuse to start a Remote Shell on it.

## Agent port

Additive. Raise `PROTOCOL_VERSION` to 11; `MIN_PROTOCOL_VERSION` stays 1.

```proto
// One remote desktop, opened by the Agent after a RemoteDesktopRequest, on its own connection.
// The first message must be Attach. NOT_FOUND unless it is waiting for this Endpoint.
rpc RemoteDesktop(stream RemoteDesktopFromAgent) returns (stream RemoteDesktopToAgent);

// Hello:         bool console_takeover = 6;               // this OS can do it (protocol 11)
// ServerMessage: RemoteDesktopRequest remote_desktop = 12;

message RemoteDesktopRequest {
  string id = 1;
  string operator_username = 2;
  bool prompt = 3;
  Mode mode = 4;            // CONSOLE_TAKEOVER; Part B adds PRIVATE_DESKTOP
}

message RemoteDesktopFromAgent {
  oneof message {
    Attach attach = 1;      // { string id = 1; }
    Asking asking = 2;      // the Prompt is on screen
    Started started = 3;    // { uint32 people_notified = 1; string user = 2; }  whose screen it is
    State state = 4;        // after Started and on every change
    bytes output = 5;       // RFB, at most 64 KiB
    Ended ended = 6;        // { Reason reason = 1; }
  }
}

message State {
  uint32 monitors = 1;      // how many there are
  uint32 monitor = 2;       // the one shown, from 0
  Pause pause = 3;          // NONE, LOCKED, SECURE_SCREEN, OUR_MESSAGE (only input is held)
  bool admin_window = 4;    // the window in front ignores the Operator's input
}

message RemoteDesktopToAgent {
  oneof message {
    bytes input = 1;        // RFB, at most 16 KiB
    uint32 monitor = 2;     // show this one
    bool by_character = 3;  // how to read keys; see Keyboard
  }
}
```

`Reason`: `STOPPED` (by the person), `REFUSED`, `NO_ANSWER`, `NOBODY_AT_SCREEN`, `NOTICE_FAILED`, `START_FAILED`, `PERSON_LEFT`, `IDLE`.

Remote Shell gains `RemoteShellRequest.prompt = 5`, `RemoteShellFromAgent.asking = 5`, and the reasons `REFUSED`, `NO_ANSWER` and `CANNOT_ASK`.

- The Agent still has 15 seconds to attach, and 15 to send `Started` or `Asking`. After `Asking` it has 45: 30 for the answer and 15 to start.
- **The Server passes RFB on without reading it.** That keeps the viewer and format replaceable, and other modes need no new relay.

## The Agent's helper (Windows)

The service runs in Session 0 and cannot see or touch a desktop. It starts a hidden subcommand of its own binary, `desktop-helper`, in the person's session.

**Starting it**

- `WTSGetActiveConsoleSessionId`, then `WTSQueryUserToken`, `CreateEnvironmentBlock` and `CreateProcessAsUserW` with `lpDesktop` `winsta0\default`, no console window, and the system directory as its working directory.
- **It runs as the signed-in person, with their normal token.** Do not use an administrator's elevated token and do not run it as SYSTEM: it draws windows and parses what the Operator's browser sends.
- Put it in a job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so that it cannot outlive the Agent.
- Talk over two anonymous pipes, inherited through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with nothing else. A named pipe would need an access list and could be impersonated.
- Messages are a one-byte type, a four-byte length (at most 64 KiB) and the content.
- **The service must not trust the helper**, because the person can tamper with a process of their own. It checks lengths and types, forwards RFB unread, and ends the takeover on anything else.
- Add the `windows` crate for DXGI and Direct3D 11; `windows-sys`, which the Agent has, does not wrap them. Check the binary's size.

**Banner**

- Top centre: "`<username>` can see and control this screen" and **Stop**. Always on top, never takes the keyboard focus, movable but not off the screen, no close button. Shown on the monitor being viewed.
- Put it back on top every second. If it is gone and cannot be shown again, end the takeover.
- **Stop works without the network:** the helper stops input and capture first, then reports `STOPPED`.
- For people who do not use a mouse, `RegisterHotKey` Ctrl+Alt+Shift+F12 also stops it, and the banner says so. If another program has that key, leave the text out. Raise an accessibility alert event when the banner appears, so that screen readers read it.
- An Operator who presses Stop only ends their own takeover, so it needs no protection from them.

### Pictures

- DXGI Desktop Duplication, one monitor at a time, starting with the primary one. `monitor` switches. Handle rotated monitors, a separate pointer shape, and `ACCESS_LOST` by recreating the capture.
- The helper is a small RFB 3.8 server of our own; no suitable crate exists. Security type None: mTLS, the ticket and the sign-in have already decided access.
- Offer only: Tight with solid fill and JPEG, the pointer shape, the desktop size, and QEMU extended key events, without which noVNC does not send physical keys. Use `jpeg-encoder` 0.7.1 with its `simd` feature (MIT or Apache-2.0, and IJG, which asks for a credit in the docs), quality 80 without chroma subsampling, so that text stays sharp.
- **Offer continuous updates and fences, with at most 3 pictures on their way.** Put a fence after each picture; noVNC answers it once it has handled the picture. A slow browser or line still gets fewer pictures and at most 3 pile up. Waiting for a request per picture was too slow in the prototype: 5.7 pictures a second with the same encoder, against 9.7.
- Cut changed areas into tiles of at most 320×128, so that blank ones become a solid fill, and encode them on two threads.
- Combine changes between requests and send at most 20 pictures a second.

### Input

- `SendInput`. Mark the process per-monitor DPI aware (v2), and place the pointer with `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK`.
- **Keyboard.** noVNC sends both the physical key and the character for each key.
  - By position (default): `KEYEVENTF_SCANCODE`. The Endpoint's keyboard layout decides the character.
  - By character: the key that gives this character in the layout of the window in front, else `KEYEVENTF_UNICODE`. For an Operator whose keyboard differs from the Endpoint's.
  - A key with no physical key, such as text from an input method, is always sent by character.
- Track every key and button pressed, and release them on pause, end, lost pipe, and on noVNC's own release when its window loses focus. Release only those.
- **Never block the person's own input.** While they move the mouse, hold the Operator's pointer back for 1 second. Detect it with a low-level *mouse* hook that ignores injected events. Do not hook the keyboard: nothing of ours should read what the person types.
- **Ignore clipboard messages** in the helper, not only on the page.
- After 30 minutes without a key or pointer event, end with `IDLE`. The helper has to decide this: noVNC keeps asking for pictures, so the Server always sees traffic.

### While it runs

| Event | What happens |
|---|---|
| Lock | Pause as `LOCKED`: no picture, input dropped. **Ask Windows whether the session is locked** (`WTSSessionInfoEx`) before each picture and each input: Windows 11 draws the lock screen on the ordinary desktop, so the desktop's name does not show it |
| UAC, Ctrl+Alt+Del | Pause as `SECURE_SCREEN` |
| Sign-out, switching user, or Remote Desktop taking over the console | End with `PERSON_LEFT`. Another person needs their own Prompt |
| Someone else signs in, by Remote Desktop for example | They get the start Notice within 10 seconds, as with a Remote Shell |
| The helper exits or stops answering for 5 seconds | End |
| The RPC is lost, or the Agent stops or updates | End |

The service asks Windows every second who is at the screen, so it notices a sign-out or a switch within about a second. `SERVICE_CONTROL_SESSIONCHANGE` would tell it at once but needs a path from the service's control handler to each takeover.

The helper's exit code tells the service why it ended: 40 Stop, 41 idle, 42 no banner, 43 no capture.

### Notices

Reuse `notices.rs`.

- **Start**, to everyone signed in except the person at the screen, who has the banner: `<username> is viewing and controlling <user>'s screen on this computer through ValenceRMM since <time>.`
- **End**, to everyone who got the start Notice **and** the person at the screen, also when it ended before they unlocked: `<username> viewed and controlled <user>'s screen on this computer through ValenceRMM from <time> to <time>.` Send it only after input has stopped, or the Operator could dismiss it.

## Operator port

```proto
rpc StartConsoleTakeover(StartConsoleTakeoverRequest) returns (StartConsoleTakeoverResponse);
rpc CancelConsoleTakeover(CancelConsoleTakeoverRequest) returns (CancelConsoleTakeoverResponse);
rpc SetEnvironmentPrompts(SetEnvironmentPromptsRequest) returns (Environment);     // Admins
rpc SetEndpointAlwaysPrompt(SetEndpointAlwaysPromptRequest) returns (Endpoint);    // off: Admins

// Environment: the two settings. Endpoint: always_prompt; only on GetEndpoint,
//   console_takeover (AVAILABLE, OFFLINE, AGENT_TOO_OLD, OS_UNSUPPORTED) and
//   whether each mode will prompt.
// RemoteShellState: AGENT_CANNOT_PROMPT = 5.
```

- `StartConsoleTakeover` makes the same checks in the same order as `StartRemoteShell`, needs the same access, and returns the same kind of ticket.
- **One takeover per Endpoint**, waiting or open. It does not count towards the 5 Remote Shells.
- **Cancel during the start:** as for a [Private Desktop](#part-b-flow), with `CancelConsoleTakeover`.
- Generalize `remote_shells.rs` to hold both kinds rather than copying it: tickets, `Origin`, access checks every 10 seconds, revocation and the end audit entry are the same.

**WebSocket:** `GET /remote-desktop/ws/<ticket>`. Binary frames are RFB. Text frames are JSON:

| From | Message |
|---|---|
| Browser | `{"type":"monitor","index":1}`, `{"type":"keyboard","by":"character"}`, `{"type":"end"}` |
| Server | `{"type":"asking"}`, `{"type":"started","user":"…"}`, `{"type":"state",…}`, `{"type":"ended","reason":"…"}` |

- Browser messages are at most 64 KiB. Unknown JSON, or RFB before `started`, ends it with `bad_message`.
- Waiting input is limited to 64 KiB; more ends it with `input_overflow`.
- When the browser does not take output, stop reading from the Agent. Never buffer more than one 64 KiB message for each direction beyond the sockets' own buffers.

**End reasons** beyond Remote Shell's: `stopped`, `refused`, `no_answer`, `nobody_at_screen`, `person_left`, and for a Remote Shell `cannot_ask`.

## Part A: audit

| Action | Detail |
|---|---|
| `start_console_takeover` | id, client IP, whether a Prompt was required |
| `end_console_takeover` | id, reason, seconds open, bytes each way, how many people were notified, the Windows user whose screen it was, the Prompt's result |
| `set_environment_prompts`, `set_endpoint_always_prompt` | old and new values |

`start_remote_shell` and `end_remote_shell` also get the Prompt fields. Never record pictures, keys or pointer movement.

## Web UI

**Endpoint page:** a **Take over screen** button beside **Remote shell**, disabled with its reason: "Offline", "Update the Agent to use Console Takeover" or "Windows only". A takeover that ends with `nobody_at_screen`, or pauses because the computer is locked, points to **Private Desktop**. An **Always ask the person first** switch; an Operator who is not an Admin sees that only an Admin can turn it off.

**Environment page:** the Prompt settings, visible to all and changeable by Admins. Turning off the Prompt for Console Takeover asks for confirmation: people will no longer be asked, only told, and the law or an agreement with staff may require asking.

**Console Takeover page:** its own document, `console-takeover.html#<endpoint id>`, in a new tab.

- Before starting, it names the Endpoint and Environment and says whether the person will be asked, that they see a banner with the Operator's username, and that nothing is recorded.
- It never starts on load.
- States: not started, connecting, waiting for the person (with the 30 seconds), open, paused, ended with its reason in words.
- **Paused** covers the last picture: "The computer is locked" or "Waiting for the person at the computer: Windows is asking for permission".
- Toolbar: monitor (when there are several), **Fit** or actual size, **Send keys** (Alt+Tab, Windows key, Escape, Ctrl+W, Print Screen), **Keyboard: by position / by character**, full screen, **End**.
- When `admin_window` is set: "This window runs as administrator. Only the person at the computer can use it."
- Tab goes to the remote screen. Ctrl+Shift+Enter leaves it, as on the Remote Shell page. All states are announced to screen readers; the remote picture itself cannot be.
- Closing the tab with a takeover open asks first.

**noVNC** 1.7.0 (`@novnc/novnc`, MPL-2.0), loaded only on this page and unmodified. The licence requires us to say where its source is, and to publish any of its files we change.

- Give `RFB` a small object in place of our WebSocket that passes binary frames on and keeps text frames for the page.
- The page is a third entry in the Vite build. noVNC bundles with our Vite as it is (tried; 57 kB gzipped).
- Never call `clipboardPasteFrom`; noVNC sends no clipboard without it.

**Content policy.** Serve this page with today's policy plus `img-src 'self' data:`, because noVNC draws JPEG areas and the pointer from `data:` addresses. No other page changes. Tested with noVNC 1.7.0 in headless Chrome on Linux:

| Policy | JPEG area | Pointer |
|---|---|---|
| Today's | **Blocked, not drawn** | **Blocked** |
| Today's plus `img-src 'self' data:` | Drawn | Allowed |

The same test showed that noVNC accepts such an object in place of a WebSocket, asks for the next picture once per picture, and sends both the character and the physical key. It used a stub and one 64×64 picture, so it says nothing about speed, Firefox or Safari.

## Part A: limits the Operator must be told

Windows sets these. Do not work around them.

- **Windows running as administrator** ignore input from a normal program, and **while one is in front, so does everything else**, the taskbar included. The person at the computer has to use it, close it or put another window in front.
- **UAC prompts, the lock screen and the sign-in screen** cannot be seen or used. The Agent never changes UAC or Ctrl+Alt+Del policies.
- **Windows credential dialogs** may ignore remote typing since the January 2026 updates.
- For administrative work, use Commands, a Remote Shell or a Private Desktop.

## Security summary

- We add no listener, account or driver to the Endpoint. A Private Desktop needs Windows' own Remote Desktop listener, which the customer turns on.
- Same access as a Remote Shell. A takeover shows more personal data, so it prompts by default.
- In a takeover, browser input is parsed as the signed-in person, never as SYSTEM. For a Private Desktop the service parses one small request itself, then only copies bytes; Windows' own service handles the rest.
- A Private Desktop needs a Windows account on top of the ValenceRMM sign-in, and gives no more than that account has.
- The picture comes from a computer that may be compromised, and goes to noVNC in a page that can load scripts only from our own files.
- The Server can see pictures and keys pass in both modes, as it can with a Remote Shell, including passwords typed inside the desktop. It must not log or store them. The password that opens a Private Desktop is blanked, but a weak one can be guessed from recorded traffic, see [The password and the Server](#the-password-and-the-server).

## Part A: tests

**Server**

1. `StartConsoleTakeover` refuses non-members, Offline, Revoked, old Agents, other OSes and a second takeover, and writes no audit entry then.
2. The WebSocket refusals of Remote Shell also hold on the new path. A ticket for one kind does not open the other.
3. The Prompt is required exactly when the Environment's setting or the Endpoint's is on, for both modes. A required Prompt refuses a Remote Shell on a protocol 10 Agent.
4. Only Admins change the Environment's settings or turn off "always prompt"; every change is audited with both values.
5. Each end reason writes one end entry. Losing access ends it within 15 seconds, revoking at once.
6. With a browser that stops reading, buffered output stays bounded and heartbeats continue.
7. An Agent that sends `Asking` gets 45 seconds, and one that sends nothing gets 15.

**Agent**

8. Refusal, no answer, a failing Prompt and a failing Notice start nothing. Extend the `Notices` trait with asking, so that this runs without real sessions.
9. For Remote Shell: the first answer of several counts; only people on terminals gives `CANNOT_ASK`; nobody signed in needs no answer.
10. The RFB code: handshake, each message, and arbitrary bytes, without a panic or unbounded memory.
11. Key tracking: every pressed key is released on pause, end and lost pipe, and no other.
12. The service ends the takeover on an oversized or unknown helper message, and when the helper exits.
13. On Windows in CI, as far as the runner has a desktop: the helper starts, captures, and dies with the service.

**Browser:** every page state, the policy above, text frames not reaching noVNC, and the settings for Admins and other Operators.

**By hand, before release,** on Windows 10, 11, Server 2016 and 2025: Prompt, banner and Stop by mouse and by key; notify only on a locked computer; lock, UAC and an administrator window during a takeover; user switching and Remote Desktop taking over; two monitors with different scaling; a French keyboard with a US Endpoint in both keyboard modes; Chrome, Firefox and Safari; a screen reader on the banner; Defender.

# Part B: Private Desktop on Windows

The Operator signs in to the computer with a Windows account, through Windows' own Remote Desktop service. The Agent connects to that service on loopback, and IronRDP's web client shows it. Our helper, banner and RFB code are not involved.

**Built so far:** the contract, the Server, the Agent on Windows Server 2022 and 2025, and the web page. No Agent on Windows 10, 11 or Server 2016 offers it. The Server was built ahead of the checks on Windows 10 and 11. The Server tells the Agent of the page's `end` (`end`), and the Agent answers whether Windows signed the session out (`Ended.signed_out`). Nothing of the Agent half or the page has been checked by hand on Windows. `npm run test:browser` in `valencermm-web` runs the page and the real IronRDP packages against a stand-in for Windows (tests 6 and 7 below). The page keeps the browser's own pointer shape, since the policy blocks the `data:` images of Windows' pointers.

## Why not the sign-in screen

Showing the sign-in or lock screen and typing a password there would need a SYSTEM process on it. Since the January 2026 updates, Windows [refuses simulated typing in its authentication dialogs](https://support.microsoft.com/help/5080542). Programs with administrator rights are still let through, but Microsoft calls relying on that temporary and tells vendors to use its supported sign-in interfaces. Whether the sign-in screen itself is covered, Microsoft does not say.

Remote Desktop is such an interface, and has three more advantages: the computer's own screen should stay locked, so a passer-by cannot use the Operator's desktop; UAC prompts work; and the browser proves the password to Windows without sending it, though IronRDP then sends it anyway, see [The password and the Server](#the-password-and-the-server). The prototype confirmed all three on Windows Server 2022 and 2025, see [Results](#part-b-results-so-far).

## Licences

**Get advice before building this for release.** The [Windows 11 OEM terms](https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-(pre-installed)/UseTerms_OEM_Windows_11_English.pdf) (section 2.d.v) let people other than the licensed user connect "at different times", and only from devices licensed for the same or a higher Windows edition. As we read it:

- An Operator on a Mac or on Linux may not be covered. The page cannot check this, so the docs must state it.
- Whether a locked PC counts as "different times" is open.
- Volume licences, and Windows Server's two administrative sessions for an outside provider's staff, are not checked.

## When it is offered

| Windows | Offered |
|---|---|
| 10 and 11 Pro, Enterprise, Education | While **nobody is using it**: no signed-in person has an unlocked desktop. Otherwise: "Someone is using this computer. Use Take over screen", or, when they are connected by Remote Desktop, "Someone is using this computer through Remote Desktop": neither mode reaches them yet |
| Server | While Windows has a place. Without the Remote Desktop Session Host role it lets two signed-in sessions be connected at once, the one at the screen included; disconnected ones do not count. An Operator may still return to their own session while it is connected |
| Home | Never: "Windows Home does not allow this" |

- Remote Desktop must be on. The Agent never turns it on, or changes its firewall rules or user list. If it is off: "Remote Desktop is off on this computer".
- "Using it" comes from `WTSSessionInfoEx`: an active session whose `SessionFlags` say unlocked. Unknown counts as unlocked. Check at the start, and again just before connecting.
- `Hello.private_desktop` says whether the edition can do it. The rest changes at any time, so the Agent checks it at the start and refuses with a reason.

## Part B: prototype

On Windows 10 and 11 Pro, Server 2016 and Server 2025. Build only if 1 to 5 pass.

| # | Question | Passes when | If not |
|---|---|---|---|
| 1 | Does Windows accept the Agent's connection to its own Remote Desktop on loopback? | A sign-in works on all four, **with Windows' Remote Desktop firewall rules turned off** | Stop |
| 2 | Does IronRDP's client work through our relay, with Network Level Authentication? | It works, and the password is never readable in what the Server passes on. The Agent ends the TLS connection, so check this on the Server's side of it | If the password is readable: ask again before going on |
| 3 | What happens on 10 and 11 when someone else is signed in and locked? | Their programs keep running, and their desktop is as it was when they return | Offer it there only when nobody is signed in |
| 4 | What does the computer's own screen show meanwhile? | The lock or sign-in screen, never the Operator's desktop | Stop |
| 5 | What happens when the person comes back and signs in at the screen? | They get in without the Operator's help, and the Agent notices | Find a way first; the person at the computer comes first |
| 6 | Do UAC prompts work? | They are visible and usable | Record the limit |
| 7 | Does a slow browser hold the picture back without memory growing? | Page and Server memory stay flat | IronRDP owns its WebSocket, so we cannot add acknowledgements. Limit what the Server sends per second; if that is not enough, stop |
| 8 | Which accounts fail? | Local, domain, Microsoft and Entra accounts tried and listed | Record the limits |

### Part B: results so far

Run in December 2026 on GitHub's Windows Server 2022 and 2025 runners, with a temporary local account, a small relay in place of our Server and Agent, and headless Chrome on the same computer. Both gave the same results. The code is on the throwaway branch `prototype/private-desktop-windows`.

| # | Result on Server 2022 and 2025 | Seen |
|---|---|---|
| 1 | **Passes** | Sign-in over loopback worked with Remote Desktop's firewall rules off. A wrong password was refused with a clear error |
| 2 | **Works, but the password was readable** | Network Level Authentication worked. IronRDP then sent the password again, readable to the Server. Decided: [the page blanks it](#the-password-and-the-server) |
| 3 | Not tested | Needs Windows 10 or 11 |
| 4 | **Passes** | The computer's own screen never showed the Operator's desktop: not while its own user's desktop was up, unlocked; not while locked; and not at sign-in (its user disconnected but still signed in). Locked and at sign-in it stayed so, see [The computer's own screen](#the-computers-own-screen) |
| 5 | Not tested | Needs Windows 10 or 11 |
| 6 | **Passes** | The UAC prompt was visible on the secure desktop, and accepting it by keyboard worked |
| 7 | **Passes for a slow processor** | With Chrome slowed 20 times for 60 seconds while scrolling, the relay stayed at 6 to 8 MB and Chrome did not grow. A slow network was not tried |
| 8 | **Partly** | A local account works. Domain, Microsoft and Entra accounts were not tried |

**Not tested yet:** Windows 10 and 11, and Server 2016. Questions 1 to 5 need those Windows versions before Private Desktop is built.

Also learned: closing the connection leaves the Windows session disconnected, not signed out, so the Agent has to sign it out. That holds once Windows has finished signing in: see below for a connection closed earlier.

#### Real sign-ins in CI

The CI job `private-desktop-windows` signs in by Remote Desktop over loopback on Windows Server 2022 and 2025, with a small native IronRDP program (`valencermm-agent/test/rdp-client`), not the browser page, and reads the sessions and the clock with the Agent's own code. So the password results cover Windows sign-in only: not the page, the Server or the blanking. The figures are from [this run](https://github.com/mtelahun/valence-rmm/actions/runs/52581353269).

**Connection time.** 10 rounds on one account, each a new sign-in and a reconnect to the disconnected session: 20 connections per version. Each time Windows' connection time was between the computer's clock before the client started and after Windows listed the session as connected, and dropping the connection did not change it.

| | Server 2022 | Server 2025 |
|---|---|---|
| Connection time after the first reading | 264 to 1052 ms | 328 to 1233 ms |
| Second reading after the connection time | 77 to 14876 ms | 197 to 19093 ms |

The longest second figure is each runner's first sign-in, which took that much longer to complete. The test looks for the session only once the client has signed in, so the figure does not say when Windows first listed it. Each connection was dropped 15 seconds after the second reading.

**Passwords.** Windows set and accepted all of these on both versions, and refused a wrong password:

| Password | Server 2022 and 2025 |
|---|---|
| Letters and digits (control) | Signed in |
| Inner, leading and trailing spaces | Signed in |
| Double quote, single quote and backtick | Signed in |
| Backslashes, a doubled and a trailing one among them | Signed in |
| ``!#$%&()*+,-./:;<=>?@[]^_{\|}~`` | Signed in |
| `é ü ß £` | Signed in |
| `€`, Cyrillic, Greek and CJK characters | Signed in |
| An emoji (outside the Basic Multilingual Plane) | Signed in |

**A new session's sign-in time can be 0.** Windows listed a new session with a sign-in time of 0 and set it later: seen once in the 10 new sessions on Server 2022 in the run above (round 4). The reconnect then counted as another session. [Another run](https://github.com/mtelahun/valence-rmm/actions/runs/52584405159/attempts/3) saw the same once on Server 2025 (round 1). The Agent tells sessions apart partly by their sign-in time, and [now allows for this](#agent): that was tested with a stand-in for Windows, not on a real one. The connection-time test still compares the sign-in times, so a failure of the connection-time test does not block CI, and only shows as a warning on the run; the password test blocks.

**A connection dropped early in a sign-in.** In [this run](https://github.com/mtelahun/valence-rmm/actions/runs/52575388435), on both versions, the account's first sign-in was dropped about 0.1 seconds after Windows logged the logon, and Windows signed the session out instead of leaving it disconnected. The test therefore waits 15 seconds before it drops a connection.

#### Still needs a person

None of these was tested:

- Private Desktop on a computer with nobody signed in at all at its own screen.
- Private Desktop on Server 2016, and with domain, Microsoft and Entra accounts.
- Private Desktop on Windows 10 and 11 (questions 3 and 5).
- Console Takeover on Windows 10, Server 2016, Server 2025 beyond a single picture, a physical PC, more than one monitor, and scaled or rotated screens.
- The Console Takeover Prompt with a disconnected person.
- Passwords with special characters typed into the browser page.

#### The computer's own screen

Question 4 was checked again in December 2026, with the screen locked and at sign-in, on GitHub's Windows Server 2022 and 2025 runners ([the run](https://github.com/mtelahun/valence-rmm/actions/runs/52625135079); its pictures are kept for 30 days). As before, a small relay stood in for our Server and Agent, with the real IronRDP page in headless Chrome on the same computer. The test code was on the throwaway branch `prototype/private-desktop-own-screen`, since deleted.

- **Watching:** a LocalSystem service kept a program in the session at the screen. It recorded the session, its user, its lock state and the input desktop each second, and pictured the input desktop about every 2 seconds. It first pictured a marker window on the unlocked screen. The pictures were looked at as reduced contact sheets, and the program counted the pixels of the Operator's marker colour in each: none had as much as 1%.
- **Locked:** the runner's user locked the screen (`LockWorkStation`) and stayed signed in.
- **Sign-in:** automatic sign-in was turned off and the runner's user disconnected from the screen (`tsdiscon`). Windows opened a new session there with no user. The runner's user was still signed in, disconnected: a computer with nobody signed in at all was not tried.
- **In each case:** with another account, the Operator signed in, saw their own marker window in the page and typed a command, which named that account. They then closed the connection, and their session was signed out, as **End** does. The screen was watched for at least 10 seconds after each of those two steps.

| Screen | Windows Server | Result | Seen, from before the start until after the sign-out | Evidence |
|---|---|---|---|---|
| Locked | 2022 | **Passes** | The Private Desktop worked. The same session and user, locked, in all 133 records. 67 lock-screen pictures, none with the Operator's desktop | Pictures |
| Locked | 2025 | **Passes** | The same, in all 100 records and 50 pictures | Pictures |
| At sign-in, runner's user disconnected but still signed in | 2022 | **Passes** | The Private Desktop worked. The same new session with no user in all 132 records. 66 pictures of the lock-style screen, none with the Operator's desktop | Pictures; "no user" is session state only |
| At sign-in, runner's user disconnected but still signed in | 2025 | **Passes** | The same, in all 100 records and 50 pictures | Pictures; "no user" is session state only |

On these versions the sign-in pictures look like the lock screen ("Press Ctrl+Alt+Delete to unlock"), and Windows reports that session as locked. That it was at sign-in rests on Windows reporting a session with no user. Nobody pressed Ctrl+Alt+Delete there.

## The password and the Server

The Agent ends the TLS connection, so the Server can read what the browser sends inside it. The prototype found two things there:

- **The password itself.** After Network Level Authentication, IronRDP 0.9.0 sends it once more in RDP's Client Info message, as plain UTF-16. Windows does not need it by then.
- **The sign-in exchange.** The account name, and the NTLM challenge and response.

**Decided: the page blanks the password.** It overwrites the password in that message with zeros before the message leaves the browser. In the prototype, sign-in still worked, and the password was nowhere in what was recorded, in UTF-8, UTF-16 or base64.

- Blank only the password field of the Client Info message. The prototype overwrote every match in everything sent, which could damage other data when a password is very short.
- Handle a message split over two sends; the prototype did not.
- If the page cannot find and blank the field, it closes the connection instead of sending it.
- Prefer an IronRDP option that leaves the password out, if one appears. None was found in 0.9.0.

**What remains, and the docs must say:**

- Whoever records this traffic on the Server can try to guess a weak password offline from the NTLM exchange. Use a long, random password for these accounts.
- A hacked Server can change the page itself and take the password as it is typed. Blanking does not prevent that.
- Passwords typed inside the desktop pass through the Server, as in a Remote Shell.

Encrypting from the page to the Agent was considered. It would hide the whole session from someone recording traffic, but not stop a hacked Server from changing the page.

## Part B: flow

1. On the Private Desktop page the Operator enters a Windows account and its password, and clicks **Start**. The page keeps the password to itself and sends only the account name.
2. `StartPrivateDesktop(endpoint_id, account)` makes the same checks as a takeover, writes the audit entry and returns a ticket. The page opens the same WebSocket as in Part A; here it carries only the JSON messages: `asking`, `started`, `ended` and the page's `end`.
3. The Agent checks that a Private Desktop is possible, then the account. It turns the name into a SID with `LookupAccountNameW` and compares SIDs, never names: `user`, `.\user`, `DOMAIN\user` and `user@domain` can be the same account. **If someone is signed in with it, or the name cannot be resolved, refuse** (`account_in_use`, `unknown_account`), because Windows would hand over that person's desktop. The exception is a session this Operator opened through ValenceRMM before.
4. It asks, if a Prompt is required and someone is signed in. Then it sends the start Notice to everyone signed in. If that fails, nothing starts.
5. It reports `Started`. The Server's `started` message carries a second ticket for the picture, valid once and for 30 seconds.
6. The page hands account and password to IronRDP, which opens its own WebSocket with that ticket and sends an RDCleanPath request. The page [blanks the password](#the-password-and-the-server) in what IronRDP sends.
7. The Agent connects to the Remote Desktop service, does the TLS handshake, answers, and from then on copies bytes.
8. It finds the session that appears and checks that it is new, or the Operator's own from before, and belongs to that SID. If not, it disconnects it as soon as Windows lists it (`account_in_use`). Windows may not list its sessions until the client has answered it, so the relay goes on meanwhile, and that session can be seen and used until the list comes, at most until the limit in step 9. So step 3 has to be the real guard and this one the backstop.
9. No request within 30 seconds of `Started`, or no session within 60, ends it (`sign_in_failed`).

A wrong password ends it with `sign_in_failed`, and the Operator starts again. Signed-in people then get Notices for each try. Windows' own lockout rules apply.

## Contract

```proto
// Hello:                bool private_desktop = 7;              // protocol 12
// Mode:                 PRIVATE_DESKTOP
// RemoteDesktopRequest: string account = 5; string operator_id = 6;
rpc StartPrivateDesktop(StartPrivateDesktopRequest) returns (StartPrivateDesktopResponse);
rpc CancelPrivateDesktop(CancelPrivateDesktopRequest) returns (CancelPrivateDesktopResponse);
// Endpoint, only on GetEndpoint: private_desktop
//   (AVAILABLE, OFFLINE, AGENT_TOO_OLD, OS_UNSUPPORTED)
```

- Migration: `prompt_private_desktop boolean NOT NULL DEFAULT false` on `environments`.
- `input` and `output` carry RDP instead of RFB. The Server reads neither.
- **Picture:** `GET /remote-desktop/rdp/<ticket>`, with the same checks as the other WebSockets: cookie, exact `Origin`, single-use ticket, access. Binary frames only. Closing either WebSocket ends the desktop.
- **Cancel during the start** (a takeover does the same with `CancelConsoleTakeover`; each gives up only its own kind's ticket): if the Operator clicks Cancel while `StartPrivateDesktop` is in flight, the page gives the ticket up with `CancelPrivateDesktop` once it is answered, and opens no WebSocket. That frees the Endpoint's place at once. Only the login that was given the ticket can, and the audit log records it as an unused ticket (`not_opened`).
- **End reasons**, beyond Part A's: `in_use`, `in_use_remotely`, `remote_desktop_off`, `account_in_use`, `unknown_account`, `sign_in_failed`, `no_free_session`, `person_returned`.
- One Private Desktop per Endpoint on Windows 10 and 11, two on Server.

## Agent

- Parse the one request with the `ironrdp-rdcleanpath` crate (MIT or Apache-2.0). **Ignore the destination in it** and always connect to `127.0.0.1`, on the port in the registry (`WinStations\RDP-Tcp\PortNumber`). Otherwise the Agent would be a way into the customer's network. `proxy_auth` is ignored too: the ticket has decided access.
- Refuse a request over 16 KiB, or a second one.
- The service's certificate is usually self-signed. Accept it on this loopback connection only, and pass it on.
- Require Network Level Authentication: never enable IronRDP's `enableStandardRdpSecurity` or turn its CredSSP off.
- Remember the sessions opened this way, by session id, sign-in time, SID and Operator, in a file in the state directory, so that an Agent restart does not turn them into strangers. Windows can first give a new session a sign-in time of 0 and set it later: until then the Agent recognises the session by id, account and connection time, and then records the real time. A session where one of these differs is not taken for the Operator's and not signed out. The Agent's handling of this was tested with a stand-in for Windows, not on a real one.
- Leave the Operator's own session out of the Notices and of "someone is using it".
- **End** signs the session out with `WTSLogoffSession`. Every other end only disconnects it, which leaves it locked. Sign out a disconnected one after 1 hour, also when the Endpoint is Offline or Revoked. The page and docs say so. A session Windows reports only after **End** was answered is signed out then, and the Audit log still says it was left. One still connected at that point is not: it is left for the 1-hour sign-out. Nor does any **End** sign out a session, connected or not, whose Windows connection time is at or after the moment the Agent closed its own connection (by the computer's clock). That session stays remembered for the 1-hour sign-out only if the Agent had not identified it before that connection; otherwise the Agent forgets it and never signs it out.
- **Idle:** 30 minutes without input once signed in, from the session's `LastInputTime`.
- Someone signs in or unlocks at the screen of a Windows 10 or 11 computer: end with `person_returned`.

**Notices.** Start: `<username> opened a separate desktop on this computer through ValenceRMM at <time>. They cannot see your screen.` End: `The separate desktop opened by <username> ended at <time>.` A call already over when the people signed in have been listed gets no Notice and connects nowhere. A call that ends while they are being told sends them `The separate desktop that <username> was about to open was not opened. Nobody connected.` in place of the end Notice. Nobody sees a banner, because nobody's own screen is shown.

## Part B: audit

`start_private_desktop`: id, client IP, account name, whether a Prompt was required. `end_private_desktop`: the same fields as for a takeover, and whether the session was signed out or left. **Never the password**, here or in any log or error message.

## Web page

A **Private desktop** button beside **Take over screen**, and its own document, `private-desktop.html#<endpoint id>`.

- Before starting, it says: "You sign in with a Windows account on this computer. Anyone signed in is told. What you do is not recorded by ValenceRMM. Windows may keep its own logs."
- The password field has `autocomplete="off"`, and is cleared once used. Nothing is stored in the browser.
- **End** asks first: "This signs you out of the computer. Unsaved work is lost."
- No clipboard, files, printers or sound: leave those IronRDP extensions out. The rest of the page follows the takeover page: states, full screen, leaving by keyboard.

**IronRDP:** `@devolutions/iron-remote-desktop` 0.12.1 and `@devolutions/iron-remote-desktop-rdp` 0.9.0 (MIT or Apache-2.0). The second is 6.2 MB, so load it only on this page. Pin both; they are not at 1.0.

**Content policy**, for this page only. Tested by loading both packages and starting the WebAssembly in headless Chrome on Linux, without a connection:

| Policy | Result |
|---|---|
| Today's | **Does not start** |
| Plus `script-src 'self' 'wasm-unsafe-eval'` | **Does not start**: it loads its WebAssembly from a `data:` address |
| Plus `connect-src 'self' data:` | Starts, but its styles are blocked |
| Plus `style-src 'self' 'unsafe-inline'` | Starts, nothing blocked |

`'wasm-unsafe-eval'` allows WebAssembly, not JavaScript's `eval`.

## Part B: limits the Operator must be told

- The customer must turn on Remote Desktop, which opens a port on the computer. **Block that port from other computers in the firewall**; the Agent's loopback connection does not need it.
- They see their own desktop, not the programs or files a signed-in person has open. For those, use Console Takeover with the person there.
- They need an account that may use Remote Desktop: an administrator, or one the customer added.

## Part B: tests

1. Every refusal in "When it is offered" and in the flow, with a stand-in for the Windows calls. None of them connects.
2. The Agent connects to loopback whatever the request names, and refuses malformed, oversized and second requests.
3. Each way to write an account name finds the person signed in with it. A session that existed before and is not the Operator's own is disconnected. One left behind is signed out after an hour, also after an Agent restart.
4. A locked person gets both Notices. With the Prompt on or "always prompt", a locked computer is refused; with nobody signed in it starts.
5. The second ticket has the same refusals as the first and does not open the other WebSocket.
6. The password that opens the desktop is in no Server log, audit entry or message the Server can read, in UTF-8, UTF-16 or base64; also when it has special characters or is split over two sends. A one-letter password still signs in. When it cannot be blanked, the connection closes. Run this again for every IronRDP update.
7. The page under its exact policy.

**By hand, before release:** the prototype's questions again with the finished product; a person returning to a locked PC with unsaved work open; both sessions of a Server taken; Chrome, Firefox and Safari.

# Both parts

## Documentation

- `doc/guide/console-takeover.md` and `doc/guide/private-desktop.md`, linked from `doc/README.md` and `doc/feature-list.md`; the Prompt in `doc/guide/remote-shell.md`; the settings in `doc/guide/endpoints.md`.
- `doc/security.md`: who is asked and told, the limits above, [what the Server can learn about a Private Desktop's password](#the-password-and-the-server), what is and is not recorded, that the Prompt does not stop an Operator who can run Commands, and that customers must find out what their law requires before turning it off.
- `doc/deploy.md`: allow for up to about 30 Mbit/s in and out of the Server per open takeover while a full 1080p page scrolls (measured in the prototype), and well under 1 Mbit/s while typing.

## Build order

1. **Prototype for Part A.** Record the results in this document. Ask for the licence advice now, because Part B waits for it.
2. **Prompt and settings**, with Remote Shell using them. Useful alone, so it can be released alone.
3. **Console Takeover in Server and Agent.**
4. **Its web page and docs.** Hand checks, then release. Do not release 3 without 4.
5. **Prototype for Part B.** It needs nothing from 2 to 4, so it can run at any time.
6. **Private Desktop in Server and Agent**, then its web page and docs. Hand checks, then release.

If reaching unattended PCs matters more than helping people at theirs, build Part B first: it needs from Part A only the settings, the `RemoteDesktop` call and the relay.

## Later steps

Decided in [#416](https://github.com/mtelahun/valence-rmm/issues/416). Each reuses the ticket, relay, Prompt, Notices and settings above, and adds its own `Hello` field and a mode in `RemoteDesktopRequest`. Private Desktop notifies by default; an Admin can turn its Prompt on.

### Step 3: Private Desktop on Linux

- **Decided:** the distribution's own `Xvnc`, installed by the customer. It runs as an existing non-root account that an Admin names per Environment, with an optional override per Endpoint. Not offered without one. The Agent never creates accounts or installs `Xvnc`, and reports what is missing.
- `Xvnc` listens only on a Unix socket (`-rfbunixpath`) that only that account and root can open. **It also opens a TCP port unless given `-rfbport -1`.** The Agent passes its RFB on, so the page and Server stay as they are. It offers continuous updates without our limit of 3 pictures, and a clipboard; the Agent must handle both limits itself, and idle time too.
- **Find out first:** starting a full desktop as another account from a root service, and cleaning up after it; which desktop to require where GNOME and KDE no longer run on X11, and on RHEL 10, which has no X servers.

### Step 4: Console Takeover on Linux

- **Decided:** our helper, through the desktop portal on Wayland (GNOME and KDE) and XTEST on X11. It also brings the Prompt for Remote Shell to Linux.
- On Wayland the desktop asks the person itself, at least the first time. **Notify only cannot be promised there**, and the settings page must say so.
- **Find out first:** picture and input from one portal session; restoring the permission after a restart; a banner that stays visible on GNOME; what happens at lock.

### Step 6: Console Takeover on macOS

- **Only if a prototype works** on the current macOS. A person at the Mac must allow screen recording and control once; a management profile cannot grant screen recording. Notify only cannot be promised before that.
- Needs a signed and notarized app, so an Apple Developer account. The Agent is a bare binary today.

**Not planned:** Private Desktop on Windows 10 and 11 while someone is using the computer, or on macOS. No supported way was found.

## For the SaaS fork

- One registry per Tenant, as for Remote Shell. Suspending or deleting a Tenant ends its takeovers and Private Desktops.
- Decide a limit per Tenant. Takeovers use far more bandwidth than shells, so do not put them under the 20 shells.
- The settings belong to the Tenant's Admins. The platform's own staff must not be able to change them.
- Two more pages with their own content policies to record in its spec.
- As with Remote Shell, no customer deployment before the hand checks have passed.

## Risks

| Risk | Handling |
|---|---|
| The helper captures the screen and sends input, which antivirus products watch for | Part A prototype 7; signing the Agent would help most |
| Pictures are too slow over long distances | At most 3 are on their way at once, tested at 50 ms round trip only; the helper alone can raise the limit |
| Our own RFB code parses input from the network | It runs as the signed-in person; test with arbitrary bytes |
| Customers turn the Prompt off where the law requires it | On by default, a confirmation, an audit entry, and docs. The lawyer questions in [#415](https://github.com/mtelahun/valence-rmm/issues/415) are still open |
| Licence advice rules out Private Desktop on Windows 10 and 11, or for some Operators | Ask before building. Commands and Remote Shell still reach those PCs |
| Customers turn on Remote Desktop and leave its port open | The docs put the firewall rule first |
| IronRDP changes often before 1.0 | Pin it; only one page and one Agent module use it. The password test runs for every update |
