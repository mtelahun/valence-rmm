# Remote Shell: specification

Step 1 of remote control: the connection between Agent and browser, and the Remote Shell that uses it.

- Decisions: [the map](https://github.com/mtelahun/valence-rmm/issues/409), mainly [the method](https://github.com/mtelahun/valence-rmm/issues/416), [notices](https://github.com/mtelahun/valence-rmm/issues/417) and [transport](https://github.com/mtelahun/valence-rmm/issues/414).
- Written against `origin/main` at `1e2127a` (v0.5.0). Released in 0.6.0.

## What it does

An Operator opens an interactive shell on an Online Endpoint from the web UI. It runs as root or SYSTEM, like a Command. Anyone signed in to the machine is told when it starts and ends.

**In scope:** the Operator port change, the relay, the Agent's shell, the start and end notices, audit, the web page, docs.

**Not in this step**

| Left out | Why |
|---|---|
| The prompt an Admin can turn on, and "always prompt" for one Endpoint | Console Takeover needs the same prompt and settings. Both come in step 2. |
| Recording keystrokes or output | Off by default was decided; no recording feature is planned. |
| Reattaching to a shell after a lost connection | The shell ends instead. |
| File transfer, a CLI command, choosing the shell or account | Not asked for. |
| Remote Shell on Windows 10 before 1809 and Server 2016 | Windows has no ConPTY there. Commands still work. |

## Terms

Add to `CONTEXT.md`:

- **Remote Shell**: an interactive shell an Operator runs on one Online Endpoint from the web UI, as root or SYSTEM. It ends when the Operator closes it or loses the connection or access. Not a Command: nothing typed or shown is stored. _Avoid_: terminal, console, SSH, session.
- **Notice**: the message a person signed in to an Endpoint gets when remote control of it starts or ends. No setting turns it off. _Avoid_: Notification (that goes to an Operator), alert, prompt.

## Flow

1. The Operator opens the Remote Shell page and clicks **Start shell**.
2. The page calls the unary `StartRemoteShell`. The Server checks access, writes the audit entry and returns a single-use ticket.
3. The page opens a WebSocket with the ticket. The Server checks the cookie, `Origin` and ticket.
4. The Server sends `RemoteShellRequest` to the Agent over its Session.
5. The Agent opens a second mTLS connection and calls the new `RemoteShell` RPC with the shell's id.
6. The Agent shows the notice, then starts the shell. If a signed-in person cannot be shown the notice, no shell starts.
7. The Server relays bytes until one side ends it, then writes the end audit entry.

The Agent is only contacted once the browser is attached, so an abandoned start never shows a notice.

## Agent port

### Contract (`agent.proto`)

All changes are additive. Raise `PROTOCOL_VERSION` to 10; `MIN_PROTOCOL_VERSION` stays 1.

```proto
service AgentService {
  // One Remote Shell, opened by the Agent after a RemoteShellRequest, on its own connection.
  // The first message must be Attach. NOT_FOUND unless that shell is waiting for this Endpoint.
  rpc RemoteShell(stream RemoteShellFromAgent) returns (stream RemoteShellToAgent);
}

// Hello:          bool remote_shell = 5;                 // this OS can run one (protocol 10)
// ServerMessage:  RemoteShellRequest remote_shell = 11;

message RemoteShellRequest {
  string id = 1;
  string operator_username = 2;  // for the notice
  uint32 cols = 3;
  uint32 rows = 4;
}

message RemoteShellFromAgent {
  oneof message {
    Attach attach = 1;            // { string id = 1; }
    Started started = 2;          // { uint32 people_notified = 1; }  shell running; 0 = nobody signed in
    bytes output = 3;             // at most 16 KiB
    Ended ended = 4;              // { Reason reason = 1; optional int32 exit_code = 2; }
  }
}

message RemoteShellToAgent {
  oneof message {
    bytes input = 1;              // at most 16 KiB
    Resize resize = 2;            // { uint32 cols = 1; uint32 rows = 2; }
  }
}
```

The Agent's `Reason` values are `EXITED`, `NOTICE_FAILED` and `START_FAILED`, and since protocol 11 `REFUSED`, `NO_ANSWER` and `CANNOT_ASK` for a Prompt (see [remote-desktop.md](remote-desktop.md#the-prompt)). The Server ends a shell by ending the call.

### Server side

- Authenticate with `authenticated_endpoint`, as every other RPC does. The certificate's Endpoint must match the shell's.
- **Do not put shell bytes in `OpenSession`.** Its channels hold 16 messages and carry the heartbeats.
- Use a second connection, not a second stream on the first. In the transport research, a stalled stream on a shared connection starved the Session at default settings.
- Send `RemoteShellRequest` with `try_send`. A full channel means Offline, as it does for Commands.
- The Agent has 15 seconds to attach and 15 more to send `Started`, or `Asking` when a Prompt is required; after `Asking` it has 45.

### Agent side

New module `remote_shell.rs`. On `RemoteShellRequest`, spawn a task that calls `session::connect` again and opens the RPC. The shell does not depend on the Session: a Session reconnect does not end it.

**Shell**

| OS | Program | Arguments |
|---|---|---|
| Windows | `system_tool("powershell")` | `-NoLogo` |
| Linux | `/bin/bash`, else `/bin/sh` | `-l` |
| macOS | `/bin/zsh` | `-l` |

- Use `portable-pty` 0.9.0 (MIT). Always give it an absolute path, never a name to search for.
- Set `TERM=xterm-256color` on Linux and macOS. Start in root's home, or the system directory on Windows.
- PTY reads block, so run them on a dedicated thread. Read into a channel of 4 chunks. When it is full, reading stops and the program in the shell blocks, which is the wanted backpressure.
- Clamp sizes to 1 to 500 columns and 1 to 200 rows.
- `tests/system_tool_scan.rs` looks for `Command::new(` only. Extend it to `CommandBuilder::new(`.

**Windows: close the DLL search hole.** `portable-pty` tries to load `conpty.dll` by bare name before it uses the system's own (`src/win/psuedocon.rs`, `load_conpty`). Windows can search `PATH` for it, so a planted file could run as SYSTEM. Before any other work, call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, and exit if it fails. `main` is `#[tokio::main]` today, which starts threads first, so make it a plain function that makes this call and then builds the runtime. This covers the whole Agent. Tried in a real service on Windows Server 2022 and 2025: a planted `conpty.dll` was loaded without this call and not with it.

**Windows: support check.** `Hello.remote_shell` is true only if `kernel32.dll` exports `CreatePseudoConsole`. Check it ourselves: `portable-pty` panics on older versions.

**Ending the shell**

- Linux and macOS: close the PTY and send SIGHUP to the shell's process group; after 2 seconds, SIGKILL. A program that moved itself to its own session survives, as it does after SSH. The docs say so.
- Windows: keep reading output while `ClosePseudoConsole` runs, on a different thread. Before Windows 11 24H2 it waits for output to be drained and can hang otherwise. After 2 seconds, use `commands::kill_tree`.
- Losing the RPC, for any reason, ends the shell. The Agent's connection has HTTP/2 keep-alives, so a Server that disappears counts too.
- After an ordinary `exit`, what the shell left running (`nohup`, background jobs) keeps running, as after SSH.
- An Agent restart or update ends it too.

## Notices

Rule from [#417](https://github.com/mtelahun/valence-rmm/issues/417): a signed-in person always gets a notice when a Remote Shell starts and ends. This has to ship with the shell, although the build order listed notices under step 2.

**Text**

- Start: `<username> opened a remote shell on this computer through ValenceRMM at <time>.`
- End: `The remote shell opened by <username> ended at <time>.`

The username is Operator-chosen text. Remove control characters, limit it to 64 characters, and pass it as an argument or API value, never inside a script or shell string.

**Who counts as signed in:** every user session, including locked, disconnected and SSH ones. These do not count:

- Login screens and background service sessions.
- An SSH connection without a terminal, such as a file transfer. Nobody is looking at it.
- On Linux, what is left of a session after its login ended, such as `mosh` or a detached `tmux`.
- SSH sessions on Windows, which Windows does not list.

| OS | Find sessions | Show the notice |
|---|---|---|
| Windows | `WTSEnumerateSessionsW`: active or disconnected, with a username | `WTSSendMessageW` with `bWait` false and no timeout, so the box stays until it is dismissed |
| Linux, desktop | `loginctl`, sessions of class `user` | `org.freedesktop.Notifications.Notify` on that user's bus, sent with `busctl` as that user; urgency critical |
| Linux, text or SSH | The same list | Written to the terminals its processes run on (from `/proc`) |
| macOS, desktop | `who`, terminal `console` | `launchctl asuser` with an `osascript` dialog that does not block |
| macOS, text or SSH | `who` | Written to that terminal |

`wall` is not used: on Ubuntu 24.04 it reports success without reaching an SSH session whose terminal logind does not know.

- **If a person is signed in and their notice fails, the shell does not start** (`NOTICE_FAILED`). The same goes when the Agent cannot find out who is signed in, for example on a Linux system without `loginctl`. "Fails" means the call returned an error or took over 5 seconds. The Agent cannot tell whether anyone read it.
- **Someone who signs in during a shell** gets the start notice too. Check for new sessions every 10 seconds; if that notice fails, end the shell.
- A failed end notice is logged. There is nothing left to stop.
- One notice per person per shell. With several shells open, each has its own.

## Operator port

### Listener

tonic's server cannot accept a WebSocket: it offers only `h2` and serves without upgrades. Replace the serving loop in `operator_service::serve`:

- Accept TLS with `tokio-rustls`, offering `h2` and `http/1.1`. Allow 10 seconds for the handshake.
- Pick hyper's HTTP/2 or HTTP/1.1 server from the negotiated ALPN, HTTP/1.1 with upgrades. Do not use hyper-util's auto builder: it waits without limit for a client that sends nothing. Allow 10 seconds for HTTP/1.1 request headers.
- Set `TCP_NODELAY`.
- Keep `mark_grpc_web` outside `GrpcWebLayer`, and put both on the gRPC routes only. `GrpcWebLayer` answers 400 to any HTTP/1.1 request that is not grpc-web, so it must not cover the web UI or the WebSocket.
- **Insert `TcpConnectInfo` into each request's extensions.** Login reads the client IP with `req.remote_addr()`. Without this it is `None` and the per-IP login limit stops working, with no error.
- A failed handshake or connection must never stop the accept loop. Do not log it: port scans would fill the log. Log failures to accept.
- `tls_config` returns a rustls config instead of tonic's. `valencermm-cli/tests/end_to_end.rs` calls both functions and changes with them.

New dependency features: axum `ws`; hyper `server`, `http2`. The Agent port keeps tonic's server.

### Contract (`operator.proto`)

```proto
rpc StartRemoteShell(StartRemoteShellRequest) returns (StartRemoteShellResponse);

message StartRemoteShellRequest  { string endpoint_id = 1; }
message StartRemoteShellResponse { string id = 1; string ticket = 2; }

// Endpoint; live state, only on GetEndpoint:
RemoteShellState remote_shell = 30;
// AVAILABLE, OFFLINE, AGENT_TOO_OLD, OS_TOO_OLD
```

`StartRemoteShell`:

1. `authenticate`, then refuse calls that are not grpc-web (`auth::is_grpc_web`). Only a browser can use the ticket.
2. `require_endpoint`: the same access as running a Command.
3. Refuse with the usual Offline error, or `FAILED_PRECONDITION` naming the reason when the Agent or Windows is too old.
4. Refuse with `RESOURCE_EXHAUSTED` when 5 shells are already waiting or open on the Endpoint.
5. Write the start audit entry.
6. Return a ticket: 32 random bytes in hex, valid once, for 30 seconds, tied to the Operator's sign-in (`token_hash`) and the Endpoint. Keep it in memory only.

### WebSocket

`GET /remote-shell/ws/<ticket>`. Before upgrading, check in this order and answer without detail:

| Check | Refusal |
|---|---|
| `Origin` is present and its scheme, host and port equal `https://` plus the request's host | 403 |
| The session cookie is valid. Read it directly; do not loosen the grpc-web rule in `authenticate` for other routes | 401 |
| The ticket exists, has not expired and belongs to this sign-in. Remove it whether or not the rest succeeds | 404 |
| The Operator still has access to the Endpoint | 403 |

`Origin` matters because browsers send cookies with cross-site WebSocket requests without any CORS check. In the SaaS fork, Tenants are the same *site*, so `SameSite=Strict` does not separate them.

**Messages.** Binary frames are raw terminal bytes in both directions. Text frames are JSON:

| From | Message |
|---|---|
| Browser | `{"type":"resize","cols":80,"rows":24}`: the first message, and again on change |
| Browser | `{"type":"ack","bytes":65536}`: output the terminal has finished drawing |
| Browser | `{"type":"end"}` |
| Server | `{"type":"started"}` |
| Server | `{"type":"ended","reason":"exited","exit_code":0}`, then a normal close |

A browser message over 64 KiB or unknown JSON ends the shell, and so does another message before the first resize. The page splits pastes into 16 KiB pieces; the Server splits larger input before passing it on.

**Backpressure.** Browsers do not slow a WebSocket down when the page falls behind, and xterm.js discards data past a 50 MB buffer. The Server stops reading from the Agent while more than 256 KiB is unacknowledged. The page acknowledges at least every 64 KiB, from xterm.js's write callback, and once more when it catches up. Input is never held back by output, so Ctrl+C works during a flood. For the same reason input the shell does not take is queued, up to 1 MiB; more ends the shell.

**Windows needs an answering terminal.** ConPTY asks for the cursor position first and shows nothing until it is answered. xterm.js answers by itself.

**Closing.** After its last message the Server waits up to 5 seconds for the browser to close. Closing first would reset the connection and could lose the end of the output.

## Ending and access

| Cause | Reason shown and audited |
|---|---|
| The shell exits | `exited`, with the exit code |
| The Operator clicks End or closes the page | `closed` |
| The browser goes silent: a ping every 30 seconds, no pong for 90 | `connection_lost` |
| The Agent's stream ends without `Ended`, or the Endpoint is Offline at 3 checks in a row | `endpoint_lost` |
| No input and no output for 30 minutes | `idle` |
| Access lost: sign-out, session expiry, disabled, removed from the Environment, Endpoint Revoked or deleted | `access_lost` |
| No attach or start in time, or the shell cannot start | `start_failed` |
| A message the Server does not accept | `bad_message` |
| Over 1 MiB of input waits for the shell | `input_overflow` |
| A signed-in person could not be notified | `notice_failed` |
| A required Prompt: someone said no, nobody answered, or nobody could be asked | `refused`, `no_answer`, `cannot_ask` |
| The ticket was never used | `not_opened` |

- Recheck access every 10 seconds with one query covering the sign-in, the Operator, membership and the Endpoint. After 3 failed queries in a row, end the shell.
- Revoking an Endpoint ends its shells at once: call the new registry next to `sessions.disconnect`.
- A sign-in lasts at most 12 hours, so a shell does too.
- These are constants, not settings.

**Registry.** A new `remote_shells.rs` on the Server holds waiting tickets and open shells in memory, shared by both services like `Sessions`. No table and no migration. A Server restart ends every shell.

## Audit

| Action | Detail |
|---|---|
| `start_remote_shell` | shell id, client IP, whether a Prompt was required |
| `end_remote_shell` | shell id, reason, exit code, seconds open, bytes in and out, how many people were notified at the start (0 means nobody was signed in), whether a Prompt was required and its answer |

Both have the Operator as actor and the Endpoint as target, with its Environment. Add the constants to `audit.rs`. The audit page prints action names as they are, so it needs no change.

If the Server stops while a shell is open, there is no end entry. The docs say so.

**What this does not record:** the commands typed. The shell may keep its own history on the Endpoint, as `bash` does for root. The audit log keeps the text of Commands, but a Remote Shell leaves only who, where, when and how much. State this in `doc/security.md` and on the page itself.

## Web UI

**Endpoint page:** a **Remote shell** button in the header. When it is not available, it is disabled with the reason beside it: "Offline", "Update the Agent to use Remote Shell" or "Needs Windows 10 1809 or Server 2019".

**Remote Shell page:** its own document, `remote-shell.html`, opened in a new tab as `/remote-shell.html#<endpoint id>`.

- It names the Endpoint and Environment and says: "Runs as root/SYSTEM. Anyone signed in to this computer is told. What you type is not recorded."
- **It never starts on load.** The Operator clicks **Start shell**. Otherwise a link from another site could open shells and show notices.
- States: not started, starting, open, ended with its reason in words, refused. After an end, the output stays on screen with **Start a new shell**.
- Closing the tab with a shell open asks first.
- Resize follows the window through `@xterm/addon-fit`, at most 10 times a second.
- An expired sign-in shows the sign-in link, not a terminal error.
- Turn on xterm.js's `screenReaderMode` with a visible checkbox. Make the terminal's focus and how to leave it by keyboard clear, since Tab goes to the shell.

**xterm.js and the content policy.** xterm.js 6.0.0 injects inline styles, which the current CSP blocks. Tested in headless Chrome on Linux with the exact policy from `web_ui.rs`:

| Renderer | Policy | Result |
|---|---|---|
| Default | Today's | **Black screen, no readable text** |
| WebGL addon | Today's | Draws correctly; 8 styles still blocked |
| Default | Today's plus `style-src 'self' 'unsafe-inline'` | Draws correctly, nothing blocked |

Serve only `remote-shell.html` with the extra `style-src`. Scripts stay restricted to our own files, and every other page keeps today's policy. This is why it is a separate document. WebGL alone is not enough, because it can be missing on virtual machines and over remote desktops.

Vite gets a second entry. New dependencies: `@xterm/xterm`, `@xterm/addon-fit` (both MIT). They load only on this page.

## Security summary

- No new listener on the Endpoint, no new account and no new role. An Operator who can run Commands can open a shell.
- Three controls guard the WebSocket: cookie, exact `Origin`, single-use ticket.
- Tickets are not logged. A proxy in front of the Server may log the URL, but a ticket is useless after one use or without the sign-in.
- Terminal output is untrusted. xterm.js draws it as text. Do not add the web-links or clipboard (OSC 52) addons.
- The Endpoint must not be able to reach another Endpoint's shell: match the certificate on attach.

## Tests

**Server**

1. gRPC over `h2`, grpc-web over `h2` and over HTTP/1.1, and the web UI all still work on the new listener.
2. The per-IP login limit still triggers on the new listener.
3. A client that stalls its handshake, or sends garbage, does not stop others connecting.
4. The WebSocket refuses: a missing, foreign, wrong-port or `http` `Origin`; no cookie; a used, expired or unknown ticket; another Operator's ticket; an Operator removed since the start.
5. `StartRemoteShell` refuses non-members, Offline, Revoked, old Agents, the sixth shell and non-grpc-web calls, and writes no audit entry when it does.
6. An Agent cannot attach to another Endpoint's shell, or twice to its own.
7. Each cause in the table under "Ending and access" ends the shell and writes one end entry with that reason. Sign-out and removal from the Environment do so within 15 seconds; revoking does so at once.
8. With a browser that never acknowledges, the Server's buffered output stays bounded and heartbeats continue.

**Agent**

9. On each OS: start, type, read output, resize, exit code, and end by disconnect with no process left.
10. `yes` running with a stalled reader keeps memory flat, and Ctrl+C still stops it.
11. Notice failure starts no shell. A person signing in mid-shell is notified. Put session listing and sending behind a small trait so this runs without real sessions.
12. Usernames with quotes, newlines, `$()` and control characters appear as plain text.
13. Windows: a `conpty.dll` planted in a `PATH` folder is not loaded.

**By hand, before release:** a real notice on Windows (active, locked, disconnected RDP), GNOME, KDE, SSH and macOS; vim, a full-screen pager and non-ASCII text on each OS; Chrome, Firefox and Safari, including whether Safari allows the WebSocket under `default-src 'self'`.

## Documentation

- `doc/guide/remote-shell.md`, linked from `doc/README.md` and `doc/feature-list.md`.
- `doc/security.md`: role table, what is and is not recorded, notices and their limits, ending rules, the Operator port now also speaking HTTP/1.1, and that a program can outlive its shell on Linux and macOS.
- `doc/deploy.md`: a reverse proxy must pass WebSocket upgrades, keep the original `Host` header (the `Origin` check compares against it) and allow idle connections over 30 seconds.
- `CONTEXT.md` terms above.

## Build order

Three issues, each merged before the next. Do not release 2 without 3 finished.

1. **Operator port listener.** No visible change. Tests 1 to 3.
2. **Remote Shell in Server and Agent, with notices.** Tests 4 to 13.
3. **Web page and docs.** Hand checks, then release.

## For the SaaS fork

It inherits this on its next vendor bump. Its differences:

- It has its own TLS accept loop and `Host` routing, so only its serving half changes. Two `http/1.1` points need testing there: `Host` routing, and the apex serving no WebSocket.
- One registry per Tenant, built with that Tenant's `AgentApi` and `OperatorApi`. Suspending or deleting a Tenant ends its shells.
- `Origin` must match that Tenant's host exactly. Test with a sign-in on one Tenant and a page on another.
- Its spec says the CSP stays unchanged. This adds an exception for one page, which needs recording there.

## Risks

| Risk | Handling |
|---|---|
| A Linux desktop with no notification service refuses shells while someone is signed in | Intended. Commands still work. The page names the reason |
| Replacing the listener affects every Operator call | Ships alone, first |
| `portable-pty` 0.9.0 dates from February 2025 | Small, and used by WezTerm; vendoring it is possible if it stalls |
| Locked and disconnected Windows sessions, and real Linux desktops, are not covered by automated checks | Hand checks before release |
