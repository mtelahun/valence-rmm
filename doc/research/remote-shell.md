# Remote shell (interactive administration) — technology evaluation

Scope: add an interactive, operator-driven remote shell to the ValenceRMM Agent — the
same authorized administrative capability SSH, Windows Remote Management, Tactical RMM and
MeshCentral provide. The Agent is a Rust service running with system privileges (root /
SYSTEM) that already holds an authenticated mTLS connection to the server. Every session is
gated by the existing operator-permissions model and written to the product audit log, like
the existing one-off command feature. The shell must appear to standard OS tooling (process
list, Event Log / auditd / Endpoint Security) as an ordinary child process so administrators
and EDR can observe and review it.

Evidence tags: **[verified]** = read from the cited primary doc this session; **[doc]** =
stated by a primary doc but not behaviour-tested here; **[knowledge]** = established
background not re-confirmed against a primary source this session.

Transport baseline (from the wayfinder map, not built): Agent→Server runs over mTLS (tonic
gRPC, HTTP/2); Server→Browser runs over an authenticated, same-origin WebSocket. xterm.js is
the browser terminal.

## Checked against this repo

- **Windows Server 2016 and Windows 10 before 1809 are supported by the Agent
  (`doc/deploy.md`) but have no ConPTY.** They need a decision: no interactive shell there, or
  a fallback.
- **The Server has no WebSocket today.** It would be new code. It is also not strictly
  required: output over gRPC-web server-streaming plus a unary call per input chunk would
  work, at a latency and ordering cost. The transport ticket (#414) decides.
- **Not covered:** what a logged-in user could notice, and the consent or indicator policy.
- Nothing here was run on a real Endpoint.

---

## Option A: PTY over a new stream (portable-pty / ConPTY) — per-OS

Bridge a pseudo-terminal: the Agent opens a PTY, spawns the OS shell attached to the PTY
slave, and relays the PTY master's bytes over a **new bidirectional gRPC stream** on the
existing mTLS channel. The server forwards those bytes to the browser WebSocket and feeds
keystrokes/resize events back down. Rust crate: **`portable-pty`** (wezterm project),
**v0.9.0, MIT**, a "cross platform pty interface" exposing `native_pty_system()` →
`openpty(PtySize)` → `PtyPair { master, slave }`; `slave.spawn_command(CommandBuilder)`;
`master.try_clone_reader()` / `master.take_writer()`; `Child`/`ChildKiller` for lifecycle.
[verified: docs.rs/portable-pty 0.9.0; lib.rs license+version]

### Windows
- **Spawn / wiring:** portable-pty uses the Windows **ConPTY** API. The documented flow:
  `CreatePseudoConsole(size, hInput, hOutput, flags, &hPC)` over two pipe pairs, then prepare
  `STARTUPINFOEX` with `InitializeProcThreadAttributeList` + `UpdateProcThreadAttribute(...,
  PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, sizeof(hPC), ...)`, then `CreateProcessW` with
  `EXTENDED_STARTUPINFO_PRESENT`. The Agent reads the output pipe and writes the input pipe;
  `ResizePseudoConsole(hpc, size)` handles window resize; `ClosePseudoConsole` tears the
  session down (and kills the attached process tree). [verified: MS Learn "Creating a
  Pseudoconsole session"] portable-pty carries a `conpty`/`pseudocon` module and loads
  `CreatePseudoConsole` dynamically, reporting "Windows 10 October 2018 or newer required"
  when absent. [verified: wezterm pty/src/win/mod.rs module layout; web search of
  portable-pty psuedocon.rs]
- **Availability:** ConPTY requires **Windows 10 1809 (build 17763) / Windows Server 2019** or
  newer. [verified: MS Learn CreatePseudoConsole "Minimum supported client/server"; build
  17763 is the well-known 1809 mapping — [knowledge]]. A direct import fails at load on older
  builds; dynamic `GetProcAddress` lookup degrades gracefully. [doc]
- **Default shell:** `powershell.exe` (Windows PowerShell 5.1, always present) or `pwsh` if
  installed; `cmd.exe` as a minimal fallback. [knowledge]
- **Session relationship (technical fact):** a Windows service runs in **Session 0**, which is
  isolated from any interactive desktop (Session 0 isolation, since Vista). A child spawned by
  the SYSTEM service therefore runs in Session 0 with **no interactive desktop window** — which
  is exactly right for a headless ConPTY shell driven over pipes. Running the shell *as the
  logged-in interactive user* instead would require `WTSQueryUserToken` +
  `CreateProcessAsUser`; not needed for an admin SYSTEM shell. [knowledge]
- **Auditability:** the spawned shell is an ordinary process — visible in Task Manager /
  `tasklist` / `Get-Process`, parented to the Agent. With process-creation auditing enabled it
  emits **Security Event ID 4688** (and Sysmon Event ID 1), and EDR sees the `CreateProcess`
  with the Agent as parent. [knowledge] The product's own audit-log row (actor, tenant, host,
  start/stop) is written by the Agent/Server, as for the one-off command feature.

### Linux
- **Spawn / wiring:** portable-pty's unix backend calls `openpty()` to get master+slave fds;
  the child does `setsid()` then `ioctl(TIOCSCTTY)` so the slave becomes its **controlling
  terminal**, dups the slave onto stdin/stdout/stderr, and `execve`s the shell. The crate
  handles this. [verified: portable-pty exposes `openpty` + `unix` module; controlling-terminal
  mechanics — [knowledge]] Window resize via `TIOCSWINSZ` (the crate's `MasterPty::resize`).
- **Default shell:** the Admin's login shell from the passwd entry, else **`/bin/bash`**, else
  `/bin/sh`. [knowledge]
- **Session relationship (technical fact):** the Agent daemon has no controlling terminal; the
  new PTY it allocates becomes the controlling terminal of the **child shell only**. The shell
  is a direct child of the (root) Agent process and is **not** joined to any desktop/login
  (systemd `user@.service` / seat) session. [knowledge]
- **Auditability:** the shell appears in `ps`/`/proc` under root with its `pts/N` device, child
  of the Agent PID. `auditd` records the `execve` (and the PTY open) when configured; EDR/eBPF
  sensors see the exec. [knowledge]

### macOS
- **Spawn / wiring:** same Unix path — `openpty`/`forkpty`, `setsid` + `TIOCSCTTY`, dup onto
  std fds. portable-pty's unix backend covers macOS. [verified: unix module exists — [doc for
  macOS specifically]]
- **Default shell:** **`/bin/zsh`** (macOS default since Catalina), `/bin/bash` or `/bin/sh`
  fallback. [knowledge]
- **Session relationship (technical fact):** a `launchd` system daemon runs in the system
  context, not in a user's **Aqua** GUI session; the child shell is a plain child of the root
  Agent with the PTY as its controlling terminal, no GUI session attachment. [knowledge]
- **Auditability:** visible in `ps` with its `ttys00N`; the **Endpoint Security** framework
  delivers `ES_EVENT_TYPE_NOTIFY_EXEC` to EDR, and the exec shows in the Unified Log. (Legacy
  OpenBSM `auditd` is deprecated/removed on recent macOS; ES is the current path.) [knowledge]

**Browser/stream fit:** Agent→Server is a natural fit for a **gRPC bidirectional stream**
(tonic, HTTP/2 over the existing mTLS) — PTY bytes up, keystrokes + resize down. Browser→Server
fits a **WebSocket** best: gRPC-web in browsers supports only unary and *server*-streaming, not
client-streaming/bidi, so keystrokes would need separate unary calls. [knowledge] This is
the map's baseline, and xterm.js↔WebSocket is the standard pairing, but the WebSocket is a new
browser transport for this Server.

**License / embeddability:** `portable-pty` is **MIT** [verified] — permissive, statically
linkable, pure-Rust async-friendly API, no external daemon, no new network listener. Cleanest
possible embed.

---

## Option B: Embedded SSH server (russh / OpenSSH) — per-OS

Run an SSH *server* inside (or beside) the Agent and tunnel it over the existing connection.
Crate: **`russh` v0.67.1, Apache-2.0**, "a low-level async SSH 2.0 client **and server**
library for Rust/Tokio"; `russh::server` is a first-class API used in production by bastion /
gateway products (**Warpgate, Devolutions Gateway**). Auth methods: publickey, password,
keyboard-interactive, none. [verified: lib.rs russh; russh README]

Key point that undercuts this option on every OS: **russh gives you only the SSH protocol
layer** — channels, `pty-req`, `shell`/`exec` requests, crypto, auth. It does **not** spawn or
manage the OS shell for you; you still allocate a PTY (via `portable-pty`/ConPTY/`openpty`) and
pump bytes between the SSH channel and the PTY. So Option B is "Option A **plus** a second
authentication system and a second crypto stack" layered on top of the mTLS channel you already
authenticate with. The per-OS PTY story is therefore **identical to Option A** (same spawn,
same controlling-terminal setup, same default shells, same process-list/Event-Log/auditd/ES
visibility) — repeated here only by reference.

- **Windows / Linux / macOS spawn, shells, session, auditability:** see Option A — unchanged.
  russh adds nothing OS-specific to how the shell is created or observed.
- **Extra surface (all OSes):** a second set of SSH host keys to generate, store and rotate; a
  second authn/authz path that must be kept consistent with the operator-permissions model, or
  it becomes a bypass of it; SSH-level audit that is *separate* from the product audit log.
- **System OpenSSH variant:** invoking the host's `sshd` means managing `sshd_config`, host
  keys, a listening port (or socket), and mapping operators to real OS accounts — heavy,
  OS-divergent, and on Windows depends on the optional OpenSSH Server feature. OpenSSH itself is
  **BSD-licensed** [knowledge] and runs as a *separate process*, so linking/licensing is not the
  blocker — operational weight and the duplicate-auth/audit problem are.

**Browser/stream fit:** SSH is a binary framed protocol, not consumable by xterm.js directly;
you would terminate SSH at the server and still relay plaintext PTY bytes to the browser over
the **same WebSocket** as Option A. The SSH layer buys nothing on the browser leg. [knowledge]

**License / embeddability:** `russh` **Apache-2.0** [verified] — permissive, statically
linkable, actively maintained (0.67.1, Dec 2026), safety-focused ("built to withstand
malicious/misbehaving peers"). Technically clean to embed; the objection is **redundancy and
attack surface**, not licensing.

---

## Option C: Web-terminal servers (ttyd / gotty)

Standalone programs that expose a shell as a web app over their own HTTP/WebSocket listener.

- **ttyd** — written in **C** on **libwebsockets** (+ libuv), front-ended by **xterm.js**;
  **MIT**; a C port of GoTTY; builds on macOS, Linux, *BSD, OpenWrt and Windows. [verified:
  ttyd README platforms + WebSocket; license/stack via SUSE package + mirrors — [doc]]
- **gotty** (maintained fork `sorenisanerd/gotty`) — **Go**, **MIT**, uses **xterm.js** over a
  **WebSocket**, starts its own web server (default port 8080); auth is HTTP basic-auth only.
  [verified: gotty GitHub]

Both are **arm's-length separate binaries** — neither links into the Rust Agent, so license
copyleft concerns don't arise (both are permissive anyway). But as an *architecture* they are a
poor fit on every OS:

- They open their **own network listener** with their **own (or no) auth**, bypassing the
  Agent's mTLS channel, the operator-permissions model, and the product audit log — the three
  things that make this feature acceptable. You would have to firewall, reverse-proxy and
  re-authenticate them, re-implementing what you already have.
- Per-OS shell spawning is whatever the tool does internally (ttyd/gotty each fork a shell on a
  PTY); you lose direct control over the controlling-terminal setup, the chosen shell, and the
  process parentage that makes the session legible to EDR.
- Windows support exists for ttyd but is secondary; gotty's Windows support is unstated.
- Shipping and lifecycle-managing a second native binary per platform adds packaging weight.

Useful as a reference implementation of "xterm.js over WebSocket to a PTY" (which is precisely
Option A), not as a component to adopt.

---

## Comparison matrix

| Criterion | A — PTY over new stream (`portable-pty`/ConPTY) | B — Embedded SSH (`russh` / OpenSSH) | C — Web-terminal server (ttyd / gotty) |
|---|---|---|---|
| Windows support | ConPTY, Win10 1809 / Server 2019+ [verified] | Same PTY as A + SSH layer | ttyd yes (secondary); gotty unstated |
| Linux support | `openpty` + `TIOCSCTTY` [verified crate / knowledge] | Same as A | Yes |
| macOS support | `openpty`/`forkpty`, zsh default | Same as A | ttyd/gotty yes |
| Default shell | pwsh/PowerShell · bash/sh · zsh/sh | identical to A | tool-chosen |
| Browser / stream fit | gRPC **bidi** Agent→Server + existing WS→browser; xterm.js native | Terminate SSH at server, still relay over same WS | Own WS listener, **bypasses** baseline transport |
| Reuses existing mTLS auth + permission model + audit log | **Yes** | Partly — adds a 2nd authn/host-key/audit path | **No** — own listener/own auth |
| Added attack surface | Minimal (one PTY, one stream) | SSH crypto + host keys + 2nd auth | Extra network service(s) |
| New network listener | None | None (russh) / yes (sshd) | **Yes** |
| License (link vs arm's-length) | MIT, **linked** [verified] | russh Apache-2.0 **linked** [verified]; OpenSSH BSD, separate proc | ttyd MIT / gotty MIT, **separate binaries** |
| Rust-embeddability | **Excellent** (pure crate) | Good crate, but redundant layer | N/A (external process) |
| Operational weight | Low | Medium–High | High (ship + guard 2nd binary) |

---

## Recommendation

**Adopt Option A: bridge a PTY with `portable-pty` over a new bidirectional gRPC stream on the
existing mTLS channel, and relay it to xterm.js over the baseline Server→Browser WebSocket (new
code).**

Rationale: it reuses the three controls that make the feature auditable and safe — the
authenticated mTLS connection, the operator-permissions gate, and the product audit log — and
adds the least new code and smallest attack surface. `portable-pty` is one MIT-licensed,
cross-platform crate that handles ConPTY on Windows and `openpty`/controlling-terminal setup on
Unix, so there is no per-OS fork in the Agent beyond what the crate already abstracts. The
spawned shell is an ordinary child process, so it shows up in the process list, Windows Event
Log (4688/Sysmon), Linux `auditd`, and macOS Endpoint Security exactly as an administrator or
EDR would expect — satisfying the transparency requirement without extra work. The transport
matches the stated baseline precisely: gRPC bidirectional streaming for Agent→Server, WebSocket
for Server→Browser (gRPC-web cannot stream browser→server keystrokes).

Per-OS notes:
- **Windows:** default to PowerShell; require Win10 1809 / Server 2019+ for ConPTY (load the
  entry point dynamically and return a clear "unsupported OS" error on older builds); the shell
  correctly runs headless in Session 0.
- **Linux:** default to the Admin's login shell, fall back to `/bin/bash`; ensure `setsid` +
  `TIOCSCTTY` (crate default) so job control and signals (Ctrl-C) work.
- **macOS:** default to `/bin/zsh`; same Unix path; rely on Endpoint Security for EDR
  visibility (classic BSM auditd is deprecated).

Reject Option B: `russh` is a mature, permissive, embeddable crate, but SSH would sit *on top*
of the channel you already authenticate with — you would still allocate the same PTY as Option A
and additionally run a second authn system, second crypto stack, and second (SSH-level) audit
trail, any of which could drift into a bypass of the operator-permissions model. Only choose it
if a hard external requirement is "operators connect with their own SSH clients/keys," which is
not this feature.

Reject Option C for production: ttyd/gotty open their own listener with their own/no auth,
side-stepping the mTLS channel, permission model and audit log. Keep ttyd in mind only as a
working reference for the xterm.js-over-WebSocket-to-PTY pattern that Option A implements
directly.

Caveats to carry into design:
- Audit **start, stop, operator, tenant, host, and the shell/command** in the product log; byte
  streams are high-volume — decide explicitly whether to record full I/O or just session
  metadata.
- Window resize must be plumbed end-to-end: xterm.js `resize` → WebSocket → gRPC → `resize()` /
  `ResizePseudoConsole`.
- Enforce idle/absolute session timeouts and a hard kill (`ChildKiller` / `ClosePseudoConsole`)
  on disconnect, so an orphaned root/SYSTEM shell can't linger.
- Backpressure: a runaway command (e.g. `yes`) can flood the stream; bound buffers on the
  Agent→Server and Server→Browser legs.
- ConPTY floor (1809) excludes Server 2016 and older Windows 10, which the Agent supports: those
  hosts get no interactive shell unless a fallback is chosen (one-off commands still work).

---

## Sources

- portable-pty API (v0.9.0, wezterm project): https://docs.rs/portable-pty/latest/portable_pty/
- portable-pty license (MIT) + version/date: https://lib.rs/crates/portable-pty
- portable-pty Windows backend module layout: https://github.com/wezterm/wezterm/tree/main/pty/src/win
- Windows ConPTY — Creating a Pseudoconsole session (CreatePseudoConsole, STARTUPINFOEX, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, ResizePseudoConsole, ClosePseudoConsole): https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session
- CreatePseudoConsole (minimum Windows 10 1809 / Server 2019): https://learn.microsoft.com/en-us/windows/console/createpseudoconsole
- ConPTY introduction (background): https://devblogs.microsoft.com/commandline/windows-command-line-introducing-the-windows-pseudo-console-conpty/
- russh license (Apache-2.0), version 0.67.1, server support, adopters: https://lib.rs/crates/russh
- russh README (client+server SSH 2.0, features, adopters): https://github.com/Eugeny/russh
- ttyd (C / libwebsockets / xterm.js, WebSocket, platforms incl. Windows): https://github.com/tsl0922/ttyd
- ttyd license (MIT): https://packagehub.suse.com/packages/ttyd/
- gotty (Go, MIT, xterm.js over WebSocket, own HTTP server): https://github.com/sorenisanerd/gotty
- xterm.js (MIT terminal front end used by VS Code, ttyd, gotty): https://github.com/xtermjs/xterm.js
