# Open-source remote-access stacks: adopt or build

Researched 2026-12-25. Nothing was installed or run; every fit statement comes from documents and source code.

Tags: **[verified]** the primary source was opened this session. **[inference]** a conclusion from verified facts, not tested. **[estimate]** engineering judgement. **[unverified]** not confirmed from a primary source. **[licensing ticket]** and **[transport ticket]** mean the fact is reused from those findings and its sources were not reopened. Names such as [IRON] point to Sources.

Scope: documented, supported use only. Remote Shell is settled (portable-pty to xterm.js), and nothing here changes that.

## Summary

Tags and sources for these points are in the sections below.

1. **Do not adopt a whole product.** RustDesk, MeshCentral and the Guacamole web application each bring their own server, device identity and user accounts, which fails rule 1. RustDesk is also AGPL, and its documentation lists self-hosting the web client under the paid server.
2. **Adopt two browser clients and build the Agent side.**
   - **noVNC** (MPL-2.0) as the viewer for screens we capture and for Linux virtual desktops. It accepts an existing WebSocket and speaks RFB, a small public protocol.
   - **IronRDP's web client** (MIT or Apache-2.0) for Windows' built-in RDP.
3. **Console Takeover: build it on all three systems.** A helper in the signed-in person's session does capture, input, prompt, notice and banner. No permissive component covers this on all three systems with our consent rules.
4. **Private Desktop: use what the OS already supports.**
   - Windows Server: built-in RDP, tunnelled by the Agent. This assumes the two administrative sessions need no extra licence, which still needs confirming.
   - Linux: the distribution's own TigerVNC `Xvnc`, on a Unix socket with its TCP port turned off.
   - macOS, and Windows client editions while someone is signed in: no suitable supported route found. Leave them out of v1.
5. **Rule 4 is our work whichever stack is used.** Every candidate's prompt or indicator is missing, can be switched off, or belongs to the OS and does not name the Operator.
6. **Built-in RDP is not Console Takeover.** It gives the Operator their own session or moves an existing one. Viewing another person's session is a separate feature (shadowing) with its own limits.
7. **Memory-safety bugs are a real selection factor.** In 2026 FreeRDP published 312 advisories and xrdp 68 [verified] [FREERDP-ADV] [XRDP-ADV]. This favours the Rust client and keeping C protocol servers off the network.

**First thing to prototype:** a minimal RFB server in the Agent, viewed in noVNC through the relay. If it works, one browser client covers Console Takeover everywhere and Private Desktop on Linux.

## Comparison matrix

The rows are components where a product can be split, because the parts score differently from the whole.

Rule 1: our identity, relay and audit, with no exposed listener or second user database. Rule 2: browser client. Rule 3: licence and H.264. Rule 4: notice that cannot be turned off, prompt and banner.

| Candidate | Rule 1 | Rule 2 | Rule 3 | Rule 4 | Verdict |
|---|---|---|---|---|---|
| RustDesk (client and server) | **Fails**: own ids, passwords, relay | Web client is listed under Server Pro | **Fails for linking** (AGPL) | Prompt optional | Reject |
| MeshCentral (whole) | **Fails**: second server and user database | Good, JPEG or WebP tiles | Passes, except one GPLv3 file | Prompt and notice are per-session flags | Reject; best reference design |
| MeshAgent capture code (C) | Neutral | n/a | Apache-2.0 per readme | None of its own | Reference only |
| Guacamole web application | **Fails**: own login | Good | Passes | None | Reject |
| guacd with guacamole-common-js | Fits on the Server side; needs an Agent tunnel | Good | VNC plug-in likely makes the build GPL [licensing ticket] | None | Fallback |
| **noVNC** | **Passes**: takes our WebSocket | **Good** | Passes (MPL, per file); do not offer H.264 | None; ours | **Adopt** |
| Rust RFB server crates | Would pass | via noVNC | Passes | None | None mature enough; write our own |
| TigerVNC `Xvnc` | Passes with a Unix socket and `-rfbport -1` | via noVNC | GPL; use the distribution's package | None; ours | **Adopt for Linux Private Desktop** |
| TigerVNC `w0vncserver`, `x0vncserver` | Needs local wrapping | via noVNC | GPL | None | Not needed if we build capture |
| TightVNC, UltraVNC (Windows) | Listener plus its own password | via noVNC | GPL | Not checked | Reject |
| x11vnc, LibVNCServer | Library or listener | via noVNC | GPL | Not checked | Reject |
| wayvnc, neatvnc | Passes with a Unix socket or passed-in socket | via noVNC | ISC; H.264 is a build option | None | Niche: wlroots only |
| Weston VNC backend | PAM sign-in; TCP or WebSocket | via noVNC | MIT-style | None | Watch |
| **IronRDP web client** | Passes with a small proxy step in the Agent | **Good** | Passes; leave its optional H.264 mode off | None; ours | **Adopt for Windows RDP** |
| IronRDP server crate | **Passes**: serves any byte stream | via the IronRDP web client | Passes | None; ours | Second choice to RFB |
| FreeRDP (library, shadow server) | Library or listener | Needs guacd or similar | Apache-2.0 | None | Reject for the Agent |
| xrdp | Listener plus PAM sign-in | via IronRDP or guacd | Apache-2.0 | None | Second choice for Linux |
| GNOME Remote Desktop | Listener plus its own credentials | via IronRDP, untested | GPL-2.0+; part of the OS | GNOME indicator | Later, for GNOME on Wayland |
| KRdp | Listener plus credentials | via IronRDP, untested | Copyleft texts present; part of the OS | Not checked | Reject for now |
| **Windows built-in RDP** | Uses an OS listener and Windows sign-in | via IronRDP | OS feature; licence limits below | None suitable; ours | **Adopt for Private Desktop on Server** |
| Apple Screen Sharing | OS listener and Mac accounts | via noVNC, untested | OS feature | Not checked; ours in addition | Optional, later |
| **Our own helper, tiles** | **Passes** | noVNC or our canvas | Passes | **Passes by design** | **Build for Console Takeover** |
| Our own helper, WebRTC | Weakens relay and audit [transport ticket] | Native in browsers | Passes with VP8, VP9 or AV1 | Passes by design | Not v1 |

## Mode and OS coverage matrix

"C" = Console Takeover, "P" = Private Desktop, "–" = not covered.

The Windows Pro and Enterprise limit on RDP ("only with nobody else signed in") rests on an [unverified] behaviour; see the Windows RDP section.

| Candidate | Windows Home | Windows Pro, Enterprise | Windows Server | Linux X11 | Linux Wayland | macOS | Nobody signed in |
|---|---|---|---|---|---|---|---|
| RustDesk | C | C | C | C | C, experimental | C, needs permissions | Linux login screen needs X11 or its direct-capture option |
| MeshCentral / MeshAgent | C | C | C | C | C, recent | C | Not checked per OS |
| Guacamole | – | P by RDP | P by RDP | what the VNC or RDP server offers | same | same | same |
| TigerVNC | server unmaintained | same | same | C and P | C (`w0vncserver`) | – | P yes |
| wayvnc | – | – | – | – | C and P, wlroots only | – | P yes, headless |
| xrdp | – | – | – | P | – (proposal open) | – | P yes |
| GNOME Remote Desktop | – | – | – | not checked | C and P, GNOME only | – | P yes, through GDM |
| KRdp | – | – | – | not checked | C, optional virtual display, Plasma only | – | **No**: needs a signed-in user |
| Windows built-in RDP | **No host** | P, only with nobody else signed in [unverified] | **P** | – | – | – | Yes |
| Apple Screen Sharing | – | – | – | – | – | C; P not established for VNC clients | Not established |
| Our helper | C | C | C | C | C after portal approval | C after screen-recording approval | Needs separate work per OS |

RustDesk and MeshAgent Windows rows are [inference] from their general Windows support; edition limits were not documented where I looked. Sources for the rest are in the sections below.

## Candidates

### RustDesk

- **Status:** client 1.5.5, 8 December 2026; server 1.1.16, 20 July 2026; both AGPL-3.0 [verified] [RD].
- **Browser client:** "Web client self-host" and "WebSocket" are in the list of things to choose Server Pro for [verified] [RD-PRO]. The public repo has Dart code for the web (`flutter/lib/web`) that calls a JavaScript side, but no `flutter/web` folder, which normally holds the page and that JavaScript [verified by listing]. It looks incomplete, so it is not something we could adopt as it stands [inference].
- **Rule 1:** it has its own id server, relay and passwords. Pro needs ports 21114 to 21119 TCP and 21116 UDP [verified] [RD-PRO]. Meeting rule 1 would mean modifying the client and server, which triggers the AGPL duties [licensing ticket].
- **Rule 4:** `approve-mode` offers password, click or both, defaulting to both [verified] [RD-ADV]. A password is therefore enough by default.
- **Wayland:** uses the portal and PipeWire, described as experimental. From 1.5.4 it also has an optional direct graphics-card capture that does not show the portal dialog [verified] [RD-LINUX]. That would not meet our rules for a signed-in person, so do not copy it.
- **macOS:** needs Accessibility and Screen Recording, sometimes Input Monitoring [verified] [RD-MAC].
- **Security:** no advisories on its GitHub page, but 22 NVD keyword matches [verified] [NVD]. Recent: CVE-2026-76840 (Windows clipboard overflow, 9.6, August 2026), CVE-2026-73108 (memory allocation before sign-in, 7.5, August 2026), CVE-2026-131827 (Windows privilege escalation, 7.8, November 2026).
- **Size:** installers are 24 to 29 MB [verified]. **Shape:** separate program.
- **Effort:** 3 to 5 weeks to run beside our product, without meeting rule 1 [estimate].

### MeshCentral and MeshAgent

- **Status:** MeshCentral 1.3.3, 23 December 2026, Apache-2.0. MeshAgent `legacy-1.2.6`, 8 October 2026 [verified] [MC] [MA].
- **Why it matters:** it is the closest existing product to ours. The browser viewer draws JPEG or WebP tiles and is about 1,200 lines of JavaScript [verified] [MC-DESK]. That is good evidence that our tile design is workable.
- **Rule 1:** the Agent is tied to a MeshCentral server by an `.msh` file holding the server id and address [verified] [MA]. Using it means a second server, agent and user database.
- **Rule 4:** toast, prompt and connection bar are separate flags sent with each session. When the toast flag is absent the code logs "Started remote desktop without notification". Failure to show the bar is logged and the session continues [verified] [MC-CORE]. We need the opposite: no banner, no session.
- **Linux:** the source has X11, Wayland-detection and direct graphics-card capture files [verified] [MA-KVM]. As with RustDesk, the last does not go through the portal [inference]. Recent open issues cover Wayland corruption and picking the wrong session after an SSH sign-in [verified] [MA-ISSUES].
- **RDP and VNC in the browser:** it bundles noVNC and an RDP viewer, and relays RDP through the Agent, which connects to `127.0.0.1` by default [verified] [MC-CORE] [MC-RELAY]. This is a working precedent for the tunnel proposed below [inference].
- **Licence trap:** `public/mstsc/`, its RDP viewer, carries a GPLv3 licence file although the project is Apache-2.0 [verified] [MC-MSTSC]. Do not copy from it.
- **Security:** CVE-2024-26135 and CVE-2026-66420, both cross-site WebSocket hijacking (8.3 and 8.8); GHSA-c7hr-448w-65px, high, fixed in 1.1.60 [verified] [MC-ADV] [NVD]. The WebSocket pair is a direct warning for our relay: check `Origin` exactly.
- **Size:** agent binaries are about 3 to 4.5 MB [verified]. **Shape:** separate program.
- **Effort:** 3 to 4 weeks to run beside our product [estimate]. Reading its code for lessons costs days.

### Apache Guacamole

- **Status:** 1.6.0, June 2025, Apache-2.0; no newer tag 18 months later, though both repos had commits in December 2026 [verified] [GUAC-REL].
- **How it works:** a web application passes the Guacamole protocol to `guacd`, a C daemon that connects to RDP or VNC servers [verified] [GUAC-ARCH]. It captures no screens itself, so it adds nothing for Console Takeover without a server on the machine.
- **Rule 1:** drop the Java web application and talk to `guacd` from our Server. `guacd` expects to open a TCP connection to the target, so our Server would need a local port for each session that leads into the Agent tunnel [inference].
- **Cost for the SaaS fork:** `guacd` would parse hostile RDP or VNC data from every Tenant's machines in one C process. Isolate it per Tenant or per session [inference].
- **Licence:** a build with VNC support is probably GPL because of `libvncclient` [licensing ticket]. An RDP-only build avoids that.
- **Security:** CVE-2024-35164 (code execution through terminal codes, fixed in 1.6.0) and CVE-2023-43826 (VNC overflow, fixed in 1.5.4) [verified] [GUAC-SEC]. It also inherits FreeRDP bugs.
- **Size:** not measured. **Shape:** separate daemon plus a JavaScript library.
- **Effort:** 4 to 6 weeks for RDP [estimate].
- **Verdict:** the fallback if IronRDP's web client proves inadequate.

### noVNC

- **Status:** 1.7.0, 28 April 2026, MPL-2.0; 0.63 MB unpacked npm package [verified] [NOVNC] [NPM].
- **Quality:** all modern browsers including mobile, scaling, resizing, local cursor, Unicode clipboard, touch gestures. Encodings include Tight, JPEG and ZRLE [verified] [NOVNC].
- **Rule 1:** its `RFB` object accepts a URL, a `WebSocket` or an `RTCDataChannel` [verified] [NOVNC-API]. We can authorize first, open our own WebSocket and hand it over. It also leaves a path to WebRTC later.
- **Flow control:** RFB clients ask for each update, so a slow browser gets fewer frames [transport ticket]. That covers most of the desktop backpressure work.
- **Rule 3:** it can also decode H.264; our server never offers it. Publish any changes to its files.
- **Limits:** no VP9 or AV1 in its encoding list, and no audio listed [verified] [NOVNC]. Adding a modern video codec later means patching noVNC or replacing it.
- **Security:** no GitHub advisories. NVD's eight keyword matches are mostly other products that embed it; the one in noVNC itself that I saw is CVE-2017-18635, fixed in 0.6.2 [verified] [NVD].
- **Effort:** about 1 week to embed, style and test, once the relay exists [estimate].

### Rust RFB crates

| Crate | State |
|---|---|
| `vnc-rs` 0.6.1 | Client side only, so of no use in the Agent [verified] [CRATES] |
| `rustvncserver` 2.2.1 | Server, Apache-2.0, few downloads. **Its GitHub repo returned 404** [verified] |
| `rfb` 0.1.0 | Includes a server, MPL-2.0, last updated May 2022 [verified] |
| `libvnc` 0.1.5 | LGPL bindings to LibVNCServer [verified]; avoid |

None is a safe dependency. We need only a small part of RFB: handshake, one pixel format, Tight-JPEG or ZRLE rectangles, cursor, pointer, keys, clipboard and resize. Estimate 1,000 to 2,000 lines, 2 to 3 weeks with fuzz tests [estimate]. It runs without RFB passwords, because the mTLS connection and session id have already authorized it.

### VNC servers

- **TigerVNC** (GPL, 1.16.2, 26 March 2026) [verified] [TIGER].
  - `Xvnc` is an X server with a virtual screen. `-rfbunixpath` makes it listen on a Unix socket, mode 0600 by default [verified] [TIGER-MAN]. Best fit for Linux Private Desktop. **It still opens a TCP port unless `-rfbport -1` is also given** [verified] [TIGER-MAN] [TIGER-SRC].
  - `w0vncserver`, new in 1.16.0, shares an existing Wayland session on wlroots compositors or through the portal [verified] [TIGER-W0].
  - The project calls `winvnc` "currently unmaintained" [verified] [TIGER]. Do not use it on Windows.
  - CVE-2026-34352 (`x0vncserver` let other local users see or change the screen, 8.5) is fixed in 1.16.2 [verified] [NVD]. It does not name `Xvnc`.
- **TightVNC Server** (GPL, Windows). Two local flaws rated 7.8, CVE-2026-107612 and CVE-2026-107615, fixed in 2.8.88; CVE-2024-42049, 9.1, exposed its control pipe over the network [verified] [NVD]. Reject.
- **UltraVNC** (GPL-3.0, Windows). CVE-2026-7830: weak cryptography in its MS-Logon II sign-in. The 9.x ratings are in its repeater, which we would not use [verified] [NVD]. Reject.
- **x11vnc** (GPL). Its readme says it is unmaintained and looking for a maintainer [verified] [X11VNC]. Reject.
- **LibVNCServer** (GPL). Last release 0.9.15, December 2024. GHSA-8hxq-pj3x-c2pj, 13 December 2026, reports code execution through a heap overwrite; the listed fix is a commit, not a release [verified] [LIBVNC-ADV]. Reject.
- **wayvnc** 0.10.2 and **neatvnc** 1.0.4 (ISC, active). They support wlroots compositors only and state that GNOME, KDE and Weston are not supported. Sessions can be headless, and the server can use a Unix socket or an already-open one [verified] [WAYVNC]. Good engineering, but few business desktops run wlroots [inference]. neatvnc had CVE-2026-42859, high, April 2026 [verified].

Installing a distribution's own package through its package manager should not make us its distributor [inference; confirm with the lawyer]. Bundling the binary would, and brings source duties [licensing ticket].

### Windows' built-in RDP through the Agent

**How it would work** [inference]. The browser runs IronRDP's web client. Unlike noVNC, it opens the WebSocket itself, from an address and a token we supply [verified] [IRON-WEB]. The single-use session id would travel in that address or token. It then sends an RDCleanPath request. The Agent connects to the machine's own RDP service on loopback, does the TLS handshake and returns the result. After that it copies bytes.

**Constraints:**

| Fact | Tag |
|---|---|
| Pro, Enterprise, Education and Server can be RDP hosts. **Home cannot** | [verified] [MS-ALLOW] |
| Turning it on opens a port on the PC | [verified] [MS-ALLOW] |
| Administrators and listed users can connect | [verified] [MS-ALLOW] |
| Remote Desktop for Administration allows **two sessions** by default | [verified] [MS-CSP] |
| Those two administrative sessions need no RDS CAL | [unverified]: Microsoft Q&A answers only |
| A policy can limit each user to one session; that user then reconnects to a session they left disconnected. It is written about Remote Desktop servers and says nothing about the local console on client editions | [verified] [MS-CSP] |
| Each user or device connecting to an RD Session Host needs an RDS CAL. There is a 120-day grace period without a licence server | [verified] [MS-CAL] |
| Windows 11 OEM terms (April 2024): use by one person at a time; no simultaneous use by several users over a network | [verified] [MS-TERMS] |
| Same terms: users other than the licensed user may connect remotely at different times, and only from devices licensed for the same or a higher edition | [verified] [MS-TERMS] |
| Same terms: remote assistance to share an active session needs no extra licence | [verified] [MS-TERMS] |
| On client editions a new connection signs out, disconnects or locks the local user | [unverified]: consistent in Q&A answers; no official page found |

**What follows:**

- **Windows Server:** a good Private Desktop. A signed-in console user keeps their session if a second one is free and **the Operator uses a different Windows account** [inference]. With the same account, Windows may reconnect them to the existing session, so refuse that case. Both administrative sessions can be in use, so handle "busy" clearly.
- **Pro and Enterprise:** treat RDP as displacing whoever is signed in. Offer it only when nobody is, and check again just before connecting [inference].
- **Licence question:** an Operator on a Mac or Linux laptop may not meet the "separately licensed device" term. A lawyer should answer this before we offer RDP to client editions. Volume and enterprise terms may differ and were not read.
- **Remote assistance clause:** it suits Console Takeover, which shares an active session [inference].

**Rule 1 costs:**

- The OS service must be running and listens on a port. The Agent can require a host firewall rule that blocks outside access, but should not turn RDP on without an Admin's explicit setting. Whether that satisfies "no separate listener exposed" is a product decision.
- The Operator needs a Windows account on the machine. This is a second sign-in, on top of ours. Prompt each time and store nothing in v1.
- With NLA, the password travels inside CredSSP from the browser to Windows, so our Server should not see it [inference; test]. The relay can still see the screen and keystrokes.

**Shadowing** (viewing another person's session):

- `mstsc` documents `/shadow`, `/control` and `/noConsentPrompt` [verified] [MS-MSTSC]. Rule 4 rules out the last one as a way to skip our notice.
- The policy has five choices, and the user's consent is required if it is disabled [licensing ticket].
- Microsoft's 2012 R2 article says only administrators can shadow, consent is the default, and it is not available in workgroups [verified] [MS-SHADOW].
- The API must be called from inside a remote session [verified] [MS-WTS].
- IronRDP's readme does not list shadowing [verified].
- **Conclusion:** not a base for Console Takeover [inference].

**Effort:** 4 to 6 weeks for the tunnel, viewer, credential prompt, eligibility checks and notice [estimate]. Depends on the relay.

### IronRDP

- **Status:** `ironrdp` 0.19.0 (19 December 2026) and `ironrdp-server` 0.15.0 (18 December 2026), MIT or Apache-2.0 [verified] [CRATES]. Versions are still 0.x and change often [inference].
- **Web client:** a web component plus a WebAssembly RDP module. It covers mouse, keyboard, Ctrl+Alt+Del and scaling; lock keys are partly supported [verified] [IRON-WEB]. The RDP package is 6.3 MB unpacked [verified] [NPM]. Load it only when a session opens. H.264 is an option that starts switched off, and the crate does not enable the `openh264` feature [verified] [IRON-WEB]; leave it that way.
- **In production:** Devolutions ships it in Devolutions Gateway and other products [verified] [IRON]. The demo page in the repo is not meant for production [verified].
- **Browser TLS:** the client uses RDCleanPath, where a proxy does the TLS step [verified] [IRON-RDCP]. The `ironrdp-rdcleanpath` crate supplies the message format, so the Agent part is small [inference].
- **Server crate:** you implement display and input traits, and `run_connection` accepts any stream, so no listener is needed [verified] [IRON-SRV]. It calls itself an extendable skeleton.
- **RFB or IronRDP server for our own captures?** RFB is much smaller and its browser client is a tenth of the size. RDP adds richer channels and better codecs. Prefer RFB; reconsider if we need audio or multiple monitors [inference].
- **Security:** core crates are fuzzed [verified] [IRON]. No GitHub advisories and no NVD matches [verified]. That may partly reflect less scrutiny.
- **Related:** Devolutions Gateway (MIT or Apache-2.0 licence files) is a Rust relay with its own tokens and configuration [verified] [DGW]. It would be a second relay, so do not adopt it. Its Windows agent and session crates are useful to read.

### FreeRDP

- **Status:** 3.35.0, 18 December 2026, Apache-2.0, very active [verified] [FREERDP].
- **Shadow server:** shares an existing screen. The Windows part is marked unmaintained in the build files. Linux has X11 and an optional GNOME part that is off by default [verified] [FREERDP-SHADOW].
- **Security:** 312 advisories in 2026, 2 critical and 75 high [verified] [FREERDP-ADV]. The number partly reflects heavy auditing, but it argues against linking this C code into a service that runs as root.
- **Verdict:** reject in the Agent. It would arrive indirectly with `guacd`, GNOME Remote Desktop or KRdp.

### xrdp

- **Status:** 0.10.7, 4 December 2026, Apache-2.0 [verified] [XRDP].
- **Covers:** its own Linux sessions through `xorgxrdp` or `Xvnc`, with resize, clipboard and audio [verified] [XRDP]. Wayland sessions are an open proposal dated 24 December 2026 that calls itself a working prototype [verified] [XRDP-3904].
- **Rule 1:** listens on TCP 3389; the `port` setting takes an address and port [verified] [XRDP-INI]. It can be limited to loopback, but any local user could then reach it [inference]. The user signs in through PAM.
- **Security:** 83 advisories, 68 of them in 2026. GHSA-8cr2-vv4g-h23f is a critical flaw before sign-in, affecting 0.9.17 to 0.10.6.1 and fixed in 0.10.7 [verified] [XRDP-ADV]. Distributions may still ship older versions [inference].
- **Verdict:** second choice. `Xvnc` with noVNC has fewer parts and can run with no TCP port.
- **Effort:** 3 to 4 weeks once the Windows RDP path exists [estimate].

### GNOME Remote Desktop

- **Status:** 51.1, 24 November 2026, GPL-2.0 or later [verified] [GRD].
- **Modes:** sharing the active session; remote login through GDM; headless for one user. Remote login is RDP only [verified] [GRD-CONF]. This is the supported Private Desktop route for GNOME on Wayland.
- **Rule 1:** the settings offer a port and no Unix socket [verified] [GRD-SCHEMA]. Remote login uses a system-wide password first, then the user's own [verified] [GRD-CONF]. The Agent would have to manage that extra password.
- **Rule 3:** the server closes the connection if the client lacks the RDP graphics pipeline. Its code starts with H.264 off and has H.264 modes for clients that support them [verified] [GRD-SRC], so H.264 looks optional [inference]. IronRDP's web client includes graphics-pipeline code [verified], but the pair is untested.
- **Rule 4:** GNOME shows a "Screen is being shared" item, and the person can disconnect the viewer from it [verified] [GNOME-HELP]. Ours is still needed to name the Operator.
- **Security:** 51.1 fixes CVE-2026-96541 (denial of service) and CVE-2026-132858 [verified] [GRD-NEWS].
- **Effort:** 4 to 6 weeks on top of the Windows RDP path [estimate].

### KRdp

- **Status:** tag 6.8.4, released with Plasma [verified] [KRDP]. The repo carries GPL, LGPL and BSD licence texts; which applies to which file was not checked.
- **Limits:** needs a signed-in user, so it cannot help on an idle machine. It can show the remote user a virtual display [verified] [KRDP].
- **Rule 3:** it offers H.264 or a progressive codec, and H.264 can be disabled by an environment variable [verified] [KRDP-SRC].
- **Verdict:** reject for now.

### Apple's built-in Screen Sharing

- **Compatible with VNC** when "VNC viewers may control screen with password" is on. Users can also be limited to chosen Mac accounts [verified] [APPLE-SS]. noVNC lists Apple's sign-in method [verified] [NOVNC], but the pair is untested with current macOS.
- **Turning it on:** the `kickstart` tool gives view-only access from macOS 10.14 and cannot enable Screen Sharing from 12.1. Apple points to device management instead [verified] [APPLE-RM]. So it needs a person at the Mac or an MDM.
- **Virtual desktops:** Apple Remote Desktop can connect to a virtual display for a different account without interrupting the signed-in user [verified] [APPLE-ARD]. I found nothing saying that a third-party VNC client can request this.
- **High Performance mode** needs Apple silicon, macOS 14 and UDP between the two Macs, and blanks the Mac's own displays when you sign in as the current user [verified] [APPLE-HP]. It fits neither a browser nor rule 4.
- **Rule 1:** an OS listener plus Mac credentials, as with Windows RDP.
- **Verdict:** an optional later path for managed Macs, 2 to 3 weeks [estimate].

### Build our own capture and input

Another ticket covers capture and input in depth. This section covers only what matters for adopt or build.

- **Helper process:** Windows services cannot interact with the user directly. Microsoft describes starting a program in the user's session with `CreateProcessAsUser` and talking to it over a pipe [verified] [MS-SVC]. The Agent needs this helper for the prompt and banner anyway, so capture belongs there too [inference].
- **Windows:** Desktop Duplication reports changed and moved areas, which suits tiles [verified] [MS-DUP].
- **Linux Wayland:** the portal shows a dialog. Permission can persist until revoked, using a token that is replaced at each use [verified] [PORTAL]. The first session therefore needs someone at the machine.
- **macOS:** a person must approve screen recording, and a management profile cannot grant it [licensing ticket].

| Building block | State |
|---|---|
| `windows-capture` 2.0.1, `screencapturekit` 12.0.2, `ashpd` 0.14.3, `pipewire` 0.10.1, `reis` 0.7.1 | Permissive, all updated in the second half of 2026 [verified] [CRATES] |
| `xcap` 0.11.0 | Apache-2.0. Its own table marks Wayland capture as not fully supported [verified] [XCAP]. Its readme says GNOME and KDE recording uses the compositor directly; use the portal instead |
| `enigo` 0.6.1 | MIT input library, last release August 2025 [verified] |
| `scap` | Beta, last updated August 2025 [verified]; avoid |
| `input-emulation` | GPL-3.0 [verified]; avoid |
| `turbojpeg` 1.6.0, `jpeg-encoder` 0.7.1 | Permissive JPEG encoders [verified] |

**WebRTC:** `str0m` 0.26.0 is a network-free library core. `webrtc` is at 0.22.0-alpha.2 [verified] [STR0M] [WEBRTC]. Either would do later. The transport ticket ruled WebRTC out of v1.

### Other projects checked

- **Weston** (MIT-style licence) can run a VNC desktop without graphics hardware. The VNC client signs in through PAM as the user running it [verified] [WESTON]. It is a permissive alternative for Linux, but a very basic desktop [inference].
- **lamco-rdp-server**, a Wayland RDP server, uses the Business Source License with limits on competing use [verified] [LAMCO]. Reject.
- **Remotely** (GPL-3.0) had its last push in December 2024 [verified, repo metadata]. Reject.
- **KasmVNC** (GPL-2.0), **Selkies** (MPL-2.0), **neko** (Apache-2.0) and **Sunshine** (GPL-3.0) are active [verified, repo metadata only]. Not evaluated. neko is the permissive one to look at if we ever want streamed container desktops.

## Adopt vs build

| Part | Decision | Reason |
|---|---|---|
| Session setup, authorization, audit, relay | Build (settled) | No candidate can use our mTLS identity |
| Notice, prompt, banner | Build | No candidate meets rule 4 |
| Console capture and input | Build on OS APIs and permissive crates | Whole products fail rules 1 and 3 |
| Wire format for our captures | RFB subset, our own Rust code | Public protocol, small, and it comes with a browser client |
| Viewer for our captures and Linux desktops | **Adopt noVNC** | Saves writing input, clipboard, scaling and touch handling |
| Viewer for Windows RDP | **Adopt IronRDP web** | Permissive, Rust, used in production |
| Windows virtual desktops | **Use the OS** | Supported. Server licensing still needs one answer, see Unknowns |
| Linux virtual desktops | **Use the distribution's `Xvnc`** | Mature, and its TCP port can be turned off |

**noVNC or our own canvas viewer?** The transport ticket suggested our own tile messages with a codec field, so that VP9 or AV1 could follow. noVNC saves an estimated 3 to 4 weeks now, and makes a later codec change harder. Start with noVNC, and keep the relay unaware of the format, so that the viewer can be replaced without changing the Server.

### Rough size

One experienced engineer, with tests, after the relay and Operator listener work in the transport ticket [estimate]. Not measured; expect a wide spread.

| Work | Weeks | Depends on |
|---|---|---|
| RFB subset in the Agent, noVNC in the UI | 3 to 4 | Relay |
| Helper process, notice, prompt, banner | 4 to 6 across three systems | Installer changes, code signing |
| Windows Console Takeover | 4 to 6 | Helper, RFB |
| Linux X11 Console Takeover | 2 to 3 | Helper, RFB |
| Linux Wayland Console Takeover | 4 to 6 | Helper, RFB, portal testing per desktop |
| macOS Console Takeover | 4 to 6 | Helper, signing, notarization, permission flow |
| Windows Server Private Desktop by RDP | 4 to 6 | Relay |
| Linux Private Desktop by `Xvnc` | 3 to 4 | RFB viewer |

Total 28 to 41 weeks. A useful first release is the first three rows plus Windows Server Private Desktop: 15 to 22 weeks.

## Shortlist per mode and OS

| OS | Console Takeover | Private Desktop |
|---|---|---|
| Windows Server 2016+ | Our helper, RFB, noVNC | **Built-in RDP, Agent tunnel, IronRDP web** |
| Windows Pro, Enterprise, Education | Our helper, RFB, noVNC | Built-in RDP **only when nobody is signed in** (cautious choice; the lock-out behaviour is [unverified]), after the licence question is answered. Otherwise not offered |
| Windows Home | Our helper, RFB, noVNC | Not offered: Home cannot host RDP |
| Linux X11 | Our helper, RFB, noVNC | **Distribution `Xvnc` on a Unix socket, noVNC** |
| Linux Wayland | Our helper through the portal, after one local approval | `Xvnc` with a desktop that still runs on X11; GNOME Remote Desktop later |
| macOS | Our helper, after screen-recording approval | Not offered in v1 |
| Nobody signed in | Windows sign-in screen: needs a prototype. Linux and macOS: later | Windows Server and Linux as above |

**Recommended order**

1. Relay, then RFB with noVNC against a test pattern.
2. Notice, prompt and banner. No desktop session starts unless they can be shown to a signed-in person.
3. Windows Console Takeover.
4. Windows Server Private Desktop by RDP.
5. Linux Private Desktop, then Linux and macOS Console Takeover.

**Second choices:** `guacd`, RDP only and isolated, if IronRDP web fails. Our own canvas viewer if noVNC fails.

**Private Desktop also gets a notice.** If someone is signed in, the same helper tells them that an Operator has opened a separate session, even though their own screen is unchanged.

## Unknowns and what needs a prototype

**Prototype, in order**

1. **RFB from Rust to noVNC through the relay:** latency, bandwidth and CPU at 1080p, and keyboard layouts.
2. **IronRDP web to Windows Server 2016 and 2025 through the Agent:** NLA over the tunnel, whether Windows accepts the Agent's loopback connection on client and Server editions, resizing, Ctrl+Alt+Del, and whether the password stays hidden from our Server.
3. **What a signed-in person sees** when an RDP connection reaches Windows 10 and 11 Pro and Windows Server, as the same user and as a different one. Microsoft's current pages did not settle this.
4. **`Xvnc` started by a root service:** starting a full desktop as a chosen account, systemd user sessions, and clean-up.
5. **Linux desktops without X11.** RustDesk's guide says GNOME 50 and KDE Plasma 6.8 have no X11 session [verified] [RD-LINUX]. `Xvnc` then needs another desktop, such as Xfce, installed.
6. **IronRDP web with GNOME Remote Desktop**, and **noVNC with current macOS Screen Sharing**.
7. **Windows sign-in screen** with nobody signed in.

**Product decisions**

- Does an OS service on 3389, blocked by the host firewall, count as "no separate listener exposed"?
- Which local account does a Linux Private Desktop run as, and who may choose it?
- May the Agent turn on RDP or install `Xvnc`, or only use them when present?

**Lawyer questions**

- The Windows remote-access terms when the Operator's own device is not a licensed Windows device.
- Whether two administrative RDP sessions without RDS CALs covers an outside service provider's staff.
- Whether installing a distribution's GPL package through the Agent makes us its distributor.

**Gaps**

- **Private Desktop on Windows client editions while someone is signed in.** No documented route found.
- **Private Desktop on macOS from a browser.** Apple documents it only for its own client.

**Not verified**

- An official Microsoft statement on the console lock-out, on one RDP session for client editions, and on two administrative sessions without CALs.
- Windows volume and enterprise licence terms.
- KRdp's effective licence, and consent features in TightVNC, UltraVNC and KRdp.
- CVE lists are from GitHub advisories and NVD keyword searches, showing the newest entries. They are not exhaustive. Zero GitHub advisories does not mean zero vulnerabilities.
- Package sizes other than those stated.

## Sources

Opened on 2026-12-25 through web pages, the GitHub and GitLab APIs, crates.io, npm or NVD.

**Prior findings (ValenceRMM repo)**
- Licensing ticket: `origin/research/remote-licensing-consent:doc/research/remote-licensing-consent.md`
- Transport ticket: `origin/research/remote-transport:doc/research/remote-transport.md`

**Products and libraries**
- [RD] https://github.com/rustdesk/rustdesk/releases and https://github.com/rustdesk/rustdesk-server/releases
- [RD-PRO] https://github.com/rustdesk/doc.rustdesk.com/blob/master/content/self-host/rustdesk-server-pro/_index.en.md
- [RD-ADV] https://github.com/rustdesk/doc.rustdesk.com/blob/master/content/self-host/client-configuration/advanced-settings/_index.en.md
- [RD-LINUX] https://github.com/rustdesk/doc.rustdesk.com/blob/master/content/client/linux/_index.en.md
- [RD-MAC] https://github.com/rustdesk/doc.rustdesk.com/blob/master/content/client/mac/_index.en.md
- [MC] https://github.com/Ylianst/MeshCentral
- [MC-ADV] https://github.com/Ylianst/MeshCentral/security/advisories
- [MC-CORE] https://github.com/Ylianst/MeshCentral/blob/master/agents/meshcore.js
- [MC-DESK] https://github.com/Ylianst/MeshCentral/blob/master/public/scripts/agent-desktop-0.0.2.js
- [MC-RELAY] https://github.com/Ylianst/MeshCentral/blob/master/apprelays.js
- [MC-MSTSC] https://github.com/Ylianst/MeshCentral/blob/master/public/mstsc/LICENSE
- [MA] https://github.com/Ylianst/MeshAgent (readme and releases)
- [MA-KVM] https://github.com/Ylianst/MeshAgent/tree/master/meshcore/KVM
- [MA-ISSUES] https://github.com/Ylianst/MeshAgent/issues (547, 556, 557)
- [GUAC-REL] https://guacamole.apache.org/releases/ and https://github.com/apache/guacamole-server/tags
- [GUAC-ARCH] https://guacamole.apache.org/doc/gug/guacamole-architecture.html
- [GUAC-SEC] https://guacamole.apache.org/security/
- [NOVNC] https://github.com/novnc/noVNC
- [NOVNC-API] https://github.com/novnc/noVNC/blob/master/docs/API.md
- [TIGER] https://github.com/TigerVNC/tigervnc (README.rst and releases)
- [TIGER-MAN] https://github.com/TigerVNC/tigervnc/blob/master/unix/xserver/hw/vnc/Xvnc.man
- [TIGER-SRC] https://github.com/TigerVNC/tigervnc/blob/master/unix/xserver/hw/vnc/vncExtInit.cc
- [TIGER-W0] https://github.com/TigerVNC/tigervnc/blob/master/unix/w0vncserver/w0vncserver.man
- [X11VNC] https://github.com/LibVNC/x11vnc
- [LIBVNC-ADV] https://github.com/LibVNC/libvncserver/security/advisories/GHSA-8hxq-pj3x-c2pj
- [WAYVNC] https://github.com/any1/wayvnc (README.md, wayvnc.scd) and https://github.com/any1/neatvnc (meson.build, advisories)
- [WESTON] https://gitlab.freedesktop.org/wayland/weston (man/weston-vnc.man, COPYING)
- [IRON] https://github.com/Devolutions/IronRDP
- [IRON-WEB] https://github.com/Devolutions/IronRDP/tree/master/web-client and `crates/ironrdp-web`
- [IRON-RDCP] https://github.com/Devolutions/IronRDP/blob/master/crates/ironrdp-rdcleanpath/README.md
- [IRON-SRV] https://docs.rs/ironrdp-server/latest/ironrdp_server/struct.RdpServer.html
- [DGW] https://github.com/Devolutions/devolutions-gateway
- [FREERDP] https://github.com/FreeRDP/FreeRDP/releases
- [FREERDP-SHADOW] https://github.com/FreeRDP/FreeRDP/tree/master/server/shadow (CMakeLists.txt, Win/CMakeLists.txt)
- [FREERDP-ADV] https://github.com/FreeRDP/FreeRDP/security/advisories (counted through the API)
- [XRDP] https://github.com/neutrinolabs/xrdp
- [XRDP-ADV] https://github.com/neutrinolabs/xrdp/security/advisories (counted through the API)
- [XRDP-INI] https://github.com/neutrinolabs/xrdp/blob/devel/docs/man/xrdp.ini.5.in
- [XRDP-3904] https://github.com/neutrinolabs/xrdp/issues/3904
- [GRD] https://gitlab.gnome.org/GNOME/gnome-remote-desktop
- [GRD-CONF] https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/main/docs/configuration.md
- [GRD-SCHEMA] https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/main/src/org.gnome.desktop.remote-desktop.gschema.xml.in
- [GRD-SRC] https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/main/src/grd-session-rdp.c
- [GRD-NEWS] https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/main/NEWS
- [GNOME-HELP] https://help.gnome.org/gnome-help/sharing-desktop.html
- [KRDP] https://github.com/KDE/krdp
- [KRDP-SRC] https://github.com/KDE/krdp/blob/master/src/VideoStream.cpp and `src/RdpConnection.cpp`
- [XCAP] https://github.com/nashaofu/xcap
- [STR0M] https://github.com/algesten/str0m
- [WEBRTC] https://github.com/webrtc-rs/webrtc
- [LAMCO] https://github.com/lamco-admin/lamco-rdp-server/blob/main/LICENSE

**Registries**
- [CRATES] https://crates.io/api/v1/crates/ (one lookup per crate named)
- [NPM] https://registry.npmjs.org/ (`@novnc/novnc`, `@devolutions/iron-remote-desktop-rdp`)
- [NVD] https://services.nvd.nist.gov/rest/json/cves/2.0 (keyword searches)

**Microsoft**
- [MS-ALLOW] https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access
- [MS-CAL] https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license
- [MS-CSP] https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver (`TS_MAX_CON_POLICY`, `TS_SINGLE_SESSION`)
- [MS-TERMS] https://www.microsoft.com/content/dam/microsoft/usetm/documents/windows/11/oem-(pre-installed)/UseTerms_OEM_Windows_11_English.pdf
- [MS-MSTSC] https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/mstsc
- [MS-SHADOW] https://techcommunity.microsoft.com/blog/askperf/windows-8-1--windows-server-2012-r2---rds-shadowing-is-back/375405
- [MS-WTS] https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsstartremotecontrolsessionw
- [MS-SVC] https://github.com/MicrosoftDocs/win32/blob/docs/desktop-src/Services/interactive-services.md
- [MS-DUP] https://github.com/MicrosoftDocs/win32/blob/docs/desktop-src/direct3ddxgi/desktop-dup-api.md

**Apple and freedesktop.org**
- [APPLE-SS] https://support.apple.com/guide/mac-help/turn-mac-screen-sharing-on-or-off-mh11848/mac
- [APPLE-HP] https://support.apple.com/guide/mac-help/screen-sharing-type-options-on-mac-mchl1883115d/mac
- [APPLE-ARD] https://support.apple.com/guide/remote-desktop/choose-how-to-control-and-observe-apd4f46319e/mac
- [APPLE-RM] https://support.apple.com/guide/remote-desktop/enable-remote-management-apd8b1c65bd/mac
- [PORTAL] https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html
