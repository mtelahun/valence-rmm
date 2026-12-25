# Transport for remote terminal and remote desktop

Researched 2026-12-25. Upstream code was read at `origin/main` = `1e2127a` (ValenceRMM 0.5.0). SaaS code was read in the working tree at `ec524eb`.

Tags: **[verified]** opened or run this session. **[inference]** a conclusion drawn from verified facts, not itself tested. **[estimate]** arithmetic or engineering judgement. **[unverified]** not confirmed. Bracketed names such as [RFC9113] refer to the Sources section.

## Summary and recommendation

**Keep the baseline, option (b): a gRPC stream on the Agent leg, relayed by the Server to a WebSocket on the browser leg. It needs three amendments.**

1. **Use a separate RPC on a second connection for the Agent leg, not `OpenSession`.** In a test with tonic's default settings, a stalled bulk RPC on the same HTTP/2 connection blocked the Session stream in 1 to 11 of 20 trials, depending on how much had been relayed first. The Server marks an Endpoint Offline after 90 seconds of silence, so a stuck desktop viewer could make a healthy machine show as Offline. [inference]
2. **Budget for replacing the Operator port's serving loop.** Both repos accept only HTTP/2 there, and tonic's server does not support upgrades. A WebSocket route cannot simply be added to the existing router. This is the largest cost the baseline does not mention.
3. **Authorize in a unary RPC, then attach the WebSocket.** The existing cookie rule covers only grpc-web calls, so the WebSocket needs its own rule: an exact `Origin` match, the session cookie, and a single-use session id from an audited `StartRemoteSession` call.

Other conclusions:

- **Option (a), gRPC only, is a workable fallback for the terminal.** It needs no listener change. It is a poor fit for desktop input. Choose it if a terminal must ship before the listener work, knowing that the browser leg is then built twice.
- **Option (c), WebRTC, is not for v1.** It adds STUN/TURN infrastructure and takes the Server off the data path, which weakens immediate revocation and content audit. It can be added later as an upgrade of a relayed session, as MeshCentral does.
- **WebTransport is not for v1.** Current browsers now have it, but it needs an HTTP/3 server on UDP and the protocol is still an Internet-Draft.
- **Encodings:** raw bytes for the terminal. For desktop, start with changed-area JPEG or WebP tiles, and carry a codec field so that VP9 or AV1 through WebCodecs can follow.

## Checked against the repo

Line numbers are upstream `origin/main` at `1e2127a` unless marked SaaS. Bare file names are under `valencermm-server/src/`, except `session.rs`, which is the Agent's (`valencermm-agent/src/`); `sessions.rs` is the Server's.

### Agent leg

| Fact | Where | Tag |
|---|---|---|
| The Agent port is a plain `Server::builder()` with TLS; no window, keepalive, stream or message-size settings are changed | `valencermm-server/src/main.rs:177-186` | [verified] |
| Session channels hold 16 messages in each direction | Server `agent_service.rs:107`; Agent `valencermm-agent/src/session.rs:106` | [verified] |
| Heartbeat every 30 s; Offline after 90 s with no Agent message | `sessions.rs:43-44`, `main.rs:53-57`, `agent_service.rs:237-244` | [verified] |
| A Session whose outbound channel stays full for longer than `offline_after` is closed and marked "not taking" | `agent_service.rs:245-264` | [verified] |
| The Server uses `try_send` for live requests; a full channel is treated as Offline | `sessions.rs:189-191`, `sessions.rs:233-235` | [verified] |
| The Agent's heartbeat awaits room in the same 16-slot channel as every other message | `session.rs:178-179` | [verified] |
| The Server handles Session messages one at a time and awaits database writes inline | `agent_service.rs:278-377` | [verified] |
| Bulk bytes already have their own RPC: `DownloadAgent`, 256 KiB chunks, channel of 4 | `agent.proto:25`, `agent_service.rs:186-216` | [verified] |
| The Agent already issues extra RPCs on the same channel (`client.clone()`) | `session.rs:233` | [verified] |
| Every Agent RPC except `Pair` checks the certificate serial and revocation in the database when it starts | `agent_service.rs:423-437` | [verified] |
| Revoking an Endpoint closes only its registered Session, so a new RPC needs its own hook | `operator_service.rs:933`, `sessions.rs:297-302` | [verified] |
| The Agent's protocol version is 9 and reaches the Server in Hello, so support can be gated on it | `session.rs:35`, `sessions.rs:144` | [verified] |

### Browser leg

| Fact | Where | Tag |
|---|---|---|
| The Operator port is tonic's server with a grpc-web layer and an axum fallback that serves the UI | `operator_service.rs:4935-4961` | [verified] |
| Cookie: `HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain`, 12-hour lifetime | `auth.rs:16`, `auth.rs:178` | [verified] |
| The cookie is accepted only on grpc-web calls; the CSRF defence is that a cross-site page cannot send that content type without a refused preflight | `auth.rs:131-140` | [verified] |
| There is no `Origin` check and no CORS layer on the Operator port | `operator_service.rs:4943-4961`; search for `ORIGIN` found nothing | [verified] |
| CSP: `default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`. There is no `connect-src`, so `default-src` applies | `web_ui.rs:15` | [verified] |
| Every call does a session lookup in Postgres; non-Admins also need an Endpoint and a membership lookup | `auth.rs:142-150`, `operator_service.rs:4517-4567` | [verified] |
| Logout, disable and password changes only update rows; nothing notifies an open stream | `auth.rs:122-129`, `operators.rs:302,360,413` | [verified] |
| Audit entries are written in the action's own transaction | `audit.rs:1`, `audit.rs:64` | [verified] |
| The UI uses `createGrpcWebTransport` from connect-web 2.3.0 | `valencermm-web/src/api.ts:8-11`, `package-lock.json` | [verified] |

### Library defaults that apply (locked: tonic 0.14.8, hyper 1.6.0, h2 0.4.6)

- Message size limit: 4 MiB when receiving, unlimited when sending. [verified] `tonic/src/codec/mod.rs:125-126`
- tonic sets no HTTP/2 keepalive ping. [verified] `tonic/src/transport/server/mod.rs:157`
- `TCP_NODELAY` is set on the upstream Agent port only. tonic applies it in `serve()` (`mod.rs:680`) but ignores it for a supplied listener (`mod.rs:722-724`, `incoming.rs:140-151`), which is how the upstream Operator port and both SaaS ports run. Neither repo sets it itself. [verified] Without it, small writes such as keystroke echo can be delayed. [inference]
- hyper server windows: **1 MiB per stream and 1 MiB per connection**. Client: 2 MiB per stream, 5 MiB per connection. [verified] `hyper/src/proto/h2/server.rs:37-38`, `client.rs:50-51`
- No limit on concurrent streams is advertised: tonic passes `None`, which clears hyper's default of 200. [verified] `tonic/src/transport/server/mod.rs:152,840`, `hyper/src/server/conn/http2.rs:215-216`
- tonic passes `None` for the windows, which leaves hyper's defaults in place. [verified] `hyper/src/server/conn/http2.rs:157-176`

### Why a WebSocket cannot be mounted today

1. tonic's TLS setup offers only `h2` in ALPN. [verified] `tonic/src/transport/server/service/tls.rs:82`. The SaaS fork does the same in its own acceptor. [verified] SaaS `valencermm-server/src/operator_service.rs:5026`
2. tonic serves HTTP/2 only unless `accept_http1` is set. [verified] `mod.rs:164,802,831`
3. tonic calls `serve_connection`, not `serve_connection_with_upgrades`, so `accept_http1(true)` alone would not make an HTTP/1.1 upgrade work. [verified call at `mod.rs:966`; the consequence is an inference]
4. HTTP/2 WebSockets need the server to send `SETTINGS_ENABLE_CONNECT_PROTOCOL` [RFC8441 §3] [verified]. hyper leaves it off by default (`h2/server.rs:68`) and tonic's builder code never turns it on (`mod.rs:828-853`). [verified]
5. For a new WebSocket connection, Chromium offers only `http/1.1` in ALPN. It reuses an HTTP/2 connection only if the server advertised WebSocket support. [verified] [Chromium]
6. A tonic TLS server at these defaults rejected an ALPN offer of `http/1.1` with alert 120, `no_application_protocol`. [verified, run locally with `openssl s_client`]

From 5 and 6, `wss://` to today's Operator port should fail at the TLS handshake in Chrome. [inference; not tested in a browser]

## Option (a): gRPC only

The Agent leg is the same as in option (b). The browser opens a server-streaming call for output and sends input as unary calls.

**What the browser can do.** The gRPC-web project supports unary and server streaming only, and has no plan for full duplex [grpc-web] [verified]. connect-web says the same of its gRPC-web transport [Connect-streaming] [verified]. Fetch upload streaming does not solve this: browsers are half duplex, so the response is not available until the request body is complete [Chrome-fetch] [verified].

**Ordering.** Separate unary calls are separate HTTP/2 streams, and the Server may handle them in any order. [inference] Input therefore needs one of these:

- One call in flight at a time, batching keystrokes meanwhile. This is simple, but adds up to one browser-to-Server round trip of delay while typing quickly. [estimate]
- A sequence number on each call and a reorder buffer in the Server.

**Cost per call.**

- Bytes: about 200 to 400 per keystroke for request and response framing, against about 70 for a WebSocket frame including TLS and TCP/IP headers. [estimate] Neither matters for typing.
- Database: each call repeats the session lookup, plus up to two access queries. [verified, see the table above] At 60 mouse events a second that is 60 to 180 queries a second per viewer. [estimate] The SaaS fork gives each Tenant a pool of 5 connections (`runtime.rs:31`). [verified] A cached grant would fix this, but it is new code.

**Connections.** Over HTTP/1.1 browsers allow 6 connections per host, shared by all tabs; over HTTP/2 the limit is the negotiated stream count [MDN-SSE] [verified]. The Operator port accepts only HTTP/2 and sets no stream limit, so one long stream per session is fine. A proxy that offers browsers HTTP/1.1 would bring the 6-connection limit back. [inference]

**Backpressure.** This is better than WebSocket on output. The Fetch standard lets the browser suspend a response when its buffer is full [Fetch] [verified], and HTTP/2 flow control then slows the Server. [inference]

**Security.** The cookie rule, CSRF defence, CSP and audit pattern work unchanged. This is the strongest argument for option (a).

**Revocation.** Each input call is checked again, so input stops at once. The output stream needs the same recheck as option (b).

**Verdict.** Good enough for a terminal. Weak for desktop because of mouse traffic, and unnecessary once a WebSocket exists.

## Option (b): Server-relayed WebSocket and Agent gRPC stream

### Agent leg: which stream

| Choice | Result |
|---|---|
| Frames inside `OpenSession` | **Reject.** Frames would share the 16-slot channels with heartbeats, Commands and acknowledgements. A full outbound channel makes the Endpoint look Offline and can close the Session. Database writes in the read loop would delay frames. [inference from the code; not run] |
| New RPC, same HTTP/2 connection | **Unsafe at default settings.** See the test below. |
| New RPC, second connection | **Recommended.** Separate flow control and TCP loss recovery, same certificate and port. Costs one more TLS handshake per session. |

HTTP/2 flow control applies per stream and per connection, and a sender must respect both [RFC9113 §6.9.1] [verified]. hyper returns connection window only as the application reads data (`hyper/src/body/incoming.rs:244`) [verified]. With both windows at 1 MiB, one unread stream can use the whole connection's allowance.

**Test.** Two `OpenSession` calls from one tonic client: one standing in for the desktop, one for the Session. The relay reads some 64 KiB messages and then stops. The other stream then sends 400 messages of 1 KiB, and counts as starved if any fail to arrive within 3 seconds of the previous one. 20 trials per cell. [verified, run locally]

| Relay reads before stalling | Defaults, one connection | 256 KiB stream / 4 MiB connection window | Defaults, second connection |
|---|---|---|---|
| 1 message | 1/20 starved | 0/20 | 0/20 |
| 50 messages | 11/20 starved | 0/20 | 0/20 |
| 200 messages | 10/20 starved | 0/20 | 0/20 |

Limits of this test: loopback, plaintext, a stub service and one stalled stream. The larger connection window works only while the stalled streams' windows add up to less than the connection window. At 256 KiB and 4 MiB, that is fewer than 16 streams. [estimate]

Even without a stall, streams on one TCP connection share packet loss: a lost segment delays all of them. [inference] A second connection avoids that too.

### Suggested shape

1. The browser calls unary `StartRemoteSession(endpoint, kind)` over the existing gRPC-web path. The Server checks `require_endpoint`, writes the audit entry in the same transaction, and returns a random, single-use id that expires in about 30 seconds and is tied to the Operator's session.
2. The Server sends a small `RemoteSessionRequest` over `OpenSession`.
3. The Agent opens a second mTLS connection and calls a new bidirectional RPC with that id. The Server checks that the certificate's Endpoint matches the id.
4. The browser opens the WebSocket with the id. The Server checks the cookie, `Origin` and id, then joins the two streams.
5. The Server writes a second audit entry when the session ends, with its duration, byte counts and reason.

Both proto changes are additive, but they must land upstream first: the SaaS wire contract is frozen to upstream (SaaS `spec.md:362-364`) [verified]. Gate the feature on a new Agent protocol version.

### Listener work

- Offer `h2` and `http/1.1` in ALPN, and serve with hyper-util's `serve_connection_with_upgrades`. gRPC and gRPC-web clients that negotiate `h2` are unaffected. [inference]
- `axum::serve` already uses upgrade-capable serving and enables extended CONNECT [verified] `axum-0.8.9/src/serve/mod.rs:394-396`. It takes a custom `Listener`, so a TLS listener could replace tonic's transport on this port.
- axum's WebSocket extractor handles HTTP/1.1 upgrades and HTTP/2 CONNECT [verified] `axum/src/extract/ws.rs:455-485`. It needs axum's `ws` feature, which adds tokio-tungstenite, sha1 and base64. The Server has axum with default features off.
- The SaaS fork already owns its TLS accept loop (`operator_service.rs:5246-5292`) [verified], so only the serving half changes there.
- Set `TCP_NODELAY` on accepted sockets, on the Agent port of the SaaS fork too.
- HTTP/1.1 becomes reachable for every Operator route. The gRPC-web, `Host` routing and cookie tests should be repeated over it.

Firefox has supported WebSocket over HTTP/2 since version 65 and enables it by default [Firefox] [verified]. Safari's behaviour is [unverified]. Supporting HTTP/1.1 covers all three.

### Cookie, Origin and cross-site hijacking

- Browsers do not apply CORS to WebSockets and send cookies with the handshake [Connect-Rust] [verified]. RFC 6455 §10.2 says servers meant for particular sites should check `Origin` and answer 403 if it is not acceptable [verified].
- **`SameSite=Strict` is not enough for the SaaS fork.** Same-site is decided by registrable domain [HTML] [verified]. `acme.<base-domain>` and `globex.<base-domain>` are therefore the same site unless the base domain is on the Public Suffix List. A page on one Tenant host could open a WebSocket to another, and the browser would attach that host's cookie. [inference]
- The control is an **exact match** of `Origin` (scheme, host and port) with the host being served. Reject a missing `Origin` when a cookie is used. The single-use id is a second control, because a hostile page cannot read it.
- The cookie rule in `auth.rs:134-140` must gain an explicit WebSocket path. Do not loosen the grpc-web test for other routes.

### CSP

CSP Level 3 says `'self'` matches `wss:` on the page's own host and port [CSP3] [verified]. MDN warns that not all browsers do this [MDN-connect-src] [verified], and the linked issue has Safari 12 reports from 2019 [CSP-issue-7] [verified]. Current Safari is [unverified].

So the present CSP should work in browsers that follow the standard. If Safari fails, add `connect-src 'self' wss://<this host>`. That is a decision for the SaaS fork, because its spec says the CSP stays unchanged (`spec.md:499`).

### Backpressure

The browser `WebSocket` API has no receive backpressure, so messages queue in memory if the page is slow [MDN-WebSocket] [verified]. `WebSocketStream` fixes this but is Chromium only [BCD] [verified]. The relay needs its own rules:

- **Desktop:** the browser acknowledges each frame, and at most two or three are in flight. When behind, drop stale changes and send the latest screen. RFB works on this principle: the client asks for each update, so a slow client gets fewer of them [RFC6143 §3] [verified].
- **Terminal:** bytes must not be dropped. Use a byte credit (for example 256 KiB unacknowledged) and stop reading the PTY when it runs out.
- **Relay:** use small bounded queues and close the remote session if one stays full. Never block the Session.
- **Limits:** keep each message well under tonic's 4 MiB limit, for example 256 KiB, and set the WebSocket maximum explicitly.

### Reverse proxies and idle timeouts

- nginx needs the `Upgrade` and `Connection` headers passed on explicitly, and closes a connection after 60 seconds without data from the upstream [nginx] [verified]. Caddy proxies WebSockets without extra setup, but closes them when its config reloads [Caddy] [verified].
- Send a WebSocket ping about every 20 to 30 seconds. An idle terminal is otherwise silent.
- Neither repo's deployment guide describes a reverse proxy in front of the Operator port. [verified by search]

### Server cost per session

- **Bandwidth:** the Server receives and sends every byte. At 5 Mbit/s, one desktop session uses 5 Mbit/s in and 5 Mbit/s out, or about 2.25 GB per hour each way. 100 active viewers need about 500 Mbit/s each way. [estimate]
- **Memory:** at default settings, roughly 1 MiB of receive window, 400 KiB of HTTP/2 send buffer and the relay queue. Allow 2 to 3 MiB per desktop session, and well under 1 MiB per terminal with smaller windows. [estimate]
- **CPU:** TLS decrypt and encrypt plus copying; no transcoding.

MeshCentral, a comparable open-source product, pipes both ends through the server over WebSocket. Its design document notes the double traffic cost and that the server can see the content [MeshCentral] [verified].

### Revocation

The Server holds both ends, so it can close them at once. It must do so when:

- the Operator logs out, is disabled, or loses access to the Environment. Recheck with `has_access_now` (`operator_service.rs:4541`) and the session row about every 10 seconds, or push a notification;
- the 12-hour session expires;
- the Endpoint is revoked or deleted, or (SaaS) the Tenant is suspended.

### Alternative framing: Connect over WebSocket

connect-web 2.4.0 (2026-12-10) added bidirectional RPCs over WebSocket [Connect-releases] [verified]. The Server side needs a Connect protocol server; the `connectrpc` crate (0.10.0, Apache-2.0, pre-1.0) has one with an `Origin` check, pings and limits built in [Connect-Rust] [verified].

It would give typed browser streams from the same proto files. It is two weeks old, uses different code generation from tonic and prost, and still needs an HTTP/1.1 upgrade-capable listener [verified]. For v1, send protobuf messages in binary WebSocket frames. Look at this again if more browser streaming appears.

## Option (c): WebRTC with Server signalling

**Infrastructure.** When both sides are behind address-dependent NATs, TURN must be supported, and endpoints must also support TURN over TCP and TLS for networks that block UDP [RFC8835 §3.4] [verified]. A self-hosted product would need each administrator to run a TURN server and open UDP ports.

**How often a relay is needed.** The one figure opened is from callstats.io: 22% of conferences needed a TURN relay [webrtcHacks] [verified]. It is old (2015 to 2016) and covers conferencing. The rate between technicians and managed machines is **unknown**. Relayed sessions cost the same bandwidth as option (b).

**Rust stacks.**

| | webrtc-rs (`webrtc`) | str0m |
|---|---|---|
| Version | 0.21.5 is the newest non-prerelease; the README recommends 0.22.0-alpha.2 | 0.26.0 (2026-11-22) |
| Licence | MIT/Apache-2.0 | MIT OR Apache-2.0 |
| Shape | Async API on a sans-I/O core (as described for 0.22); the project also publishes a `turn` crate | Sans-I/O; the application owns sockets and tasks |
| Gaps | Pre-1.0; minor versions may break the API | No TURN, no interface discovery, no media encoding |

All [verified] from crates.io and each project's README. Both are below 1.0 and release often, so expect upgrade work.

**Identity binding.** Each side's DTLS certificate fingerprint travels in the signalling. RFC 8827 says that receiving the fingerprint securely from the signalling server gives the assurance that the server vouches for the peer [verified]. Here the Agent would send its fingerprint over mTLS and the Server would pass it to the browser over TLS. That is as trustworthy as the Server is today, and MeshCentral does the same [MeshCentral] [verified].

**Effect on the single identity edge and audit.**

- The Server still authorizes and records the start. It no longer sees the content, so recording, byte counts and idle detection depend on what the Agent reports.
- Revocation becomes a request to the peers. If the Agent has lost its Server connection, the direct session continues unless the Agent enforces a short lease that the Server must renew. [inference]
- The Agent would accept inbound UDP, which is new attack surface on a process running as root or SYSTEM.
- The peers learn each other's IP addresses [RFC8826 §4.2.4] [verified].

**Benefits.** Lower latency when both peers are near each other and far from the Server, no Server bandwidth for direct sessions, and loss-tolerant media with bandwidth estimation. None of these matter to a terminal.

### WebTransport

It is credible in browsers now: Chrome 97, Firefox 114 and Safari 26.4 [BCD] [verified]. It offers several streams, datagrams and backpressure. It is still an Internet-Draft (`draft-ietf-webtrans-http3-17`, expires May 2027) [verified]. It also needs an HTTP/3 listener on UDP; the Rust options are `wtransport` 0.7.2 and `h3-webtransport` 0.1.3 [verified]. A WebSocket fallback would still be needed where UDP is blocked. Not for v1.

## Encodings

### Bandwidth and latency

| Workload | Figure | Basis |
|---|---|---|
| Typing in a terminal | Under 1 kB/s each way | [estimate] 10 keys/s at about 70 bytes each |
| Heavy terminal output | Up to whatever the credit window allows; 256 KiB of credit at 50 ms round trip is about 42 Mbit/s | [estimate] 262,144 × 8 / 0.05 |
| Raw 1080p at 30 fps | About 2 Gbit/s; 7.9 MiB per frame | [estimate] 1920 × 1080 × 4 × 8 × 30 |
| RDP 1080p, Word | 100-150 kbit/s default; 200-300 kbit/s H.264 4:4:4 | [verified] [AVD-bandwidth] |
| RDP 1080p, web browsing | 6-6.5 Mbit/s default; 0.9-1 Mbit/s H.264 4:4:4 | [verified] [AVD-bandwidth] |
| Recommended for 1080p at 30 fps | 5 Mbit/s | [verified] [RDS-network] |
| Full-screen 1080p JPEG | About 300 KB per frame; 25 Mbit/s at 10 fps | [estimate] 1.2 bits per pixel |

The Microsoft figures describe a mature protocol. A first tile encoder will use more.

**Latency.** Relayed input delay is about the browser-to-Server round trip, plus the Server-to-Agent round trip, plus work on the Endpoint. With 30 ms and 40 ms round trips that is about 70 ms before capture and encoding. [estimate] Capture, encoding and decoding commonly add 30 to 100 ms for desktop. [estimate; needs a prototype] For scale, the Mosh paper measured a median keystroke response of 503 ms for SSH over a 3G network, against under 5 ms with Mosh's predictive local echo [Mosh] [verified].

### Choices

| Encoding | For | Against |
|---|---|---|
| Raw or zlib tiles | Simple, lossless, good for flat UI | Very large for photos and video |
| JPEG or WebP tiles | Decodes in every browser; each tile stands alone, so frames can be dropped freely | Blurs text at low quality; poor for video and scrolling |
| VP8 / VP9 | Much smaller for motion; royalty-free grant | libvpx is a C dependency; lost state needs a key frame |
| AV1 | Best compression; has screen-content tools [unverified] | Encoding cost on old Endpoints; hardware support varies |
| H.264 | Widest hardware support | Patent pool |

MeshCentral's Linux agent uses 32-pixel tiles [verified], and noVNC supports JPEG, Zlib and H.264 among others [verified], so a tile-first design has precedent.

### Browser decoding

Versions from MDN's compatibility data 8.1.14 [BCD] [verified].

| API | Chrome | Firefox | Safari | Notes |
|---|---|---|---|---|
| Canvas with `createImageBitmap` | yes | yes | yes | Best start for tiles [support unverified; long established] |
| WebCodecs `VideoDecoder` | 94 | 130 | 16.4 | Best for video; has a low-latency hint [WebCodecs]. Codecs vary, so call `isConfigSupported()` |
| Media Source Extensions | 31 | 42 | 8 | Partial on iPhone; designed for buffered playback, so a poor fit |
| `RTCPeerConnection` | 56 | 44 | 11 | Only with option (c) |

### Patents

VP8 and VP9 come with a royalty-free patent grant from Google, and AV1 with one from the Alliance for Open Media; both end if you sue over the codec's patents [WebM] [AOM] [verified]. H.264 is covered by a Via LA pool: no per-unit fee for the first 100,000 units a year [Via-LA] [verified]. Cisco covers pool fees only for its own OpenH264 binary, downloaded at install time, not for builds from source [OpenH264] [verified]. The licensing ticket covers this in depth.

## Comparison table

| | (a) gRPC only | (b) WebSocket relay | (c) WebRTC |
|---|---|---|---|
| Terminal | Good | Good | More than needed |
| Desktop output | Good | Good | Best on lossy links |
| Desktop input | Weak: one call per event | Good | Good |
| Ordering | Must be added for input | Built in | Built in on reliable channels |
| Backpressure to browser | Built in (Fetch and HTTP/2) | Must be added | Media adapts; data channels need care |
| Operator listener change | None | Replace the serving loop | None for signalling |
| New infrastructure | None | None | STUN/TURN, UDP ports |
| Auth and CSRF | Existing rule | New `Origin` rule and session id | Existing rule plus fingerprints |
| Server sees the data | Yes | Yes | No, unless relayed through it |
| Immediate revocation | Yes | Yes | Depends on the peers |
| Server bandwidth | 2 × stream | 2 × stream | Signalling only, or a TURN relay |
| SaaS routing (SNI and Host) | Unchanged | Unchanged | Media bypasses it |
| New server crates | None | axum `ws` feature | A WebRTC stack and a TURN server |

## When the alternative is worth it

- **Choose (a)** if the terminal must ship before anyone can change the Operator listener, or if desktop is dropped. Put the relay behind one internal interface so the browser leg can be swapped.
- **Add (c)** if Server bandwidth becomes the main hosting cost, if Operators and Endpoints are often close to each other and far from the Server, or if smooth video matters. Start each session on the relay and move it afterwards, as MeshCentral does.
- **Consider WebTransport** once the draft is an RFC and the Rust HTTP/3 stack is stable.
- **Share the connection with a larger window** instead of opening a second one only if extra Agent connections turn out to be a real problem.

## Unknowns and what needs a prototype

1. **Operator listener:** serve gRPC, gRPC-web, the UI and a WebSocket on one TLS port. Check Chrome, Firefox and Safari, and re-run the cookie and Host tests over HTTP/1.1.
2. **Safari:** whether `default-src 'self'` allows same-origin `wss:`, and whether it uses WebSocket over HTTP/2.
3. **Flow control:** repeat the starvation test with the real Server and Agent over TLS, with added delay and packet loss.
4. **Tile encoder:** measure bandwidth, CPU and frame rate for JPEG and WebP at 1080p while typing, scrolling and playing video, on a low-end Endpoint.
5. **End-to-end latency:** from input to visible change, through the relay.
6. **Cross-Tenant test (SaaS):** a page on one Tenant host opening another Tenant's WebSocket must get 403.
7. **Direct connection rate:** unknown for this product. Measure it before investing in option (c).
8. **Capture and input** on Windows (including the secure desktop and session 0), Wayland and macOS are outside this ticket but may dominate the effort.
9. **Recording:** whether audit needs session content or only metadata. Content recording favours the relay strongly.

## Sources

Opened this session, unless marked otherwise.

- [RFC9113] HTTP/2: https://www.rfc-editor.org/rfc/rfc9113
- [RFC8441] WebSockets with HTTP/2: https://www.rfc-editor.org/rfc/rfc8441
- [RFC6455] WebSocket: https://www.rfc-editor.org/rfc/rfc6455
- [RFC6143] RFB: https://www.rfc-editor.org/rfc/rfc6143
- [RFC8826], [RFC8827], [RFC8835] WebRTC security, security architecture, transports: https://www.rfc-editor.org/rfc/rfc8826, https://www.rfc-editor.org/rfc/rfc8827, https://www.rfc-editor.org/rfc/rfc8835
- WebTransport over HTTP/3: https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/
- [CSP3] https://www.w3.org/TR/CSP3/
- [CSP-issue-7] https://github.com/w3c/webappsec-csp/issues/7
- [HTML] Sites and same-site: https://html.spec.whatwg.org/multipage/browsers.html
- [Fetch] https://fetch.spec.whatwg.org/
- [WebCodecs] https://www.w3.org/TR/webcodecs/
- [BCD] MDN browser-compat-data: https://github.com/mdn/browser-compat-data
- [MDN-WebSocket] https://developer.mozilla.org/en-US/docs/Web/API/WebSockets_API
- [MDN-SSE] https://developer.mozilla.org/en-US/docs/Web/API/EventSource
- [MDN-connect-src] https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/connect-src
- [Chrome-fetch] https://developer.chrome.com/docs/capabilities/web-apis/fetch-streaming-requests
- [Chromium] `net/socket/client_socket_pool.cc` and `net/spdy/spdy_session_pool.cc`: https://chromium.googlesource.com/chromium/src/
- [Firefox] Bug 1434137 and `StaticPrefList.yaml` (`network.http.http2.websockets`): https://bugzilla.mozilla.org/show_bug.cgi?id=1434137
- [grpc-web] README and streaming roadmap: https://github.com/grpc/grpc-web
- [Connect-streaming] https://connectrpc.com/docs/web/streaming/
- [Connect-Rust] https://connectrpc.com/docs/rust/deployment/ and https://github.com/connectrpc/connect-rust
- [Connect-releases] https://github.com/connectrpc/connect-es/releases
- tonic 0.14.8, hyper 1.6.0, h2 0.4.6, axum 0.8.9: source in the local Cargo registry
- webrtc-rs and str0m: https://github.com/webrtc-rs/webrtc, https://github.com/algesten/str0m; versions from https://crates.io
- [webrtcHacks] callstats.io figures: https://webrtchacks.com/usage-stats/
- [MeshCentral] Design document: https://docs.meshcentral.com/design/; tile size from `linux_kvm.c`: https://github.com/Ylianst/MeshAgent
- noVNC: https://github.com/novnc/noVNC
- [nginx] https://nginx.org/en/docs/http/websocket.html
- [Caddy] https://caddyserver.com/docs/caddyfile/directives/reverse_proxy
- [AVD-bandwidth] https://learn.microsoft.com/en-us/azure/virtual-desktop/rdp-bandwidth
- [RDS-network] https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/network-guidance
- [Mosh] https://mosh.org/mosh-paper.pdf
- [WebM] https://www.webmproject.org/license/additional/
- [AOM] https://aomedia.org/license/patent-license/
- [Via-LA] https://www.via-la.com/licensing-programs/avc-h-264/
- [OpenH264] https://www.openh264.org/faq.html
