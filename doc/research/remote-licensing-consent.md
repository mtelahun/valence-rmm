# Remote access: licensing, consent and legal compliance

Research date: 2026-12-25. Scope: an interactive terminal and a browser remote desktop for ValenceRMM (Agent shipped to customers under BSD-2-Clause; Server run as SaaS and self-hosted by others).

**This is not legal advice.** It was not written by a lawyer. It collects sources and proposes product defaults; the questions at the end need a lawyer.

Tags: **[verified]** means the source itself was opened this session. **[secondary]** means a search summary, press, forum, mirror or commentary. **[unverified]** means not confirmed. **[inference]** marks our own reasoning from verified sources. "(S12)" points to the numbered list in Sources.

## Summary

Tags and sources for these points are in the sections below.

1. **Build the feature from permissive parts.** xterm.js, portable-pty, russh, IronRDP, webrtc-rs or str0m, libvpx, rav1e and libaom can all go into a BSD-2-Clause product with notices only. Nothing about the terminal or the desktop needs copyleft code.
2. **Do not link GPL or AGPL code into the Agent.** That covers RustDesk, TigerVNC, TightVNC 2, UltraVNC, LibVNCServer, x11vnc and x264. Shipping one as a separate, unmodified program is possible, but then we owe its source for every binary we hand out.
3. **AGPL section 13 is triggered by modification, not by hosting.** Running an unmodified RustDesk server as SaaS does not trigger it. Modifying it does, and shipping the client to customers brings the GPL-style source duties either way.
4. **noVNC (MPL-2.0) is fine in the web UI**, provided we tell users where its source is. Serving JavaScript to a browser counts as distribution.
5. **Avoid H.264 as a requirement.** A permissive code licence does not include the patents. Cisco's OpenH264 arrangement covers only Cisco's own binary, downloaded separately to the end user's device and under the user's control, which fits a background service badly. Use VP8, VP9 or AV1.
6. **"No prompt" and "no notice" are different questions.** Access without a per-session prompt is normal on servers and is often defensible on employer-owned workstations if people were told beforehand. Access that the person using the machine is never told about is high-risk in the EU and UK, and is an offence in New South Wales without a covert surveillance authority where it amounts to surveillance of an employee at work.
7. **France is the strictest on prompts.** CNIL's security guide says remote administration tools must get the user's agreement before each intervention on a workstation and show when control starts and ends. This is regulator guidance, not a statute.
8. **The operating systems have a say.** macOS does not let a management profile grant screen capture. Wayland desktops use a user-facing dialog. Plan for sessions that cannot start silently on those platforms, and do not try to defeat it.
9. **Recommendation:** no prompt when nobody is signed in; prompt by default when someone is; an always-visible indicator that the product offers no way to turn off; recording off by default; policy changes only by an Admin and always audited.

## Licence matrix

All licence files, registry entries or official pages below were opened on 2026-12-25. "Link" means compile or link into the BSD-2-Clause Agent while the Agent stays BSD-2-Clause as a whole. "Separate" means shipped as its own unmodified program that the Agent starts. The SPDX id is given where the project or registry states it, or where the text or header settles it; otherwise it is marked open. Versions are the latest release or tag seen that day; the licence file was read on the default branch, not at that tag.

Obligation codes:

- **N** keep the copyright notice and licence text with source and binaries.
- **A** N, plus include the Apache licence, any NOTICE file, and mark changed files. No trademark rights.
- **M** say where the source of the MPL files is; changes to those files stay MPL.
- **G** provide complete corresponding source for every binary shipped, licence text, no added restrictions.
- **AG** G, plus section 13 source offer to remote users if we modify it.

### Complete remote-access products

| Project | Licence | Version | Link into Agent | Ship as separate program | Server or web UI | Owed |
|---|---|---|---|---|---|---|
| RustDesk client | AGPL-3.0 text; -only/-or-later open [verified] (S1) | 1.5.5 | No | Yes, with G | Not a web component | AG |
| RustDesk server (OSS) | AGPL-3.0 text; -only/-or-later open [verified] (S2) | 1.1.16 | No | Yes, with G | Server: yes | AG |
| RustDesk Server Pro | Proprietary terms dated 2026-09-16 [verified] (S3) | n/a | No | No, redistribution is not allowed | Only with a licence covering the devices; MSP use is allowed on that basis | Paid licence, contract terms |
| MeshCentral | Apache-2.0 [verified] (S4) | 1.3.3 | Yes in law; it is Node.js, so impractical | Yes | Yes | A |
| MeshAgent | Apache-2.0 per its readme; no LICENSE file at the repo root [verified] (S5) | legacy-1.2.6 | Yes, but check bundled OpenSSL and jpeg-turbo notices | Yes | n/a | A |
| Apache Guacamole server | Apache-2.0 [verified] (S6) | 1.6.0 | Yes; see VNC note below | Yes | Yes | A; G if the VNC part is shipped |
| Apache Guacamole client | Apache-2.0, bundles listed subcomponents [verified] (S7) | 1.6.0 | n/a (Java/JS) | Yes | Yes, `guacamole-common-js` is Apache-2.0 | A |

### VNC and RDP

| Project | Licence | Version | Link into Agent | Ship as separate program | Server or web UI | Owed |
|---|---|---|---|---|---|---|
| noVNC | MPL-2.0 core; BSD-2-Clause HTML/CSS; OFL font; CC BY-SA images [verified] (S8) | 1.7.0 | n/a (browser JS) | n/a | Web UI: yes | M; leave out its images and font to avoid their terms |
| TigerVNC | GPL-2.0-or-later (checked one source header) [verified] (S9) | 1.16.2 | No | Yes, with G | Yes | G |
| TightVNC 2 | GPL; exact version open [verified] (S10) | 2.8.91 | No, unless a commercial licence is bought | Yes, with G | Yes | G |
| TightVNC 4 | Closed source, free base, paid Pro [verified] (S10) | 4.x | No | Redistribution terms not read | Not checked | Vendor terms |
| UltraVNC | GPL-3.0-or-later (SPDX line in readme) [verified] (S11) | 1.8.3.4 (tag) | No | Yes, with G | Yes | G |
| LibVNCServer / LibVNCClient | GPL-2.0-or-later [verified] (S12) | 0.9.15 | No; its readme says linking makes a derivative work | It is a library, so only inside a separate GPL program | Internal use only without G | G |
| x11vnc | GPL, "version 2 or later" in the source header [verified] (S13) | 0.9.17 | No | Yes, with G | Yes | G |
| xrdp | Apache-2.0 [verified] (S14) | 0.10.7 | Yes | Yes | Yes | A |
| xorgxrdp (xrdp's Xorg module) | X11-style [verified] (S14) | 0.10.5 | Yes | Yes | Yes | N |
| FreeRDP | Apache-2.0 [verified] (S15) | 3.35.0 | Yes | Yes | Yes | A |
| IronRDP | MIT OR Apache-2.0 [verified] (S16) | crate 0.19.0 | **Yes** | Yes | Yes, has a web client | N (choose MIT) |

### Terminal and SSH

| Project | Licence | Version | Link into Agent | Ship as separate program | Server or web UI | Owed |
|---|---|---|---|---|---|---|
| ttyd | MIT [verified] (S17) | 1.7.7 | Yes | Yes | Yes | N |
| gotty (sorenisanerd fork) | MIT [verified] (S18) | 1.11.0 | Go, impractical | Yes | Yes | N |
| portable-pty | MIT [verified] (S19) | 0.9.0 | **Yes** | n/a | Yes | N |
| russh | Apache-2.0 [verified] (S20) | 0.67.1 | **Yes** | n/a | Yes | A |
| OpenSSH | BSD or freer, several notices; states it has no GPL code [verified] (S21) | 10.6p2 (tag) | Yes | Yes | Yes | N; a derived version incompatible with the RFC may not be called "ssh" |
| xterm.js | MIT [verified] (S22) | 6.0.0 | n/a (browser JS) | n/a | **Web UI: yes** | N |

### Media, transport and codecs

| Project | Licence | Version | Link into Agent | Ship as separate program | Server or web UI | Owed |
|---|---|---|---|---|---|---|
| webrtc-rs | MIT/Apache-2.0 [verified] (S23) | 0.21.5 stable | **Yes** | n/a | Yes | N |
| str0m | MIT OR Apache-2.0 [verified] (S24) | 0.26.0 | **Yes** | n/a | Yes | N |
| libwebrtc | BSD-3-Clause text, plus a Google patent grant [verified] (S25) | main branch | Yes; check third-party notices | n/a | Yes | N; the grant ends if we sue over it |
| coturn | BSD-3-Clause text [verified] (S26) | 4.19.2 | Yes | Yes | Yes | N |
| libvpx (VP8/VP9) | BSD-3-Clause, plus patent grant [verified] (S27) | 1.17.0 | **Yes** | n/a | Yes | N |
| libaom (AV1) | BSD-2-Clause text, plus AOM Patent License 1.0 [verified] (S28) | 3.15.3 | **Yes** | n/a | Yes | N, and include the patent licence with binaries |
| rav1e (AV1) | BSD-2-Clause, plus AOM Patent License 1.0 [verified] (S29) | 0.8.1 | **Yes** | n/a | Yes | N, and include the patent licence with binaries |
| OpenH264 | BSD-2-Clause source [verified] (S30) | 2.7.0 | Copyright yes, **patents no** | Only Cisco's binary under Cisco's conditions | Same patent question | N, plus H.264 patents |
| x264 | GPL-2.0-or-later in the source header; its licensing page says version 2, not 3; or a commercial licence [verified] (S31) | master | No, unless the commercial licence is bought | Yes, with G | Yes | G, plus H.264 patents |

**Guacamole and VNC.** Guacamole's own code is Apache-2.0, but its build links `libvncclient` for VNC support [verified] (S6). That library is GPL-2.0-or-later (S12). Our reading is that a shipped guacd build with VNC enabled must be offered as a combined work under GPL terms, while a build with only RDP and SSH avoids this [inference]. Running it on our own SaaS without distributing it raises no GPL source duty (see below).

**Suggested stack.** Terminal: portable-pty in the Agent, xterm.js in the browser, carried over the existing Agent connection. Desktop: our own capture and input code, webrtc-rs or str0m, VP8/VP9 or AV1. IronRDP is the permissive choice if Windows RDP is used instead. This is a licensing preference only; technical fit is for the transport ticket.

## Licence rules that decide it

### Separate program or combined work

- The FSF treats code in the same executable as one program, and says code linked into a shared address space almost surely is too. Pipes, sockets and command-line arguments are normally used between separate programs. Close exchange of complex internal data can still make two processes one program [verified] (S32, MereAggregation, GPLPlugins).
- The FSF says this line is a legal question for judges [verified] (S32). Its FAQ is the licence author's view, not law.
- GPL-3.0 section 5 calls separate, independent works on one medium an "aggregate" and does not extend the licence to the others. GPL-2.0 says the same about "mere aggregation" [verified] (S11, S9).
- A permissive "wrapper" between our code and GPL code changes nothing if all of it is one program [verified] (S32, GPLWrapper).

In practice: a GPL tool started by the Agent with plain arguments and spoken to over its normal protocol (RFB, RDP) is probably separate. A GPL library, a patched GPL tool with a private protocol, or shared memory between the two is probably not [inference].

One subtlety for a BSD project: BSD-2-Clause is compatible with the GPL, so linking is not forbidden. The result is that the **combined Agent binary must be offered under the GPL or AGPL as a whole** (GPL-3.0 section 5(c)) [verified text; inference on application]. That would change what our customers and self-hosters may do, which is why the matrix says "No".

### Shipping a GPL binary to customers

- Distributing a binary, even an unmodified one downloaded from upstream, obliges us to provide the complete corresponding source [verified] (S32, UnchangedJustBinary).
- For downloads, GPL-3.0 section 6(d) lets the source sit on another server, with clear directions next to the binary, for as long as the binary is offered [verified] (S11). GPL-2.0 section 3 asks for the source, a written offer valid three years, or equivalent access from the same place [verified] (S9).
- So: mirror the exact source and build scripts for each version we ship, link them beside the download and in the Agent's notices, and never rely on an upstream link staying up [inference].
- Self-hosters who pass the Agent on to their customers are distributors too and inherit the same duties [inference]. Our release packaging should make compliance automatic for them.

### AGPL section 13 and a SaaS operator

- Section 13 begins "if you modify the Program". A modified version must offer its source to all users who interact with it remotely over a network [verified] (S1).
- **Unmodified use:** no section 13 duty. The licence also permits running the unmodified program without conditions, and accepting it is not required just to run a copy [verified] (S1, sections 2 and 9).
- **Modified use:** any patch counts, including rebranding in the source. Changing a configuration file probably does not [inference]. The duty reaches everyone who interacts remotely, so customers and possibly end users.
- **Which programs:** the FSF test is whether the program is designed to take user requests over a network [verified] (S32, AGPLv3InteractingRemotely). A remote desktop server plainly is [inference].
- **Our Server stays BSD** if it only talks to a separate AGPL process at arm's length. Linking AGPL code into the Server puts the whole Server under the AGPL when distributed to self-hosters [inference].
- Plain GPL has no network clause, so running modified GPL code on our own servers without distributing it requires no source release [verified] (S32, UnreleasedMods).

### MPL-2.0 in the web bundle

- Copyleft is per file. Our own files can stay BSD in a "Larger Work" [verified] (S33, S34).
- Minified JavaScript is the "Executable Form". We must tell recipients how to get the source; a comment with a link in the page or script is an accepted way [verified] (S34, Q16).
- Changes to noVNC's own files must be published under MPL-2.0. Wrapping noVNC from our files is not a change to them [inference].
- To do: keep a link to the exact noVNC version (and any patches) in the bundle banner and in the open-source notices page.

### LGPL

No project in the matrix is LGPL. If one appears later (for example through FFmpeg or GStreamer, not checked), the FSF position is that static linking requires giving users a way to relink with a changed library, and shipping the library requires providing its source [verified] (S32, LGPLStaticVsDynamic). Rust links statically by default, so treat LGPL as "avoid in the Agent".

### H.264 patents

- The code licence and the patent licence are separate. x264 and OpenH264 source give no licence to third-party H.264 patents [verified for OpenH264 (S35); inference for x264].
- Via LA runs the AVC/H.264 pool. Its published rates count each encoder, decoder or pair as a "unit": free up to 100,000 units a year for one legal entity in a group, then $0.20, then $0.10 above 5 million, with an enterprise cap of $9.75M a year from 2017 [verified] (S36). Free units still appear to require a licence agreement [unverified].
- Cisco pays pool royalties only for **its own binary**, not for builds from source, and gives no guarantee about claims outside the pool [verified] (S35).
- Conditions for Cisco's binary: downloaded separately to the end user's device and not bundled beforehand; the end user can enable and disable it; the product shows the notice "OpenH264 Video Codec provided by Cisco Systems, Inc."; the licence text is reproduced [verified] (S37).
- Its patent notice covers personal use or uses without remuneration [verified] (S37). Whether a paid RMM session fits is a lawyer question.
- A headless SYSTEM service on a managed machine has no natural place for that end-user control, and air-gapped or self-hosted installs may not reach Cisco's download [inference].
- Encoders built into the OS or GPU, and decoders built into browsers, may already be licensed by their vendors. Not checked [unverified].

**Decision:** VP8 or VP9 first, AV1 where the CPU allows. Offer H.264 only through a platform encoder and only after legal review. "Royalty-free" here means grants from the listed licensors; no codec is proven free of third-party claims.

### Trademarks

- Apache-2.0 section 6 grants no right to use the licensor's names beyond describing origin. MPL-2.0 likewise grants no trademark rights [verified] (S6, S33).
- RustDesk's Server Pro terms say a custom client carries no right to use the company's name or logos [verified] (S3). We found no separate RustDesk trademark policy for the open-source client.
- BSD-3-Clause projects (libwebrtc, libvpx, coturn) forbid using their names to endorse our product [verified] (S25-S27).
- Say "uses noVNC" or "compatible with", never brand the feature with another project's name.

### If we did use RustDesk

RustDesk Server Pro's terms allow MSP use when the licence covers the devices, forbid redistribution and sublicensing, and forbid access without the "informed consent" of whoever is entitled to give it [verified] (S3). A hosted ValenceRMM reselling it to Tenants looks close to the ban on making it available to third parties for their own use [inference]; written permission would be needed.

## Consent and legal by jurisdiction

### Who is who

| Party | Typical role | Notes |
|---|---|---|
| Customer / employer | Controller | Decides why machines are accessed, tells staff, owns or controls the machines, does the DPIA and works-council steps |
| MSP | Processor for the customer | EDPB's own example: a general IT support provider that inevitably sees personal data is a processor and needs a contract. A one-off consultant with purely incidental access may not be [verified] (S38) |
| ValenceRMM SaaS operator | Processor, or sub-processor under an MSP | Must act on documented instructions, keep staff confidential, secure the service, and have sub-processors authorised (GDPR Art. 28) [verified] (S39). Controller for its own account and billing data [inference] |
| Self-hosted Server | The self-hoster takes the operator role | We ship software only and normally process nothing [inference] |

If an MSP uses a session for its own purposes, or we mine sessions for ours, that party risks becoming a controller [inference].

### Three situations

| Situation | No per-session prompt | No notice of any kind |
|---|---|---|
| **Unattended server or kiosk** (nobody signed in) | **Normally lawful** with the owner's authority. Personal data on the server still needs GDPR security, logging and a processor contract | Little to notify, but administrators and staff whose data is there should be told in policy. A kiosk in use by the public counts as "in use" |
| **Employer-owned workstation, person using it** | **Depends.** Often defensible for support and security with a clear advance policy, a proportionate purpose and a visible indicator. Against CNIL guidance in France; in Germany, needs works-council agreement where there is one | **High risk to prohibited.** Conflicts with GDPR transparency and Barbulescu in Europe; breaches notice laws in NY, CT and DE if it amounts to covered monitoring; an offence in NSW without an authority if it is surveillance of an employee |
| **Personally owned device** | **Risky.** The owner's own permission is the authority for access, so it should be asked for each time | **Treat as prohibited.** Without the owner's authorisation it may be criminal (CFAA, UK Computer Misuse Act, StGB s202a) |

The table is our synthesis [inference]; the sources follow. Support access is not always "monitoring", but looking at a live screen reveals the same things, so we treat it the same way.

### European Union

- **Lawful basis.** GDPR Art. 6 offers consent, contract and legitimate interests among others [verified] (S39). Recital 43 rejects consent where there is a clear imbalance [verified] (S39), and WP29 Opinion 2/2017 says consent is highly unlikely to work for employees unless they can refuse without consequences [verified] (S40). Use legitimate interests, with a documented balancing test. **A click on "Allow" is therefore a courtesy and a safeguard, not the legal basis** [inference].
- **Transparency.** Art. 5(1)(a) and Art. 13 require telling people who processes their data, why, and on what basis [verified] (S39). Art. 88(2) singles out transparency and workplace monitoring systems for national employment rules [verified] (S39).
- **Proportionality.** WP29 calls keystroke logging and screen capture of home workers disproportionate and very unlikely to have a legitimate-interest basis [verified] (S40). This concerns monitoring software; a short support session for a ticket is far easier to justify [inference].
- **DPIA.** WP248 lists systematic monitoring of employees' workstations as an example that needs a DPIA, and counts employees as vulnerable data subjects; two criteria usually suffice [verified] (S41). A customer using remote desktop on staff machines should do one.
- **Personal devices.** WP29 warns that private areas of an employee's own device may in principle not be accessed and that monitoring them may be unlawful [verified] (S40).
- **Barbulescu v. Romania** (ECtHR Grand Chamber, 5 September 2017, no. 61496/08) found a breach of Article 8 by eleven votes to six. Relevant factors include whether notice was given in advance and was clear, how intrusive the monitoring was, legitimate reasons, less intrusive options, consequences, and safeguards. Content should not be accessed unless the employee was told beforehand that it might be [verified] (S42, para. 121).
- **Terminal devices.** Germany's TDDDG s25, its ePrivacy rule, requires consent for reading or storing information on a user's device, with narrow exceptions [verified] (S43). Whether it reaches an RMM Agent on an employer-owned machine is a lawyer question.

### United Kingdom

- **ICO monitoring guidance** (final, October 2023). Workers should normally be made aware of monitoring; covert monitoring only in exceptional circumstances; DPIA is good practice always and required for some monitoring; prefer the least intrusive method; people working from home expect more privacy [secondary] (S44, S45). The ICO site refused automated access, so the text itself was **not opened**.
- **Computer Misuse Act 1990 s1.** Causing a computer to perform a function with intent to secure access that is unauthorised, and known to be, is an offence [verified for the conduct and authorisation elements] (S46). Authority from the person entitled to control access is therefore essential.
- **Interception.** Intentional interception without lawful authority is an offence under the Investigatory Powers Act 2016 s3. The 2018 business regulations allow certain monitoring only where, among other conditions, all reasonable efforts were made to inform users [verified] (S47).

### Germany

- **BetrVG s87(1) no. 6** gives the works council co-determination over technical devices designed to monitor behaviour or performance [verified] (S48).
- The Federal Labour Court reads "designed" as "objectively suitable"; the employer's intention does not matter (1 ABR 20/21, 8 March 2022) [verified] (S49). Remote desktop with logs or recording is very likely covered [inference]. **Where a works council exists, get an agreement before switching it on**; if the parties cannot agree, a conciliation board decides (s87(2)) [verified] (S48).
- **BDSG s26** allows employee data needed for the employment relationship, and tests consent against the employee's dependence [verified] (S50). Its validity after CJEU C-34/21 is disputed [unverified].
- **StGB s202a** punishes unauthorised access to specially protected data by overcoming the protection [verified] (S51).

### France

- **CNIL security guide, 2024 edition.** For workstation support, remote administration tools must collect the user's agreement before any intervention (for example by answering an on-screen message or accepting an appointment), and the user must be able to see that remote control is in progress and when it ends [verified] (S52).
- The same guide advises against leaving full or permanent remote-maintenance access open, and suggests opening access for a set period, logging interventions, and controls such as session recording by third parties with the people concerned informed [verified] (S52). That sits badly with always-on RMM access and needs explaining in a French customer's DPIA [inference].
- CNIL considers permanent screen sharing and keyloggers excessive monitoring of teleworkers [verified] (S53).
- CNIL's list of processing that needs a DPIA includes constant monitoring of employee activity [verified] (S54).
- Prior information of employees and consultation of the works committee (Code du travail) also apply [unverified; Légifrance refused access].

### United States

- **CFAA, 18 U.S.C. 1030.** Bars intentional access without authorization or in excess of it [verified, 2023 edition] (S55). Van Buren (3 June 2021) frames this as a "gates-up-or-down" question: may the person enter that part of the system or not [verified] (S56). For us, written authority from the machine's owner is the key fact, and the audit log is its evidence. Authority from an employer does not cover a personally owned machine [inference].
- **Wiretap Act, 18 U.S.C. 2511(2)(d).** Allows interception when one party has given prior consent, unless for a criminal or tortious purpose [verified, 2023 edition] (S57). "Intercept" means acquiring contents with a device (2510(4)) [verified] (S57). Whether viewing a live screen is interception is unsettled to our knowledge [unverified]; a consent banner lowers the risk.
- **Stored Communications Act, 18 U.S.C. 2701.** Bars unauthorised access to stored communications [verified] (S58). Do not use a session to open someone's personal webmail.
- **All-party consent states.** California Penal Code 632 bars recording a confidential communication without everyone's consent [secondary, mirror of the code] (S59). This matters if audio or a visible call is recorded.

| State | Duty | Maximum penalty |
|---|---|---|
| New York, Civ. Rights Law 52-c | Written notice on hiring, acknowledged, and posted, for monitoring of phone, email or internet use | $500, $1,000, $3,000 for first, second, later offences [secondary, mirror] (S60) |
| Connecticut, Gen. Stat. 31-48d | Prior written notice of the types of electronic monitoring, posted. Exception for reasonable grounds of misconduct | $500, $1,000, $3,000 [verified] (S61) |
| Delaware, tit. 19 s705 | Daily electronic notice, or a one-time acknowledged notice | $100 per violation [verified] (S62) |

New York and Delaware exempt processes that manage volume or type of traffic, do not target a particular individual, **and** are solely for system maintenance or protection (S60, S62). All conditions must hold. A remote desktop session targets one person's machine, so do not assume the exemption covers it.

### Canada (Ontario)

Employers with 25 or more employees on 1 January must have a written electronic monitoring policy by 1 March, stating whether, how, when and why they monitor, and give employees a copy, generally within 30 days. It covers personal computers used for work. The Act creates transparency duties, not new privacy rights [verified] (S63, S64). Federal PIPEDA and other provinces were not researched.

### Australia (New South Wales)

- Workplace Surveillance Act 2005. We read the bill **as passed in 2005**, not the current consolidated Act, because the official site refused access. Check for amendments. All points here are [verified] against that text (S65).
- "Computer surveillance" covers software that monitors or records input, output or other use of a computer.
- s10: written notice at least 14 days before it starts (less if the employee agrees), or before a new employee starts work. The notice states kind, method, start, whether continuous or intermittent, and duration.
- s12: computer surveillance must follow a policy the employee was told about in advance.
- s16: no surveillance outside work with work devices, except use of employer-provided equipment.
- s3 and s19: surveillance of an employee at work that does not meet the notice and policy rules above counts as covert, and is an offence without a covert surveillance authority.
- Other Australian states and territories were not researched.

### Session recording

- Recording raises every risk above: it creates a lasting copy of whatever was on screen, including passwords, health data and other people's messages.
- It strengthens the case for a DPIA and works-council involvement, and it needs its own purpose, retention limit and access rules (GDPR Art. 5 purpose, minimisation and storage limits [verified] (S39)).
- CNIL mentions recording third-party maintenance as a possible control, if people are informed [verified] (S52). Recording can therefore protect the customer when it is aimed at the Operator.
- Never record audio in a first version: it brings in all-party consent laws [inference].
- Terminal recording captures secrets typed or printed. Treat it like Command output, which `doc/security.md` already flags as sensitive.

## What the operating systems impose

This section states what vendors document. We did not research, and do not recommend, any way around these controls.

### macOS

- Users decide which apps may record the screen, in Privacy & Security settings [verified] (S66).
- A management profile **cannot grant** screen capture; it can only deny it [verified] (S67). Someone at the Mac has to approve it.
- Accessibility (needed to control input) can be managed by profile. In macOS 27.0 the device shows a non-blocking notification and the user can change the setting; from 27.3 the notification remains but the user cannot change it. That profile key is deprecated in macOS 27 in favour of a declarative app-settings configuration [verified] (S67). We could not confirm how the new configuration treats screen capture.
- The privacy profile requires supervision when delivered by a management service [verified] (S68).
- Since macOS Sequoia, users are asked periodically to re-confirm screen-recording apps [secondary, press] (S69).
- Apple has an entitlement for VNC apps that need persistent capture. An app must apply to Apple for it [verified] (S70).
- **Effect:** remote desktop on a Mac needs one on-site approval, and the user can see and usually revoke it. The terminal is not affected by screen-capture permission [inference].

### Linux

- On Wayland, apps use the desktop portal. Starting a remote desktop session presents a dialog to the user [verified] (S71).
- The portal lets a user's grant persist until revoked, using single-use restore tokens that are renewed each time [verified] (S71, S72). The first approval is still the user's.
- GNOME shows a "Screen is being shared" item in the system menu, from which the user can disconnect the viewer [verified] (S73). GNOME also documents separate headless and remote-login modes, which use system authentication rather than viewing someone's screen [verified] (S74).
- X11 has no comparable per-app consent step [unverified].

### Windows

- **RDP shadowing** has a documented policy with five choices: none, full control or view-only, each with or without the user's permission. If the policy is disabled, the user's consent is required [verified] (S75). Microsoft thus leaves the unprompted choice to the administrator, whose organisation has to justify it [inference].
- **Remote Assistance** shows the user a warning message before connecting, which an administrator can customise. Policies also cover view-only or control, ticket lifetime, and logging [verified] (S76).
- **Windows.Graphics.Capture** uses a system picker by default and draws a yellow border around what is captured [verified] (S77).
- **UAC** prompts appear on a secure desktop that only Windows processes can reach [verified] (S78).
- **Quick Assist** asks the sharer to allow screen sharing, then again to allow control [verified] (S79).

## How other products do it

| Product | Prompt | Notice or indicator | Unattended case |
|---|---|---|---|
| MeshCentral [verified] (S80) | Separate prompt flags for desktop, terminal and files, **all off by default**; 30 s timeout | Separate notify flags and a desktop privacy bar, off by default, with custom text | Flags to auto-accept when nobody is signed in, or when locked, off by default |
| Microsoft Configuration Manager [verified] (S81) | Setting to ask the user's permission | Taskbar icon, high-visibility connection bar, sound | Separate setting for logged-off or locked machines |
| Microsoft Intune Remote Help [verified] (S82) | Attended sessions are accepted by the user | Not checked | Unattended sign-in opens a **separate** Windows session under the helper's own credentials, enrolled devices only |
| RustDesk [verified] (S83) | `approve-mode`: password, click, or both; default both | Not checked | Password access |
| AnyDesk [verified] (S84) | Always, only when the window is open, or never | Not checked | "Never" leaves password-based Unattended Access only |
| NinjaOne Remote | Optional confirmation per organisation, with a timeout [verified] (S85) | Branding names the controlling party [secondary] | Can connect without approval when nobody is signed in [secondary] |
| BeyondTrust Remote Support [verified] (S86) | End-user prompt not checked. Operator-side policies can require approval, a ticket id or a written justification | Email notification on request or grant | Same policies plus time windows |
| ScreenConnect [secondary, forum posts] (S87) | Guest consent, cached for a period; per-group permission to skip it | Not checked | Access sessions |

Three lessons:

1. Most of the products surveyed separate "someone is there" from "nobody is there".
2. Prompt, notice and indicator are separate controls, and desktop, terminal and files are set separately.
3. MeshCentral ships with prompts and notices off, and most of the others let an administrator turn prompts off or skip them. That is common practice, not evidence that it is lawful.

## Recommended consent policy

### Principles

1. **Offer "no prompt", never "no notice" on a machine in use.** There is no setting that hides an active desktop session from the person at the machine.
2. The customer picks the policy. We ship a safe default and a floor that cannot be lowered.
3. The Agent enforces the policy locally as well as the Server, so a modified browser cannot skip it.
4. If the Agent cannot tell whether someone is present, it assumes someone is.
5. If the OS requires approval, we ask for it and show the Operator why the session is waiting.

### Defaults

"In use" means an interactive user session exists, including a locked one.

| Session type | Nobody signed in | Employer-owned, in use | Personally owned |
|---|---|---|---|
| **Terminal** (service account) | Allowed, no prompt | Allowed, no prompt, notification at start and end | Prompt every time |
| **Desktop, view only** | Allowed, no prompt | **Prompt**, 30 s, no answer means **deny**; permanent banner | Prompt every time; banner |
| **Desktop, control** | Allowed, no prompt | **Prompt**, as above; banner with a Stop button | Prompt every time; banner and Stop button |
| **Desktop on a locked session** | n/a | Treat as in use. An Admin may allow it without a prompt; the user sees a notice at next unlock | Not allowed |
| **Recording** | Off | Off; if turned on, the prompt and banner say so | Not available |

Why a terminal gets notice instead of a prompt: an Operator can already run Commands as root or SYSTEM without asking (`doc/security.md`), and a terminal does not show the user's screen. It can still read the user's files, so it gets a notice and an audit entry. A French customer following the CNIL guide should turn on the terminal prompt too.

### Settings

| Setting | Choices | Who |
|---|---|---|
| Consent when in use, per session type | Prompt and deny on timeout (default); prompt and allow on timeout; notify only | Admin, per Environment |
| Locked session | Deny (default); allow with later notice | Admin, per Environment |
| Stricter rule for one Endpoint | Always prompt; no desktop | Admin or Operator, stricter only |
| Personally owned flag | Off or on | Admin or Operator can set it; only an Admin clears it |
| Recording | Off (default); on, with retention in days | Admin, per Environment |
| Reason or ticket required | Off or on | Admin, per Environment |
| Banner, notifications, audit | **Not configurable off** | Nobody |

- Loosening anything from the default requires the Admin to confirm the responsibility statement below. Store who confirmed it, when, and the version of the text.
- Operators cannot loosen a policy or override it for one session. If an emergency override is wanted later, it should need a reason, notify Admins and be visible in the audit log.
- The SaaS Platform operator should not be able to change a Tenant's policy or join its sessions.

### Audit

Record for each session: Operator, Tenant, Environment, Endpoint, session type, client IP, reason or ticket, policy in force, whether someone was signed in, the prompt result (allowed, denied, timed out, not required and why), start, end, who ended it, file or clipboard transfers (names and sizes, not contents), and whether it was recorded. Also record every policy change with old and new values, each confirmation of the responsibility text, and every viewing, export or deletion of a recording.

Keep the audit log separate from the recording: the log follows the current one-year retention; recordings need a shorter one (suggest 30 days).

### What the end user is told

- **Prompt:** "[Operator name] from [organisation] wants to [view / view and control] this computer. Reason: [reason]. Anything on your screen will be visible. [Allow] [Deny]". Add "This session will be recorded." when true. Deny is as prominent as Allow.
- **Banner:** "[Operator name] from [organisation] is [viewing / controlling] this computer. [Stop]". Visible for the whole session, movable but not closable.
- **Terminal notice:** "[Operator name] from [organisation] opened a command session on this computer at [time]."
- **After unlock:** "This computer was accessed remotely by [Operator name] from [time] to [time]."
- **Locally, at any time:** which organisation manages the machine, the current policy and recent sessions.

Provide accessible, translated text. Do not let the organisation name be free text that could impersonate another company [inference].

### Customer responsibility wording (draft, for a lawyer to edit)

> You decide when and why the computers you manage are accessed. You confirm that you own these computers or are authorised by their owner to access them; that you have given the people who use them any notice, and obtained any consent or works-council agreement, that the law requires; and that you will not use remote access to monitor people secretly. ValenceRMM provides the tools and the audit log. It does not check whether your use is lawful where you operate.

Shorter text beside a loosened setting:

> People using these computers will not be asked before a session starts. They will still see that a session is active. In some countries you must tell them in advance, agree this with employee representatives, or ask every time.

These statements shift contractual responsibility. They do not remove our own duties as a processor [inference]. For self-hosters, put the same guidance in the documentation; the BSD licence already disclaims warranty and liability.

### What to give customers

A data-processing agreement with a sub-processor list, a DPIA input sheet, a sample staff notice, and a page describing what an Operator can see. For Germany, add a list of what is logged and who can see it, for the works council.

## Questions for a lawyer

1. Does a support session on an employee's machine count as "monitoring" or "surveillance" under the NY, CT, DE, Ontario and NSW laws? Does the maintenance exemption in NY and DE ever apply?
2. Is viewing a live screen an "interception" under the US Wiretap Act or UK law? Does a login or session banner give enough consent, including from the other party to a visible chat?
3. In France, how much weight does the CNIL guide carry if a customer chooses "notify only"? Which works-committee steps apply?
4. In Germany, does s87(1) no. 6 apply to the capability alone, with recording off? Does TDDDG s25 apply to an Agent on an employer-owned machine?
5. As a SaaS operator, are we processor or sub-processor, and what must the agreement say about recordings, transfers outside the EU and staff access?
6. Must the product itself block some configurations in some countries, or is a warning plus customer confirmation enough?
7. Who can authorise access to a personally owned device, and what record is needed?
8. Would shipping an unmodified GPL program beside the Agent, started with arguments and spoken to over RFB, be a separate work in our main markets?
9. H.264: does a paid RMM need its own Via LA licence below 100,000 units, and does Cisco's binary licence cover commercial support? Does using an OS encoder change the answer?
10. Does our reading of the EU ePrivacy, Computer Misuse Act and CFAA rules hold when an MSP keeps access after its contract ends? What offboarding should the product enforce?
11. Are there sector rules (health, finance, education, public sector) or export and cybersecurity rules that change the defaults?

## Unknowns

**Sites that refused access or needed sign-in; their primary text was not opened**

- ICO guidance (HTML pages and the PDF): 403. UK guidance points are secondary.
- New York Senate, Justia and LegiScan (NY law), and California Legislature: 403. Mirror text used.
- NSW legislation site and AustLII: 403. The 2005 bill as passed was used; later amendments are unknown.
- Légifrance (French Labour Code): 403. ACT legislation site: refused.
- ScreenConnect documentation: redirected to a sign-in address. Only forum posts seen.
- Splashtop support: 403. Not covered. The TeamViewer pages fetched had no consent content, so TeamViewer is left out.
- gnu.org timed out. The GPL FAQ was read in a Wayback Machine copy dated 2026-12-24; licence texts were read in project repositories.

**Not established**

- Whether RustDesk intends AGPL-3.0-only or -or-later, and the exact GPL version for TightVNC 2.
- Licences of transitive dependencies. Run a licence check (for example `cargo deny`) on the real dependency tree before shipping.
- Third-party notices inside libwebrtc and MeshAgent builds.
- How Apple's newer declarative configuration treats screen capture, and an official Apple statement on periodic re-confirmation.
- Patent claims against VP9 or AV1 outside the listed grants.
- Changes to US federal statutes since the 2023 edition of the U.S. Code.
- EU countries other than Germany and France, other US states, the rest of Canada and Australia, and all other regions.

## Sources

Opened 2026-12-25 unless marked. Project licence files were read on the default branch.

**Licensing**

- S1 RustDesk client: https://github.com/rustdesk/rustdesk/blob/master/LICENCE
- S2 RustDesk server: https://github.com/rustdesk/rustdesk-server/blob/master/LICENSE
- S3 RustDesk Server Pro terms, effective 2026-09-16: https://rustdesk.com/terms/ ; licence docs: https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/license/
- S4 MeshCentral: https://github.com/Ylianst/MeshCentral/blob/master/LICENSE ; npm `meshcentral`
- S5 MeshAgent readme: https://github.com/Ylianst/MeshAgent/blob/master/readme.md
- S6 guacamole-server LICENSE and configure.ac: https://github.com/apache/guacamole-server
- S7 guacamole-client LICENSE: https://github.com/apache/guacamole-client ; npm `guacamole-common-js`
- S8 noVNC: https://github.com/novnc/noVNC/blob/master/LICENSE.txt ; npm `@novnc/novnc`
- S9 TigerVNC LICENCE.TXT (GPL-2.0 text) and common/rfb/SConnection.cxx: https://github.com/TigerVNC/tigervnc
- S10 TightVNC licensing and download pages: https://www.tightvnc.com/licensing.php , https://www.tightvnc.com/download/
- S11 UltraVNC LICENSE (GPL-3.0 text) and readme: https://github.com/ultravnc/UltraVNC
- S12 LibVNCServer COPYING and README: https://github.com/LibVNC/libvncserver
- S13 x11vnc COPYING and src/x11vnc.c: https://github.com/LibVNC/x11vnc
- S14 xrdp and xorgxrdp COPYING: https://github.com/neutrinolabs/xrdp , https://github.com/neutrinolabs/xorgxrdp
- S15 FreeRDP: https://github.com/FreeRDP/FreeRDP
- S16 IronRDP: https://github.com/Devolutions/IronRDP ; https://crates.io/crates/ironrdp
- S17 ttyd: https://github.com/tsl0922/ttyd
- S18 gotty: https://github.com/sorenisanerd/gotty
- S19 portable-pty: https://crates.io/crates/portable-pty ; https://github.com/wezterm/wezterm/blob/main/LICENSE.md
- S20 russh: https://crates.io/crates/russh ; https://github.com/warp-tech/russh/blob/main/LICENSE.txt
- S21 OpenSSH: https://github.com/openssh/openssh-portable/blob/master/LICENCE
- S22 xterm.js: https://github.com/xtermjs/xterm.js/blob/master/LICENSE ; npm `@xterm/xterm`
- S23 webrtc-rs: https://github.com/webrtc-rs/webrtc ; https://crates.io/crates/webrtc
- S24 str0m: https://github.com/algesten/str0m ; https://crates.io/crates/str0m
- S25 libwebrtc LICENSE and PATENTS: https://webrtc.googlesource.com/src/
- S26 coturn: https://github.com/coturn/coturn/blob/master/LICENSE
- S27 libvpx LICENSE and PATENTS: https://github.com/webmproject/libvpx
- S28 libaom LICENSE and PATENTS at tag v3.15.3: https://aomedia.googlesource.com/aom/ ; https://aomedia.org/license/software-license/
- S29 rav1e LICENSE and PATENTS: https://github.com/xiph/rav1e
- S30 OpenH264 source licence: https://github.com/cisco/openh264/blob/master/LICENSE
- S31 x264 x264.c and COPYING: https://code.videolan.org/videolan/x264 ; https://x264.org/licensing/
- S32 GPL FAQ, Wayback copy of 2026-12-24: https://web.archive.org/web/20261224061503/https://www.gnu.org/licenses/gpl-faq.html
- S33 MPL-2.0: https://www.mozilla.org/en-US/MPL/2.0/
- S34 MPL-2.0 FAQ: https://www.mozilla.org/en-US/MPL/2.0/FAQ/
- S35 OpenH264 FAQ: https://www.openh264.org/faq.html
- S36 Via LA AVC/H.264 programme: https://www.via-la.com/licensing-programs/avc-h-264/
- S37 OpenH264 binary licence v1.0: https://www.openh264.org/BINARY_LICENSE.txt

**Law and regulators**

- S38 EDPB Guidelines 07/2020 on controller and processor, v2.1: https://www.edpb.europa.eu/system/files/2023-10/EDPB_guidelines_202007_controllerprocessor_final_en.pdf
- S39 GDPR, Regulation (EU) 2016/679, from the EU Publications Office: http://publications.europa.eu/resource/celex/32016R0679
- S40 WP29 Opinion 2/2017 on data processing at work (WP 249): https://ec.europa.eu/newsroom/article29/redirection/document/45631
- S41 WP29 DPIA guidelines (WP 248 rev.01): https://ec.europa.eu/newsroom/article29/redirection/document/47711
- S42 Barbulescu v. Romania: https://hudoc.echr.coe.int/eng?i=001-177082
- S43 TDDDG s25: https://www.gesetze-im-internet.de/ttdsg/__25.html
- S44 ICO "Monitoring workers" v1.0, October 2023 (not opened, search summary only): https://ico.org.uk/media/for-organisations/uk-gdpr-guidance-and-resources/employment-information/employment-practices-and-data-protection-monitoring-workers-1-0.pdf
- S45 ACCA summary of the ICO guidance, November 2023: https://www.accaglobal.com/ie/en/technical-activities/uk-tech/in-practice-ezine-archive/in-practice-archive_2023/November/ICO-new-guidance-monitoring-workers.html
- S46 Computer Misuse Act 1990 s1: https://www.legislation.gov.uk/ukpga/1990/18/section/1
- S47 SI 2018/356, as made: https://www.legislation.gov.uk/uksi/2018/356/made ; Investigatory Powers Act 2016 s3: https://www.legislation.gov.uk/ukpga/2016/25/section/3
- S48 BetrVG s87: https://www.gesetze-im-internet.de/betrvg/__87.html ; English: https://www.gesetze-im-internet.de/englisch_betrvg/englisch_betrvg.html
- S49 BAG 1 ABR 20/21: https://www.bundesarbeitsgericht.de/entscheidung/1-abr-20-21/
- S50 BDSG s26: https://www.gesetze-im-internet.de/bdsg_2018/__26.html
- S51 StGB s202a: https://www.gesetze-im-internet.de/stgb/__202a.html
- S52 CNIL, guide to the security of personal data, March 2024 (workstation sheet; maintenance sheet): https://www.cnil.fr/sites/cnil/files/2024-03/cnil_guide_securite_personnelle_2024.pdf
- S53 CNIL telework Q&A: https://www.cnil.fr/fr/les-questions-reponses-de-la-cnil-sur-le-teletravail
- S54 CNIL list of processing requiring a DPIA: https://www.cnil.fr/sites/default/files/atoms/files/liste-traitements-aipd-requise.pdf
- S55 18 U.S.C. 1030, 2023 edition: https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap47-sec1030.htm
- S56 Van Buren v. United States, No. 19-783: https://www.supremecourt.gov/opinions/20pdf/19-783_k53l.pdf
- S57 18 U.S.C. 2510 and 2511, 2023 edition: https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap119-sec2511.htm
- S58 18 U.S.C. 2701, 2023 edition: https://www.govinfo.gov/content/pkg/USCODE-2023-title18/html/USCODE-2023-title18-partI-chap121-sec2701.htm
- S59 California Penal Code 632, mirror: https://california.public.law/codes/penal_code_section_632
- S60 N.Y. Civil Rights Law 52-c*2, mirror: https://newyork.public.law/laws/n.y._civil_rights_law_section_52-c*2
- S61 Connecticut General Statutes ch. 557, 31-48d: https://www.cga.ct.gov/current/pub/chap_557.htm
- S62 Delaware Code tit. 19 s705: https://delcode.delaware.gov/title19/c007/sc01/index.html
- S63 Ontario guide, updated 2024-07-08: https://www.ontario.ca/document/your-guide-employment-standards-act-0/written-policy-electronic-monitoring-employees
- S64 Ontario Employment Standards Act, 2000, Part XI.1, Word version: https://www.ontario.ca/laws/docs/00e41_e.doc
- S65 NSW Workplace Surveillance Bill 2005, as passed by both Houses: https://www.parliament.nsw.gov.au/bill/files/742/Passed%20by%20both%20Houses.pdf

**Operating systems and products**

- S66 Apple Mac User Guide, screen and system audio recording: https://support.apple.com/guide/mac-help/control-access-screen-system-audio-recording-mchld6aa7d23/mac
- S67 Apple PrivacyPreferencesPolicyControl services: https://developer.apple.com/documentation/devicemanagement/privacypreferencespolicycontrol/services-data.dictionary
- S68 Apple Platform Deployment, privacy payload: https://support.apple.com/guide/deployment/privacy-preferences-policy-control-payload-dep38df53c2a/web
- S69 MacRumors, 2024-08-15 (search summary): https://www.macrumors.com/2024/08/15/macos-sequoia-screen-recording-app-permissions/
- S70 Apple persistent content capture entitlement: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.persistent-content-capture
- S71 XDG RemoteDesktop portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html
- S72 XDG ScreenCast portal: https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html
- S73 GNOME Help, share your desktop: https://help.gnome.org/gnome-help/sharing-desktop.html
- S74 GNOME Remote Desktop readme: https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/master/README.md
- S75 Windows Policy CSP, TS_RemoteControl_2: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver
- S76 Windows Policy CSP, RemoteAssistance: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteassistance
- S77 Windows screen capture: https://learn.microsoft.com/en-us/windows/apps/develop/media-authoring-processing/screen-capture
- S78 How UAC works: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works
- S79 Quick Assist: https://learn.microsoft.com/en-us/windows/client-management/client-tools/quick-assist
- S80 MeshCentral config schema: https://github.com/Ylianst/MeshCentral/blob/master/meshcentral-config-schema.json
- S81 Configuration Manager client settings: https://learn.microsoft.com/en-us/intune/configmgr/core/clients/deploy/about-client-settings
- S82 Intune Remote Help: https://learn.microsoft.com/en-us/intune/remote-help/
- S83 RustDesk advanced settings: https://rustdesk.com/docs/en/self-host/client-configuration/advanced-settings/
- S84 AnyDesk Interactive Access: https://support.anydesk.com/interactive-access
- S85 NinjaOne User Confirmation: https://www.ninjaone.com/docs/endpoint-management/remote-control/user-confirmation/
- S86 BeyondTrust asset (jump) policies: https://docs.beyondtrust.com/rs/docs/on-prem-jump-policies
- S87 ScreenConnect feature forum (search summary): https://screenconnect.product.connectwise.com/communities/1/topics/547-allow-for-a-choice-between-legacy-consent-method-and-the-newest-one-time-consent-until-restart

**Repository:** `LICENSE`, `Cargo.toml` and `doc/security.md` of ValenceRMM at `origin/main` 1e2127a (2026-12-20).
