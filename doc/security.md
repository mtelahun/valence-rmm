# Security

How ValenceRMM protects the machines it manages, what each role can do, what the Server stores, how to harden a deployment, and the limits you should know before trusting it. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

ValenceRMM runs scripts as root or SYSTEM on every Endpoint. Whoever controls the Server, or an Operator account with access to an Environment, controls those machines. Protect them accordingly.

## Trust model

### The Agent CA

On first start the Server creates its own certificate authority, the Agent CA, in its state directory (`/var/lib/valencermm` by default): `ca.crt` and `ca.key`, the key readable only by the Server's user. The CA is valid for 10 years. It is separate from the public certificate on the Operator port.

The CA key is the most sensitive file on the Server: with it, anyone can impersonate the Server to Agents or issue Agent certificates. Back it up, encrypted, off the Server ([deploy.md](deploy.md#8-backups)). If it is lost, every Endpoint must be paired again.

### Pairing

A Pairing Token is a 256-bit random secret tied to one Environment. The Server stores only its SHA-256 hash. It can pair any number of machines until it expires (7 days by default) or is revoked.

The install one-liner carries the token and the SHA-256 fingerprint of the Agent CA. When pairing, the Agent:

1. Trusts only the Server whose certificate chain includes a CA with that fingerprint, and validates the chain against it.
2. Generates its own key pair. The private key never leaves the Endpoint.
3. Sends the token and a certificate request. The Server issues a certificate valid for one year, naming only the new Endpoint's id (whatever names the request asks for are ignored).

From then on the Agent trusts only the Agent CA it saved, not the system's CA list.

### The Agent connection

Agents connect to the Agent port (7443) with mutual TLS: both sides present certificates from the Agent CA. On every call the Server checks that the certificate was issued by it to an Endpoint that still exists and is not Revoked, so revoking or deleting an Endpoint cuts it off at once, including an open connection. Agents renew their certificate when it has under 30 days left.

After Hello, an Agent at protocol 7 or later sends one install report per Session: the ids of the installs it knows. The Server uses it only for that Endpoint's own records: it ends (as Lost) the unfinished ones it does not list that were requested over an earlier Session (never one of a newer Session), and ignores ids it does not know. An Agent that cannot read its Update Install record sends no report that Session and refuses new Update Installs as busy. A damaged record (unparsable, invalid id or over 16 MiB) is set aside as `update-install.json.damaged` in the Agent's state directory at the start of a Session, once no Update Install may be running and no reboot can still be pending; the report then goes out and the old install ends as Lost. Older Agents send no report and nothing is ended for them. At the start of each Session the Server also sends at most one recorded cancel again, only for that Endpoint's own Running Software install; no Agent message triggers it.

The Server accepts at most 4 MiB in one Agent message and ends the Session on a larger one. The Agent does not send a software or Update list over 1 MiB ([Software](guide/software.md#installed-software)); it reports which list it left out and its size, and with Software updates winget's setup. The Server does not store an installed software or Software updates list of more than 20,000 entries. For both it stores which limit was passed and when, and only logs the size.

The Server never waits for an Agent to take a Command, a process list request, an update check request, an install, a cancel or an Agent update: when the connection has no room for the message, it is handled as if the Endpoint were Offline. Outcome acknowledgements are never waited for either: one that does not fit is dropped and sent again on the Agent's resend. A Session whose connection stays full for longer than the silence limit is ended, like a silent one, also when the Agent keeps sending. One Agent that stays connected but stops reading cannot hold up work for the others. A process list or update check request that is waiting for its reply fails at once as Offline if the Endpoint disconnects or its Agent reconnects during the wait.

### Software updates on macOS

To list [Homebrew Software updates](guide/software.md#software-updates-on-macos), the Agent, which runs as root, runs `brew` through `sudo` as the account that owns the Homebrew repository (`/opt/homebrew` on Apple silicon, `/usr/local/Homebrew` on Intel), about once an hour and on Check now. It runs no Homebrew file as root, gives no password and does not run `brew` at all if root owns the repository. Whoever can write those files (normally the person who installed Homebrew) decides what runs as that account. What `brew` prints is only reported: none of it becomes a command or an argument.

### Remote Shells

A Remote Shell is an interactive shell as root or SYSTEM, opened from the web UI by an Operator who may run Commands on the Endpoint. Nothing on the Endpoint listens for it: the Server asks over the open connection, and the Agent opens a second one, which the Server accepts only with that Endpoint's certificate.

- **The page** has its own Content Security Policy, which also allows inline styles, because the terminal needs them. Scripts are as restricted as on every other page. It starts a shell only on a click, so a link to it cannot.
- **The browser's connection** is a WebSocket. It needs the session cookie, an `Origin` that is exactly this Server's address, and a ticket that works once, within 30 seconds and only for the login that asked for it. The login that was given a Console Takeover's or a Private Desktop's ticket can give it up unused.
- **People signed in to the Endpoint are told** when a shell starts and ends, also when their screen is locked or they are connected over SSH, and so is anyone who signs in meanwhile. No setting turns this off. If someone cannot be told, or the Agent cannot find out who is signed in (on Linux it asks systemd's `loginctl`), the shell does not start, or ends. The Agent knows only that the message was handed over, not that anyone read it. Not told: an SSH connection without a terminal (such as a file transfer), an SSH session on a Windows Endpoint, and on Linux what outlives the login that started it (`mosh`, a detached `tmux`).
- **They can be asked first.** With a [Prompt](guide/remote-shell.md#ask-the-person-first) turned on for the Environment or the Endpoint, the shell starts only if someone signed in agrees or nobody is signed in. The Server decides, and refuses an Agent too old to ask. This is a rule of the product, not a barrier against a hostile Operator: they can run Commands as root or SYSTEM without a Prompt.
- **A shell ends** when the Operator closes it or signs out, when their login expires (12 hours at most) or their access is taken away (within about 10 seconds), at once when the Endpoint is Revoked, when the Endpoint stays Offline, and after 30 minutes without input or output. An Endpoint has at most 5 at a time.
- **On Windows** the Agent loads DLLs by name from the system directory only, so one planted in a `PATH` folder cannot run as SYSTEM.

### Console Takeovers

A Console Takeover shows an Operator the screen of the person signed in at a Windows computer and lets them control it ([guide](guide/console-takeover.md)). Any Operator who may run Commands on the Endpoint can open one, from the web UI only. Nothing on the Endpoint listens for it: as for a Remote Shell, the Server asks over the open connection and the Agent connects back.

- **Who is asked and told.** The person at the screen is asked first unless an Admin turns that off for the Environment and the Endpoint does not ask for it. Either way a banner with the Operator's username and a **Stop** button stays on their screen, and everyone else signed in is told when it starts and ends, the person at the screen also when it ends. No setting turns the banner or the Notices off, and if they cannot be shown, nothing starts.
- **The Prompt is not a barrier against an Operator who means harm.** One who can run Commands as SYSTEM can get round it. It is a rule of the product.
- **Before you turn the Prompt off,** find out what the law and your agreements with staff require. Some require that the person agrees, not only that they are told.
- **Limits.** A window running as administrator ignores the Operator's input, and while one is in front so does everything else. UAC prompts, the lock screen and the sign-in screen are not seen or used. The Agent never changes UAC or Ctrl+Alt+Del policies. Windows credential dialogs may ignore remote typing. While a ValenceRMM question or Notice is in front, the Operator's input is dropped.
- **Privileges.** The part of the Agent that reads the screen and applies the Operator's keys and pointer runs as the person at the screen, with their normal rights, never as SYSTEM.
- **What the Server can see.** Pictures and keys pass through it, passwords typed on the computer included. It does not log or store them, but whoever controls the Server can read them.
- **The picture is untrusted.** It comes from a computer that may be compromised, and noVNC draws it in your browser, in a page that runs scripts only from the Server's own files. That page may also show images from `data:` addresses, which noVNC needs for the picture and the pointer.
- **What is recorded.** The Audit log has who opened it, from which address, on which Endpoint, how long it lasted, how many bytes passed, how many people were notified, the Windows user whose screen it was, whether a Prompt was required and answered, and why it ended. Nothing seen or done is recorded.

### Private Desktops

Agents on Windows Server 2022 and 2025 offer it, on a page of the web UI. The Server relays the RDP connection between the browser and the Agent. The Agent ends its TLS, so the Server can read what passes: the account name, the sign-in exchange (NTLM challenge and response, from which a weak password can be guessed offline) and what is typed inside the desktop, passwords included. RDP also sends the account's password once more after that exchange, readable to the Server: the web page overwrites it with zeros before it leaves the browser. Before it connects, the page checks that this is in place, and otherwise sends no password. It does not send a message it cannot blank. If it can only tell afterwards that the connection went around the blanking, the password may already have reached the Server, and the page says so. The Server still sees how long the password is. Three risks remain, listed under Limits below: guessing a weak password, a hacked Server, and passwords typed inside the desktop. The Server records none of what passes. Before it records or shows the user name the Agent reports for a Private Desktop or a Console Takeover, the Server removes control and invisible formatting characters from it. The Audit log has who opened it, from which address, on which Endpoint, the account name, how long it lasted, how many bytes passed, how many people were notified, whether a Prompt was required and answered, why it ended, and its `session`: `signed_out` when the Operator ended it and Windows confirmed the sign-out, `left` for everything else (also a sign-out from inside Windows).

The Agent connects only to `127.0.0.1`, on the Remote Desktop service's own port, whatever the request names, accepts that service's self-signed certificate on this connection alone, and requires Network Level Authentication. It never turns Remote Desktop on or changes its firewall rules or users. It refuses an account that is signed in, unless this Operator opened that session here, and disconnects a session that turns out to be another one as soon as Windows lists it. It looks every half second, but Windows may not answer while it is still signing someone in. Until it does, the Operator can see and use that session, at most until the sign-in limit: 60 seconds after the start, or after its turn if another Private Desktop was still signing in. Then the Agent closes the connection. Someone who connects by Remote Desktop from the network while a Private Desktop is signing in (up to 60 seconds, and up to 92 more if Windows does not answer) is disconnected too, unless it is with the same account: the Agent cannot tell that session from the Operator's, so it takes it for theirs, and **End** would sign it out. It remembers the sessions it opened (session id, times, account SID and Operator) in a private file in its state directory. Windows can first give a new session a sign-in time of 0 and set it later. Until then the Agent recognises the session by id, account and connection time, and then records the real time. A session where one of these differs is not taken for the Operator's and not signed out.

When Windows answers late, or the Operator clicked **End** first, the Audit log reason may be `sign_in_failed` (or whatever reason the Agent already had) instead of `account_in_use`, although the session was disconnected. If the Agent does not yet know the Operator's session when **End** is answered, it signs the session out once Windows reports it, and the Audit log still says `left`. A session still connected then may be someone else's connection: it is left for the one-hour sign-out. **End** also leaves a session that was connected to after the Agent closed its connection, even if disconnected again, and whether Windows answered late or in time. The one-hour sign-out still applies to it only if the Agent had not identified the session before that connection; otherwise the Agent forgets it and never signs it out. The Agent tells this by comparing Windows' connection time for the session with the computer's clock. The Operator's own session can be left this way if Windows stamps its connection late, and a clock set back in that short window could defeat the check. Each such disconnect, and a failed last check, is recorded in `private-desktops.log` in the Agent's state directory on the Endpoint. SYSTEM and Administrators can read it, and it is not sent to the Server. The Agent never trims or deletes it, and uninstalling the Agent's service leaves it. On Windows Server 2022 and 2025 the connection time [was between](spec/remote-desktop.md#real-sign-ins-in-ci) the clock before the connection and after Windows listed the session as connected, and disconnecting did not change it. Only loopback connections were measured, closed 15 seconds after that: a connection from another computer, and the connection time of one closed while Windows was still signing in, were not.

Where a Prompt is required, the people signed in are asked first. Everyone signed in is told when it starts and ends, except the Operator in their own sessions, and nobody sees a banner. A call that is already over tells nobody. If it ends while people are being told, those told are then told that the desktop was not opened, in place of being told that it ended. Closing the page or losing the connection only disconnects the Windows session, which leaves it locked with its programs running. The Agent signs it out after it has been disconnected for 1 hour, also while the Endpoint is Offline or Revoked. 30 minutes without input ends the connection. A session that someone else connected to since is left alone. Uninstalling or unpairing the Agent signs nothing out.

Limits:

- Turning on Remote Desktop opens a port on the computer. **Block that port from other computers in the firewall**; the Agent does not need it.
- The Operator sees a desktop of their own, not the programs or files a signed-in person has open.
- The account must be one that may use Remote Desktop: an administrator, or one the customer added.
- Without the Remote Desktop Session Host role, Windows lets two signed-in sessions be connected at once, the one at the screen included. A Private Desktop is then refused (`no_free_session`); disconnected sessions do not count. An Operator may still return to their own session while it is connected.
- Whoever records this traffic on the Server can try to guess a weak password offline from the NTLM exchange. Use a long, random password for these accounts.
- A hacked Server can change the page itself and take the password as it is typed.
- Passwords typed inside the desktop pass through the Server, as in a Remote Shell.

### Operators

The Operator port serves the web UI and the CLI over TLS with a certificate from a public CA. It speaks HTTP/2 and HTTP/1.1; gRPC itself, which the CLI uses, only over HTTP/2. A client has 10 seconds to finish the TLS handshake and, over HTTP/1.1, 10 seconds to send each request's headers. Passwords are stored as Argon2 hashes. Signing in gives a session token, stored on the Server only as a hash, that lasts 12 hours and ends at logout, on a password change or reset, or when the Operator is disabled.

- **Web UI:** the session is a cookie marked `HttpOnly`, `Secure` and `SameSite=Strict`, accepted only on the web UI's own requests. Pages are served with a Content Security Policy that allows only the Server's own scripts and forbids framing.
- **CLI:** the session token is saved in `session.json` in the user's config directory, readable only by that user.

Sign-in failures are limited: 5 per username from one IP address, or 20 from one IP address, lock for 15 minutes ([Operators and access](guide/operators-and-access.md#failed-sign-ins)).

### Agent updates

An Agent update is downloaded from the Server over the Agent's mutual-TLS connection. The Agent checks the size and SHA-256 the Server sent, and that the new binary reports the expected version, before swapping it in. The Server can only offer binaries an Admin placed in its Agent releases folder.

### Install winget

Anyone who may install software on an Endpoint can have Microsoft's App Installer provisioned there
for the whole machine, as SYSTEM. Requested across an Environment, an install can wait for its turn.
The Server reads the Operator's access again before it sends a waiting install; if it is lost, or the
Operator is disabled or deleted, nothing is sent and the install ends failed. The Server reaches GitHub only when an admin of the host runs
`valencermm-server winget-bundle fetch`, and whoever runs it picks the release, only from
`microsoft/winget-cli`. Releases other than `v1.30.320` have not been tested with ValenceRMM. The
release is stored in the state directory, and the Server gives its files only to the Agent of an
Endpoint with a running Install winget. The Server checks the SHA-256s published for the App
Installer package and the dependencies, which come from the same release as the files; the license
and the dependency list have none published. The Agent checks the files against the Server's
SHA-256s and, before installing anything, that Microsoft signed App Installer and every dependency.

### Webhooks and email

Webhook URLs must be `https`. Before each post the Server resolves the host and refuses private, loopback, link-local and similar addresses (unless started with `--webhook-allow-private-addresses`), then connects to the address it checked. `json` posts are signed with HMAC-SHA256 ([Notifications](guide/notifications.md#verifying-json-posts)). Webhook URLs and secrets are never logged. Email goes through the SMTP server you configure, over STARTTLS or TLS if you choose it.

## What each role can do

| | Admin | Operator (in their Environments) |
|---|---|---|
| See Endpoints, Inventory, software, Samples, Alerts | all Environments | yes |
| Run Commands (as root or SYSTEM) | yes | yes |
| Open a Remote Shell (as root or SYSTEM) | yes | yes |
| Take over a screen (Console Takeover) | yes | yes |
| Install Updates, set the Update policy and Holds | yes | yes |
| Install Software: start and cancel Software installs, and uninstalls, of winget applications (Windows), and package installs and uninstalls on Linux; winget catalog search on a Windows Endpoint (it runs winget as SYSTEM and is not audited) | yes | yes |
| Create and revoke Pairing Tokens | yes | yes |
| Update Agents, revoke and delete Endpoints | yes | yes |
| Resolve, snooze and annotate Alerts | yes | yes |
| Require a Prompt on one Endpoint | yes | yes |
| Stop requiring it, and set it for an Environment | yes | no |
| Read and run saved Scripts | yes | yes |
| Add and remove saved Scripts | yes | no |
| Create and delete Environments, manage membership | yes | no |
| One Endpoint's alert thresholds and watched services | yes | yes |
| An Environment's alert thresholds, recipients, watched services and webhooks | yes | no |
| Manage Operators and Admins, reset passwords | yes | no |
| Audit log | everything | their Environments' entries |

Every Operator can read every saved Script, in any Environment. Never put secrets in one.

## What the Server stores

Everything is in Postgres, except the Agent CA in the state directory.

| Data | Kept |
|---|---|
| Raw Samples (every 30 seconds) | 7 days (`--sample-retention-days`) |
| 5-minute Sample averages | 90 days (`--rollup-retention-days`) |
| Commands, including scripts and their full output | 1 year |
| Inventory history | 1 year; the latest Inventory always stays |
| Update window results and scheduled runs | 1 year |
| Audit log | 1 year |
| Notifications | 30 days |
| The not-taking-messages mark (one flag per Endpoint, set when the Server ends a Session because the Agent stopped taking messages) | until the Endpoint's next Session has lasted an hour, or it is Revoked or deleted |
| Endpoints, installed software, Software updates (the latest list only, with the winget version, whether Install winget supports the Windows version and whether the last check failed), which list was too large, which limit it passed and when (until that list is next stored; a failed Software updates check also removes the warning for that list), Required applications, an Endpoint's exclusions from them and their latest state per Endpoint, pending Updates, Update Installs, Software installs, Alerts, Holds, Pairing Token hashes | until deleted |
| A request to hold an application after a pinned install (the Environment, Endpoint, Operator, winget id and version) | until the Hold is created, or the Environment or Operator is deleted; an install whose Endpoints never succeed leaves it stored |
| Operators, password hashes, webhook URLs and secrets | until deleted |

What is typed and shown in a Remote Shell is not stored on the Server: the Audit log has who opened it, from which address, on which Endpoint, how long it lasted, how many bytes passed, how many people were notified, whether a Prompt was required and answered, and why it ended. The shell itself may keep a history on the Endpoint, as `bash` does. If the Server stops while a shell is open, the entry for its end is missing.

The pictures, keys and pointer movement of a Console Takeover are not stored on the Server. Its Audit log entries are listed under [Console Takeovers](#console-takeovers). If the Server stops while one is open, the entry for its end is missing.

Command output can contain anything a script printed, including secrets. Treat the database and its backups as sensitive.

## Hardening checklist

- Open only the Operator port (443) and the Agent port (7443). Keep Postgres on localhost or a private network.
- Back up the database and the state directory, encrypted and off the Server. Keep the backup password somewhere else.
- Give each person their own Operator account, add them only to the Environments they need, and keep the Admin group small.
- Use short Pairing Token expiries and revoke tokens once the machines are paired.
- Revoke an Endpoint as soon as a machine is lost, retired or suspected compromised.
- Keep the Server and Agents up to date ([CHANGELOG.md](../CHANGELOG.md)).
- Review the Audit log, especially Commands and Operator changes.

## Known limits

Stated plainly, so you can decide whether they matter for you:

- **No multi-factor sign-in, single sign-on or API keys.** Operators sign in with a username and password.
- **One Server process.** Sign-in limits and live Sessions are held in that process's memory; restarting the Server clears the sign-in locks. Running several Server instances behind a load balancer is not supported.
- **Broad Environment access.** There are no finer roles: an Operator in an Environment can run any Command and open a Remote Shell on all of its Endpoints.
- **A program can outlive its Remote Shell.** On Linux and macOS, one that leaves the shell's session (as with `setsid`) keeps running after the shell ends; so does anything still running in the background when the Operator types `exit`.
- **Scripts are global.** Every Operator can read every saved Script.
- **The Pairing Token is on the command line.** The install one-liner contains it, so it can stay in shell history and be seen in the process list while it runs.
- **The CA key is unencrypted on disk**, protected only by file permissions.
- **Software updates are partial.** Only machine-wide applications from the winget source are covered, and Microsoft does not support running the winget CLI as SYSTEM, which the Agent does. Software installs run the winget installers as SYSTEM, and a failed upgrade can leave the application removed.
- **Linux Software installs and uninstalls run apt or dnf as root.** The package name is checked by the Server and again by the Agent (lowercase letters, digits, `.`, `+`, `-`, `_`, never led by `-`) and passed to the package manager as one argument, never through a shell. Packages come from the repositories the Endpoint already has, and their install scripts run as root. An uninstall is `apt-get remove` or `dnf remove`, never purge, autoremove or a force flag, and an uninstall that would also remove other packages is refused after a simulation. Essential and protected packages are refused.
- **Webhook signatures have no timestamp**, so a captured post can be replayed. Receivers should ignore digests they have already processed.
- **Logs go to standard error** (the systemd journal) without structured fields.
