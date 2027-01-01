//! `valencermm-agent run`: keep a Session open with the Server, reconnecting with backoff.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use rcgen::{CertificateParams, KeyPair};
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, Instant, MissedTickBehavior};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
use valencermm_proto::agent::v1::remote_desktop_request::Mode;
use valencermm_proto::agent::v1::{
    agent_message, server_message, AgentMessage, Heartbeat, Hello, InstallReport, ProcessList,
    RenewCertificateRequest,
};
use valencermm_proto::common::v1::SoftwareInstallAction;

use crate::commands::{self, Outbox};
use crate::pairing::host;
use crate::private_desktop::{self, Desktops};
use crate::remote_desktop;
use crate::remote_shell;
use crate::self_update::{self, Updater};
use crate::software_install::SoftwareInstaller;
use crate::state::Paired;
use crate::telemetry;
use crate::update_install::{self, Installer};
use crate::winget;

/// Sent in Hello; the Server refuses Agents below its minimum.
/// 3: says its target in Hello and can update itself.
/// 4: reports the Environment's watched services in Samples.
/// 5: can cancel a Software install.
/// 6: can uninstall applications with winget.
/// 7: reports its installs once per Session.
/// 8: can install a pinned version of an application.
/// 9: can install packages on Linux with apt or dnf.
/// 10: can run a Remote Shell, if its Hello says so.
/// 11: can ask before remote control, and do a Console Takeover, if its Hello says so.
/// 12: knows Private Desktop requests; does them if its Hello says so.
/// 13: can search the winget catalog.
/// 14: can install winget from the release the Server holds.
pub const PROTOCOL_VERSION: u32 = 14;
/// Renew the certificate when it expires within this window.
pub const RENEW_WITHIN: Duration = Duration::from_secs(30 * 86_400);
const RENEW_CHECK_EVERY: Duration = Duration::from_secs(86_400);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// A Session that lasted this long resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(60);

/// Runs forever, keeping a Session open. Returns only if the Agent is not paired.
pub async fn run(dir: &Path) -> anyhow::Result<()> {
    Paired::load(dir)?; // Fail fast if not paired.
                        // Outlives each Session, so results finished while disconnected are resent.
    let outbox = Arc::new(Outbox::default());
    // An Update Install left from before a restart is waited for, or settled, apart from the
    // Sessions.
    let installer = Installer::new(dir, update_install::System);
    tokio::spawn(installer.clone().reattach());
    let software_installer = SoftwareInstaller::new(dir);
    tokio::spawn(software_installer.clone().reattach());
    // Signs out Private Desktops left disconnected, also while no Session can be opened.
    let desktops = Desktops::new(dir, private_desktop::System);
    tokio::spawn(desktops.clone().sweep_forever());
    let updater = Arc::new(Updater::default());
    let mut backoff = BACKOFF_MIN;
    loop {
        let started = Instant::now();
        // Reload each time: the certificate may have been renewed.
        let result = match Paired::load(dir) {
            Ok(paired) => {
                session_once(
                    &paired,
                    &outbox,
                    &installer,
                    &software_installer,
                    &updater,
                    &desktops,
                )
                .await
            }
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => eprintln!("Session closed by the Server"),
            Err(e) => eprintln!("Session failed: {e:#}"),
        }
        if started.elapsed() >= STABLE_SESSION {
            backoff = BACKOFF_MIN;
        }
        sleep(jittered(backoff)).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// Between half and all of `backoff`, so Agents reconnecting after an outage spread out.
fn jittered(backoff: Duration) -> Duration {
    backoff.mul_f64(0.5 + rand::random::<f64>() * 0.5)
}

pub async fn connect(paired: &Paired) -> anyhow::Result<Channel> {
    Ok(endpoint(paired)?.connect().await?)
}

/// A connection for one Remote Shell or remote desktop. Not the Session's: one that is stalled
/// there could hold up its heartbeats. Keep-alives, so that it also ends when the Server is gone
/// without a word.
pub(crate) async fn connect_apart(paired: &Paired) -> anyhow::Result<Channel> {
    Ok(endpoint(paired)?
        .connect_timeout(Duration::from_secs(15))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20))
        .connect()
        .await?)
}

/// Waits for the Server to end a call. Dropping the call sooner discards what is not sent yet, and
/// with it the last message.
pub(crate) async fn until_ended<T>(mut inbound: tonic::Streaming<T>) {
    while let Ok(Some(_)) = inbound.message().await {}
}

/// The Server's Agent port, with this Agent's certificate.
pub(crate) fn endpoint(paired: &Paired) -> anyhow::Result<tonic::transport::Endpoint> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&paired.ca_pem))
        .identity(Identity::from_pem(&paired.cert_pem, &paired.key_pem))
        .domain_name(host(&paired.config.server)?);
    Ok(Channel::from_shared(format!("https://{}", paired.config.server))?.tls_config(tls)?)
}

/// One Session: Hello, then heartbeats at the Server's interval, until the stream ends.
/// Returns Ok when the Server closes the Session cleanly.
pub async fn session_once(
    paired: &Paired,
    outbox: &Arc<Outbox>,
    installer: &Arc<Installer<update_install::System>>,
    software_installer: &Arc<SoftwareInstaller>,
    updater: &Arc<Updater>,
    desktops: &Arc<Desktops<private_desktop::System>>,
) -> anyhow::Result<()> {
    let mut client = AgentServiceClient::new(connect(paired).await?);
    let (tx, rx) = mpsc::channel(16);
    tx.send(message(agent_message::Message::Hello(Hello {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        protocol_version: PROTOCOL_VERSION,
        target: self_update::TARGET.into(),
        remote_shell: remote_shell::supported(),
        console_takeover: remote_desktop::supported(),
        private_desktop: private_desktop::supported(),
        // An error or 0 means the boot time is unreadable.
        boot_time: match sysinfo::System::boot_time().unwrap_or(0) {
            0 => None,
            secs => Some(prost_types::Timestamp {
                seconds: secs as i64,
                nanos: 0,
            }),
        },
    })))
    .await?;
    let mut inbound = client
        .open_session(ReceiverStream::new(rx))
        .await?
        .into_inner();

    let ack = match inbound.message().await?.and_then(|m| m.message) {
        Some(server_message::Message::HelloAck(ack)) => ack,
        other => anyhow::bail!("expected HelloAck, got {other:?}"),
    };
    let interval_or = |d: Option<prost_types::Duration>, default: u64| {
        d.and_then(|d| Duration::try_from(d).ok())
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(default))
    };
    let heartbeat_every = interval_or(ack.heartbeat_interval, 30);
    // First, before telemetry or any outcome resend: the Server ends the installs not listed.
    // An unreadable state means no report this Session, so nothing is ended.
    installer.set_aside_damaged().await;
    match (installer.ids(), software_installer.ids()) {
        (Ok(mut ids), Ok(software)) => {
            ids.extend(software);
            tx.send(message(agent_message::Message::InstallReport(
                InstallReport { ids },
            )))
            .await?;
        }
        (Err(e), _) => eprintln!("no install report this Session: {e:#}"),
        (_, Err(e)) => eprintln!("no install report this Session: {e:#}"),
    }
    // Telemetry runs beside the Session loop (a slow update check must not delay heartbeats)
    // and stops when the Session ends.
    let _samples = AbortOnDrop(tokio::spawn(telemetry::send_samples(
        tx.clone(),
        interval_or(ack.sample_interval, 30),
        ack.watched_services,
    )));
    let lists = telemetry::ListsSent::new(&paired.dir);
    let required: Arc<[String]> = ack.required_applications.into();
    let _inventory = AbortOnDrop(tokio::spawn(telemetry::send_inventory(
        tx.clone(),
        interval_or(ack.inventory_interval, 3600),
        lists.clone(),
        required.clone(),
    )));

    let mut heartbeat = interval(heartbeat_every);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await; // The first tick is immediate; Hello just went out.
    let mut renew_check = interval(RENEW_CHECK_EVERY);
    // Results already sent in this Session; everything else retained gets (re)sent.
    let mut sent: HashSet<String> = HashSet::new();
    send_new_results(&tx, outbox, &mut sent).await?;
    send_update_install_outcome(&tx, installer).await?;
    send_software_install_outcomes(&tx, software_installer, &lists).await?;

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                tx.send(message(agent_message::Message::Heartbeat(Heartbeat {}))).await?;
                // Resent until acknowledged: the Server ignores duplicates.
                send_update_install_outcome(&tx, installer).await?;
                send_software_install_outcomes(&tx, software_installer, &lists).await?;
            }
            _ = outbox.added.notified() => send_new_results(&tx, outbox, &mut sent).await?,
            _ = installer.ready.notified() => send_update_install_outcome(&tx, installer).await?,
            _ = software_installer.ready.notified() => send_software_install_outcomes(&tx, software_installer, &lists).await?,
            _ = renew_check.tick() => {
                if let Err(e) = renew_if_due(&mut client, paired, RENEW_WITHIN).await {
                    eprintln!("certificate renewal failed (will retry): {e:#}");
                }
            }
            msg = inbound.message() => match msg? {
                None => return Ok(()),
                Some(msg) => match msg.message {
                    // Commands outlive the Session: results go to the outbox, not this stream.
                    Some(server_message::Message::Command(cmd)) => {
                        let (dir, outbox) = (paired.dir.clone(), outbox.clone());
                        tokio::spawn(async move { outbox.push(commands::run(&dir, cmd).await) });
                    }
                    Some(server_message::Message::ProcessListRequest(req)) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let Ok(processes) = tokio::task::spawn_blocking(telemetry::process_list).await else {
                                return;
                            };
                            let list = ProcessList { request_id: req.request_id, processes };
                            let _ = tx.send(message(agent_message::Message::ProcessList(list))).await;
                        });
                    }
                    // Runs apart from the installs, which it neither waits for nor delays.
                    Some(server_message::Message::CatalogSearchRequest(req)) => {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let mut reply = winget::search(winget::locate().as_deref(), &req.query, winget::SEARCH_TIMEOUT).await;
                            reply.request_id = req.request_id;
                            let _ = tx.send(message(agent_message::Message::CatalogSearch(reply))).await;
                        });
                    }
                    Some(server_message::Message::CheckUpdatesRequest(req)) => {
                        tokio::spawn(telemetry::check_updates(
                            tx.clone(),
                            req.request_id,
                            lists.clone(),
                            required.clone(),
                        ));
                    }
                    // Runs apart from the Session; the outcome is recorded and resent.
                    Some(server_message::Message::UpdateInstall(req)) => {
                        installer.accept(&req.id);
                        tokio::spawn(installer.clone().request(req, tx.clone()));
                    }
                    Some(server_message::Message::UpdateInstallAck(ack)) => installer.acknowledge(&ack.id, ack.reboot_deferred, &tx).await,
                    // Runs apart from the Session too; the outcome is recorded and resent.
                    Some(server_message::Message::SoftwareInstall(req)) => {
                        software_installer.accept(&req.id);
                        if req.action() == SoftwareInstallAction::BootstrapWinget {
                            tokio::spawn(software_installer.clone().bootstrap(req, tx.clone(), client.clone()));
                        } else {
                            tokio::spawn(software_installer.clone().request(req, tx.clone()));
                        }
                    }
                    Some(server_message::Message::SoftwareInstallAck(ack)) => software_installer.acknowledge(&ack.id).await,
                    Some(server_message::Message::SoftwareInstallCancel(cancel)) => software_installer.cancel(&cancel.id),
                    // On its own connection, apart from the Session.
                    Some(server_message::Message::RemoteShell(req)) => {
                        tokio::spawn(remote_shell::run(paired.dir.clone(), req, crate::notices::System));
                    }
                    Some(server_message::Message::RemoteDesktop(req)) => {
                        if req.mode() == Mode::PrivateDesktop {
                            tokio::spawn(desktops.clone().run(
                                paired.dir.clone(),
                                req,
                                crate::notices::System,
                            ));
                        } else {
                            tokio::spawn(remote_desktop::run(
                                paired.dir.clone(),
                                req,
                                crate::notices::System,
                                remote_desktop::System,
                            ));
                        }
                    }
                    // Restarts the Agent on success; an error goes back on this Session.
                    Some(server_message::Message::AgentUpdate(req)) => {
                        tokio::spawn(updater.clone().request(client.clone(), req, tx.clone()));
                    }
                    Some(server_message::Message::HelloAck(_)) | None => {}
                },
            },
        }
    }
}

/// Renews the certificate if it expires within `window`. The new certificate is saved and used
/// from the next connection; the current Session keeps running. Returns whether it renewed.
pub async fn renew_if_due(
    client: &mut AgentServiceClient<Channel>,
    paired: &Paired,
    window: Duration,
) -> anyhow::Result<bool> {
    if !expires_within(&paired.cert_pem, window)? {
        return Ok(false);
    }
    // Same key: renewal proves continued possession; the key never leaves the Endpoint.
    let key = KeyPair::from_pem(&paired.key_pem)?;
    let csr = CertificateParams::new(Vec::<String>::new())?
        .serialize_request(&key)?
        .pem()?;
    let renewed = client
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await?
        .into_inner();
    paired.save_cert(&renewed.certificate_pem)?;
    Ok(true)
}

fn expires_within(cert_pem: &str, window: Duration) -> anyhow::Result<bool> {
    let der = pem::parse(cert_pem)?.into_contents();
    let (_, cert) = x509_parser::parse_x509_certificate(&der)?;
    let remaining = cert.validity().time_to_expiration();
    Ok(remaining.is_none_or(|left| left.unsigned_abs() < window))
}

async fn send_new_results(
    tx: &mpsc::Sender<AgentMessage>,
    outbox: &Outbox,
    sent: &mut HashSet<String>,
) -> anyhow::Result<()> {
    for result in outbox.unsent(sent) {
        sent.insert(result.id.clone());
        tx.send(message(agent_message::Message::CommandResult(result)))
            .await?;
    }
    Ok(())
}

async fn send_update_install_outcome(
    tx: &mpsc::Sender<AgentMessage>,
    installer: &Installer<update_install::System>,
) -> anyhow::Result<()> {
    if let Some(outcome) = installer.unsent() {
        tx.send(message(agent_message::Message::UpdateInstallOutcome(
            outcome,
        )))
        .await?;
    }
    Ok(())
}

/// Resent until acknowledged. The Installed software goes first, once, so the Server has it when
/// it stores the outcome.
pub(crate) async fn send_software_install_outcomes(
    tx: &mpsc::Sender<AgentMessage>,
    installer: &SoftwareInstaller,
    lists: &telemetry::ListsSent,
) -> anyhow::Result<()> {
    for mut outcome in installer.unsent() {
        if installer.first_report(&outcome.id) {
            let software = crate::software::collect().await;
            anyhow::ensure!(lists.software(tx, software, true).await, "Session closed");
        }
        // The outcome always goes; checked here to cover one already on disk.
        if let Some(u) = &outcome.updates {
            if !telemetry::within_limit("Software updates", u) {
                outcome.updates_too_large_bytes = Some(u.encoded_len() as u64);
                outcome.updates_too_large_winget = u.winget.clone();
                outcome.updates = None;
            }
        }
        // The Server stores the updates, or a warning: either way, send the next check.
        let reports_updates =
            outcome.updates.is_some() || outcome.updates_too_large_bytes.is_some();
        tx.send(message(agent_message::Message::SoftwareInstallOutcome(
            outcome,
        )))
        .await?;
        // After the send, so a check in between cannot refill what was sent last.
        if reports_updates {
            lists.clear().await;
        }
    }
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn message(m: agent_message::Message) -> AgentMessage {
    AgentMessage { message: Some(m) }
}
