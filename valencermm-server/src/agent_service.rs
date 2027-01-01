//! The Agent port's gRPC service.

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::time::{sleep_until, timeout, Instant};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;
use valencermm_proto::agent::v1::agent_service_server::AgentService;
use valencermm_proto::agent::v1::{
    agent_message, remote_desktop_from_agent, remote_shell_from_agent, server_message,
    AgentMessage, DownloadAgentChunk, DownloadAgentRequest, DownloadWingetBundleChunk,
    DownloadWingetBundleRequest, HelloAck, PairRequest, PairResponse, RemoteDesktopFromAgent,
    RemoteDesktopToAgent, RemoteShellFromAgent, RemoteShellToAgent, RenewCertificateRequest,
    RenewCertificateResponse, ServerMessage,
};

use crate::auth::internal;
use crate::ca::{Ca, IssuedCert};
use crate::remote_control::{self, AgentCall, Kind, ToAgent};
use crate::sessions::{Registration, Sessions, Settings};
use crate::{
    agent_updates, commands, ingest, pairing, software_installs, update_installs, winget_bundle,
};

/// Agents older than this protocol version are refused at Hello.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

pub struct AgentApi {
    pub pool: PgPool,
    pub ca: Arc<Ca>,
    pub sessions: Arc<Sessions>,
    pub settings: Settings,
    /// The Agent releases folder, for Agent updates.
    pub releases: agent_updates::Releases,
    /// The Server's --state-dir, for the winget bundle.
    pub state_dir: std::path::PathBuf,
}

impl AgentApi {
    /// Hands the call to the browser's side, which waits for it.
    async fn remote_control<From, To>(
        &self,
        kind: Kind,
        req: Request<Streaming<From>>,
        attach_id: fn(From) -> Option<String>,
    ) -> Result<Response<BoxStream<To>>, Status>
    where
        From: Into<remote_control::FromAgent> + Send + 'static,
        To: std::convert::From<ToAgent> + Send + 'static,
    {
        let endpoint_id = authenticated_endpoint(&self.pool, &req).await?;
        let mut inbound = req.into_inner();
        let first = tokio::time::timeout(self.settings.offline_after, inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("no Attach received"))??;
        let id = first
            .and_then(attach_id)
            .ok_or_else(|| Status::failed_precondition("the first message must be Attach"))?;
        let id = id.parse().map_err(|_| remote_control::not_waiting())?;
        let (outbound, rx) = mpsc::channel(4);
        let call = AgentCall {
            kind,
            inbound: Box::pin(inbound.map(|m| m.map(Into::into))),
            outbound,
        };
        self.sessions.remote_control.attach(endpoint_id, id, call)?;
        let to_agent = ReceiverStream::new(rx).map(|m| Ok(To::from(m)));
        Ok(Response::new(Box::pin(to_agent)))
    }
}

#[tonic::async_trait]
impl AgentService for AgentApi {
    async fn pair(&self, req: Request<PairRequest>) -> Result<Response<PairResponse>, Status> {
        let req = req.into_inner();
        let environment_id = pairing::redeem(&self.pool, &req.pairing_token)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                Status::permission_denied("Pairing Token is invalid, expired or revoked")
            })?;

        let endpoint_id = Uuid::now_v7();
        let issued = self.sign(&req.csr_pem, endpoint_id)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        // Hostname is filled in from the Endpoint's first Inventory.
        sqlx::query("INSERT INTO endpoints (id, environment_id, hostname) VALUES ($1, $2, '')")
            .bind(endpoint_id)
            .bind(environment_id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        record_cert(&mut tx, endpoint_id, &issued).await?;
        tx.commit().await.map_err(internal)?;

        Ok(Response::new(PairResponse {
            endpoint_id: endpoint_id.to_string(),
            certificate_pem: issued.pem,
        }))
    }

    async fn renew_certificate(
        &self,
        req: Request<RenewCertificateRequest>,
    ) -> Result<Response<RenewCertificateResponse>, Status> {
        let endpoint_id = authenticated_endpoint(&self.pool, &req).await?;
        let issued = self.sign(&req.into_inner().csr_pem, endpoint_id)?;
        let mut tx = self.pool.begin().await.map_err(internal)?;
        record_cert(&mut tx, endpoint_id, &issued).await?;
        tx.commit().await.map_err(internal)?;
        Ok(Response::new(RenewCertificateResponse {
            certificate_pem: issued.pem,
        }))
    }

    type OpenSessionStream = BoxStream<ServerMessage>;

    async fn open_session(
        &self,
        req: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::OpenSessionStream>, Status> {
        let endpoint_id = authenticated_endpoint(&self.pool, &req).await?;
        let mut inbound = req.into_inner();

        let first = timeout(self.settings.offline_after, inbound.message()).await;
        let hello = match first {
            Ok(Ok(Some(AgentMessage {
                message: Some(agent_message::Message::Hello(hello)),
            }))) => hello,
            _ => {
                return Err(Status::failed_precondition(
                    "the first message must be Hello",
                ))
            }
        };
        if hello.protocol_version < MIN_PROTOCOL_VERSION {
            return Err(Status::failed_precondition(format!(
                "protocol version {} is below the minimum {MIN_PROTOCOL_VERSION}; upgrade the Agent",
                hello.protocol_version
            )));
        }

        let (outbound, rx) = mpsc::channel(16);
        let s = self.settings;
        let ack = HelloAck {
            inventory_interval: Some(proto_duration(s.inventory_interval)),
            sample_interval: Some(proto_duration(s.sample_interval)),
            heartbeat_interval: Some(proto_duration(s.heartbeat_interval)),
            watched_services: sqlx::query_scalar("SELECT endpoint_watched_services($1)")
                .bind(endpoint_id)
                .fetch_one(&self.pool)
                .await
                .map_err(internal)?,
            required_applications: sqlx::query_scalar(
                "SELECT r.ids FROM endpoints e
                 JOIN environment_required_applications r
                   ON r.environment_id = e.environment_id AND r.package_manager = 'winget'
                 WHERE e.id = $1",
            )
            .bind(endpoint_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(internal)?
            .unwrap_or_default(),
        };
        outbound
            .send(Ok(ServerMessage {
                message: Some(server_message::Message::HelloAck(ack)),
            }))
            .await
            .map_err(internal)?;
        ingest::touch_last_seen(&self.pool, endpoint_id)
            .await
            .map_err(internal)?;
        // An unconvertible boot time is treated as absent.
        let boot_time = hello.boot_time.and_then(|t| {
            chrono::DateTime::from_timestamp(t.seconds, u32::try_from(t.nanos).ok()?)
        });
        if let Some(boot_time) = boot_time {
            ingest::set_boot_time(&self.pool, endpoint_id, boot_time)
                .await
                .map_err(internal)?;
        }

        agent_updates::hello(&self.pool, endpoint_id, &hello.agent_version, &hello.target)
            .await
            .map_err(internal)?;

        // The registry holds the only sender: when the Session is removed or replaced, the
        // outbound stream ends and the Agent sees its Session close.
        let registration = self
            .sessions
            .register(endpoint_id, outbound, hello.protocol_version);
        self.sessions.set_remote_control(
            endpoint_id,
            registration.id,
            hello.remote_shell,
            hello.console_takeover,
            hello.private_desktop,
        );
        // Revoking marks the Endpoint, then disconnects its Session. A Session registered after
        // that disconnect (the Agent held back its Hello) must see the mark here.
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM endpoints WHERE id = $1 AND revoked_at IS NULL)",
        )
        .bind(endpoint_id)
        .fetch_one(&self.pool)
        .await
        .map_err(internal)?;
        if !current {
            self.sessions.remove(endpoint_id, registration.id);
            return Err(Status::unauthenticated(
                "a valid Agent certificate is required",
            ));
        }
        tokio::spawn(run_session(
            self.pool.clone(),
            self.sessions.clone(),
            s,
            endpoint_id,
            registration,
            inbound,
        ));
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type RemoteShellStream = BoxStream<RemoteShellToAgent>;

    async fn remote_shell(
        &self,
        req: Request<Streaming<RemoteShellFromAgent>>,
    ) -> Result<Response<Self::RemoteShellStream>, Status> {
        self.remote_control(Kind::Shell, req, |m| match m.message {
            Some(remote_shell_from_agent::Message::Attach(a)) => Some(a.id),
            _ => None,
        })
        .await
    }

    type RemoteDesktopStream = BoxStream<RemoteDesktopToAgent>;

    async fn remote_desktop(
        &self,
        req: Request<Streaming<RemoteDesktopFromAgent>>,
    ) -> Result<Response<Self::RemoteDesktopStream>, Status> {
        self.remote_control(Kind::Takeover, req, |m| match m.message {
            Some(remote_desktop_from_agent::Message::Attach(a)) => Some(a.id),
            _ => None,
        })
        .await
    }

    type DownloadAgentStream = BoxStream<DownloadAgentChunk>;

    async fn download_agent(
        &self,
        req: Request<DownloadAgentRequest>,
    ) -> Result<Response<Self::DownloadAgentStream>, Status> {
        let endpoint_id = authenticated_endpoint(&self.pool, &req).await?;
        let not_found = || Status::not_found("no pending Agent update with that id");
        let id: Uuid = req.into_inner().id.parse().map_err(|_| not_found())?;
        let path = agent_updates::download_path(&self.pool, &self.releases, endpoint_id, id)
            .await
            .map_err(internal)?
            .ok_or_else(not_found)?;
        let chunk = |data| DownloadAgentChunk { data };
        Ok(Response::new(file_chunks(&path, chunk).await?))
    }

    type DownloadWingetBundleStream = BoxStream<DownloadWingetBundleChunk>;

    async fn download_winget_bundle(
        &self,
        req: Request<DownloadWingetBundleRequest>,
    ) -> Result<Response<Self::DownloadWingetBundleStream>, Status> {
        let endpoint_id = authenticated_endpoint(&self.pool, &req).await?;
        let not_found = || Status::not_found("no such file of a running Install winget");
        let req = req.into_inner();
        let id: Uuid = req.id.parse().map_err(|_| not_found())?;
        if !software_installs::bootstrapping(&self.pool, endpoint_id, id)
            .await
            .map_err(internal)?
        {
            return Err(not_found());
        }
        let path = winget_bundle::file_path(&self.state_dir, &req.name).ok_or_else(not_found)?;
        let chunk = |data| DownloadWingetBundleChunk { data };
        Ok(Response::new(file_chunks(&path, chunk).await?))
    }
}

/// The file in chunks, each made into a message by `chunk`.
async fn file_chunks<T: Send + 'static>(
    path: &std::path::Path,
    chunk: fn(Vec<u8>) -> T,
) -> Result<BoxStream<T>, Status> {
    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(path).await.map_err(internal)?;
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut buf = vec![0; 256 * 1024];
        loop {
            let next = match file.read(&mut buf).await {
                Ok(0) => return,
                Ok(n) => Ok(chunk(buf[..n].to_vec())),
                Err(e) => Err(internal(e)),
            };
            let end = next.is_err();
            if tx.send(next).await.is_err() || end {
                return;
            }
        }
    });
    Ok(Box::pin(ReceiverStream::new(rx)))
}

/// Reads one Session's messages until the Agent disconnects, goes silent past `offline_after`,
/// or the Session is replaced or disconnected.
async fn run_session(
    pool: PgPool,
    sessions: Arc<Sessions>,
    settings: Settings,
    endpoint_id: Uuid,
    registration: Registration,
    mut inbound: Streaming<AgentMessage>,
) {
    let mut last_seen_written = Instant::now();
    // Once per Session, never in answer to an Agent message.
    let resend = software_installs::resend_cancel(&pool, &sessions, endpoint_id);
    if let Ok(r) = timeout(settings.offline_after, resend).await {
        log_err(r);
    }
    // Only an Agent message moves the silence deadline; the tick only checks the channel.
    let mut silence_deadline = Instant::now() + settings.offline_after;
    let mut check = tokio::time::interval(settings.offline_after / 2);
    // When this Session's own channel was first seen full and not since seen with room.
    let mut full_since: Option<Instant> = None;
    loop {
        let msg = tokio::select! {
            _ = registration.close.notified() => break,
            _ = sleep_until(silence_deadline) => break,
            _ = check.tick() => {
                let full = registration.outbound.upgrade().is_some_and(|o| o.capacity() == 0);
                if !full {
                    full_since = None;
                } else if full_since.get_or_insert_with(Instant::now).elapsed() > settings.offline_after {
                    // Not taking messages: end it like a silent Session.
                    sessions.mark_not_taking(endpoint_id);
                    // Stored so the hold survives a Server restart.
                    let store = sqlx::query(
                        "UPDATE endpoints SET not_taking = true
                         WHERE id = $1 AND NOT not_taking AND revoked_at IS NULL",
                    )
                    .bind(endpoint_id)
                    .execute(&pool);
                    match timeout(settings.offline_after, store).await {
                        Ok(r) => log_err(r.map(drop)),
                        Err(_) => eprintln!("session storage error: not-taking mark timed out"),
                    }
                    break;
                }
                continue;
            }
            msg = inbound.message() => msg,
        };
        let msg = match msg {
            Ok(Some(msg)) => msg,
            // Stream error or clean disconnect.
            _ => break,
        };
        if last_seen_written.elapsed() >= settings.last_seen_write_interval {
            last_seen_written = Instant::now();
            log_err(ingest::touch_last_seen(&pool, endpoint_id).await);
        }
        match msg.message {
            Some(agent_message::Message::Inventory(inv)) => {
                log_err(ingest::inventory(&pool, endpoint_id, &inv).await.map(drop))
            }
            Some(agent_message::Message::Sample(sample)) => {
                log_err(ingest::sample(&pool, endpoint_id, &sample).await)
            }
            Some(agent_message::Message::PendingUpdates(list)) => {
                log_err(ingest::pending_updates(&pool, endpoint_id, &list).await)
            }
            Some(agent_message::Message::InstalledSoftware(list)) => {
                log_err(ingest::installed_software(&pool, endpoint_id, &list).await)
            }
            Some(agent_message::Message::SoftwareUpdates(list)) => {
                log_err(ingest::software_updates(&pool, endpoint_id, &list).await)
            }
            Some(agent_message::Message::ListTooLarge(report)) => {
                log_err(ingest::list_too_large(&pool, endpoint_id, &report).await)
            }
            Some(agent_message::Message::RequiredApplications(report)) => {
                log_err(ingest::required_applications(&pool, endpoint_id, &report).await)
            }
            Some(agent_message::Message::CommandResult(result)) => {
                log_err(commands::record_result(&pool, endpoint_id, &result).await)
            }
            Some(agent_message::Message::ProcessList(list)) => {
                sessions.complete_process_list(endpoint_id, list)
            }
            Some(agent_message::Message::CatalogSearch(reply)) => {
                sessions.complete_catalog_search(endpoint_id, reply)
            }
            Some(agent_message::Message::CheckUpdatesDone(done)) => {
                sessions.complete_check_updates(endpoint_id, done)
            }
            Some(agent_message::Message::UpdateInstallStarted(started)) => {
                log_err(update_installs::record_started(&pool, endpoint_id, &started.id).await)
            }
            Some(agent_message::Message::UpdateInstallOutcome(outcome)) => {
                // Acknowledged on every receipt (duplicates too) once stored, so the Agent
                // stops resending; a storage error leaves it unacknowledged to be resent.
                match update_installs::record_outcome(&pool, endpoint_id, &outcome).await {
                    Ok(()) => match update_installs::ack(&pool, outcome.id).await {
                        Ok(ack) => {
                            if let Some(outbound) = sessions.sender(endpoint_id) {
                                // Never waits: a dropped ack is sent again on the resend.
                                let _ = outbound.try_send(Ok(ack));
                            }
                        }
                        Err(e) => log_err(Err(e)),
                    },
                    Err(e) => log_err(Err(e)),
                }
            }
            // The record is Running from the moment it is sent, so this is only a sign of life.
            Some(agent_message::Message::SoftwareInstallStarted(_)) => {}
            Some(agent_message::Message::SoftwareInstallOutcome(outcome)) => {
                // Acknowledged on every receipt (duplicates too) once stored, as for Update
                // Installs.
                match software_installs::record_outcome(&pool, endpoint_id, &outcome).await {
                    Ok(()) => {
                        if let Some(outbound) = sessions.sender(endpoint_id) {
                            let _ = outbound.try_send(Ok(software_installs::ack(outcome.id)));
                        }
                    }
                    Err(e) => log_err(Err(e)),
                }
            }
            Some(agent_message::Message::UpdateInstallRebootFailed(failed)) => log_err(
                update_installs::record_reboot_failed(
                    &pool,
                    endpoint_id,
                    &failed.id,
                    &failed.error,
                )
                .await,
            ),
            Some(agent_message::Message::AgentUpdateFailed(failed)) => {
                if let Ok(id) = failed.id.parse() {
                    log_err(agent_updates::fail(&pool, endpoint_id, id, &failed.error).await)
                }
            }
            Some(agent_message::Message::InstallReport(report)) => {
                log_err(
                    software_installs::end_unlisted(
                        &pool,
                        endpoint_id,
                        registration.token,
                        &report.ids,
                    )
                    .await,
                );
                log_err(
                    update_installs::end_unlisted(
                        &pool,
                        endpoint_id,
                        registration.token,
                        &report.ids,
                    )
                    .await,
                );
            }
            // Heartbeats only keep the Session alive; a repeated Hello is ignored.
            Some(agent_message::Message::Heartbeat(_))
            | Some(agent_message::Message::Hello(_))
            | None => {}
        }
        // Time spent storing is not Agent silence.
        silence_deadline = Instant::now() + settings.offline_after;
    }
    sessions.remove(endpoint_id, registration.id);
    log_err(ingest::touch_last_seen(&pool, endpoint_id).await);
}

fn proto_duration(d: std::time::Duration) -> prost_types::Duration {
    prost_types::Duration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: d.subsec_nanos() as i32,
    }
}

pub(crate) fn log_err(r: sqlx::Result<()>) {
    if let Err(e) = r {
        // shortcut: stderr until the Server adopts structured logging.
        eprintln!("session storage error: {e}");
    }
}

impl AgentApi {
    fn sign(&self, csr_pem: &str, endpoint_id: Uuid) -> Result<IssuedCert, Status> {
        self.ca.sign_agent_csr(csr_pem, endpoint_id).map_err(|e| {
            Status::invalid_argument(format!("invalid certificate signing request: {e}"))
        })
    }
}

/// Identifies the calling Endpoint from its client certificate. TLS has already verified the
/// chain to our CA and its validity dates; this also requires that the certificate was issued
/// to a current, non-Revoked Endpoint (so certificates of deleted Endpoints stop working).
pub async fn authenticated_endpoint<T>(pool: &PgPool, req: &Request<T>) -> Result<Uuid, Status> {
    let unauthenticated = || Status::unauthenticated("a valid Agent certificate is required");
    let certs = req.peer_certs().ok_or_else(unauthenticated)?;
    let leaf = certs.first().ok_or_else(unauthenticated)?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf).map_err(|_| unauthenticated())?;
    let endpoint_id: Uuid = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .and_then(|cn| cn.parse().ok())
        .ok_or_else(unauthenticated)?;

    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM agent_certificates c JOIN endpoints e ON e.id = c.endpoint_id
             WHERE c.serial = $1 AND c.endpoint_id = $2 AND e.revoked_at IS NULL)",
    )
    .bind(cert.raw_serial())
    .bind(endpoint_id)
    .fetch_one(pool)
    .await
    .map_err(internal)?;
    if active {
        Ok(endpoint_id)
    } else {
        Err(unauthenticated())
    }
}

async fn record_cert(
    tx: &mut sqlx::PgConnection,
    endpoint_id: Uuid,
    issued: &IssuedCert,
) -> Result<(), Status> {
    sqlx::query(
        "INSERT INTO agent_certificates (serial, endpoint_id, not_before, not_after)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&issued.serial)
    .bind(endpoint_id)
    .bind(to_chrono(issued.not_before))
    .bind(to_chrono(issued.not_after))
    .execute(tx)
    .await
    .map_err(internal)?;
    Ok(())
}

fn to_chrono(t: time::OffsetDateTime) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(t.unix_timestamp(), 0).expect("certificate dates are in range")
}

/// TLS for the Agent port: Server identity from our CA; client certificates optional at the TLS
/// layer (so `Pair` works without one) and enforced per call by `authenticated_endpoint`.
pub fn tls_config(
    ca: &Ca,
    agent_names: Vec<String>,
) -> anyhow::Result<tonic::transport::ServerTlsConfig> {
    use tonic::transport::{Certificate, Identity, ServerTlsConfig};
    let (chain, key) = ca.agent_port_identity(agent_names)?;
    Ok(ServerTlsConfig::new()
        .identity(Identity::from_pem(chain, key))
        .client_ca_root(Certificate::from_pem(ca.cert_pem()))
        .client_auth_optional(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
    use valencermm_proto::agent::v1::agent_service_client::AgentServiceClient;
    use valencermm_proto::agent::v1::agent_service_server::AgentServiceServer;

    struct Harness {
        pool: PgPool,
        addr: std::net::SocketAddr,
        ca_pem: String,
        environment_id: Uuid,
        sessions: Arc<Sessions>,
        _dir: tempfile::TempDir,
    }

    async fn start(pool: PgPool) -> Harness {
        start_with(pool, Settings::default()).await
    }

    /// Runs the Agent port with real TLS on a random local port.
    async fn start_with(pool: PgPool, settings: Settings) -> Harness {
        let sessions = Arc::new(Sessions::default());
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::load_or_create(dir.path()).unwrap());
        let tls = tls_config(&ca, vec!["localhost".into()]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ca_pem = ca.cert_pem().to_owned();
        let api = AgentApi {
            pool: pool.clone(),
            ca,
            sessions: sessions.clone(),
            settings,
            state_dir: dir.path().to_owned(),
            releases: crate::agent_updates::Releases::new(dir.path().join("agent-releases")),
        };
        tokio::spawn(
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(AgentServiceServer::new(api))
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        let environment_id = Uuid::now_v7();
        sqlx::query("INSERT INTO environments (id, name) VALUES ($1, 'test')")
            .bind(environment_id)
            .execute(&pool)
            .await
            .unwrap();
        Harness {
            pool,
            addr,
            ca_pem,
            environment_id,
            sessions,
            _dir: dir,
        }
    }

    impl Harness {
        async fn client(&self, identity: Option<Identity>) -> AgentServiceClient<Channel> {
            let mut tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(&self.ca_pem))
                .domain_name("localhost");
            if let Some(id) = identity {
                tls = tls.identity(id);
            }
            let channel = Channel::from_shared(format!("https://{}", self.addr))
                .unwrap()
                .tls_config(tls)
                .unwrap()
                .connect()
                .await
                .unwrap();
            AgentServiceClient::new(channel)
        }

        async fn token(&self, ttl: chrono::Duration) -> (Uuid, String) {
            pairing::create_token(&self.pool, self.environment_id, ttl)
                .await
                .unwrap()
        }
    }

    fn csr(key: &KeyPair) -> String {
        CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .serialize_request(key)
            .unwrap()
            .pem()
            .unwrap()
    }

    async fn pair(h: &Harness, key: &KeyPair) -> (String, Identity) {
        let (_, secret) = h.token(chrono::Duration::days(7)).await;
        let resp = h
            .client(None)
            .await
            .pair(PairRequest {
                pairing_token: secret,
                csr_pem: csr(key),
            })
            .await
            .unwrap()
            .into_inner();
        let identity = Identity::from_pem(&resp.certificate_pem, key.serialize_pem());
        (resp.endpoint_id, identity)
    }

    #[sqlx::test]
    async fn pairs_then_renews_with_the_issued_certificate(pool: PgPool) {
        let h = start(pool).await;
        let key = KeyPair::generate().unwrap();
        let (endpoint_id, identity) = pair(&h, &key).await;

        let env: Uuid = sqlx::query_scalar("SELECT environment_id FROM endpoints WHERE id = $1")
            .bind(endpoint_id.parse::<Uuid>().unwrap())
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert_eq!(env, h.environment_id);

        let renewed = h
            .client(Some(identity))
            .await
            .renew_certificate(RenewCertificateRequest { csr_pem: csr(&key) })
            .await
            .unwrap()
            .into_inner();
        assert!(renewed.certificate_pem.contains("BEGIN CERTIFICATE"));
        let certs: i64 = sqlx::query_scalar("SELECT count(*) FROM agent_certificates")
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert_eq!(certs, 2);
    }

    #[sqlx::test]
    async fn pair_refuses_invalid_expired_and_revoked_tokens(pool: PgPool) {
        let h = start(pool).await;
        let key = KeyPair::generate().unwrap();
        let (_, expired) = h.token(chrono::Duration::seconds(-1)).await;
        let (revoked_id, revoked) = h.token(chrono::Duration::days(7)).await;
        sqlx::query("UPDATE pairing_tokens SET revoked_at = now() WHERE id = $1")
            .bind(revoked_id)
            .execute(&h.pool)
            .await
            .unwrap();

        for secret in [expired, revoked, "not-a-token".to_string()] {
            let err = h
                .client(None)
                .await
                .pair(PairRequest {
                    pairing_token: secret,
                    csr_pem: csr(&key),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), tonic::Code::PermissionDenied);
        }
    }

    #[sqlx::test]
    async fn pair_rejects_a_malformed_csr(pool: PgPool) {
        let h = start(pool).await;
        let (_, secret) = h.token(chrono::Duration::days(7)).await;
        let err = h
            .client(None)
            .await
            .pair(PairRequest {
                pairing_token: secret,
                csr_pem: "garbage".into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    async fn renew(mut client: AgentServiceClient<Channel>) -> tonic::Code {
        let key = KeyPair::generate().unwrap();
        client
            .renew_certificate(RenewCertificateRequest { csr_pem: csr(&key) })
            .await
            .unwrap_err()
            .code()
    }

    #[sqlx::test]
    async fn renew_requires_a_certificate_of_a_current_endpoint(pool: PgPool) {
        let h = start(pool).await;

        // No client certificate at all.
        assert_eq!(
            renew(h.client(None).await).await,
            tonic::Code::Unauthenticated
        );

        // Revoked Endpoint.
        let (endpoint_id, identity) = pair(&h, &KeyPair::generate().unwrap()).await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(endpoint_id.parse::<Uuid>().unwrap())
            .execute(&h.pool)
            .await
            .unwrap();
        assert_eq!(
            renew(h.client(Some(identity)).await).await,
            tonic::Code::Unauthenticated
        );

        // Deleted Endpoint: its certificate is still CA-signed but no longer on record.
        let (endpoint_id, identity) = pair(&h, &KeyPair::generate().unwrap()).await;
        sqlx::query("DELETE FROM endpoints WHERE id = $1")
            .bind(endpoint_id.parse::<Uuid>().unwrap())
            .execute(&h.pool)
            .await
            .unwrap();
        assert_eq!(
            renew(h.client(Some(identity)).await).await,
            tonic::Code::Unauthenticated
        );
    }

    // --- Sessions ---

    use std::time::Duration;
    use valencermm_proto::agent::v1::{Heartbeat, Hello};
    use valencermm_proto::common::v1::{InterfaceSample, Inventory, Sample};

    // A ceiling for waits that pass at once when idle, for a starved machine; it does not fix
    // the failures themselves.
    const WAIT: Duration = Duration::from_secs(20);

    fn msg(m: agent_message::Message) -> AgentMessage {
        AgentMessage { message: Some(m) }
    }

    fn hello(protocol_version: u32) -> AgentMessage {
        hello_booted(protocol_version, None)
    }

    fn hello_booted(protocol_version: u32, boot_secs: Option<i64>) -> AgentMessage {
        msg(agent_message::Message::Hello(Hello {
            agent_version: "test".into(),
            protocol_version,
            target: String::new(),
            remote_shell: false,
            console_takeover: false,
            private_desktop: false,
            boot_time: boot_secs.map(|seconds| prost_types::Timestamp { seconds, nanos: 0 }),
        }))
    }

    async fn stored_boot_time(pool: &PgPool, ep: Uuid) -> Option<i64> {
        let t: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT boot_time FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(pool)
                .await
                .unwrap();
        t.map(|t| t.timestamp())
    }

    #[sqlx::test]
    async fn hello_boot_time_is_stored_overwritten_and_kept_when_absent(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        assert_eq!(stored_boot_time(&h.pool, ep).await, None);

        for (first, expected) in [
            (hello_booted(1, Some(1_700_000_000)), Some(1_700_000_000)),
            (hello_booted(1, Some(1_700_100_000)), Some(1_700_100_000)),
            (hello(1), Some(1_700_100_000)),
        ] {
            let (_tx, resp) = open(&h, identity.clone(), first).await;
            let mut stream = resp.unwrap();
            stream.message().await.unwrap().unwrap();
            assert_eq!(stored_boot_time(&h.pool, ep).await, expected);
        }
    }

    #[sqlx::test]
    async fn hello_ack_lists_the_required_applications(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let ack_of = |resp: Result<Streaming<ServerMessage>, Status>| async move {
            let mut stream = resp.unwrap();
            let m = stream.message().await.unwrap().unwrap();
            let Some(server_message::Message::HelloAck(ack)) = m.message else {
                panic!("expected HelloAck, got {m:?}");
            };
            ack.required_applications
        };
        let (_tx, resp) = open(&h, identity.clone(), hello(7)).await;
        assert!(ack_of(resp).await.is_empty());
        sqlx::query(
            "INSERT INTO environment_required_applications (environment_id, package_manager, ids)
             SELECT environment_id, 'winget', '{A.A,B.B}' FROM endpoints WHERE id = $1",
        )
        .bind(ep)
        .execute(&h.pool)
        .await
        .unwrap();
        let (_tx, resp) = open(&h, identity, hello(7)).await;
        assert_eq!(ack_of(resp).await, ["A.A", "B.B"]);
    }

    #[sqlx::test]
    async fn hello_ack_lists_the_watched_services_and_protocol_3_still_connects(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        sqlx::query(
            "UPDATE environments SET watched_services = '{nginx,sshd.service}'
             WHERE id = (SELECT environment_id FROM endpoints WHERE id = $1)",
        )
        .bind(ep)
        .execute(&h.pool)
        .await
        .unwrap();
        for version in [3, 4] {
            let (_tx, resp) = open(&h, identity.clone(), hello(version)).await;
            let ack = resp.unwrap().message().await.unwrap().unwrap();
            let Some(server_message::Message::HelloAck(ack)) = ack.message else {
                panic!("expected HelloAck, got {ack:?}");
            };
            assert_eq!(ack.watched_services, ["nginx", "sshd.service"]);
        }
        sqlx::query(
            "UPDATE endpoints SET watched_services_add = '{redis}',
             watched_services_exclude = '{sshd.service}' WHERE id = $1",
        )
        .bind(ep)
        .execute(&h.pool)
        .await
        .unwrap();
        let (_tx, resp) = open(&h, identity, hello(4)).await;
        let ack = resp.unwrap().message().await.unwrap().unwrap();
        let Some(server_message::Message::HelloAck(ack)) = ack.message else {
            panic!("expected HelloAck, got {ack:?}");
        };
        assert_eq!(ack.watched_services, ["nginx", "redis"]);
    }

    /// Opens a Session whose first message is `first`. Returns the Agent's sender and the
    /// Server's reply stream (or the error status).
    async fn open(
        h: &Harness,
        identity: Identity,
        first: AgentMessage,
    ) -> (
        mpsc::Sender<AgentMessage>,
        Result<Streaming<ServerMessage>, tonic::Status>,
    ) {
        let (tx, rx) = mpsc::channel(16);
        tx.send(first).await.unwrap();
        let resp = h
            .client(Some(identity))
            .await
            .open_session(ReceiverStream::new(rx))
            .await
            .map(|r| r.into_inner());
        (tx, resp)
    }

    async fn paired_endpoint(h: &Harness) -> (Uuid, Identity) {
        let (id, identity) = pair(h, &KeyPair::generate().unwrap()).await;
        (id.parse().unwrap(), identity)
    }

    /// Polls until `cond` holds or WAIT elapses.
    async fn eventually(cond: impl AsyncFnMut() -> bool) {
        eventually_within(WAIT, cond).await;
    }

    async fn eventually_within(limit: Duration, mut cond: impl AsyncFnMut() -> bool) {
        let deadline = Instant::now() + limit;
        while !cond().await {
            assert!(Instant::now() < deadline, "condition not met in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stream_ends(stream: &mut Streaming<ServerMessage>) {
        stream_ends_within(WAIT, stream).await;
    }

    async fn stream_ends_within(limit: Duration, stream: &mut Streaming<ServerMessage>) {
        let next = timeout(limit, stream.message())
            .await
            .expect("stream should end");
        assert!(
            !matches!(next, Ok(Some(_))),
            "expected end of stream, got {next:?}"
        );
    }

    #[sqlx::test]
    async fn session_acks_hello_goes_online_and_stores_data(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (tx, resp) = open(&h, identity, hello(1)).await;
        let mut stream = resp.unwrap();

        let ack = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::HelloAck(ack)) = ack.message else {
            panic!("expected HelloAck, got {ack:?}");
        };
        assert_eq!(ack.sample_interval.unwrap().seconds, 30);
        assert_eq!(ack.heartbeat_interval.unwrap().seconds, 30);
        assert_eq!(ack.inventory_interval.unwrap().seconds, 3600);
        assert!(h.sessions.is_online(ep));

        let inv = Inventory {
            hostname: "web-01".into(),
            ..Default::default()
        };
        for _ in 0..2 {
            // The second, identical Inventory must not add a row.
            tx.send(msg(agent_message::Message::Inventory(inv.clone())))
                .await
                .unwrap();
        }
        tx.send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
            .await
            .unwrap();
        tx.send(msg(agent_message::Message::Sample(Sample {
            cpu_usage_percent: 12.5,
            memory_used_bytes: 1024,
            interfaces: vec![InterfaceSample {
                name: "eth0".into(),
                link_speed_bps: None,
                ..Default::default()
            }],
            ..Default::default()
        })))
        .await
        .unwrap();

        let pool = &h.pool;
        eventually(async || {
            // Keeps the Session alive while a slow Postgres makes this wait long.
            let _ = tx
                .send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
                .await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM samples")
                .fetch_one(pool)
                .await
                .unwrap();
            n == 1
        })
        .await;
        let (hostname, last_seen): (String, Option<chrono::DateTime<chrono::Utc>>) =
            sqlx::query_as("SELECT hostname, last_seen_at FROM endpoints WHERE id = $1")
                .bind(ep)
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(hostname, "web-01");
        assert!(last_seen.is_some());
        let inventories: i64 = sqlx::query_scalar("SELECT count(*) FROM inventories")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(inventories, 1);
        let link_speed: serde_json::Value =
            sqlx::query_scalar("SELECT interfaces -> 0 -> 'link_speed_bps' FROM samples")
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(
            link_speed.is_null(),
            "unknown link speed must be null, not 0"
        );

        drop(tx);
        eventually(async || !h.sessions.is_online(ep)).await;
    }

    #[sqlx::test]
    async fn a_too_large_report_sets_the_warning_and_the_session_stays_open(pool: PgPool) {
        use valencermm_proto::agent::v1::{ListKind, ListTooLarge};
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (tx, resp) = open(&h, identity, hello(1)).await;
        let mut stream = resp.unwrap();
        stream.message().await.unwrap().unwrap();
        let report = ListTooLarge {
            list: ListKind::SoftwareUpdates.into(),
            bytes: 2 << 20,
            winget: None,
        };
        tx.send(msg(agent_message::Message::ListTooLarge(report)))
            .await
            .unwrap();
        let pool = &h.pool;
        eventually(async || {
            let _ = tx
                .send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
                .await;
            let n: i64 =
                sqlx::query_scalar("SELECT count(*) FROM oversized_lists WHERE endpoint_id = $1")
                    .bind(ep)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            n == 1
        })
        .await;
        assert!(h.sessions.is_online(ep));
    }

    #[sqlx::test]
    async fn session_requires_hello_first_and_a_supported_protocol(pool: PgPool) {
        let h = start(pool).await;
        let (_, identity) = paired_endpoint(&h).await;
        let (_tx, resp) = open(
            &h,
            identity.clone(),
            msg(agent_message::Message::Heartbeat(Heartbeat {})),
        )
        .await;
        assert_eq!(resp.unwrap_err().code(), tonic::Code::FailedPrecondition);

        let (_tx, resp) = open(&h, identity, hello(0)).await;
        assert_eq!(resp.unwrap_err().code(), tonic::Code::FailedPrecondition);
    }

    #[sqlx::test]
    async fn newer_session_replaces_the_old_one(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (_tx1, resp1) = open(&h, identity.clone(), hello(1)).await;
        let mut first = resp1.unwrap();
        first.message().await.unwrap(); // HelloAck

        let (_tx2, resp2) = open(&h, identity, hello(1)).await;
        let mut second = resp2.unwrap();
        second.message().await.unwrap(); // HelloAck

        stream_ends(&mut first).await;
        assert!(h.sessions.is_online(ep));
    }

    #[sqlx::test]
    async fn silent_session_goes_offline(pool: PgPool) {
        let h = start_with(pool, quick(2000)).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (_tx, resp) = open(&h, identity, hello(1)).await;
        let mut stream = resp.unwrap();
        stream.message().await.unwrap(); // HelloAck
        assert!(h.sessions.is_online(ep));

        stream_ends_within(patience(2000), &mut stream).await;
        assert!(!h.sessions.is_online(ep));
    }

    #[sqlx::test]
    async fn a_slow_store_does_not_count_as_silence(pool: PgPool) {
        let h = start_with(pool, quick(4000)).await;
        let (ep, tx, _stream) = online(&h).await;
        let offline_after = Duration::from_millis(4000);

        let mut lock = h.pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM endpoints WHERE id = $1 FOR UPDATE")
            .bind(ep)
            .execute(&mut *lock)
            .await
            .unwrap();
        tx.send(msg(agent_message::Message::Inventory(Inventory {
            hostname: "web-01".into(),
            ..Default::default()
        })))
        .await
        .unwrap();
        eventually(async || {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock')",
            )
            .fetch_one(&h.pool)
            .await
            .unwrap()
        })
        .await;
        // Longer than offline_after: the deadline set before the store blocked has passed.
        tokio::time::sleep(offline_after + Duration::from_millis(200)).await;
        let released = Instant::now();
        lock.rollback().await.unwrap();

        while released.elapsed() < offline_after / 2 {
            let online = h.sessions.is_online(ep);
            if released.elapsed() < offline_after / 2 {
                assert!(online, "a slow store must not count as silence");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        eventually(async || {
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM inventories WHERE endpoint_id = $1)")
                .bind(ep)
                .fetch_one(&h.pool)
                .await
                .unwrap()
        })
        .await;
        eventually_within(patience(4000), async || !h.sessions.is_online(ep)).await;
    }

    #[sqlx::test]
    async fn revoked_endpoint_is_disconnected_and_cannot_reconnect(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (_tx, resp) = open(&h, identity.clone(), hello(1)).await;
        let mut stream = resp.unwrap();
        stream.message().await.unwrap(); // HelloAck

        // What RevokeEndpoint will do: mark Revoked, then close the live Session.
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(ep)
            .execute(&h.pool)
            .await
            .unwrap();
        h.sessions.disconnect(ep);
        stream_ends(&mut stream).await;

        let (_tx, resp) = open(&h, identity, hello(1)).await;
        assert_eq!(resp.unwrap_err().code(), tonic::Code::Unauthenticated);
    }

    #[sqlx::test]
    async fn revoked_while_waiting_for_hello_gets_no_session(pool: PgPool) {
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (tx, rx) = mpsc::channel(16);
        let mut client = h.client(Some(identity)).await;
        let call = tokio::spawn(async move { client.open_session(ReceiverStream::new(rx)).await });
        // Let the certificate check pass, then revoke before the Hello arrives.
        tokio::time::sleep(Duration::from_millis(300)).await;
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(ep)
            .execute(&h.pool)
            .await
            .unwrap();
        h.sessions.disconnect(ep);
        tx.send(hello(1)).await.unwrap();

        let resp = call.await.unwrap();
        assert_eq!(resp.unwrap_err().code(), tonic::Code::Unauthenticated);
        assert!(!h.sessions.is_online(ep));
    }

    // --- Commands and process lists ---

    use crate::commands::{dispatch, DispatchError, NewCommand};
    use crate::sessions::LiveError;
    use valencermm_proto::agent::v1::{CheckUpdatesDone, ProcessList};
    use valencermm_proto::common::v1::{CommandResult, Interpreter, ProcessInfo};

    /// A paired Endpoint with an open Session, past the HelloAck.
    async fn online(h: &Harness) -> (Uuid, mpsc::Sender<AgentMessage>, Streaming<ServerMessage>) {
        let (ep, identity) = paired_endpoint(h).await;
        let (tx, resp) = open(h, identity, hello(1)).await;
        let mut stream = resp.unwrap();
        stream.message().await.unwrap(); // HelloAck
        (ep, tx, stream)
    }

    fn new_command(endpoint_id: Uuid) -> NewCommand {
        NewCommand {
            endpoint_id,
            operator_username: "alice".into(),
            interpreter: Interpreter::Sh,
            script: "echo hi".into(),
            timeout_seconds: 30,
            batch_id: None,
            script_name: None,
        }
    }

    fn result(id: &str, stdout: &str) -> AgentMessage {
        msg(agent_message::Message::CommandResult(CommandResult {
            id: id.into(),
            exit_code: Some(0),
            stdout: stdout.into(),
            ..Default::default()
        }))
    }

    /// Waits until the Server has processed everything `tx` sent so far (messages are handled
    /// in order, so once this Sample is stored, earlier messages were handled too).
    async fn flush(h: &Harness, tx: &mpsc::Sender<AgentMessage>) {
        let pool = &h.pool;
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM samples")
            .fetch_one(pool)
            .await
            .unwrap();
        tx.send(msg(agent_message::Message::Sample(Sample::default())))
            .await
            .unwrap();
        eventually(async || {
            // Keeps the Session alive while a slow Postgres makes this wait long.
            let _ = tx
                .send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
                .await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM samples")
                .fetch_one(pool)
                .await
                .unwrap();
            n > before
        })
        .await;
    }

    #[sqlx::test]
    async fn command_round_trips_and_its_result_is_stored_once(pool: PgPool) {
        let h = start(pool).await;
        let (ep, tx, mut stream) = online(&h).await;
        let (_other, other_tx, _other_stream) = online(&h).await;

        let id = dispatch(&h.pool, &h.sessions, new_command(ep))
            .await
            .unwrap();
        let sent = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::Command(cmd)) = sent.message else {
            panic!("expected Command, got {sent:?}");
        };
        assert_eq!(cmd.id, id.to_string());
        assert_eq!(cmd.script, "echo hi");

        // Another Endpoint cannot complete this Command.
        other_tx.send(result(&cmd.id, "forged")).await.unwrap();
        // The real result, then a resend after a "reconnect" that must be ignored.
        tx.send(result(&cmd.id, "hi")).await.unwrap();
        tx.send(result(&cmd.id, "again")).await.unwrap();
        flush(&h, &other_tx).await;
        flush(&h, &tx).await;

        let (status, stdout, hostname): (i16, Vec<u8>, String) =
            sqlx::query_as("SELECT status, stdout, endpoint_hostname FROM commands WHERE id = $1")
                .bind(id)
                .fetch_one(&h.pool)
                .await
                .unwrap();
        assert_eq!(status, 2, "Completed");
        assert_eq!(stdout, b"hi");
        assert_eq!(hostname, "");
    }

    #[sqlx::test]
    async fn command_to_offline_endpoint_is_rejected_and_not_stored(pool: PgPool) {
        let h = start(pool).await;
        let (ep, _) = paired_endpoint(&h).await;
        let err = dispatch(&h.pool, &h.sessions, new_command(ep))
            .await
            .unwrap_err();
        assert!(matches!(err, DispatchError::Live(LiveError::Offline)));
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM commands")
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert_eq!(n, 0);
    }

    #[sqlx::test]
    async fn process_list_is_relayed_live(pool: PgPool) {
        let h = start(pool).await;
        let (ep, tx, mut stream) = online(&h).await;

        let sessions = h.sessions.clone();
        let request = tokio::spawn(async move {
            sessions
                .request_process_list(ep, Duration::from_secs(5))
                .await
        });
        let sent = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::ProcessListRequest(req)) = sent.message else {
            panic!("expected ProcessListRequest, got {sent:?}");
        };
        tx.send(msg(agent_message::Message::ProcessList(ProcessList {
            request_id: req.request_id,
            processes: vec![ProcessInfo {
                pid: 42,
                name: "init".into(),
                ..Default::default()
            }],
        })))
        .await
        .unwrap();
        let processes = request.await.unwrap().unwrap();
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].pid, 42);

        // An Agent that never answers times out; an Offline Endpoint fails at once.
        let silent = h
            .sessions
            .request_process_list(ep, Duration::from_millis(200))
            .await;
        assert_eq!(silent.unwrap_err(), LiveError::Timeout);
        let (offline, _) = paired_endpoint(&h).await;
        let err = h
            .sessions
            .request_process_list(offline, Duration::from_secs(5))
            .await;
        assert_eq!(err.unwrap_err(), LiveError::Offline);
    }

    #[sqlx::test]
    async fn check_updates_is_relayed_live(pool: PgPool) {
        let h = start(pool).await;
        let (ep, tx, mut stream) = online(&h).await;

        let sessions = h.sessions.clone();
        let request = tokio::spawn(async move {
            sessions
                .request_check_updates(ep, Duration::from_secs(5))
                .await
        });
        let sent = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::CheckUpdatesRequest(req)) = sent.message else {
            panic!("expected CheckUpdatesRequest, got {sent:?}");
        };
        tx.send(msg(agent_message::Message::CheckUpdatesDone(
            CheckUpdatesDone {
                request_id: req.request_id,
                ok: true,
            },
        )))
        .await
        .unwrap();
        assert!(request.await.unwrap().unwrap());

        // A silent Agent times out; an Offline Endpoint fails at once and nothing is sent.
        let silent = h
            .sessions
            .request_check_updates(ep, Duration::from_millis(200))
            .await;
        assert_eq!(silent.unwrap_err(), LiveError::Timeout);
        let (offline, _) = paired_endpoint(&h).await;
        let err = h
            .sessions
            .request_check_updates(offline, Duration::from_secs(5))
            .await;
        assert_eq!(err.unwrap_err(), LiveError::Offline);
    }

    // --- Update Installs ---

    use crate::update_installs::{request, NewUpdateInstall};
    use valencermm_proto::agent::v1::UpdateInstallStarted;
    use valencermm_proto::common::v1::{
        OsInfo, RebootPolicy, UpdateInstallOutcome, UpdateInstallOutcomeKind, UpdateResult,
        UpdateResultStatus, UpdateSelection,
    };
    use valencermm_proto::operator::v1::UpdateInstallStatus;

    fn outcome(
        id: &str,
        kind: UpdateInstallOutcomeKind,
        status: UpdateResultStatus,
    ) -> AgentMessage {
        msg(agent_message::Message::UpdateInstallOutcome(
            UpdateInstallOutcome {
                id: id.into(),
                kind: kind as i32,
                results: vec![UpdateResult {
                    package: "openssl".into(),
                    status: status as i32,
                    exit_code: None,
                }],
                ..Default::default()
            },
        ))
    }

    async fn install_status(h: &Harness, id: Uuid) -> i16 {
        sqlx::query_scalar("SELECT status FROM update_installs WHERE id = $1")
            .bind(id)
            .fetch_one(&h.pool)
            .await
            .unwrap()
    }

    async fn next_ack(stream: &mut Streaming<ServerMessage>) -> String {
        let sent = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::UpdateInstallAck(ack)) = sent.message else {
            panic!("expected UpdateInstallAck, got {sent:?}");
        };
        ack.id
    }

    #[sqlx::test]
    async fn update_install_outcomes_are_stored_once_and_always_acknowledged(pool: PgPool) {
        use UpdateInstallOutcomeKind as Kind;
        use UpdateResultStatus as Result;
        let h = start(pool).await;
        let (ep, tx, mut stream) = online(&h).await;
        let (_other, other_tx, mut other_stream) = online(&h).await;
        let linux = Inventory {
            os: Some(OsInfo {
                family: "linux".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        tx.send(msg(agent_message::Message::Inventory(linux)))
            .await
            .unwrap();
        flush(&h, &tx).await;

        let new = NewUpdateInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            selection: UpdateSelection::All,
            reboot: RebootPolicy::Never,
        };
        let (id, status) = request(&h.pool, &h.sessions, new).await.unwrap();
        assert_eq!(status, UpdateInstallStatus::Requested);
        let sent = stream.message().await.unwrap().unwrap();
        let Some(server_message::Message::UpdateInstall(req)) = sent.message else {
            panic!("expected UpdateInstallRequest, got {sent:?}");
        };
        assert_eq!(req.id, id.to_string());

        tx.send(msg(agent_message::Message::UpdateInstallStarted(
            UpdateInstallStarted { id: req.id.clone() },
        )))
        .await
        .unwrap();
        flush(&h, &tx).await;
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Running as i16
        );

        // Another Endpoint cannot end it (its outcome is still acknowledged to it).
        other_tx
            .send(outcome(&req.id, Kind::Finished, Result::Installed))
            .await
            .unwrap();
        assert_eq!(next_ack(&mut other_stream).await, req.id);
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Running as i16
        );

        tx.send(outcome(&req.id, Kind::Interrupted, Result::Unspecified))
            .await
            .unwrap();
        assert_eq!(next_ack(&mut stream).await, req.id);
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Interrupted as i16
        );

        // A late outcome with results still ends an Interrupted one; a resend is ignored but
        // acknowledged again.
        tx.send(outcome(&req.id, Kind::Finished, Result::Installed))
            .await
            .unwrap();
        assert_eq!(next_ack(&mut stream).await, req.id);
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Succeeded as i16
        );
        tx.send(outcome(&req.id, Kind::Finished, Result::Failed))
            .await
            .unwrap();
        assert_eq!(next_ack(&mut stream).await, req.id);
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Succeeded as i16
        );
    }

    #[sqlx::test]
    async fn reboot_decisions_set_the_reboot_state_and_failures_the_error(pool: PgPool) {
        use crate::update_installs::{record_outcome, record_reboot_failed};
        use valencermm_proto::common::v1::RebootDecision as D;
        use valencermm_proto::operator::v1::UpdateInstallRebootState as S;
        let h = start(pool).await;
        let (ep, tx, mut stream) = online(&h).await;
        let linux = Inventory {
            os: Some(OsInfo {
                family: "linux".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        tx.send(msg(agent_message::Message::Inventory(linux)))
            .await
            .unwrap();
        flush(&h, &tx).await;
        let state = |id: Uuid| {
            sqlx::query_as::<_, (i16, bool, Option<String>)>(
                "SELECT reboot_state, reboot_state_at IS NOT NULL, reboot_error
                 FROM update_installs WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&h.pool)
        };
        let mut rebooting = None;
        for (decision, want) in [
            (D::Unspecified, S::Unspecified),
            (D::NotNeeded, S::NotNeeded),
            (D::Unknown, S::Unknown),
            (D::Rebooting, S::Rebooting),
        ] {
            let new = NewUpdateInstall {
                endpoint_id: ep,
                operator_username: "alice".into(),
                selection: UpdateSelection::All,
                reboot: RebootPolicy::Always,
            };
            let (id, _) = request(&h.pool, &h.sessions, new).await.unwrap();
            let sent = stream.message().await.unwrap().unwrap();
            let Some(server_message::Message::UpdateInstall(req)) = sent.message else {
                panic!("expected UpdateInstallRequest, got {sent:?}");
            };
            assert_eq!(req.reboot, RebootPolicy::Always as i32);
            let o = UpdateInstallOutcome {
                id: req.id,
                kind: UpdateInstallOutcomeKind::Finished as i32,
                reboot_decision: decision as i32,
                ..Default::default()
            };
            record_outcome(&h.pool, ep, &o).await.unwrap();
            assert_eq!(
                state(id).await.unwrap(),
                (want as i16, want != S::Unspecified, None)
            );
            rebooting = Some(id);
        }
        let id = rebooting.unwrap();
        // An unknown id changes nothing; a rebooting one fails with the error.
        record_reboot_failed(&h.pool, ep, &Uuid::now_v7().to_string(), "x")
            .await
            .unwrap();
        record_reboot_failed(&h.pool, ep, &id.to_string(), "no shutdown")
            .await
            .unwrap();
        assert_eq!(
            state(id).await.unwrap(),
            (S::RebootFailed as i16, true, Some("no shutdown".into()))
        );
        // Not rebooting any more: a late duplicate is ignored.
        record_reboot_failed(&h.pool, ep, &id.to_string(), "again")
            .await
            .unwrap();
        assert_eq!(state(id).await.unwrap().2.as_deref(), Some("no shutdown"));
    }

    #[sqlx::test]
    async fn only_a_protocol_7_report_ends_unfinished_installs(pool: PgPool) {
        use valencermm_proto::agent::v1::InstallReport;
        let h = start(pool).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (software, update) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query(
            "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                            status)
             VALUES ($1, $2, '', 'alice', 1)",
        )
        .bind(software)
        .bind(ep)
        .execute(&h.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO update_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                          selection, reboot, status)
             VALUES ($1, $2, '', 'alice', 1, 1, 1)",
        )
        .bind(update)
        .bind(ep)
        .execute(&h.pool)
        .await
        .unwrap();
        let statuses = || async {
            let s: (i16, i16) = sqlx::query_as(
                "SELECT (SELECT status FROM software_installs WHERE id = $1),
                        (SELECT status FROM update_installs WHERE id = $2)",
            )
            .bind(software)
            .bind(update)
            .fetch_one(&h.pool)
            .await
            .unwrap();
            s
        };

        // A protocol 6 Agent sends no report: nothing is ended.
        let (tx, resp) = open(&h, identity.clone(), hello(6)).await;
        resp.unwrap().message().await.unwrap();
        flush(&h, &tx).await;
        assert_eq!(statuses().await, (1, 1));

        // A report on a later Session that lists the Update Install ends only the other one.
        let (tx, resp) = open(&h, identity.clone(), hello(7)).await;
        resp.unwrap().message().await.unwrap();
        tx.send(msg(agent_message::Message::InstallReport(InstallReport {
            ids: vec![update.to_string()],
        })))
        .await
        .unwrap();
        flush(&h, &tx).await;
        assert_eq!(statuses().await, (7, 1));

        // Unlisted, it is ended too.
        tx.send(msg(agent_message::Message::InstallReport(InstallReport {
            ids: Vec::new(),
        })))
        .await
        .unwrap();
        flush(&h, &tx).await;
        assert_eq!(statuses().await, (7, 8));
    }

    /// A Running Software install of `ep`, cancelled by `cancelled_by` if given.
    #[sqlx::test]
    async fn the_winget_bundle_goes_only_to_the_endpoint_installing_it(pool: PgPool) {
        use valencermm_proto::agent::v1::DownloadWingetBundleRequest;
        use valencermm_proto::common::v1::SoftwareInstallAction;
        let h = start(pool).await;
        crate::winget_bundle::tests::store_bundle(h._dir.path());
        let (ep, identity) = paired_endpoint(&h).await;
        let (_, other) = paired_endpoint(&h).await;
        let insert = |id: Uuid, action: SoftwareInstallAction| {
            sqlx::query(
                "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname,
                                                operator_username, status, action)
                 VALUES ($1, $2, '', 'alice', 1, $3)",
            )
            .bind(id)
            .bind(ep)
            .bind(action as i16)
            .execute(&h.pool)
        };
        let id = Uuid::now_v7();
        insert(id, SoftwareInstallAction::BootstrapWinget)
            .await
            .unwrap();
        let download = |identity: &Identity, id: Uuid, name: &str| {
            let channel = h.client(Some(identity.clone()));
            let request = DownloadWingetBundleRequest {
                id: id.to_string(),
                name: name.into(),
            };
            async move {
                let mut stream = channel
                    .await
                    .download_winget_bundle(request)
                    .await?
                    .into_inner();
                let mut bytes = Vec::new();
                while let Some(chunk) = stream.message().await? {
                    bytes.extend(chunk.data);
                }
                Ok::<_, tonic::Status>(bytes)
            }
        };
        let name = "DesktopAppInstaller_Dependencies.zip";
        let refused = |r: Result<Vec<u8>, tonic::Status>| r.unwrap_err().code();

        assert_eq!(
            download(&identity, id, name).await.unwrap(),
            name.as_bytes()
        );
        for name in ["manifest.json", "../manifest.json", "other"] {
            assert_eq!(
                refused(download(&identity, id, name).await),
                tonic::Code::NotFound
            );
        }
        assert_eq!(
            refused(download(&other, id, name).await),
            tonic::Code::NotFound
        );
        sqlx::query("UPDATE software_installs SET status = 2")
            .execute(&h.pool)
            .await
            .unwrap();
        assert_eq!(
            refused(download(&identity, id, name).await),
            tonic::Code::NotFound
        );
        let ordinary = Uuid::now_v7();
        insert(ordinary, SoftwareInstallAction::Install)
            .await
            .unwrap();
        assert_eq!(
            refused(download(&identity, ordinary, name).await),
            tonic::Code::NotFound
        );
    }

    async fn running_install(h: &Harness, ep: Uuid, cancelled_by: Option<&str>) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO software_installs (id, endpoint_id, endpoint_hostname, operator_username,
                                            status, cancelled_by, cancelled_at)
             VALUES ($1, $2, '', 'alice', 1, $3, CASE WHEN $3 IS NOT NULL THEN now() END)",
        )
        .bind(id)
        .bind(ep)
        .bind(cancelled_by)
        .execute(&h.pool)
        .await
        .unwrap();
        id
    }

    /// Opens a Session and reads its HelloAck.
    async fn open_acked(
        h: &Harness,
        identity: &Identity,
        version: u32,
    ) -> (mpsc::Sender<AgentMessage>, Streaming<ServerMessage>) {
        let (tx, resp) = open(h, identity.clone(), hello(version)).await;
        let mut stream = resp.unwrap();
        let first = next_message(&mut stream).await;
        assert!(matches!(first, server_message::Message::HelloAck(_)));
        (tx, stream)
    }

    async fn next_message(stream: &mut Streaming<ServerMessage>) -> server_message::Message {
        let next = timeout(WAIT, stream.message()).await.expect("a message");
        next.unwrap().unwrap().message.unwrap()
    }

    async fn expect_cancel(stream: &mut Streaming<ServerMessage>, id: Uuid) {
        let next = next_message(stream).await;
        let server_message::Message::SoftwareInstallCancel(cancel) = next else {
            panic!("expected SoftwareInstallCancel, got {next:?}");
        };
        assert_eq!(cancel.id, id.to_string());
    }

    /// The Session works and nothing else was sent before: the next message is the
    /// acknowledgement of an outcome sent now.
    async fn expect_nothing_sent(
        tx: &mpsc::Sender<AgentMessage>,
        stream: &mut Streaming<ServerMessage>,
    ) {
        use valencermm_proto::common::v1::SoftwareInstallOutcome;
        let id = Uuid::now_v7().to_string();
        tx.send(msg(agent_message::Message::SoftwareInstallOutcome(
            SoftwareInstallOutcome {
                id: id.clone(),
                ..Default::default()
            },
        )))
        .await
        .unwrap();
        let next = next_message(stream).await;
        let server_message::Message::SoftwareInstallAck(ack) = next else {
            panic!("expected SoftwareInstallAck, got {next:?}");
        };
        assert_eq!(ack.id, id);
    }

    #[sqlx::test]
    async fn a_lost_cancel_is_sent_again_once_per_session_and_audited_once(pool: PgPool) {
        use valencermm_proto::agent::v1::InstallReport;
        let h = start(pool).await;
        for (requester, version) in [("alice", 5), ("policy", 7)] {
            let (ep, identity) = paired_endpoint(&h).await;
            let id = running_install(&h, ep, None).await;
            // A dead Session: it accepts the cancel and never delivers it.
            let (dead, _undelivered) = mpsc::channel(16);
            h.sessions.register(ep, dead, version);
            software_installs::cancel(&h.pool, &h.sessions, ep, id, requester)
                .await
                .unwrap();
            let cancelled = || async {
                let c: (String, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
                    "SELECT cancelled_by, cancelled_at FROM software_installs WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&h.pool)
                .await
                .unwrap();
                c
            };
            let before = cancelled().await;
            assert_eq!(before.0, requester);

            for _ in 0..2 {
                let (tx, mut stream) = open_acked(&h, &identity, version).await;
                expect_cancel(&mut stream, id).await;
                // A repeated Hello and a report listing the install cause no further cancel.
                tx.send(hello(version)).await.unwrap();
                tx.send(msg(agent_message::Message::InstallReport(InstallReport {
                    ids: vec![id.to_string()],
                })))
                .await
                .unwrap();
                expect_nothing_sent(&tx, &mut stream).await;
            }
            assert_eq!(cancelled().await, before);
            let audited: Vec<String> = sqlx::query_scalar(
                "SELECT actor FROM audit_log
                 WHERE action = 'cancel_software_install' AND target_id = $1",
            )
            .bind(ep)
            .fetch_all(&h.pool)
            .await
            .unwrap();
            assert_eq!(audited, [requester]);
        }
    }

    #[sqlx::test]
    async fn no_cancel_is_sent_again_without_a_cancelled_running_install(pool: PgPool) {
        let h = start(pool).await;
        // Another Endpoint's cancelled Running install is never sent here.
        let (other, _) = paired_endpoint(&h).await;
        running_install(&h, other, Some("alice")).await;
        let (ep, identity) = paired_endpoint(&h).await;
        let (tx, mut stream) = open_acked(&h, &identity, 7).await;
        expect_nothing_sent(&tx, &mut stream).await;

        // Running but not cancelled.
        let id = running_install(&h, ep, None).await;
        let (tx, mut stream) = open_acked(&h, &identity, 7).await;
        expect_nothing_sent(&tx, &mut stream).await;

        sqlx::query(
            "UPDATE software_installs SET cancelled_by = 'alice', cancelled_at = now()
             WHERE id = $1",
        )
        .bind(id)
        .execute(&h.pool)
        .await
        .unwrap();
        // An Agent too old to cancel.
        let (tx, mut stream) = open_acked(&h, &identity, 4).await;
        expect_nothing_sent(&tx, &mut stream).await;
        // The same record is sent to a newer Agent, until the install ends.
        let (_tx, mut stream) = open_acked(&h, &identity, 5).await;
        expect_cancel(&mut stream, id).await;
        use valencermm_proto::operator::v1::SoftwareInstallStatus::{Finished, Lost};
        for ended in [Finished, Lost] {
            sqlx::query("UPDATE software_installs SET status = $2 WHERE id = $1")
                .bind(id)
                .bind(ended as i16)
                .execute(&h.pool)
                .await
                .unwrap();
            let (tx, mut stream) = open_acked(&h, &identity, 7).await;
            expect_nothing_sent(&tx, &mut stream).await;
        }
    }

    // --- An Agent that stops reading ---

    use valencermm_proto::agent::v1::HelloAck;

    fn quick(offline_after_ms: u64) -> Settings {
        Settings {
            offline_after: Duration::from_millis(offline_after_ms),
            ..Settings::default()
        }
    }

    /// How long a test waits for a Session to end: twice `offline_after` (the deadline and a
    /// check tick), and WAIT on top for a loaded machine.
    fn patience(offline_after_ms: u64) -> Duration {
        WAIT + Duration::from_millis(2 * offline_after_ms)
    }

    /// Fills the Session's channel with messages too big for the transport to drain into its
    /// window, until it stays full across a pause. Heartbeats go out meanwhile, so a slow fill
    /// is less likely to end the Session by silence.
    async fn stably_full(h: &Harness, ep: Uuid, tx: &mpsc::Sender<AgentMessage>) {
        let big = ServerMessage {
            message: Some(server_message::Message::HelloAck(HelloAck {
                watched_services: vec!["x".repeat(16_000)],
                ..Default::default()
            })),
        };
        let outbound = h.sessions.sender(ep).unwrap();
        loop {
            while outbound.try_send(Ok(big.clone())).is_ok() {}
            let _ = tx
                .send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            if outbound.try_send(Ok(big.clone())).is_err() {
                return;
            }
        }
    }

    /// Reads the Agent's stream until the channel has room again.
    async fn read_until_room(h: &Harness, ep: Uuid, stream: &mut Streaming<ServerMessage>) {
        while !h.sessions.has_room(ep) {
            let m = timeout(WAIT, stream.message()).await.unwrap().unwrap();
            let m = m.unwrap();
            assert!(!matches!(
                m.message,
                Some(server_message::Message::UpdateInstallAck(_))
            ));
        }
    }

    /// Heartbeats every 100 ms, so tests keep `offline_after` at 2 s or more (20x).
    async fn heartbeats(tx: &mpsc::Sender<AgentMessage>, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            tx.send(msg(agent_message::Message::Heartbeat(Heartbeat {})))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// A Running Update Install on a Linux Endpoint's open Session: (Endpoint, install id, ...).
    async fn stuck_install(
        h: &Harness,
    ) -> (
        Uuid,
        Uuid,
        mpsc::Sender<AgentMessage>,
        Streaming<ServerMessage>,
        Identity,
    ) {
        let (ep, identity) = paired_endpoint(h).await;
        let (tx, resp) = open(h, identity.clone(), hello(1)).await;
        let mut stream = resp.unwrap();
        stream.message().await.unwrap(); // HelloAck

        // Setup steps can each take seconds on a loaded machine: heartbeats make silence less
        // likely.
        let beat_tx = tx.clone();
        let beat = tokio::spawn(async move { heartbeats(&beat_tx, WAIT).await });
        let linux = Inventory {
            os: Some(OsInfo {
                family: "linux".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        tx.send(msg(agent_message::Message::Inventory(linux)))
            .await
            .unwrap();
        flush(h, &tx).await;
        let new = NewUpdateInstall {
            endpoint_id: ep,
            operator_username: "alice".into(),
            selection: UpdateSelection::All,
            reboot: RebootPolicy::Never,
        };
        let (id, _) = request(&h.pool, &h.sessions, new).await.unwrap();
        stream.message().await.unwrap(); // UpdateInstallRequest
        tx.send(msg(agent_message::Message::UpdateInstallStarted(
            UpdateInstallStarted { id: id.to_string() },
        )))
        .await
        .unwrap();
        flush(h, &tx).await;
        beat.abort();
        (ep, id, tx, stream, identity)
    }

    fn finished(id: Uuid) -> AgentMessage {
        outcome(
            &id.to_string(),
            UpdateInstallOutcomeKind::Finished,
            UpdateResultStatus::Installed,
        )
    }

    #[sqlx::test]
    async fn silent_agent_with_a_full_channel_goes_offline_after_an_outcome(pool: PgPool) {
        // Silence ends this Session `offline_after` after `finished`, which must arrive
        // within `offline_after` of the last heartbeat: leave room for a loaded machine.
        let h = start_with(pool, quick(4000)).await;
        let (ep, id, tx, _stream, _) = stuck_install(&h).await;
        stably_full(&h, ep, &tx).await;
        tx.send(finished(id)).await.unwrap();
        eventually(async || install_status(&h, id).await == UpdateInstallStatus::Succeeded as i16)
            .await;
        eventually_within(patience(4000), async || !h.sessions.is_online(ep)).await;
    }

    #[sqlx::test]
    async fn heartbeating_agent_with_a_full_channel_goes_offline(pool: PgPool) {
        let h = start_with(pool, quick(2000)).await;
        let (ep, tx, _stream) = online(&h).await;
        stably_full(&h, ep, &tx).await;
        let end = Instant::now() + patience(2000);
        while h.sessions.is_online(ep) {
            assert!(Instant::now() < end, "still online");
            heartbeats(&tx, Duration::from_millis(100)).await;
        }
    }

    #[sqlx::test]
    async fn a_session_ended_for_not_taking_messages_stores_the_mark(pool: PgPool) {
        let h = start_with(pool, quick(2000)).await;
        let (ep, tx, _stream) = online(&h).await;
        // Heartbeats throughout, so only the full channel can end the Session.
        let beat_tx = tx.clone();
        let beat = tokio::spawn(async move { heartbeats(&beat_tx, patience(2000)).await });
        stably_full(&h, ep, &tx).await;
        eventually_within(patience(2000), async || !h.sessions.is_online(ep)).await;
        beat.abort();
        let stored: bool = sqlx::query_scalar("SELECT not_taking FROM endpoints WHERE id = $1")
            .bind(ep)
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert!(stored, "the not-taking-messages mark is stored");
    }

    #[sqlx::test]
    async fn a_brief_full_channel_keeps_the_session_and_restarts_the_timer(pool: PgPool) {
        // Long, so a busy machine has about 3 s of room in both halves.
        let offline_after = 8000;
        let h = start_with(pool, quick(offline_after)).await;
        let (ep, tx, mut stream) = online(&h).await;
        let first = Instant::now();
        stably_full(&h, ep, &tx).await;
        // Full for more than a check tick (`offline_after / 2`) so a tick sees it, and for
        // less than `offline_after` so the Session must survive it. A busy machine only makes
        // the hold longer, so 5/8 leaves 1/8 past the tick and 3/8 short of `offline_after`.
        heartbeats(&tx, Duration::from_millis(offline_after * 5 / 8)).await;
        read_until_room(&h, ep, &mut stream).await;
        // Room is seen at a check, then the Session keeps going well past the first full period.
        heartbeats(&tx, Duration::from_millis(offline_after / 2 + 200)).await;
        while first.elapsed() < Duration::from_millis(3 * offline_after) {
            heartbeats(&tx, Duration::from_millis(100)).await;
            assert!(h.sessions.is_online(ep));
        }
        // Taken before the channel fills: with the timer restarted the Session cannot end
        // before `offline_after` after this; without the restart it ends at the next check,
        // within the 5/8 of `offline_after` held below.
        let second = Instant::now();
        stably_full(&h, ep, &tx).await;
        while second.elapsed() < Duration::from_millis(offline_after * 5 / 8) {
            heartbeats(&tx, Duration::from_millis(100)).await;
        }
        assert!(h.sessions.is_online(ep), "timer must have restarted");
        let end = Instant::now() + patience(offline_after);
        while h.sessions.is_online(ep) {
            assert!(Instant::now() < end, "still online");
            heartbeats(&tx, Duration::from_millis(100)).await;
        }
    }

    #[sqlx::test]
    async fn a_dropped_acknowledgement_is_sent_again_on_the_resend(pool: PgPool) {
        let h = start(pool).await;
        let (ep, id, tx, mut stream, _) = stuck_install(&h).await;
        stably_full(&h, ep, &tx).await;
        tx.send(finished(id)).await.unwrap();
        eventually(async || install_status(&h, id).await == UpdateInstallStatus::Succeeded as i16)
            .await;
        read_until_room(&h, ep, &mut stream).await;
        tx.send(finished(id)).await.unwrap();
        let acked = loop {
            let m = timeout(WAIT, stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let Some(server_message::Message::UpdateInstallAck(ack)) = m.message {
                break ack.id;
            }
        };
        assert_eq!(acked, id.to_string());
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM update_installs WHERE id = $1")
            .bind(id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            install_status(&h, id).await,
            UpdateInstallStatus::Succeeded as i16
        );
    }

    #[sqlx::test]
    async fn revoke_with_a_full_channel_ends_the_session_loop(pool: PgPool) {
        let h = start(pool).await;
        let (ep, id, tx, mut stream, _) = stuck_install(&h).await;
        stably_full(&h, ep, &tx).await;
        tx.send(finished(id)).await.unwrap();
        eventually(async || install_status(&h, id).await == UpdateInstallStatus::Succeeded as i16)
            .await;
        let weak = h.sessions.sender(ep).unwrap().downgrade();
        sqlx::query("UPDATE endpoints SET revoked_at = now() WHERE id = $1")
            .bind(ep)
            .execute(&h.pool)
            .await
            .unwrap();
        h.sessions.disconnect(ep);
        eventually(async || weak.upgrade().is_none()).await;
        while let Ok(Some(_)) = timeout(WAIT, stream.message()).await.expect("stream ends") {}
    }

    #[sqlx::test]
    async fn replacement_with_a_full_channel_ends_the_old_loop(pool: PgPool) {
        let h = start(pool).await;
        let (ep, id, tx, _stream, identity) = stuck_install(&h).await;
        stably_full(&h, ep, &tx).await;
        tx.send(finished(id)).await.unwrap();
        eventually(async || install_status(&h, id).await == UpdateInstallStatus::Succeeded as i16)
            .await;
        let weak = h.sessions.sender(ep).unwrap().downgrade();
        let (_tx2, resp2) = open(&h, identity, hello(1)).await;
        let _stream2 = resp2.unwrap();
        eventually(async || weak.upgrade().is_none()).await;
        assert!(h.sessions.is_online(ep));
    }
}
