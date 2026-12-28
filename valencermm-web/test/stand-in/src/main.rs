//! Stands in for the Server, the Agent and Windows in the Private Desktop page's browser test
//! (`npm run test:browser`), and records all that the browser sends.
//!
//! `private-desktop-stand-in <account> <password>` prints its address and runs until it is killed.
//! `GET /received` gives what it has received so far.

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use hyper_util::rt::TokioIo;
use ironrdp_acceptor::{accept_begin, accept_credssp, accept_finalize, Acceptor, BeginResult};
use ironrdp_acceptor::{ConnectorResult, DesktopSize};
use ironrdp_pdu::rdp::client_info::Credentials;
use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathPdu};
use ironrdp_tokio::{FramedWrite, NetworkClient, TokioFramed};
use prost::Message as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Notify;
use tower::ServiceExt;
use valencermm_proto::operator::v1 as proto;
use valencermm_server::web_ui;

#[derive(Default)]
struct Received {
    rpc: Vec<u8>,
    control: Vec<u8>,
    picture: Vec<u8>,
    /// Windows' side of the connection was set up to the end.
    connected: bool,
    picture_closed: bool,
}

struct StandIn {
    credentials: Credentials,
    certificate: Vec<u8>,
    public_key: Vec<u8>,
    received: Mutex<Received>,
    picture_closed: Notify,
}

type Shared = Arc<StandIn>;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(username), Some(password)) = (args.next(), args.next()) else {
        anyhow::bail!("usage: private-desktop-stand-in <account> <password>");
    };
    let key = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])?.self_signed(&key)?;
    let stand_in = Arc::new(StandIn {
        credentials: Credentials {
            username,
            password,
            domain: None,
        },
        certificate: cert.der().to_vec(),
        public_key: key.public_key_raw().to_vec(),
        received: Default::default(),
        picture_closed: Notify::new(),
    });
    let app = axum::Router::new()
        .route(
            "/valencermm.operator.v1.OperatorService/{method}",
            post(rpc),
        )
        .route("/remote-desktop/ws/control", any(control))
        .route("/remote-desktop/rdp/picture", any(picture))
        .route("/received", get(received))
        .fallback(web_ui::serve)
        .with_state(stand_in);
    // Post-quantum key exchange does not matter here.
    #[allow(deprecated)]
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key.into())?;
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("https://localhost:{}", listener.local_addr()?.port());
    loop {
        let (tcp, _) = listener.accept().await?;
        let (tls, app) = (tls.clone(), app.clone());
        tokio::spawn(async move {
            let Ok(stream) = tls.accept(tcp).await else {
                return;
            };
            let service = hyper::service::service_fn(move |req| app.clone().oneshot(req));
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await;
        });
    }
}

async fn received(State(stand_in): State<Shared>) -> String {
    let r = stand_in.received.lock().unwrap();
    json!({
        "rpc": hex::encode(&r.rpc),
        "control": hex::encode(&r.control),
        "picture": hex::encode(&r.picture),
        "connected": r.connected,
        "pictureClosed": r.picture_closed,
    })
    .to_string()
}

/// The three calls the page makes, as grpc-web.
async fn rpc(
    State(stand_in): State<Shared>,
    Path(method): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    stand_in.received.lock().unwrap().rpc.extend(&body);
    let answer = match method.as_str() {
        "GetEndpoint" => proto::Endpoint {
            id: "endpoint".into(),
            hostname: "WS-01".into(),
            private_desktop: proto::PrivateDesktopState::Available.into(),
            private_desktop_prompts: true,
            ..Default::default()
        }
        .encode_to_vec(),
        "StartPrivateDesktop" => proto::StartPrivateDesktopResponse {
            ticket: "control".into(),
            ..Default::default()
        }
        .encode_to_vec(),
        _ => Vec::new(),
    };
    let mut frames = Vec::new();
    for (flags, frame) in [(0, answer), (0x80, b"grpc-status:0\r\n".to_vec())] {
        frames.push(flags);
        frames.extend((frame.len() as u32).to_be_bytes());
        frames.extend(frame);
    }
    (
        [(header::CONTENT_TYPE, "application/grpc-web+proto")],
        frames,
    )
}

async fn control(State(stand_in): State<Shared>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(async move |mut ws| {
        let say = |text: serde_json::Value| Message::Text(text.to_string().into());
        let _ = ws.send(say(json!({"type": "asking"}))).await;
        let _ = ws
            .send(say(json!({"type": "started", "ticket": "picture"})))
            .await;
        loop {
            tokio::select! {
                message = ws.recv() => match message {
                    Some(Ok(Message::Text(text))) => {
                        stand_in.received.lock().unwrap().control.extend(text.as_bytes());
                        break;
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                },
                () = stand_in.picture_closed.notified() => break,
            }
        }
        let _ = ws
            .send(say(json!({"type": "ended", "reason": "closed"})))
            .await;
    })
}

async fn picture(State(stand_in): State<Shared>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(async move |mut ws| {
        if let Err(e) = relay(&stand_in, &mut ws).await {
            eprintln!("picture socket: {e:#}");
        }
        // Whatever the browser had still sent.
        let _ = ws.send(Message::Close(None)).await;
        while receive(&stand_in, &mut ws).await.is_some() {}
        stand_in.received.lock().unwrap().picture_closed = true;
        stand_in.picture_closed.notify_one();
    })
}

async fn receive(stand_in: &StandIn, ws: &mut WebSocket) -> Option<Vec<u8>> {
    loop {
        match ws.recv().await? {
            Ok(Message::Binary(bytes)) => {
                stand_in.received.lock().unwrap().picture.extend(&bytes);
                return Some(bytes.into());
            }
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

/// The Agent's part: answers the RDCleanPath request, then passes bytes between the browser and
/// `windows`.
async fn relay(stand_in: &Shared, ws: &mut WebSocket) -> anyhow::Result<()> {
    let mut request = Vec::new();
    while !matches!(
        RDCleanPathPdu::detect(&request),
        DetectionResult::Detected { total_length, .. } if request.len() >= total_length
    ) {
        let Some(bytes) = receive(stand_in, ws).await else {
            anyhow::bail!("closed before the RDCleanPath request");
        };
        request.extend(bytes);
    }
    let x224 = RDCleanPathPdu::from_der(&request)?
        .x224_connection_pdu
        .ok_or_else(|| anyhow::anyhow!("no X.224 request"))?;

    let (mut agent, windows_end) = tokio::io::duplex(1 << 20);
    agent.write_all(x224.as_bytes()).await?;
    let shared = stand_in.clone();
    // The acceptor's futures are not `Send`, so it gets a thread of its own.
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = runtime.block_on(windows(&shared, windows_end)) {
            eprintln!("Windows: {e:?}");
        }
    });
    let mut confirm = vec![0; 1024];
    let length = agent.read(&mut confirm).await?;
    confirm.truncate(length);
    let response =
        RDCleanPathPdu::new_response("127.0.0.1".into(), confirm, [stand_in.certificate.clone()])?;
    ws.send(Message::Binary(response.to_der()?.into())).await?;

    let mut bytes = vec![0; 1 << 16];
    loop {
        tokio::select! {
            read = agent.read(&mut bytes) => match read? {
                0 => return Ok(()),
                n => ws.send(Message::Binary(bytes[..n].to_vec().into())).await?,
            },
            sent = receive(stand_in, ws) => match sent {
                Some(sent) => agent.write_all(&sent).await?,
                None => return Ok(()),
            },
        }
    }
}

/// Only Kerberos would need it.
struct NoNetwork;

impl NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ConnectorResult<Vec<u8>> {
        unreachable!("NTLM needs no network")
    }
}

/// Windows' part, without the TLS that the Agent ends: signs in, sends a pointer image, and then
/// ignores what it gets.
async fn windows(stand_in: &StandIn, stream: DuplexStream) -> anyhow::Result<()> {
    use ironrdp_pdu::nego::SecurityProtocol;
    let size = DesktopSize {
        width: 1280,
        height: 720,
    };
    let mut acceptor = Acceptor::new(
        SecurityProtocol::HYBRID,
        size,
        Vec::new(),
        Some(stand_in.credentials.clone()),
    );
    let BeginResult::ShouldUpgrade(stream) =
        accept_begin(TokioFramed::new(stream), &mut acceptor).await?
    else {
        anyhow::bail!("the browser did not ask for Network Level Authentication");
    };
    acceptor.mark_security_upgrade_as_done();
    let mut framed = TokioFramed::new(stream);
    accept_credssp(
        &mut framed,
        &mut acceptor,
        &mut NoNetwork,
        "localhost".to_owned().into(),
        stand_in.public_key.clone(),
        None,
    )
    .await?;
    let (mut framed, _) = accept_finalize(framed, &mut acceptor).await?;
    framed.write_all(&pointer_image()).await?;
    stand_in.received.lock().unwrap().connected = true;
    let (mut stream, _) = framed.into_inner();
    tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
    Ok(())
}

/// A fast-path color pointer update (MS-RDPBCGR 2.2.9.1.2.1.7), 8 by 8 pixels. The page's policy
/// blocks the `data:` address IronRDP would show it from.
fn pointer_image() -> Vec<u8> {
    let (xor, and) = ([0x80; 8 * 8 * 3], [0; 8 * 2]);
    let mut pointer = Vec::new();
    for field in [0, 0, 0, 8, 8, and.len() as u16, xor.len() as u16] {
        pointer.extend(field.to_le_bytes());
    }
    pointer.extend(xor);
    pointer.extend(and);
    let length = pointer.len() as u16;
    let mut update = vec![0];
    update.extend((0x8000 | (length + 6)).to_be_bytes());
    update.push(0x09);
    update.extend(length.to_le_bytes());
    update.extend(pointer);
    update
}
