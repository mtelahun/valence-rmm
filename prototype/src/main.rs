//! Throwaway: answers the Part B prototype questions in doc/spec/remote-desktop.md.
//! Plays the Server and the Agent at once. `out/*.bin` hold every byte the Server could read.
use std::sync::Arc;

use anyhow::Context;
use futures_util::{SinkExt, StreamExt};
use ironrdp_rdcleanpath::RDCleanPathPdu;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

/// The Remote Desktop service's certificate is self-signed. Only for loopback.
#[derive(Debug)]
struct AnyCertificate(rustls::crypto::CryptoProvider);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    std::fs::create_dir_all("out")?;
    let listener = TcpListener::bind("127.0.0.1:9600").await?;
    println!("listening");
    for n in 0.. {
        let (tcp, _) = listener.accept().await?;
        tokio::spawn(async move {
            match serve(tcp, n).await {
                Ok(()) => println!("{n}: ended"),
                Err(e) => println!("{n}: {e:#}"),
            }
        });
    }
    Ok(())
}

async fn serve(tcp: TcpStream, n: usize) -> anyhow::Result<()> {
    let mut ws = tokio_tungstenite::accept_async(tcp).await?;
    let mut from_browser = tokio::fs::File::create(format!("out/{n}-from-browser.bin")).await?;
    let mut to_browser = tokio::fs::File::create(format!("out/{n}-to-browser.bin")).await?;
    let first = ws.next().await.context("no request")??.into_data();
    from_browser.write_all(&first).await?;
    let request = RDCleanPathPdu::from_der(&first).map_err(|e| anyhow::anyhow!("request: {e}"))?;
    println!("{n}: request of {} bytes for {:?}, ignored", first.len(), request.destination);
    let x224 = request.x224_connection_pdu.context("no X.224")?;

    let mut rdp = TcpStream::connect("127.0.0.1:3389").await.context("connect")?;
    rdp.write_all(x224.as_bytes()).await?;
    let mut answer = vec![0; 4];
    rdp.read_exact(&mut answer).await.context("X.224 answer")?;
    let len = u16::from_be_bytes([answer[2], answer[3]]) as usize;
    anyhow::ensure!((4..=512).contains(&len), "X.224 length {len}");
    answer.resize(len, 0);
    rdp.read_exact(&mut answer[4..]).await?;
    // The last 4 bytes: 1 TLS only, 2 CredSSP, 8 CredSSP with early authorization.
    println!("{n}: X.224 answer, type {:?} protocol {:?}", answer.get(11), answer.last_chunk::<4>().map(|b| u32::from_le_bytes(*b)));

    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, rdp)
        .await
        .context("TLS")?;
    let (_, session) = tls.get_ref();
    println!("{n}: {:?}", session.protocol_version());
    let chain: Vec<Vec<u8>> = session.peer_certificates().unwrap_or_default().iter().map(|c| c.to_vec()).collect();
    let response = RDCleanPathPdu::new_response("127.0.0.1".into(), answer, chain).and_then(|r| r.to_der()).map_err(|e| anyhow::anyhow!("response: {e}"))?;
    to_browser.write_all(&response).await?;
    ws.send(Message::binary(response)).await?;

    let (mut tx, mut rx) = ws.split();
    let (mut from_rdp, mut to_rdp) = tokio::io::split(tls);
    let up = async {
        while let Some(m) = rx.next().await {
            let m = m?;
            if m.is_close() {
                break;
            }
            let data = m.into_data();
            from_browser.write_all(&data).await?;
            to_rdp.write_all(&data).await?;
        }
        anyhow::Ok("browser closed")
    };
    let down = async {
        let mut buffer = vec![0; 16 * 1024];
        let (mut total, mut slowest) = (0u64, std::time::Duration::ZERO);
        let mut told = std::time::Instant::now();
        loop {
            let len = from_rdp.read(&mut buffer).await?;
            if len == 0 {
                return anyhow::Ok("Windows closed");
            }
            to_browser.write_all(&buffer[..len]).await?;
            let start = std::time::Instant::now();
            // Waits when the browser is slow, which holds Windows back.
            tx.send(Message::binary(buffer[..len].to_vec())).await?;
            slowest = slowest.max(start.elapsed());
            total += len as u64;
            if told.elapsed().as_secs() >= 5 {
                println!("{n}: {} KB to the browser, slowest send {slowest:?}", total / 1024);
                (told, slowest) = (std::time::Instant::now(), std::time::Duration::ZERO);
            }
        }
    };
    let why = tokio::select! { r = up => r?, r = down => r? };
    println!("{n}: {why}");
    from_browser.flush().await?;
    to_browser.flush().await?;
    Ok(())
}
