//! The Operator port's listener over a real TLS connection, as HTTP/2 and as HTTP/1.1.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use http_body_util::BodyExt;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use valencermm_proto::operator::v1::{LoginRequest, WhoAmIRequest};
use valencermm_server::{agent_updates, operator_service, operators, webhooks};

const PASSWORD: &str = "correct horse battery";

struct Server {
    addr: SocketAddr,
    roots: rustls::RootCertStore,
}

async fn start(pool: PgPool) -> Server {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    operators::add_operator(&pool, "admin", PASSWORD, "admin@example.com")
        .await
        .unwrap();
    let api = operator_service::OperatorApi {
        pool,
        sessions: Default::default(),
        agent_address: String::new(),
        ca_fingerprint: String::new(),
        email_enabled: false,
        webhook_allow_private: false,
        public_url: None,
        webhook_tls: webhooks::client_config(),
        state_dir: "/nonexistent".into(),
        releases: agent_updates::Releases::new("/nonexistent"),
        login_limiter: Default::default(),
    };
    let tls = operator_service::tls_config(&cert.pem(), &key.serialize_pem()).unwrap();
    tokio::spawn(operator_service::serve(api, tls, listener));
    Server { addr, roots }
}

impl Server {
    async fn tls(&self, alpn: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut config = rustls::ClientConfig::builder()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        let tcp = TcpStream::connect(self.addr).await.unwrap();
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn.as_bytes()));
        stream
    }

    /// Sends one request on a new connection of the given protocol.
    async fn send(&self, alpn: &str, mut req: Request<Body>) -> Response<Bytes> {
        let io = TokioIo::new(self.tls(alpn).await);
        let resp = if alpn == "h2" {
            let uri = format!("https://localhost{}", req.uri());
            *req.uri_mut() = uri.parse().unwrap();
            let (mut client, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                    .await
                    .unwrap();
            tokio::spawn(conn);
            client.send_request(req).await.unwrap()
        } else {
            req.headers_mut()
                .insert("host", "localhost".parse().unwrap());
            let (mut client, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(conn);
            client.send_request(req).await.unwrap()
        };
        let (parts, body) = resp.into_parts();
        Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
    }

    async fn login(&self, alpn: &str, username: &str, password: &str) -> Response<Bytes> {
        let msg = LoginRequest {
            username: username.into(),
            password: password.into(),
        };
        self.send(alpn, call("Login", WEB, None, msg)).await
    }
}

const WEB: &str = "application/grpc-web+proto";

fn call(
    method: &str,
    content_type: &str,
    cookie: Option<&str>,
    msg: impl Message,
) -> Request<Body> {
    let msg = msg.encode_to_vec();
    let mut body = vec![0];
    body.extend((msg.len() as u32).to_be_bytes());
    body.extend(msg);
    let mut req = Request::post(format!("/valencermm.operator.v1.OperatorService/{method}"))
        .header("content-type", content_type)
        .header("te", "trailers");
    if let Some(cookie) = cookie {
        req = req.header("cookie", cookie);
    }
    req.body(Body::from(body)).unwrap()
}

/// The gRPC status of a grpc-web response: a header, or in the trailers at the end of the body.
fn grpc_status(resp: &Response<Bytes>) -> String {
    if let Some(status) = resp.headers().get("grpc-status") {
        return status.to_str().unwrap().to_owned();
    }
    let body = String::from_utf8_lossy(resp.body());
    let (_, rest) = body.split_once("grpc-status:").expect("a gRPC status");
    rest.trim().split(['\r', '\n']).next().unwrap().to_owned()
}

#[sqlx::test]
async fn serves_grpc_web_and_the_web_ui_over_both_protocols(pool: PgPool) {
    let server = start(pool).await;
    for alpn in ["h2", "http/1.1"] {
        let login = server.login(alpn, "admin", PASSWORD).await;
        assert_eq!(grpc_status(&login), "0", "{alpn}");
        let cookie = login.headers()["set-cookie"].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();

        let who = |ct, cookie| call("WhoAmI", ct, cookie, WhoAmIRequest::default());
        let resp = server.send(alpn, who(WEB, Some(&cookie))).await;
        assert_eq!(grpc_status(&resp), "0", "{alpn}");
        let resp = server.send(alpn, who(WEB, None)).await;
        assert_eq!(grpc_status(&resp), "16", "{alpn}: no cookie");

        // The cookie counts on grpc-web only; over HTTP/1.1 plain gRPC is refused outright.
        let resp = server
            .send(alpn, who("application/grpc", Some(&cookie)))
            .await;
        if alpn == "h2" {
            assert_eq!(resp.headers()["grpc-status"], "16");
        } else {
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }

        // The page itself, or the placeholder of a build without it.
        for path in ["/", "/endpoints"] {
            let page = Request::get(path).body(Body::empty()).unwrap();
            let page = server.send(alpn, page).await;
            assert!(
                [StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE].contains(&page.status()),
                "{alpn} {path}: {}",
                page.status()
            );
            assert!(page.headers().contains_key("content-security-policy"));
            assert!(page.body().starts_with(b"<!doctype html>"), "{alpn} {path}");
        }
    }
}

/// The limiter must see the client's address: usernames differ, so only the address can lock.
#[sqlx::test]
async fn failed_logins_from_one_address_lock_it_over_both_protocols(pool: PgPool) {
    let server = start(pool).await;
    for user in 0..20 {
        let alpn = if user % 2 == 0 { "h2" } else { "http/1.1" };
        let resp = server.login(alpn, &format!("user{user}"), "wrong").await;
        assert_eq!(grpc_status(&resp), "16");
    }
    for alpn in ["h2", "http/1.1"] {
        let resp = server.login(alpn, "admin", PASSWORD).await;
        assert_ne!(grpc_status(&resp), "0", "{alpn}");
    }
}

/// Clients that connect and stall, or don't speak TLS, neither hold up others nor stay connected.
#[sqlx::test]
async fn stalled_and_broken_clients_are_dropped_without_holding_up_others(pool: PgPool) {
    let server = start(pool).await;
    let mut silent = TcpStream::connect(server.addr).await.unwrap();
    let mut no_request = server.tls("http/1.1").await;
    let mut half_request = server.tls("http/1.1").await;
    half_request.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let mut garbage = TcpStream::connect(server.addr).await.unwrap();
    garbage.write_all(&[b'x'; 4096]).await.unwrap();

    let login = tokio::time::timeout(
        Duration::from_secs(5),
        server.login("h2", "admin", PASSWORD),
    );
    assert_eq!(grpc_status(&login.await.expect("not held up")), "0");

    let mut buf = Vec::new();
    // Closed, cleanly or not: the read ends.
    let closed = async {
        let _ = garbage.read_to_end(&mut buf).await;
        let _ = silent.read_to_end(&mut buf).await;
        let _ = no_request.read_to_end(&mut buf).await;
        let _ = half_request.read_to_end(&mut buf).await;
    };
    tokio::time::timeout(Duration::from_secs(15), closed)
        .await
        .expect("closed after the 10 second limit");
}
