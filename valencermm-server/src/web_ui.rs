//! The web UI (`valencermm-web/dist`), embedded in the binary and served from the Operator port
//! behind the gRPC routes.

use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::RustEmbed)]
#[folder = "../valencermm-web/dist"]
// Debug builds compile without the UI and serve a placeholder; build.rs makes release builds
// fail instead, so a shipped Server always has it.
#[allow_missing = true]
struct Assets;

/// Same-origin only: the page talks to this Server and nothing else, and may not be framed.
const CSP: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The Remote Shell page's own policy: xterm.js injects styles, and its screen stays black
/// without them. Scripts are as restricted as everywhere else.
const REMOTE_SHELL_PAGE: &str = "remote-shell.html";
const REMOTE_SHELL_CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; \
    frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The Private Desktop page's own policy: IronRDP is WebAssembly, loads it from a `data:` address,
/// and injects styles. `'wasm-unsafe-eval'` does not allow JavaScript's `eval`.
const PRIVATE_DESKTOP_PAGE: &str = "private-desktop.html";
const PRIVATE_DESKTOP_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self' 'unsafe-inline'; connect-src 'self' data:; \
    frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The Console Takeover page's own policy: noVNC draws JPEG areas and the pointer from `data:`
/// addresses.
const CONSOLE_TAKEOVER_PAGE: &str = "console-takeover.html";
const CONSOLE_TAKEOVER_CSP: &str = "default-src 'self'; img-src 'self' data:; \
    frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const PLACEHOLDER: &str = "<!doctype html><title>ValenceRMM</title><p>The web UI is not built. \
    Run <code>npm ci &amp;&amp; npm run build</code> in <code>valencermm-web/</code> and rebuild the Server.</p>";

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    // Unknown paths without a file extension are app routes: serve the app.
    let file = Assets::get(path).map(|f| (path, f)).or_else(|| {
        (!path.contains('.'))
            .then(|| Assets::get("index.html").map(|f| ("index.html", f)))
            .flatten()
    });
    let mut response = match file {
        Some((name, file)) => {
            let mime = file.metadata.mimetype().to_owned();
            // Vite puts content hashes in asset names, so those never change; index.html may.
            let cache = if name.starts_with("assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            (
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, cache.to_owned()),
                ],
                file.data,
            )
                .into_response()
        }
        None if Assets::get("index.html").is_none() => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            PLACEHOLDER,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(match path {
            REMOTE_SHELL_PAGE => REMOTE_SHELL_CSP,
            PRIVATE_DESKTOP_PAGE => PRIVATE_DESKTOP_CSP,
            CONSOLE_TAKEOVER_PAGE => CONSOLE_TAKEOVER_CSP,
            _ => CSP,
        }),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn only_the_pages_that_need_it_have_a_looser_policy() {
        let csp = |path: &'static str| async move {
            let response = super::serve(path.parse().unwrap()).await;
            response.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .to_owned()
        };
        let page = csp("/remote-shell.html").await;
        assert!(page.contains("style-src 'self' 'unsafe-inline'"));
        assert!(page.starts_with("default-src 'self';") && !page.contains("script-src"));
        assert!(!page.contains("wasm-unsafe-eval") && !page.contains("data:"));
        let page = csp("/private-desktop.html").await;
        assert_eq!(
            page,
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
             style-src 'self' 'unsafe-inline'; connect-src 'self' data:; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        );
        assert_eq!(
            csp("/console-takeover.html").await,
            "default-src 'self'; img-src 'self' data:; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        );
        for path in [
            "/console-takeover",
            "/",
            "/index.html",
            "/remote-shell",
            "/private-desktop",
            "/assets/x.js",
        ] {
            let page = csp(path).await;
            for looser in [
                "unsafe",
                "data:",
                "script-src",
                "style-src",
                "connect-src",
                "img-src",
            ] {
                assert!(!page.contains(looser), "{path}: {looser}");
            }
        }
    }
}
