// SPDX-License-Identifier: AGPL-3.0-or-later

//! Logging set-up.
//!
//! Logs stay on the host: nothing is sent to a third party. Secrets, tokens,
//! keys, ciphertext and plaintext must never be logged.

use std::io::IsTerminal;
use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use tracing::Subscriber;
use tracing_subscriber::filter::{FilterExt, LevelFilter, ParseError, Targets};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::config::LogFormat;

/// The only modules that log below `info`, whatever the setting: this
/// crate's, which write no frame, header, body, token or key. The
/// dependencies do: at `trace`, `tungstenite` writes every frame received,
/// the session token of a `Hello` among them. A list of those allowed, not
/// of those refused: a new dependency is capped without anyone thinking of
/// it. Tavern's other crates, which handle keys, log nothing.
const DETAILED: &str = env!("CARGO_CRATE_NAME");

/// Installs the global `tracing` subscriber.
///
/// `level` is a filter directive such as `info` or `tavern_server=debug,info`;
/// see [`layer`] for its limit.
pub fn init(level: &str, format: LogFormat) -> Result<(), ParseError> {
    // Colours only when a person is watching: container logs stay plain text.
    let ansi = std::io::stdout().is_terminal();
    let layer = layer(level, format, ansi, std::io::stdout)?;
    tracing_subscriber::registry().with(layer).init();
    Ok(())
}

/// What the server logs at `level`, written to `writer`: below `info`, its own
/// modules only ([`DETAILED`]), even when `level` names another.
pub fn layer<S, W>(
    level: &str,
    format: LogFormat,
    ansi: bool,
    writer: W,
) -> Result<Box<dyn Layer<S> + Send + Sync>, ParseError>
where
    S: Subscriber + for<'span> LookupSpan<'span>,
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let cap = Targets::new()
        .with_default(LevelFilter::INFO)
        .with_target(DETAILED, LevelFilter::TRACE);
    let filter = EnvFilter::builder().parse(level)?.and(cap);
    let lines = tracing_subscriber::fmt::layer()
        .with_ansi(ansi)
        .with_writer(writer);
    Ok(match format {
        LogFormat::Text => lines.with_filter(filter).boxed(),
        LogFormat::Json => lines.json().with_filter(filter).boxed(),
    })
}

/// Route name logged for a request that matched no route.
const UNMATCHED: &str = "unmatched";

/// Route of the liveness check. The container health check calls it every
/// ten seconds: logged at `debug`, so that it does not drown the rest.
const HEALTH_ROUTE: &str = "/health";

/// Middleware: one `info` line per request, with the method, the route
/// template, the status and the duration. Calls to `/health` are logged at
/// `debug` instead.
///
/// The template (`/v1/devices/{device_id}`) is logged, never the URL: paths
/// carry identifiers and query strings can carry anything. A request that
/// matches no route is logged as `unmatched`, so that whatever a scanner
/// sends does not reach the logs. Headers, bodies, client addresses, handles
/// and tokens are not read here at all.
pub async fn log_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| UNMATCHED.to_owned(), |path| path.as_str().to_owned());
    let started = Instant::now();

    let response = next.run(request).await;

    let status = response.status().as_u16();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if route == HEALTH_ROUTE {
        tracing::debug!(%method, %route, status, duration_ms, "request");
    } else {
        tracing::info!(%method, %route, status, duration_ms, "request");
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;

    use super::*;
    use crate::test_log::capture;

    /// Serves a router with the logging middleware and returns its address.
    async fn serve() -> std::net::SocketAddr {
        let app = Router::new()
            .route(
                "/v1/admin/users/{user_id}/totp/disable",
                post(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                HEALTH_ROUTE,
                axum::routing::get(|| async { StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn(log_request));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    // Single-threaded runtime: the server task runs on the test's thread,
    // where the capturing subscriber is installed.
    #[tokio::test]
    async fn a_request_is_logged_by_its_route_template_and_nothing_personal() {
        let (captured, _guard) = capture(tracing::Level::INFO);
        let addr = serve().await;
        let client = reqwest::Client::new();

        let user = "0193a1c2-7b1e-7c3d-9f00-5a6b7c8d9e0f";
        let response = client
            .post(format!(
                "http://{addr}/v1/admin/users/{user}/totp/disable?handle=uma.secret"
            ))
            .bearer_auth("c2Vzc2lvbi10b2tlbg")
            .body("body-marker")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        // No route: logged without the path that was asked for.
        let response = client
            .get(format!("http://{addr}/wp-admin/probe-marker"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404);

        let log = captured.text();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "{log}");
        for expected in [
            "INFO",
            "method=POST",
            "route=/v1/admin/users/{user_id}/totp/disable",
            "status=204",
            "duration_ms=",
        ] {
            assert!(lines[0].contains(expected), "{expected} in {log}");
        }
        for expected in ["method=GET", "route=unmatched", "status=404"] {
            assert!(lines[1].contains(expected), "{expected} in {log}");
        }
        for forbidden in [
            user,
            "handle",
            "uma.secret",
            "c2Vzc2lvbi10b2tlbg",
            "body-marker",
            "probe-marker",
            "127.0.0.1",
            "authorization",
        ] {
            assert!(!log.contains(forbidden), "{forbidden} in {log}");
        }
    }

    #[tokio::test]
    async fn health_checks_are_logged_at_debug_only() {
        for (level, expected) in [(tracing::Level::INFO, 0), (tracing::Level::DEBUG, 1)] {
            let (captured, _guard) = capture(level);
            let addr = serve().await;
            let response = reqwest::get(format!("http://{addr}/health")).await.unwrap();
            assert_eq!(response.status(), 200);

            let log = captured.text();
            let lines = log.lines().filter(|line| line.contains("route=/health"));
            assert_eq!(lines.count(), expected, "{level}: {log}");
        }
    }
}
