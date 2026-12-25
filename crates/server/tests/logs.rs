// SPDX-License-Identifier: AGPL-3.0-or-later

//! What clients send is in no log, whatever `TAVERN_LOG_LEVEL` says: the
//! server's dependencies write whole frames at their most detailed level,
//! the session token of a `Hello` among them.
//!
//! Alone in its binary: it installs the global subscriber, which the `log`
//! records of the dependencies need. Needs no database: none answers, and
//! the server closes the connection once it read the `Hello`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::Captured;
use common::ws::{Received, open_at, receive, send};
use sqlx::postgres::PgPoolOptions;
use tavern_protocol::GATEWAY_SUBPROTOCOL;
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_server::config::LogFormat;
use tavern_server::{AppState, Settings, app, telemetry};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

/// What an administrator may set, a dependency named or not.
const SETTINGS: [&str; 5] = [
    "trace",
    "debug",
    "tungstenite=trace,info",
    "tavern_server=trace,tungstenite::protocol::frame=trace,hyper=trace,h2=trace",
    "off,tungstenite=trace",
];

#[tokio::test(flavor = "multi_thread")]
async fn no_setting_logs_what_clients_send() {
    // Witness: the same events without the server's filter.
    let everything = Captured::default();
    let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = vec![
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(everything.clone())
            .boxed(),
    ];
    let mut logs = Vec::new();
    for setting in SETTINGS {
        for format in [LogFormat::Text, LogFormat::Json] {
            let log = Captured::default();
            layers.push(telemetry::layer(setting, format, false, log.clone()).unwrap());
            logs.push((setting, format, log));
        }
    }
    tracing_subscriber::registry().with(layers).init();

    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://tavern@127.0.0.1:9/never_used_test")
        .unwrap();
    let state = AppState::new(
        pool,
        common::test_secrets(),
        Settings::new(None, false, Duration::from_secs(60)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let token: Vec<u8> = (0..32).map(|i| 0x5b ^ (i * 7)).collect();
    let hex: String = token.iter().map(|byte| format!("{byte:02x}")).collect();
    let bearer = tavern_protocol::rest::B64(token.clone());
    let bearer = serde_json::to_value(&bearer).unwrap();
    let bearer = bearer.as_str().unwrap();
    let refused = reqwest::Client::new()
        .post(format!("http://{addr}/v1/auth/login/start"))
        .bearer_auth(bearer)
        .body("BODY-MARKER-4c1d")
        .send()
        .await
        .unwrap();
    assert!(!refused.status().is_success());
    let mut socket = open_at(addr, Some(GATEWAY_SUBPROTOCOL)).await.unwrap();
    let hello = ClientPayload::Hello(proto::Hello {
        session_token: token.clone(),
        ..proto::Hello::default()
    });
    send(&mut socket, 1, hello).await;
    // It read the frame: it answers, or closes.
    while !matches!(receive(&mut socket).await, Received::Closed(_)) {}
    tracing::trace!(target: "tavern_server::witness", "a detail of the server");

    let everything = everything.text().to_lowercase();
    assert!(everything.contains("received frame"), "no frame was logged");
    assert!(everything.contains(&hex), "the witness holds no token");
    for (setting, format, log) in logs {
        let log = log.text();
        let lower = log.to_lowercase();
        for (what, value) in [
            ("the token in hexadecimal", hex.as_str()),
            ("the token in base64", bearer),
            ("the token as a list", &format!("{token:?}")),
            ("the body", "BODY-MARKER-4c1d"),
        ] {
            assert!(
                !lower.contains(&value.to_lowercase()),
                "{setting} ({format:?}) logs {what}"
            );
        }
        // Nothing of a dependency below `info`, whatever it says.
        for line in log.lines() {
            let detailed = match format {
                LogFormat::Text => line.contains(" TRACE ") || line.contains(" DEBUG "),
                LogFormat::Json => {
                    line.contains(r#""level":"TRACE""#) || line.contains(r#""level":"DEBUG""#)
                }
            };
            assert!(
                !detailed || line.contains("tavern_server"),
                "{setting} ({format:?}): {line}"
            );
        }
        // Tavern's own modules go as far as asked.
        assert_eq!(
            log.contains("a detail of the server"),
            setting.starts_with("trace") || setting.starts_with("tavern_server=trace"),
            "{setting} ({format:?})"
        );
    }
}
