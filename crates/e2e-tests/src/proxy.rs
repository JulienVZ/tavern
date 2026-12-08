// SPDX-License-Identifier: AGPL-3.0-or-later

//! A TCP proxy between a client and the test server that can hold back one
//! answer of the gateway: the only way to lose an acknowledgement the server
//! did send (ADR 0019, task 10b, C1 end to end). REST and the WebSocket
//! handshake pass as they are; once a connection switched to WebSocket, the
//! server's frames (never masked, never compressed here) are read one by
//! one, and a binary frame whose payload matches the rule is dropped.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use prost::Message as _;
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Which frames of the server to hold back: called on each, in order.
pub type Rule = Box<dyn FnMut(&ServerPayload) -> bool + Send>;

/// What the proxy saw of the server's side of the gateway.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    /// Connections upgraded to WebSocket (`101`): each a `Hello` sent.
    pub upgrades: usize,
    /// The close codes of the server's close frames.
    pub closes: Vec<u16>,
    /// The codes of the server's error frames (a `Hello` refused included).
    pub errors: Vec<i32>,
}

/// The proxy, listening on its own address.
pub struct Proxy {
    /// Where clients connect instead of the server.
    pub addr: SocketAddr,
    rule: Arc<Mutex<Option<Rule>>>,
    dropped: Arc<Mutex<Vec<ServerPayload>>>,
    seen: Arc<Mutex<Seen>>,
}

impl Proxy {
    /// A proxy in front of `server`.
    pub async fn spawn(server: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rule: Arc<Mutex<Option<Rule>>> = Arc::default();
        let dropped: Arc<Mutex<Vec<ServerPayload>>> = Arc::default();
        let seen: Arc<Mutex<Seen>> = Arc::default();
        let (matching, kept, noted) = (Arc::clone(&rule), Arc::clone(&dropped), Arc::clone(&seen));
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (rule, kept, noted) =
                    (Arc::clone(&matching), Arc::clone(&kept), Arc::clone(&noted));
                tokio::spawn(async move {
                    let Ok(upstream) = TcpStream::connect(server).await else {
                        return;
                    };
                    relay(client, upstream, rule, kept, noted).await;
                });
            }
        });
        Self {
            addr,
            rule,
            dropped,
            seen,
        }
    }

    /// What the proxy saw so far.
    pub fn seen(&self) -> Seen {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// From now on, each frame of the gateway that `rule` matches never
    /// reaches the client (the rule counts what it wants); the connection
    /// stays up.
    pub fn hold_back(&self, rule: impl FnMut(&ServerPayload) -> bool + Send + 'static) {
        *self.rule.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(rule));
    }

    /// The answers held back so far.
    pub fn dropped(&self) -> Vec<ServerPayload> {
        self.dropped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

async fn relay(
    client: TcpStream,
    upstream: TcpStream,
    rule: Arc<Mutex<Option<Rule>>>,
    dropped: Arc<Mutex<Vec<ServerPayload>>>,
    seen: Arc<Mutex<Seen>>,
) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut client_read, &mut upstream_write).await;
        let _ = upstream_write.shutdown().await;
    });
    let _ = downstream(
        &mut upstream_read,
        &mut client_write,
        &rule,
        &dropped,
        &seen,
    )
    .await;
    let _ = client_write.shutdown().await;
    up.abort();
}

/// The server's bytes to the client: the HTTP head as it is, then, after a
/// `101`, frame by frame.
async fn downstream(
    from: &mut (impl AsyncReadExt + Unpin),
    to: &mut (impl AsyncWriteExt + Unpin),
    rule: &Mutex<Option<Rule>>,
    dropped: &Mutex<Vec<ServerPayload>>,
    seen: &Mutex<Seen>,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    // The head of the first answer.
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end + 4;
        }
        let read = from.read(&mut chunk).await?;
        if read == 0 {
            return to.write_all(&buffer).await;
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let upgraded = buffer.starts_with(b"HTTP/1.1 101");
    if upgraded {
        seen.lock().unwrap_or_else(PoisonError::into_inner).upgrades += 1;
    }
    to.write_all(&buffer[..head_end]).await?;
    buffer.drain(..head_end);
    if !upgraded {
        // REST: everything as it comes.
        to.write_all(&buffer).await?;
        tokio::io::copy(from, to).await?;
        return Ok(());
    }
    loop {
        while let Some(frame) = next_frame(&buffer) {
            let bytes: Vec<u8> = buffer.drain(..frame.len).collect();
            if frame.close && bytes.len() >= frame.header + 2 {
                let code = u16::from_be_bytes([bytes[frame.header], bytes[frame.header + 1]]);
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .closes
                    .push(code);
            }
            if frame.binary
                && let Ok(decoded) = proto::ServerFrame::decode(&bytes[frame.header..])
                && let Some(ServerPayload::Error(error)) = &decoded.payload
            {
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .errors
                    .push(error.code);
            }
            if frame.binary
                && let Ok(decoded) = proto::ServerFrame::decode(&bytes[frame.header..])
                && let Some(payload) = decoded.payload
            {
                let mut rule = rule.lock().unwrap_or_else(PoisonError::into_inner);
                if rule.as_mut().is_some_and(|matches| matches(&payload)) {
                    dropped
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(payload);
                    continue;
                }
            }
            to.write_all(&bytes).await?;
        }
        let read = from.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// A whole frame at the start of `buffer`: its length, its header's, and
/// whether it is binary.
struct Frame {
    len: usize,
    header: usize,
    binary: bool,
    /// A close frame, its code in the first two bytes of its payload.
    close: bool,
}

fn next_frame(buffer: &[u8]) -> Option<Frame> {
    if buffer.len() < 2 {
        return None;
    }
    let binary = buffer[0] & 0x0f == 0x2;
    let close = buffer[0] & 0x0f == 0x8;
    let masked = buffer[1] & 0x80 != 0;
    let (payload, mut header) = match buffer[1] & 0x7f {
        126 => (
            usize::from(u16::from_be_bytes([*buffer.get(2)?, *buffer.get(3)?])),
            4,
        ),
        127 => {
            let bytes: [u8; 8] = buffer.get(2..10)?.try_into().ok()?;
            (usize::try_from(u64::from_be_bytes(bytes)).ok()?, 10)
        }
        short => (usize::from(short), 2),
    };
    if masked {
        header += 4;
    }
    let len = header + payload;
    (buffer.len() >= len).then_some(Frame {
        len,
        header,
        binary,
        close,
    })
}
