// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wire types shared by the Tavern client and server.
//!
//! This crate performs no I/O and depends on no other Tavern crate. The
//! protocol is specified in `docs/protocol.md`.

#![forbid(unsafe_code)]

pub mod group_generation;
pub mod handle;
pub mod rest;

/// Gateway protocol, generated from `proto/tavern/gateway/v1/gateway.proto`.
pub mod gateway {
    /// Major version 1 of the gateway protocol.
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/tavern.gateway.v1.rs"));
    }
}

/// Identity structures, generated from `proto/tavern/identity/v1/identity.proto`.
pub mod identity {
    /// Version 1 of the identity structures.
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/tavern.identity.v1.rs"));
    }
}

/// Major version of the gateway protocol implemented by this crate.
pub const GATEWAY_MAJOR_VERSION: u32 = 1;

/// Minor version of the gateway protocol implemented by this crate.
///
/// Incremented on every additive change within a major version. History:
///
/// - 0: session, heartbeat, device list (M1);
/// - 1: persisted security notices, replayed in `Ready` and acknowledged per
///   device;
/// - 2: `KeyPackagesLow`, and `Ready.key_packages_remaining` filled (M2);
/// - 3: `FriendshipChanged` and `UserDevicesChanged` (M2, ADR 0020);
/// - 4: `ConversationCreated` (M2);
/// - 5: a conversation's sequence: commits, messages, welcomes; the limits
///   on requests and on `Hello`s per device; the close code 4009 when a
///   device does not keep up with its events (M2, ADR 0019);
/// - 6: the server's removals and the cut-off of a device it removes;
///   `JoinConversation` to the devices left out of a group (M2, ADR 0019);
/// - 7: a restored backup: `Ready.instance_generation`, the notice
///   `INSTANCE_RESTORED` with the date of the backup, the recreation of a
///   group and `GROUP_RECREATION_REQUIRED` (M2, ADR 0019);
/// - 8: a group without a member that can commit: `RecreateConversation`,
///   `ReportUnjoinable` (M2, ADR 0019);
/// - 9: `SubmitCommit` idempotent (the original `CommitAck` for the same
///   bytes from the same device), `Limits.message_retention_days` and
///   `WelcomeEvent.joined_seq` (M2, ADR 0019, task 10b);
/// - 10: a `Hello` whose session ended for a reason the server keeps (its
///   device revoked, its account disabled) is answered with
///   `SessionRevoked` and its reason, then 4003; the check of each request
///   tells the reason too (M2, ADR 0019).
pub const GATEWAY_MINOR_VERSION: u32 = 10;

/// Largest number of notices one `AckSecurityNotices` frame may name.
pub const MAX_SECURITY_NOTICE_ACKS: usize = 64;

/// Major version of the REST API implemented by this crate (the `/v1` prefix).
pub const REST_MAJOR_VERSION: u32 = 1;

/// Minor version of the REST API implemented by this crate.
///
/// **Increment it whenever a route is added** or a response gains a field
/// that clients rely on. A client compares it with the value announced by
/// `GET /version` to tell the user that the instance is older than the
/// client, instead of failing on a missing route. History:
///
/// - 0: health and version only (M0), and M1 before credential changes;
/// - 1: accounts, devices, TOTP, administration, credential changes (M1);
/// - 2: session responses carry `local_store_share`; wrapped copies hold the
///   account root secret (format version 2, ADR 0017);
/// - 3: KeyPackages: upload, count, claim (M2, ADR 0019);
/// - 4: friends and blocks (M2, ADR 0020);
/// - 5: conversations: DMs (M2, ADR 0019).
pub const REST_MINOR_VERSION: u32 = 5;

/// WebSocket subprotocol negotiated by the gateway.
pub const GATEWAY_SUBPROTOCOL: &str = "tavern.v1";

/// Largest gateway frame accepted by default, in bytes.
pub const DEFAULT_MAX_FRAME_BYTES: u32 = 1024 * 1024;

/// Path of the gateway WebSocket endpoint.
pub const GATEWAY_PATH: &str = "/gateway/v1";

/// How long the server waits for `Hello` after the WebSocket opens, in milliseconds.
pub const GATEWAY_HELLO_DEADLINE_MS: u64 = 10_000;

/// How often a client sends `Heartbeat`, in milliseconds.
pub const GATEWAY_HEARTBEAT_INTERVAL_MS: u32 = 30_000;

/// Silence after which the server closes a connection, in milliseconds.
pub const GATEWAY_HEARTBEAT_TIMEOUT_MS: u64 = 75_000;

/// WebSocket close codes used by the gateway. See `docs/protocol.md`.
pub mod close_code {
    /// `Hello` not received in time.
    pub const HELLO_TIMEOUT: u16 = 4001;
    /// Authentication failed.
    pub const AUTHENTICATION_FAILED: u16 = 4002;
    /// The session was revoked.
    pub const SESSION_REVOKED: u16 = 4003;
    /// Replaced by a newer connection of the same device.
    pub const REPLACED: u16 = 4004;
    /// Unsupported protocol version.
    pub const UNSUPPORTED_VERSION: u16 = 4005;
    /// Heartbeat timeout.
    pub const HEARTBEAT_TIMEOUT: u16 = 4006;
    /// The device kept exceeding the limit on requests, or connects too
    /// often.
    pub const RATE_LIMITED: u16 = 4007;
    /// Malformed frame.
    pub const MALFORMED_FRAME: u16 = 4008;
    /// The device did not keep up with the events pushed to it, and missed
    /// some. It reconnects, then fetches the sequences it has not read:
    /// events are notifications, the stored sequence is what counts.
    pub const EVENT_QUEUE_FULL: u16 = 4009;
    /// The server failed while handling a frame of this connection (the
    /// standard WebSocket code). The client reconnects.
    pub const INTERNAL_ERROR: u16 = 1011;
}

/// Gateway requests a device may send per 10 seconds, sustained, counted
/// across its successive connections.
pub const GATEWAY_REQUESTS_PER_10_SECONDS: u32 = 30;

/// Gateway requests a device may send at once, above the sustained rate.
pub const GATEWAY_REQUEST_BURST: u32 = 60;

/// `Hello`s a device may send per minute, which is also the burst: a device
/// that reconnects does not get a new budget of requests, nor does it make
/// the server authenticate it without end.
pub const GATEWAY_HELLOS_PER_MINUTE: u32 = 10;

/// Largest MLS application message (ciphertext), in bytes: the largest
/// padding bucket of a message's content (64 KiB, ADR 0019, section 8),
/// plus MLS's overhead, measured at 324 bytes (header, encrypted sender
/// data, signature, AEAD tag, OpenMLS's padding to 256 bytes), with the rest
/// of a KiB as margin. A test of `tavern-crypto` keeps at least 512 bytes of
/// it.
pub const MAX_APPLICATION_MESSAGE_BYTES: usize = 65 * 1024;

/// Largest MLS commit, in bytes.
pub const MAX_COMMIT_BYTES: usize = 256 * 1024;

/// Largest MLS Welcome, in bytes.
pub const MAX_WELCOME_BYTES: usize = 512 * 1024;

/// Largest MLS GroupInfo, in bytes.
pub const MAX_GROUP_INFO_BYTES: usize = 512 * 1024;

/// Largest page of `FetchMessages`.
pub const MAX_FETCH_MESSAGES: u32 = 200;

/// Largest JSON body accepted by the REST API by default, in bytes.
pub const DEFAULT_MAX_REST_BODY_BYTES: usize = 64 * 1024;

/// Largest JSON body of a KeyPackage upload, in bytes.
pub const MAX_KEY_PACKAGE_UPLOAD_BYTES: usize = 512 * 1024;

/// Largest number of one-time KeyPackages in one upload.
pub const MAX_KEY_PACKAGES_PER_UPLOAD: usize = 100;

/// Largest number of one-time KeyPackages the server keeps for one device.
pub const MAX_STORED_KEY_PACKAGES: usize = 200;

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::gateway::v1::{ClientFrame, Hello, client_frame::Payload};

    #[test]
    fn client_frame_round_trips() {
        let frame = ClientFrame {
            request_id: 7,
            payload: Some(Payload::Hello(Hello {
                session_token: vec![1, 2, 3],
                protocol_minor: super::GATEWAY_MINOR_VERSION,
                client_version: "0.0.1".to_owned(),
                client_platform: "linux".to_owned(),
            })),
        };

        let bytes = frame.encode_to_vec();
        let decoded = ClientFrame::decode(bytes.as_slice()).unwrap();

        assert_eq!(decoded, frame);
    }

    #[test]
    fn unknown_payload_decodes_as_none() {
        // Field 999 (length-delimited, empty) is not a known `payload` member.
        let bytes = [0x08, 0x01, 0xba, 0x3e, 0x00];
        let decoded = ClientFrame::decode(bytes.as_slice()).unwrap();

        assert_eq!(decoded.request_id, 1);
        assert!(decoded.payload.is_none());
    }
}
