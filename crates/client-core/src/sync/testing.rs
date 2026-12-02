// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the engine's tests share: two users' devices in a DM, each with a
//! store, and a fake instance that serves a sequence.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tavern_crypto::identity::{AccountRootSecret, DeviceKey, ExternalSenderKey, ID_LEN};
use tavern_crypto::mls::credential::for_device;
use tavern_crypto::mls::group_id::GroupIdentity;
use tavern_crypto::mls::{
    ClaimedKeyPackage, Commit, DeviceSigner, ExpectedGroup, Group, MlsError, Provider,
    VerifiedLeaf, key_package,
};
use tavern_crypto::secret::Secret;
use tavern_protocol::gateway::v1 as proto;
use tavern_protocol::gateway::v1::client_frame::Payload as ClientPayload;
use tavern_protocol::gateway::v1::server_frame::Payload as ServerPayload;
use tavern_protocol::rest;
use tokio::time::Instant;
use uuid::Uuid;

use super::{Instance, Keys};
use crate::error::ClientError;
use crate::gateway::{GatewayEvent, RequestError};
use crate::local::mls::SqlStorage;
use crate::local::{Binding, DATABASE_FILE, LocalStore, LocalStoreError};

pub(crate) const NOW_MS: u64 = 1_794_000_000_000;
pub(crate) const CONVERSATION: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0c01);

pub(crate) fn now() -> u64 {
    NOW_MS
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Store(#[from] LocalStoreError),
    #[error(transparent)]
    Mls(#[from] MlsError),
}

/// A device of a user, with its store.
pub(crate) struct Device {
    pub(crate) user_id: Uuid,
    pub(crate) device_id: Uuid,
    seed: [u8; 32],
    certificate: Vec<u8>,
    pub(crate) store: LocalStore,
    _dir: tempfile::TempDir,
}

impl Device {
    pub(crate) fn new(user: u128, root: &AccountRootSecret) -> Self {
        let user_id = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0000 + user);
        let device_id = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0d00 + user);
        let key = DeviceKey::generate();
        let certificate = root.identity_key().unwrap().certify_device(
            user_id.as_bytes(),
            device_id.as_bytes(),
            &key.public(),
            NOW_MS,
        );
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open_unencrypted(
            &dir.path().join(DATABASE_FILE),
            Binding { user_id, device_id },
            NOW_MS,
        )
        .unwrap();
        Self {
            user_id,
            device_id,
            seed: *key.seed().expose(),
            certificate,
            store,
            _dir: dir,
        }
    }

    pub(crate) fn leaf(&self) -> VerifiedLeaf {
        VerifiedLeaf {
            user_id: *self.user_id.as_bytes(),
            device_id: *self.device_id.as_bytes(),
        }
    }

    /// Runs `work` with this device's signer and credential, over one
    /// transaction of its store.
    pub(crate) async fn mls<T, F>(&self, work: F) -> Result<T, Failure>
    where
        T: Send + 'static,
        F: FnOnce(
                &Provider<SqlStorage<'_>>,
                &DeviceSigner<'_>,
                tavern_crypto::mls::CredentialWithKey,
            ) -> Result<T, Failure>
            + Send
            + 'static,
    {
        let (seed, certificate) = (self.seed, self.certificate.clone());
        self.store
            .transaction(move |transaction| {
                let key = DeviceKey::from_seed(&Secret::from_slice(&seed).unwrap());
                let signer = DeviceSigner::new(&key);
                let credential = for_device(&certificate, &key.public());
                let provider = Provider::new(SqlStorage::new(transaction));
                work(&provider, &signer, credential)
            })
            .await
    }

    /// A KeyPackage of this device, claimed by a device that trusts `keys`.
    pub(crate) async fn claimed(&self, keys: &Keys) -> ClaimedKeyPackage {
        let bytes = self
            .mls(|provider, signer, credential| {
                let package = key_package::build(provider, signer, credential, false)?;
                Ok(key_package::to_bytes(&package)?)
            })
            .await
            .unwrap();
        key_package::validate_claimed(&bytes, self.leaf(), keys).unwrap()
    }
}

/// A DM between Alice, whose device runs the engine, and Bob.
pub(crate) struct Dm {
    pub(crate) alice: Device,
    pub(crate) bob: Device,
    pub(crate) keys: Keys,
    pub(crate) participants: Vec<[u8; ID_LEN]>,
    pub(crate) external_sender: [u8; 32],
    server: ExternalSenderKey,
    /// The GroupInfo of the creation.
    group_info: Vec<u8>,
    /// The sequence so far, numbered from 1.
    pub(crate) sequence: Vec<proto::StoredMessage>,
}

impl Dm {
    /// Bob creates the group with Alice's device; Alice joins by Welcome.
    /// The creation is number 1 of the sequence, which Alice's cursor
    /// starts at.
    pub(crate) async fn new() -> Self {
        let (alice_root, bob_root) = (AccountRootSecret::generate(), AccountRootSecret::generate());
        let alice = Device::new(1, &alice_root);
        let bob = Device::new(2, &bob_root);
        let keys = Keys(
            [(&alice, &alice_root), (&bob, &bob_root)]
                .into_iter()
                .map(|(device, root)| {
                    (
                        *device.user_id.as_bytes(),
                        root.identity_key().unwrap().public(),
                    )
                })
                .collect::<HashMap<_, _>>(),
        );
        let mut participants = vec![*alice.user_id.as_bytes(), *bob.user_id.as_bytes()];
        participants.sort_unstable();
        let server = ExternalSenderKey::generate();
        let mut dm = Self {
            alice,
            bob,
            keys,
            participants,
            external_sender: server.public_bytes(),
            server,
            group_info: Vec::new(),
            sequence: Vec::new(),
        };
        let claimed = vec![dm.alice.claimed(&dm.keys).await];
        let (participants, keys, sender) =
            (dm.participants.clone(), dm.keys.clone(), dm.external_sender);
        let creation = dm
            .bob
            .mls(move |provider, signer, credential| {
                let (mut group, commit) = Group::create(
                    provider,
                    signer,
                    credential,
                    &expected(&participants),
                    &sender,
                    &claimed,
                    &keys,
                )?;
                group.merge_pending_commit(provider)?;
                Ok(commit)
            })
            .await
            .unwrap();
        let (participants, keys, welcome) = (
            dm.participants.clone(),
            dm.keys.clone(),
            creation.welcome.clone().unwrap(),
        );
        dm.alice
            .mls(move |provider, _, _| {
                Group::join(provider, &welcome, &expected(&participants), &keys, &sender)?;
                Ok(())
            })
            .await
            .unwrap();
        dm.push(0, proto::MessageKind::Commit, &creation.commit);
        dm.group_info = creation.group_info;
        dm
    }

    /// The server's `Remove` of Alice's device, at the creation's epoch
    /// (before any other commit): its place, sent by no device.
    pub(crate) fn server_removes_alice(&mut self) -> proto::StoredMessage {
        use tavern_crypto::mls::{PublicState, ServerSigner};
        let (mut state, _) = PublicState::create(
            &self.group_info,
            &expected(&self.participants),
            self.bob.leaf(),
            &self.keys,
            &self.external_sender,
        )
        .unwrap();
        let leaf = state.leaf_of(self.alice.leaf()).unwrap();
        let proposal = state
            .remove(leaf, &ServerSigner::new(&self.server))
            .unwrap()
            .unwrap();
        let mut message = self.push(1, proto::MessageKind::Proposal, &proposal);
        message.sender_device_id.clear();
        self.sequence.last_mut().unwrap().sender_device_id.clear();
        message
    }

    /// A message of Alice's own device, its bytes as given.
    pub(crate) fn alice_sent(&mut self, epoch: u64, bytes: &[u8]) -> proto::StoredMessage {
        let mut message = self.push(epoch, proto::MessageKind::Application, bytes);
        message.sender_device_id = self.alice.device_id.as_bytes().to_vec();
        self.sequence.last_mut().unwrap().sender_device_id = message.sender_device_id.clone();
        message
    }

    /// Changes the epoch a message of the sequence claims.
    pub(crate) fn claim_epoch(&mut self, seq: u64, epoch: u64) {
        self.sequence[usize::try_from(seq - 1).unwrap()].epoch = epoch;
    }

    fn push(&mut self, epoch: u64, kind: proto::MessageKind, bytes: &[u8]) -> proto::StoredMessage {
        let message = proto::StoredMessage {
            conversation_id: CONVERSATION.as_bytes().to_vec(),
            seq: self.sequence.len() as u64 + 1,
            epoch,
            kind: kind as i32,
            sender_device_id: self.bob.device_id.as_bytes().to_vec(),
            server_time_ms: NOW_MS,
            mls_message: bytes.to_vec(),
        };
        self.sequence.push(message.clone());
        message
    }

    /// Bob's group epoch.
    pub(crate) async fn epoch(&self) -> u64 {
        let participants = self.participants.clone();
        self.bob
            .mls(move |provider, _, _| {
                let _ = participants;
                Ok(Group::load(provider, identity())?.unwrap().epoch())
            })
            .await
            .unwrap()
    }

    /// Bob sends `text`: its place in the sequence.
    pub(crate) async fn bob_sends(&mut self, text: &'static [u8]) -> proto::StoredMessage {
        let epoch = self.epoch().await;
        let bytes = self
            .bob
            .mls(move |provider, signer, _| {
                Ok(Group::load(provider, identity())?
                    .unwrap()
                    .encrypt(provider, signer, text)?)
            })
            .await
            .unwrap();
        self.push(epoch, proto::MessageKind::Application, &bytes)
    }

    /// Bob commits an update of his leaf, merged: its place.
    pub(crate) async fn bob_updates(&mut self) -> proto::StoredMessage {
        let epoch = self.epoch().await;
        let keys = self.keys.clone();
        let commit: Commit = self
            .bob
            .mls(move |provider, signer, _| {
                let mut group = Group::load(provider, identity())?.unwrap();
                let commit = group.self_update(provider, signer, &keys)?;
                group.merge_pending_commit(provider)?;
                Ok(commit)
            })
            .await
            .unwrap();
        self.push(epoch, proto::MessageKind::Commit, &commit.commit)
    }

    /// Bytes that are no MLS message of the group, at Bob's epoch.
    pub(crate) async fn garbage(&mut self, kind: proto::MessageKind) -> proto::StoredMessage {
        let epoch = self.epoch().await;
        self.push(epoch, kind, &[0x42; 64])
    }

    /// The conversation as the instance lists it for Alice's device.
    pub(crate) async fn listed(&self) -> rest::Conversation {
        rest::Conversation {
            conversation_id: CONVERSATION,
            kind: rest::ConversationKind::Dm,
            members: vec![self.alice.user_id, self.bob.user_id],
            generation: Some(0),
            epoch: Some(self.epoch().await),
            last_seq: self.sequence.len() as u64,
            read_only: false,
            joined: true,
            needs_recreation: false,
        }
    }
}

pub(crate) fn identity() -> GroupIdentity {
    GroupIdentity {
        conversation_id: *CONVERSATION.as_bytes(),
        generation: 0,
    }
}

pub(crate) fn expected(participants: &[[u8; ID_LEN]]) -> ExpectedGroup<'_> {
    ExpectedGroup {
        identity: identity(),
        participants,
    }
}

/// An instance in memory: the sequence of the DM, the list, and a log of
/// every request with its time.
#[derive(Default)]
pub(crate) struct FakeInstance {
    pub(crate) connected: AtomicBool,
    pub(crate) conversations: Mutex<Vec<rest::Conversation>>,
    pub(crate) sequence: Mutex<Vec<proto::StoredMessage>>,
    pub(crate) keys: Mutex<Keys>,
    pub(crate) requests: Mutex<Vec<(Instant, ClientPayload)>>,
    /// The answer to the next `FetchMessages`, instead of the sequence.
    pub(crate) refuse_fetch: Mutex<Option<proto::ErrorCode>>,
    /// How many requests had been sent at each read of the list.
    pub(crate) lists: Mutex<Vec<usize>>,
    /// How many times the engine asked for a replay of the connection.
    pub(crate) replays: AtomicUsize,
    /// Events the instance queues before answering the next `Heartbeat`,
    /// into `gateway`.
    pub(crate) before_heartbeat: Mutex<Vec<GatewayEvent>>,
    pub(crate) gateway: Mutex<Option<tokio::sync::mpsc::Sender<GatewayEvent>>>,
    /// Answers to `Heartbeat` in order, each after the events queued
    /// before it, as the gateway does.
    pub(crate) heartbeats: tokio::sync::Mutex<()>,
}

impl FakeInstance {
    pub(crate) fn of(dm: &Dm) -> Arc<Self> {
        let instance = Arc::new(Self::default());
        instance.connected.store(true, Ordering::Release);
        *instance.keys.lock().unwrap() = dm.keys.clone();
        *instance.sequence.lock().unwrap() = dm.sequence.clone();
        instance
    }

    /// The requests of a kind sent so far.
    pub(crate) fn sent(&self, matching: impl Fn(&ClientPayload) -> bool) -> Vec<ClientPayload> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, payload)| matching(payload))
            .map(|(_, payload)| payload.clone())
            .collect()
    }
}

impl Instance for FakeInstance {
    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    async fn request(&self, payload: ClientPayload) -> Result<ServerPayload, RequestError> {
        if !self.is_connected() {
            return Err(RequestError::NotSent);
        }
        self.requests
            .lock()
            .unwrap()
            .push((Instant::now(), payload.clone()));
        match payload {
            ClientPayload::Heartbeat(_) => {
                let _in_order = self.heartbeats.lock().await;
                // What the instance sent before the answer is queued first.
                let queued: Vec<GatewayEvent> =
                    std::mem::take(&mut *self.before_heartbeat.lock().unwrap());
                let gateway = self.gateway.lock().unwrap().clone();
                if let Some(gateway) = gateway {
                    // One at a time, so that the reader of events is busy
                    // with one when the next comes.
                    for event in queued {
                        gateway.send(event).await.unwrap();
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
                Ok(ServerPayload::HeartbeatAck(proto::HeartbeatAck {
                    server_time_ms: NOW_MS,
                }))
            }
            ClientPayload::FetchMessages(fetch) => {
                if let Some(code) = self.refuse_fetch.lock().unwrap().take() {
                    return Err(RequestError::Refused {
                        code,
                        retry_after_ms: 0,
                        current_epoch: 0,
                    });
                }
                let sequence = self.sequence.lock().unwrap();
                let after: Vec<_> = sequence
                    .iter()
                    .filter(|message| message.seq > fetch.after_seq)
                    .cloned()
                    .collect();
                let limit = fetch.limit as usize;
                Ok(ServerPayload::MessageBatch(proto::MessageBatch {
                    more: after.len() > limit,
                    messages: after.into_iter().take(limit).collect(),
                }))
            }
            ClientPayload::AckMessages(_) | ClientPayload::AckWelcome(_) => {
                Ok(ServerPayload::Ack(proto::Ack {}))
            }
            _ => Err(RequestError::Unexpected),
        }
    }

    async fn conversations(&self) -> Result<Vec<rest::Conversation>, ClientError> {
        let sent = self.requests.lock().unwrap().len();
        self.lists.lock().unwrap().push(sent);
        Ok(self.conversations.lock().unwrap().clone())
    }

    fn replay(&self) {
        self.replays.fetch_add(1, Ordering::AcqRel);
    }

    async fn identity_keys(&self, users: Vec<Uuid>) -> Result<Keys, ClientError> {
        let keys = self.keys.lock().unwrap();
        Ok(Keys(
            users
                .iter()
                .filter_map(|user| {
                    keys.0
                        .get(user.as_bytes())
                        .map(|key| (*user.as_bytes(), *key))
                })
                .collect(),
        ))
    }
}
