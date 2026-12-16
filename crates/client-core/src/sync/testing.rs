// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the engine's tests share: two users' devices in a DM, each with a
//! store, and a fake instance that serves a sequence.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests panic on failure"
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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

use super::{Instance, Keys, Trust};
use crate::error::ClientError;
use crate::gateway::{GatewayEvent, RequestError};
use crate::local::mls::SqlStorage;
use crate::local::{Binding, DATABASE_FILE, LocalStore, LocalStoreError};

pub(crate) const NOW_MS: u64 = 1_794_000_000_000;
pub(crate) const CONVERSATION: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0c01);

thread_local! {
    /// When the test's clock started: each test runs on a thread of its own.
    static STARTED: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// The tests' clock: [`NOW_MS`] when it is first read, then moving with
/// tokio's (simulated) time.
pub(crate) fn now() -> u64 {
    let started = STARTED.with(|started| {
        *started.get().get_or_insert_with(|| {
            let now = Instant::now();
            started.set(Some(now));
            now
        })
    });
    NOW_MS + u64::try_from(started.elapsed().as_millis()).unwrap_or(0)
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
        Self::with_certificate(user, user, root, None)
    }

    /// Another device `device` of `user`, certified in this `version` of
    /// certificates if given (a later client's, issue #13).
    pub(crate) fn with_certificate(
        user: u128,
        device: u128,
        root: &AccountRootSecret,
        version: Option<u32>,
    ) -> Self {
        let user_id = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0000 + user);
        let device_id = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0d00 + device);
        let key = DeviceKey::generate();
        let identity = root.identity_key().unwrap();
        let certificate = match version {
            None => identity.certify_device(
                user_id.as_bytes(),
                device_id.as_bytes(),
                &key.public(),
                NOW_MS,
            ),
            Some(version) => identity.certify_device_with_version(
                version,
                user_id.as_bytes(),
                device_id.as_bytes(),
                &key.public(),
            ),
        };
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

    /// What the engine signs with on this device.
    pub(crate) fn signing(&self) -> super::Signing {
        super::Signing {
            key: DeviceKey::from_seed(&Secret::from_slice(&self.seed).unwrap()),
            certificate: self.certificate.clone(),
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

    /// The bytes of a new KeyPackage of this device, as a claim serves it.
    pub(crate) async fn package_bytes(&self) -> Vec<u8> {
        self.mls(move |provider, signer, credential| {
            let package = key_package::build(provider, signer, credential, false)?;
            Ok(key_package::to_bytes(&package)?)
        })
        .await
        .unwrap()
    }

    /// This device's key, as its leaf holds it.
    pub(crate) fn signature_key(&self) -> Vec<u8> {
        DeviceKey::from_seed(&Secret::from_slice(&self.seed).unwrap())
            .public()
            .to_bytes()
            .to_vec()
    }

    /// A KeyPackage of this device, claimed by a device that trusts `keys`.
    pub(crate) async fn claimed(&self, keys: &Keys) -> ClaimedKeyPackage {
        self.claimed_as(keys, false).await
    }

    /// The same, its last-resort one if `last_resort`.
    pub(crate) async fn claimed_as(&self, keys: &Keys, last_resort: bool) -> ClaimedKeyPackage {
        let bytes = self
            .mls(move |provider, signer, credential| {
                let package = key_package::build(provider, signer, credential, last_resort)?;
                Ok(key_package::to_bytes(&package)?)
            })
            .await
            .unwrap();
        key_package::validate_claimed(&bytes, self.leaf(), keys).unwrap()
    }
}

/// The roster of a later client (issue #13): it reads certificates of
/// version 2.
#[derive(Clone)]
pub(crate) struct Later(pub(crate) Keys);

impl tavern_crypto::mls::Roster for Later {
    fn identity_key(
        &self,
        user_id: &[u8; ID_LEN],
    ) -> Option<tavern_crypto::identity::IdentityPublicKey> {
        self.0.0.get(user_id).copied()
    }

    fn newest_certificate_version(&self) -> u32 {
        2
    }
}

/// A DM between Alice, whose device runs the engine, and Bob.
pub(crate) struct Dm {
    pub(crate) alice: Device,
    pub(crate) bob: Device,
    /// Bob's account root secret: his other devices' certificates.
    pub(crate) bob_root: AccountRootSecret,
    pub(crate) keys: Keys,
    pub(crate) participants: Vec<[u8; ID_LEN]>,
    pub(crate) external_sender: [u8; 32],
    server: ExternalSenderKey,
    /// The GroupInfo of the creation.
    group_info: Vec<u8>,
    /// The group's public state, as the server keeps it: the commits made
    /// here merged into it.
    public: Option<tavern_crypto::mls::PublicState>,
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
            bob_root,
            keys,
            participants,
            external_sender: server.public_bytes(),
            server,
            group_info: Vec::new(),
            public: None,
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
        let (public, _) = tavern_crypto::mls::PublicState::create(
            &dm.group_info,
            &expected(&dm.participants),
            dm.bob.leaf(),
            &dm.keys,
            &dm.external_sender,
        )
        .unwrap();
        dm.public = Some(public);
        dm
    }

    /// Merges a commit of `committer` into the public state.
    fn accepted(&mut self, commit: &Commit, committer: VerifiedLeaf) {
        use tavern_crypto::mls::ServerSigner;
        let public = self.public.as_mut().unwrap();
        let validated = public
            .validate_commit(
                &commit.commit,
                &commit.group_info,
                committer,
                &expected(&self.participants),
                &Later(self.keys.clone()),
            )
            .unwrap();
        public
            .merge(validated, &ServerSigner::new(&self.server))
            .unwrap();
    }

    /// The server's `Remove` of `leaf`, at the group's epoch.
    fn server_removes(&mut self, leaf: VerifiedLeaf) -> Vec<u8> {
        use tavern_crypto::mls::ServerSigner;
        let public = self.public.as_mut().unwrap();
        let index = public.leaf_of(leaf).unwrap();
        public
            .remove(index, &ServerSigner::new(&self.server))
            .unwrap()
            .unwrap()
    }

    /// The server's `Remove` of Alice's device, at the creation's epoch
    /// (before any other commit): its place, sent by no device.
    pub(crate) fn server_removes_alice(&mut self) -> proto::StoredMessage {
        let proposal = self.server_removes(self.alice.leaf());
        self.proposed(&proposal)
    }

    /// The server's `Remove` of Bob's device: its place, sent by no device.
    pub(crate) fn server_removes_bob(&mut self) -> proto::StoredMessage {
        let proposal = self.server_removes(self.bob.leaf());
        self.proposed(&proposal)
    }

    /// A proposal of the server, at the group's epoch, in the sequence.
    fn proposed(&mut self, proposal: &[u8]) -> proto::StoredMessage {
        let epoch = self
            .sequence
            .iter()
            .rev()
            .find(|message| message.kind == proto::MessageKind::Commit as i32)
            .map_or(0, |commit| commit.epoch + 1);
        let mut message = self.push(epoch, proto::MessageKind::Proposal, proposal);
        message.sender_device_id.clear();
        self.sequence.last_mut().unwrap().sender_device_id.clear();
        message
    }

    /// Alice updates her leaf (her group's state, outside the engine), and
    /// Bob processes it: its place in the sequence, as Alice's.
    pub(crate) async fn alice_updates(&mut self) -> proto::StoredMessage {
        let epoch = self.epoch().await;
        let keys = self.keys.clone();
        let commit: Commit = self
            .alice
            .mls(move |provider, signer, _| {
                let mut group = Group::load(provider, identity())?.unwrap();
                let commit = group.self_update(provider, signer, &keys)?;
                group.merge_pending_commit(provider)?;
                Ok(commit)
            })
            .await
            .unwrap();
        self.bob_reads(&commit.commit).await;
        self.accepted(&commit, self.alice.leaf());
        let mut message = self.push(epoch, proto::MessageKind::Commit, &commit.commit);
        message.sender_device_id = self.alice.device_id.as_bytes().to_vec();
        self.sequence.last_mut().unwrap().sender_device_id = message.sender_device_id.clone();
        message
    }

    /// Bob creates the group of another conversation with Alice's device:
    /// the Welcome for her (the creation is its number 1).
    pub(crate) async fn welcome_from_bob(&self, conversation: Uuid) -> Vec<u8> {
        self.welcome_from_bob_at(conversation, 0, false).await
    }

    /// The same, at `generation`, with Alice's last-resort KeyPackage if
    /// `last_resort`.
    pub(crate) async fn welcome_from_bob_at(
        &self,
        conversation: Uuid,
        generation: u32,
        last_resort: bool,
    ) -> Vec<u8> {
        let claimed = vec![self.alice.claimed_as(&self.keys, last_resort).await];
        let (participants, keys, sender) = (
            self.participants.clone(),
            self.keys.clone(),
            self.external_sender,
        );
        self.bob
            .mls(move |provider, signer, credential| {
                let expected = ExpectedGroup {
                    identity: GroupIdentity {
                        conversation_id: *conversation.as_bytes(),
                        generation,
                    },
                    participants: &participants,
                };
                let (mut group, commit) = Group::create(
                    provider, signer, credential, &expected, &sender, &claimed, &keys,
                )?;
                group.merge_pending_commit(provider)?;
                Ok(commit.welcome.unwrap())
            })
            .await
            .unwrap()
    }

    /// Bob recreates the conversation's group at `generation` with Alice's
    /// device (task 10c): its commit in the sequence (epoch 0), the Welcome
    /// for her, and the GroupInfo of its epoch 1.
    pub(crate) async fn bob_recreates(
        &mut self,
        generation: u32,
    ) -> (proto::StoredMessage, Vec<u8>, proto::GroupInfo) {
        let claimed = vec![self.alice.claimed(&self.keys).await];
        let (participants, keys, sender) = (
            self.participants.clone(),
            self.keys.clone(),
            self.external_sender,
        );
        let (commit, welcome, group_info) = self
            .bob
            .mls(move |provider, signer, credential| {
                let expected = ExpectedGroup {
                    identity: GroupIdentity {
                        conversation_id: *CONVERSATION.as_bytes(),
                        generation,
                    },
                    participants: &participants,
                };
                let (mut group, commit) = Group::create(
                    provider, signer, credential, &expected, &sender, &claimed, &keys,
                )?;
                group.merge_pending_commit(provider)?;
                Ok((commit.commit, commit.welcome.unwrap(), commit.group_info))
            })
            .await
            .unwrap();
        (
            self.push(0, proto::MessageKind::Commit, &commit),
            welcome,
            proto::GroupInfo {
                epoch: 1,
                mls_group_info: group_info,
            },
        )
    }

    /// Another conversation of theirs, as the list shows it to Alice: its
    /// group at generation 0, epoch 1, Alice's device in it.
    pub(crate) async fn listed_other(&self, conversation: Uuid) -> rest::Conversation {
        let mut listed = self.listed().await;
        listed.conversation_id = conversation;
        (listed.generation, listed.epoch, listed.last_seq) = (Some(0), Some(1), 1);
        listed
    }

    /// The GroupInfo of the creation's epoch (1), as the instance serves it.
    pub(crate) fn creation_group_info(&self) -> proto::GroupInfo {
        proto::GroupInfo {
            epoch: 1,
            mls_group_info: self.group_info.clone(),
        }
    }

    /// Bob processes `bytes` of the conversation's sequence.
    pub(crate) async fn bob_reads(&self, bytes: &[u8]) -> tavern_crypto::mls::Incoming {
        let (keys, bytes) = (self.keys.clone(), bytes.to_vec());
        self.bob
            .mls(move |provider, _, _| {
                let mut group = Group::load(provider, identity())?.unwrap();
                Ok(group.process(provider, &bytes, &keys)?)
            })
            .await
            .unwrap()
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
        self.bob_sends_in(0, text).await
    }

    /// Bob sends `text` in his group of `generation`: its place.
    pub(crate) async fn bob_sends_in(
        &mut self,
        generation: u32,
        text: &'static [u8],
    ) -> proto::StoredMessage {
        let of = GroupIdentity {
            conversation_id: *CONVERSATION.as_bytes(),
            generation,
        };
        let (epoch, bytes) = self
            .bob
            .mls(move |provider, signer, _| {
                let mut group = Group::load(provider, of)?.unwrap();
                Ok((group.epoch(), group.encrypt(provider, signer, text)?))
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
        self.accepted(&commit, self.bob.leaf());
        self.push(epoch, proto::MessageKind::Commit, &commit.commit)
    }

    /// Bob adds `device`, a device of his on a later client (issue #13):
    /// the commit in the sequence, and the GroupInfo of its epoch.
    pub(crate) async fn bob_adds_a_later_device(
        &mut self,
        device: &Device,
    ) -> (proto::StoredMessage, proto::GroupInfo) {
        let epoch = self.epoch().await;
        let later = Later(self.keys.clone());
        let bytes = device.package_bytes().await;
        let claimed = key_package::validate_claimed(&bytes, device.leaf(), &later).unwrap();
        let commit: Commit = self
            .bob
            .mls(move |provider, signer, _| {
                let mut group = Group::load(provider, identity())?.unwrap();
                let commit = group.add(provider, signer, &[claimed], &later)?;
                group.merge_pending_commit(provider)?;
                Ok(commit)
            })
            .await
            .unwrap();
        self.accepted(&commit, self.bob.leaf());
        let message = self.push(epoch, proto::MessageKind::Commit, &commit.commit);
        (
            message,
            proto::GroupInfo {
                epoch: epoch + 1,
                mls_group_info: commit.group_info,
            },
        )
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
    /// Errors the next `FetchMessages` get, in turn, before the sequence.
    pub(crate) fetch_errors: Mutex<std::collections::VecDeque<RequestError>>,
    /// The number Alice's device joined at, as the instance keeps it: it
    /// serves only what follows (`after.max(joined)`).
    pub(crate) joined_seq: AtomicU64,
    /// How many requests had been sent at each read of the list.
    pub(crate) lists: Mutex<Vec<usize>>,
    /// How many times the engine asked for a replay of the connection.
    pub(crate) replays: AtomicUsize,
    /// The gateway's queue of commands is full: replays not taken.
    pub(crate) replays_refused: AtomicBool,
    /// A Welcome was dropped since the connection began.
    pub(crate) welcomes_dropped: AtomicBool,
    /// Events the instance queues before answering the next `Heartbeat`,
    /// into `gateway`.
    pub(crate) before_heartbeat: Mutex<Vec<GatewayEvent>>,
    pub(crate) gateway: Mutex<Option<tokio::sync::mpsc::Sender<GatewayEvent>>>,
    /// Answers to `Heartbeat` in order, each after the events queued
    /// before it, as the gateway does.
    pub(crate) heartbeats: tokio::sync::Mutex<()>,
    /// The KeyPackages each claim gets, by user, taken in turn.
    pub(crate) claims: Mutex<HashMap<Uuid, Vec<Vec<ClaimedKeyPackage>>>>,
    /// Answers to `SubmitCommit` and `SendMessage` before the default
    /// (accepted and sequenced as Alice's), in turn.
    pub(crate) answers: Mutex<std::collections::VecDeque<Result<ServerPayload, RequestError>>>,
    /// The commits and Welcomes submitted, in order.
    pub(crate) submitted: Mutex<Vec<proto::SubmitCommit>>,
    /// Alice's device, the author of what this instance sequences for it.
    pub(crate) device: Mutex<Option<Uuid>>,
    /// Whether it takes commits; else, as an instance not reached, it
    /// answers `NotSent` (nothing spent, nothing sent again before a pass):
    /// the tests that are not about commits keep the sequence they wrote.
    pub(crate) takes_commits: AtomicBool,
    /// Messages of other devices the instance sequences right before it
    /// answers the next `SubmitCommit` or `SendMessage`.
    pub(crate) before_answer: Mutex<Vec<proto::StoredMessage>>,
    /// The next accepted commit's acknowledgement is lost (`TimedOut`).
    pub(crate) lose_ack: AtomicBool,
    /// Each commit accepted, by its hash: sent again, its acknowledgement.
    pub(crate) acks: Mutex<HashMap<[u8; 32], proto::CommitAck>>,
    /// How many times the engine asked for the upkeep of KeyPackages.
    pub(crate) upkeeps: AtomicUsize,
    /// The GroupInfo it serves (`FetchGroupInfo`), with its epoch.
    pub(crate) group_info: Mutex<Option<proto::GroupInfo>>,
    /// Answers to `ReportUnjoinable` before the default (`Ack`), in turn.
    pub(crate) reports: Mutex<std::collections::VecDeque<Result<ServerPayload, RequestError>>>,
    /// The instance's external sender key.
    pub(crate) external_sender: Mutex<[u8; 32]>,
    /// The users whose key the instance serves differently from the one
    /// pinned.
    pub(crate) changed_keys: Mutex<Vec<Uuid>>,
    /// The users waiting on a change of key (task 11, Cr1).
    pub(crate) pending_keys: Mutex<Vec<Uuid>>,
    /// The users whose served key is the pinned one again (task 11, Im6).
    pub(crate) restored_keys: Mutex<Vec<Uuid>>,
    /// How many times the engine read identity keys, and for whom.
    pub(crate) keys_read: Mutex<Vec<Vec<Uuid>>>,
    /// Errors the next claims of KeyPackages get, in turn.
    pub(crate) claim_errors: Mutex<std::collections::VecDeque<ClientError>>,
    /// Errors the next claims for a user get, in turn, after those above.
    pub(crate) claim_errors_for: Mutex<HashMap<Uuid, std::collections::VecDeque<ClientError>>>,
    /// How many reads of the account's devices fail next, and how many
    /// were made.
    pub(crate) own_devices_failing: AtomicUsize,
    /// How long each reading of the list takes.
    pub(crate) list_delay: Mutex<std::time::Duration>,
    /// The DM `POST /v1/conversations` gives, listed once created; the
    /// errors it gets first, in turn; and each call, with its user.
    pub(crate) created_dm: Mutex<Option<rest::Conversation>>,
    pub(crate) create_dm_errors: Mutex<std::collections::VecDeque<ClientError>>,
    pub(crate) dms_created: Mutex<Vec<(tokio::time::Instant, Uuid)>>,
    pub(crate) own_devices_reads: AtomicUsize,
    /// Until then, reading identity keys fails (the instance answers 500),
    /// and how many reads failed.
    pub(crate) keys_fail_until: Mutex<Option<tokio::time::Instant>>,
    pub(crate) keys_failed: AtomicUsize,
    /// Alice's user, and her account's devices.
    pub(crate) user: Mutex<Uuid>,
    pub(crate) own_devices: Mutex<Vec<rest::DeviceInfo>>,
    /// Whose KeyPackages were claimed, and when.
    pub(crate) claimed_for: Mutex<Vec<(tokio::time::Instant, Uuid)>>,
    /// From this time on, the list read is this one instead of
    /// `conversations`.
    pub(crate) list_from: Mutex<Option<(tokio::time::Instant, Vec<rest::Conversation>)>>,
}

impl FakeInstance {
    pub(crate) fn of(dm: &Dm) -> Arc<Self> {
        let instance = Arc::new(Self::default());
        instance.connected.store(true, Ordering::Release);
        *instance.keys.lock().unwrap() = dm.keys.clone();
        *instance.sequence.lock().unwrap() = dm.sequence.clone();
        *instance.device.lock().unwrap() = Some(dm.alice.device_id);
        *instance.external_sender.lock().unwrap() = dm.external_sender;
        *instance.user.lock().unwrap() = dm.alice.user_id;
        instance
    }

    /// A conversation's group epoch as the sequence says: after its last
    /// commit.
    pub(crate) fn epoch_of(&self, conversation: &[u8]) -> u64 {
        self.sequence
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|message| {
                message.conversation_id == conversation
                    && message.kind == proto::MessageKind::Commit as i32
            })
            .map_or(0, |commit| commit.epoch + 1)
    }

    /// Sequences what waits to come before the next answer.
    fn before(&self, conversation: &[u8]) {
        let waiting = std::mem::take(&mut *self.before_answer.lock().unwrap());
        let mut sequence = self.sequence.lock().unwrap();
        for mut message in waiting {
            message.conversation_id = conversation.to_vec();
            message.seq = sequence
                .iter()
                .filter(|kept| kept.conversation_id == conversation)
                .map(|kept| kept.seq)
                .max()
                .unwrap_or(0)
                + 1;
            sequence.push(message);
        }
    }

    /// Appends a message of Alice's device to a conversation's sequence.
    pub(crate) fn sequenced(
        &self,
        conversation: &[u8],
        epoch: u64,
        kind: proto::MessageKind,
        bytes: &[u8],
    ) -> proto::StoredMessage {
        let mut sequence = self.sequence.lock().unwrap();
        let message = proto::StoredMessage {
            conversation_id: conversation.to_vec(),
            seq: sequence
                .iter()
                .filter(|kept| kept.conversation_id == conversation)
                .map(|kept| kept.seq)
                .max()
                .unwrap_or(0)
                + 1,
            epoch,
            kind: kind as i32,
            sender_device_id: self
                .device
                .lock()
                .unwrap()
                .map(|device| device.as_bytes().to_vec())
                .unwrap_or_default(),
            server_time_ms: NOW_MS,
            mls_message: bytes.to_vec(),
        };
        sequence.push(message.clone());
        message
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
                if let Some(error) = self.fetch_errors.lock().unwrap().pop_front() {
                    return Err(error);
                }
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
                    .filter(|message| {
                        message.conversation_id == fetch.conversation_id
                            && message.seq
                                > fetch.after_seq.max(self.joined_seq.load(Ordering::Acquire))
                    })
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
            ClientPayload::SubmitCommit(submit) => {
                self.submitted.lock().unwrap().push(submit.clone());
                if !self.takes_commits.load(Ordering::Acquire) {
                    return Err(RequestError::NotSent);
                }
                let hash = tavern_crypto::token::hash(&submit.mls_commit);
                // Sent again: the original acknowledgement (minor 9).
                if let Some(ack) = self.acks.lock().unwrap().get(&hash) {
                    return Ok(ServerPayload::CommitAck(*ack));
                }
                self.before(&submit.conversation_id);
                if let Some(answer) = self.answers.lock().unwrap().pop_front() {
                    return answer;
                }
                let message = self.sequenced(
                    &submit.conversation_id,
                    submit.epoch,
                    proto::MessageKind::Commit,
                    &submit.mls_commit,
                );
                let ack = proto::CommitAck {
                    seq: message.seq,
                    new_epoch: submit.epoch + 1,
                    server_time_ms: NOW_MS,
                };
                self.acks.lock().unwrap().insert(hash, ack);
                if self.lose_ack.swap(false, Ordering::AcqRel) {
                    return Err(RequestError::TimedOut);
                }
                Ok(ServerPayload::CommitAck(ack))
            }
            ClientPayload::SendMessage(send) => {
                self.before(&send.conversation_id);
                if let Some(answer) = self.answers.lock().unwrap().pop_front() {
                    return answer;
                }
                let epoch = self.epoch_of(&send.conversation_id);
                let message = self.sequenced(
                    &send.conversation_id,
                    epoch,
                    proto::MessageKind::Application,
                    &send.mls_message,
                );
                Ok(ServerPayload::SendMessageAck(proto::SendMessageAck {
                    seq: message.seq,
                    server_time_ms: NOW_MS,
                }))
            }
            ClientPayload::FetchGroupInfo(_) => match self.group_info.lock().unwrap().clone() {
                Some(group_info) => Ok(ServerPayload::GroupInfo(group_info)),
                None => Err(RequestError::Refused {
                    code: proto::ErrorCode::NotFound,
                    retry_after_ms: 0,
                    current_epoch: 0,
                }),
            },
            ClientPayload::ReportUnjoinable(_) => self
                .reports
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(ServerPayload::Ack(proto::Ack {}))),
            _ => Err(RequestError::Unexpected),
        }
    }

    async fn conversations(&self) -> Result<Vec<rest::Conversation>, ClientError> {
        let delay = *self.list_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let sent = self.requests.lock().unwrap().len();
        self.lists.lock().unwrap().push(sent);
        if let Some((from, list)) = self.list_from.lock().unwrap().clone()
            && tokio::time::Instant::now() >= from
        {
            return Ok(list);
        }
        Ok(self.conversations.lock().unwrap().clone())
    }

    async fn create_dm(&self, user: Uuid) -> Result<rest::Conversation, ClientError> {
        self.dms_created
            .lock()
            .unwrap()
            .push((tokio::time::Instant::now(), user));
        if let Some(error) = self.create_dm_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        let created = self.created_dm.lock().unwrap().clone().unwrap();
        // Listed from now on.
        let mut listed = self.conversations.lock().unwrap();
        if !listed
            .iter()
            .any(|row| row.conversation_id == created.conversation_id)
        {
            listed.push(created.clone());
        }
        Ok(created)
    }

    async fn claim_key_packages(
        &self,
        user: Uuid,
        _roster: Trust,
    ) -> Result<Vec<ClaimedKeyPackage>, ClientError> {
        self.claimed_for
            .lock()
            .unwrap()
            .push((tokio::time::Instant::now(), user));
        if let Some(error) = self.claim_errors.lock().unwrap().pop_front() {
            return Err(error);
        }
        if let Some(error) = self
            .claim_errors_for
            .lock()
            .unwrap()
            .get_mut(&user)
            .and_then(std::collections::VecDeque::pop_front)
        {
            return Err(error);
        }
        let mut claims = self.claims.lock().unwrap();
        Ok(match claims.get_mut(&user) {
            Some(turns) if !turns.is_empty() => turns.remove(0),
            _ => Vec::new(),
        })
    }

    fn upkeep_key_packages(&self) {
        self.upkeeps.fetch_add(1, Ordering::AcqRel);
    }

    fn user(&self) -> Uuid {
        *self.user.lock().unwrap()
    }

    async fn own_devices(&self) -> Result<Vec<rest::DeviceInfo>, ClientError> {
        self.own_devices_reads.fetch_add(1, Ordering::AcqRel);
        if self
            .own_devices_failing
            .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(ClientError::Api {
                code: rest::ErrorCode::Internal,
                retry_after_ms: None,
            });
        }
        Ok(self.own_devices.lock().unwrap().clone())
    }

    async fn external_sender(&self) -> Result<[u8; 32], ClientError> {
        Ok(*self.external_sender.lock().unwrap())
    }

    fn welcomes_dropped(&self) -> bool {
        self.welcomes_dropped.load(Ordering::Acquire)
    }

    fn replay(&self) -> bool {
        if self.replays_refused.load(Ordering::Acquire) {
            return false;
        }
        self.replays.fetch_add(1, Ordering::AcqRel);
        true
    }

    async fn identity_keys(&self, users: Vec<Uuid>) -> Result<super::TrustedKeys, ClientError> {
        if self
            .keys_fail_until
            .lock()
            .unwrap()
            .is_some_and(|until| tokio::time::Instant::now() < until)
        {
            self.keys_failed.fetch_add(1, Ordering::AcqRel);
            return Err(ClientError::ServerError);
        }
        self.keys_read.lock().unwrap().push(users.clone());
        let keys = self.keys.lock().unwrap();
        let changed = self.changed_keys.lock().unwrap().clone();
        let pending = self.pending_keys.lock().unwrap().clone();
        // Told once, to the read that includes the user.
        let restored: Vec<Uuid> = {
            let mut restored = self.restored_keys.lock().unwrap();
            let read: Vec<Uuid> = restored
                .iter()
                .filter(|user| users.contains(user))
                .copied()
                .collect();
            restored.retain(|user| !users.contains(user));
            read
        };
        let only = |list: &[Uuid]| -> Vec<Uuid> {
            users
                .iter()
                .filter(|user| list.contains(user))
                .copied()
                .collect()
        };
        Ok(super::TrustedKeys {
            keys: Keys(
                users
                    .iter()
                    .filter_map(|user| {
                        keys.0
                            .get(user.as_bytes())
                            .map(|key| (*user.as_bytes(), *key))
                    })
                    .collect(),
            ),
            changed: only(&changed),
            pending: only(&pending),
            restored: only(&restored),
            account_alarm: false,
        })
    }
}
