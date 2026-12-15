// SPDX-License-Identifier: AGPL-3.0-or-later

//! Leaves and their credentials (ADR 0002; ADR 0019, section 2).
//!
//! A leaf's credential is a basic credential whose identity is the device
//! certificate: user id, device id and device key, signed by the account
//! identity key (AIK). The leaf's signature key is the device key itself.
//! A leaf is accepted only if its certificate verifies under the AIK that the
//! caller trusts for that user, and certifies that very signature key.

use std::collections::HashSet;

use openmls::prelude::{Credential, CredentialType, CredentialWithKey};

use crate::CryptoError;
use crate::identity::{
    CERTIFICATE_VERSION, DevicePublicKey, ID_LEN, IdentityPublicKey, certificate_claimed_ids,
};

/// Who may be in a conversation, and which identity key to trust for each.
///
/// On a client: the participants of the conversation and their pinned keys
/// (ADR 0019, section 10). On the server: the participants,
/// `users.identity_key`, and their active devices.
pub trait Roster {
    /// The account identity key trusted for `user_id`, if that user takes
    /// part in the conversation; `None` otherwise.
    fn identity_key(&self, user_id: &[u8; ID_LEN]) -> Option<IdentityPublicKey>;

    /// The other identity keys a client recorded as served for `user_id`
    /// (ADR 0019, task 11): a certificate that verifies under one is a
    /// changed identity ([`LeafError::ChangedIdentity`]), not a forgery
    /// ([`LeafError::Untrusted`]). None on the server, nor for the client's
    /// own user.
    fn recorded_identity_keys(&self, user_id: &[u8; ID_LEN]) -> Vec<IdentityPublicKey> {
        let _ = user_id;
        Vec::new()
    }

    /// The latest version of device certificates read: this build's. A
    /// later one is [`LeafError::NewerVersion`] (issue #13).
    fn newest_certificate_version(&self) -> u32 {
        CERTIFICATE_VERSION
    }

    /// Whether the client recorded `signature_key` as another key seen for
    /// `device` (ADR 0019, task 11): a claimed KeyPackage with it is left
    /// out without an alarm.
    fn device_change_recorded(&self, device: &VerifiedLeaf, signature_key: &[u8]) -> bool {
        let _ = (device, signature_key);
        false
    }

    /// Whether `device`, certified by its user, may hold a leaf with this
    /// signature key and this certificate. A client cannot know more than
    /// the certificate: any device. The server also requires an active
    /// device of that user, with the key and the certificate it enrolled
    /// with (ADR 0019, section 2).
    fn check_device(
        &self,
        device: &VerifiedLeaf,
        signature_key: &[u8],
        certificate: &[u8],
    ) -> Result<(), LeafError> {
        let _ = (device, signature_key, certificate);
        Ok(())
    }
}

/// A leaf whose certificate was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifiedLeaf {
    /// The account.
    pub user_id: [u8; ID_LEN],
    /// The device.
    pub device_id: [u8; ID_LEN],
}

/// Why a leaf is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LeafError {
    /// Not a basic credential.
    #[error("the credential is not a Tavern device certificate")]
    NotBasic,
    /// The certificate cannot be decoded.
    #[error("the device certificate cannot be decoded")]
    Malformed,
    /// The certificate's user (here) does not take part in the
    /// conversation, or has no identity key this device trusts.
    #[error("the device belongs to a user outside the conversation")]
    NotParticipant([u8; ID_LEN]),
    /// The certificate has a later version than this build reads: a newer
    /// client wrote it, this one must be updated (issue #13). Never an
    /// alarm on a client; an earlier version is [`LeafError::Malformed`].
    #[error("the device certificate has a later version than this client reads")]
    NewerVersion([u8; ID_LEN]),
    /// The certificate does not verify under the identity key trusted for
    /// its user (here): forged, or signed by another key (a changed
    /// identity).
    #[error("the device certificate does not verify under the trusted identity key")]
    Untrusted([u8; ID_LEN]),
    /// The leaf's signature key is not the certified device key.
    #[error("the leaf's key is not the certified device key")]
    KeyMismatch([u8; ID_LEN]),
    /// Two leaves belong to the same device (same user and device ids).
    #[error("two leaves belong to the same device")]
    DuplicateDevice([u8; ID_LEN]),
    /// A leaf was replaced by the leaf of another device (of this user).
    #[error("a leaf was replaced by another device")]
    DeviceChanged([u8; ID_LEN]),
    /// Certified, but not an active device of its user: revoked, or unknown
    /// to the server ([`Roster::check_device`]).
    #[error("the device is not an active device of its user")]
    InactiveDevice,
    /// An active device, but not with the key and certificate it enrolled
    /// with: another key certified under its id ([`Roster::check_device`]).
    #[error("the leaf is not the device's enrolled key and certificate")]
    NotEnrolled,
    /// A device already in the group shows up with another signature key: a
    /// device never changes its key (ADR 0019, section 2).
    #[error("a device of the group shows up with another key")]
    KeyChanged([u8; ID_LEN]),
    /// The certificate does not verify under the identity key trusted for
    /// its user (here), but under another key the client recorded as served
    /// for that user ([`Roster::recorded_identity_keys`]): a changed
    /// identity, never accepted (ADR 0019, task 11).
    #[error("the device certificate verifies under a changed identity key")]
    ChangedIdentity([u8; ID_LEN]),
    /// A device the client saw before, in any group, shows up with another
    /// key than the one it pinned ([`Roster::check_device`]; ADR 0019,
    /// section 2 and task 11).
    #[error("a device seen before shows up with another key")]
    PinnedKeyChanged {
        user: [u8; ID_LEN],
        device: [u8; ID_LEN],
        /// The key it shows up with.
        key: [u8; 32],
    },
}

impl LeafError {
    /// The user the leaf claims, when it could be read: who an alarm is
    /// about.
    pub fn user(&self) -> Option<[u8; ID_LEN]> {
        match *self {
            Self::NotParticipant(user)
            | Self::NewerVersion(user)
            | Self::Untrusted(user)
            | Self::KeyMismatch(user)
            | Self::DuplicateDevice(user)
            | Self::DeviceChanged(user)
            | Self::KeyChanged(user)
            | Self::ChangedIdentity(user)
            | Self::PinnedKeyChanged { user, .. } => Some(user),
            Self::NotBasic | Self::Malformed | Self::InactiveDevice | Self::NotEnrolled => None,
        }
    }

    /// The device whose pinned key changed, and the key it shows up with.
    pub fn changed_device(&self) -> Option<([u8; ID_LEN], [u8; 32])> {
        match *self {
            Self::PinnedKeyChanged { device, key, .. } => Some((device, key)),
            _ => None,
        }
    }
}

/// The credential of this device, with its signature key.
pub fn for_device(certificate: &[u8], device_key: &DevicePublicKey) -> CredentialWithKey {
    CredentialWithKey {
        credential: openmls::prelude::BasicCredential::new(certificate.to_vec()).into(),
        signature_key: device_key.to_bytes().to_vec().into(),
    }
}

/// Checks one leaf: its credential, and its signature key.
pub fn verify_leaf(
    credential: &Credential,
    signature_key: &[u8],
    roster: &impl Roster,
) -> Result<VerifiedLeaf, LeafError> {
    if credential.credential_type() != CredentialType::Basic {
        return Err(LeafError::NotBasic);
    }
    let certificate = credential.serialized_content();
    let (claimed_user, _) =
        certificate_claimed_ids(certificate).map_err(|_| LeafError::Malformed)?;
    let identity = roster
        .identity_key(&claimed_user)
        .ok_or(LeafError::NotParticipant(claimed_user))?;
    let verified = identity
        .verify_device_certificate_up_to(certificate, roster.newest_certificate_version())
        .map_err(|error| match error {
            CryptoError::UnsupportedVersion => LeafError::NewerVersion(claimed_user),
            // Under a key recorded as served for that user: a changed
            // identity; under none known, a forgery (task 11, Im1). Read up
            // to the same version, and a later one counts (its signature
            // verified first): a later client's leaf certified by a changed
            // key is a changed identity, never `Leaf` (mid-way review of
            // task 11, minor 1).
            CryptoError::InvalidSignature
                if roster
                    .recorded_identity_keys(&claimed_user)
                    .iter()
                    .any(|key| {
                        matches!(
                            key.verify_device_certificate_up_to(
                                certificate,
                                roster.newest_certificate_version()
                            ),
                            Ok(_) | Err(CryptoError::UnsupportedVersion)
                        )
                    }) =>
            {
                LeafError::ChangedIdentity(claimed_user)
            }
            CryptoError::InvalidSignature => LeafError::Untrusted(claimed_user),
            _ => LeafError::Malformed,
        })?;
    if verified.user_id != claimed_user {
        return Err(LeafError::Malformed);
    }
    if verified.device_key.to_bytes().as_slice() != signature_key {
        return Err(LeafError::KeyMismatch(claimed_user));
    }
    let leaf = VerifiedLeaf {
        user_id: verified.user_id,
        device_id: verified.device_id,
    };
    roster.check_device(&leaf, signature_key, certificate)?;
    Ok(leaf)
}

/// Checks every leaf of a group, and that no device (user id and device id)
/// has two leaves.
pub fn verify_members<'a>(
    leaves: impl IntoIterator<Item = (&'a Credential, &'a [u8])>,
    roster: &impl Roster,
) -> Result<Vec<VerifiedLeaf>, LeafError> {
    let mut seen = HashSet::new();
    let mut verified = Vec::new();
    for (credential, signature_key) in leaves {
        let leaf = verify_leaf(credential, signature_key, roster)?;
        if !seen.insert(leaf) {
            return Err(LeafError::DuplicateDevice(leaf.user_id));
        }
        verified.push(leaf);
    }
    Ok(verified)
}

/// Names a leaf that was verified when it joined, without verifying again.
pub(crate) fn name_leaf(credential: &Credential) -> Option<VerifiedLeaf> {
    let (user_id, device_id) = certificate_claimed_ids(credential.serialized_content()).ok()?;
    Some(VerifiedLeaf { user_id, device_id })
}
