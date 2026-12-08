//! Peers graph-hiding (Phase 1b): single global content-topic, opaque
//! `route_tag` hint, and ChaCha20-Poly1305 outer envelope sealing derived from
//! an epoch-stable per-conversation secret (`GROUP_SECRET_EXTENSION_TYPE` 0xFF02).
//!
//! Why:
//! - Every conversation (`DirectV1`, `GroupV1`, `GroupV3`) publishes to and
//!   subscribes on [`GLOBAL_TOPIC`], hiding per-conversation topics and
//!   per-user subscription sets from delivery nodes.
//! - The `EnvelopeV1.conversation_hint` carries an opaque 16-byte hex
//!   `route_tag` rather than cleartext `hex(group_id)`.
//! - `EnvelopeV1.payload` is outer-sealed with ChaCha20-Poly1305 (`nonce(12) ||
//!   ciphertext || tag(16)`), hiding MLS framing / SDS headers / beacon vs
//!   commit distinctions from non-members.
//! - Both `route_tag` and `outer_key` derive from the random 32-byte
//!   `GROUP_SECRET` stored in MLS `GroupContext` extension `0xFF02`, which is
//!   identical for every member, delivered to late joiners inside the encrypted
//!   Welcome, and invariant across MLS epoch transitions.

use blake2::{
    Blake2b, Digest,
    digest::consts::{U16, U32},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit},
};
use openmls::{
    extensions::{Extension, UnknownExtension},
    group::MlsGroup,
};
use rand::RngCore;

use crate::types::AddressedEnvelope;

/// Private-use MLS `GroupContext` extension carrying the random 32-byte
/// per-conversation graph secret.
pub const GROUP_SECRET_EXTENSION_TYPE: u16 = 0xFF02;

/// Single global delivery content-topic shared by all graph-hidden conversations.
pub const GLOBAL_TOPIC: &str = "peers-global-v1";

const OUTER_WRAP_LABEL: &[u8] = b"peers/outer-wrap-v1";
const ROUTE_TAG_LABEL: &[u8] = b"peers/route-tag-v1";
const OUTER_NONCE_LEN: usize = 12;
const GRAPH_SECRET_LEN: usize = 32;

/// Generate a fresh random 32-byte `GROUP_SECRET` extension for a new MLS group.
pub(crate) fn random_group_secret_extension() -> Extension {
    let mut secret = [0u8; GRAPH_SECRET_LEN];
    rand::rng().fill_bytes(&mut secret);
    Extension::Unknown(
        GROUP_SECRET_EXTENSION_TYPE,
        UnknownExtension(secret.to_vec()),
    )
}

/// Epoch-stable outer sealing + routing material for one MLS conversation.
#[derive(Clone)]
pub struct GraphSeal {
    route_tag: String,
    outer_key: [u8; 32],
}

impl std::fmt::Debug for GraphSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphSeal")
            .field("route_tag", &self.route_tag)
            .field("outer_key", &"[REDACTED]")
            .finish()
    }
}

impl GraphSeal {
    /// Derive `(outer_key, route_tag)` from the group's `GROUP_SECRET` (0xFF02)
    /// extension. Falls back to `group_id` only if a legacy group lacks 0xFF02.
    pub(crate) fn from_group(mls_group: &MlsGroup) -> Self {
        let secret = mls_group
            .extensions()
            .iter()
            .find_map(|ext| match ext {
                Extension::Unknown(t, UnknownExtension(bytes))
                    if *t == GROUP_SECRET_EXTENSION_TYPE =>
                {
                    Some(bytes.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| mls_group.group_id().as_slice().to_vec());

        let seal = Self::from_secret(&secret);

        #[cfg(any(test, feature = "test-support"))]
        test_registry::record(&hex::encode(mls_group.group_id().as_slice()), &seal);

        seal
    }

    pub(crate) fn from_secret(secret: &[u8]) -> Self {
        let mut outer_key = [0u8; 32];
        outer_key.copy_from_slice(
            &Blake2b::<U32>::new()
                .chain_update(OUTER_WRAP_LABEL)
                .chain_update(secret)
                .finalize(),
        );
        let route_tag = hex::encode(
            Blake2b::<U16>::new()
                .chain_update(ROUTE_TAG_LABEL)
                .chain_update(secret)
                .finalize(),
        );
        Self {
            route_tag,
            outer_key,
        }
    }

    pub(crate) fn route_tag(&self) -> &str {
        &self.route_tag
    }

    /// Seal `plaintext` under `outer_key`: `[12-byte random nonce][ChaCha20-Poly1305 ct+tag]`.
    pub(crate) fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.outer_key));
        let mut nonce_bytes = [0u8; OUTER_NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, plaintext)
            .expect("chacha20poly1305 seal");
        let mut out = Vec::with_capacity(OUTER_NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        out
    }

    /// Inverse of [`Self::seal`]. Returns `None` on wrong key, tamper, or truncation.
    pub(crate) fn unseal(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < OUTER_NONCE_LEN {
            return None;
        }
        let (nonce_bytes, ct) = sealed.split_at(OUTER_NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.outer_key));
        cipher.decrypt(Nonce::from_slice(nonce_bytes), ct).ok()
    }

    /// Open `sealed` iff `hint` matches this conversation's `route_tag`.
    pub(crate) fn try_route(&self, hint: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        if hint != self.route_tag {
            return None;
        }
        self.unseal(sealed)
    }

    /// Wrap an inner conversation payload into a graph-hidden [`AddressedEnvelope`]
    /// addressed to [`GLOBAL_TOPIC`] with `conversation_hint = route_tag`.
    pub(crate) fn wrap_envelope(&self, inner_payload: &[u8]) -> AddressedEnvelope {
        AddressedEnvelope::new(
            GLOBAL_TOPIC.to_string(),
            self.route_tag.clone(),
            self.seal(inner_payload),
        )
    }
}

/// Test-only seal registry so upstream `group_v3_wire` inspection helpers can
/// inspect commits/beacons/sealed frames in white-box integration tests while
/// production wire frames remain 100% opaque AEAD ciphertext.
#[cfg(any(test, feature = "test-support"))]
pub mod test_registry {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    use super::GraphSeal;
    use crate::types::AddressedEnvelope;

    #[derive(Default)]
    struct Registry {
        by_tag: HashMap<String, GraphSeal>,
        by_convo: HashMap<String, GraphSeal>,
    }

    fn registry() -> &'static Mutex<Registry> {
        static REG: OnceLock<Mutex<Registry>> = OnceLock::new();
        REG.get_or_init(|| Mutex::new(Registry::default()))
    }

    pub(crate) fn record(convo_id: &str, seal: &GraphSeal) {
        if let Ok(mut reg) = registry().lock() {
            reg.by_tag.insert(seal.route_tag.clone(), seal.clone());
            reg.by_convo.insert(convo_id.to_string(), seal.clone());
        }
    }

    pub(crate) fn unseal(route_tag: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        let seal = registry().lock().ok()?.by_tag.get(route_tag).cloned()?;
        seal.unseal(sealed)
    }

    pub(crate) fn wrap_for_convo(convo_id: &str, inner_payload: &[u8]) -> Option<AddressedEnvelope> {
        let seal = registry().lock().ok()?.by_convo.get(convo_id).cloned()?;
        Some(seal.wrap_envelope(inner_payload))
    }

    pub fn route_tag_for_convo(convo_id: &str) -> Option<String> {
        registry()
            .lock()
            .ok()?
            .by_convo
            .get(convo_id)
            .map(|s| s.route_tag.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_nonce_randomization() {
        let seal = GraphSeal::from_secret(&[0x42u8; 32]);
        let pt = b"inner mls / sds payload";
        let ct1 = seal.seal(pt);
        let ct2 = seal.seal(pt);
        assert_ne!(ct1, ct2, "fresh random nonce per frame");
        assert_eq!(seal.unseal(&ct1).as_deref(), Some(pt.as_slice()));
        assert_eq!(seal.unseal(&ct2).as_deref(), Some(pt.as_slice()));
        assert_eq!(
            seal.try_route(seal.route_tag(), &ct1).as_deref(),
            Some(pt.as_slice())
        );
    }

    #[test]
    fn wrong_key_tamper_wrong_tag_and_truncation_fail() {
        let s1 = GraphSeal::from_secret(&[0x11u8; 32]);
        let s2 = GraphSeal::from_secret(&[0x22u8; 32]);
        let mut ct = s1.seal(b"secret");

        assert!(s2.unseal(&ct).is_none());
        assert!(s1.try_route(s2.route_tag(), &ct).is_none());
        assert!(s1.unseal(&ct[..5]).is_none());

        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(s1.unseal(&ct).is_none());
    }

    #[test]
    fn route_tag_is_opaque_32_hex_chars() {
        let seal = GraphSeal::from_secret(&[0xABu8; 32]);
        assert_eq!(seal.route_tag().len(), 32);
        assert!(hex::decode(seal.route_tag()).is_ok());
    }
}
