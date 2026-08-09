/// GroupV1 is a conversationType which provides effecient handling of multiple participants
/// Properties:
///     - Harvest Now Decrypt Later (HNDL) protection provided by XWING
///     - Multiple
use blake2::{
    Blake2b, Digest,
    digest::consts::{U6, U16, U32},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;
use chat_proto::logoschat::encryption::{EncryptedPayload, Plaintext, encrypted_payload};
use chat_proto::logoschat::reliability::ReliablePayload;
use openmls::extensions::{Extension, Extensions, UnknownExtension};
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::*;
use prost::Message as _;
use shared_traits::IdentIdRef;
use std::collections::VecDeque;
use tracing::debug;

use crate::conversation::ConversationIdRef;
use crate::conversation::mls_extensions::{
    ConvoMetaInfo, GROUP_METADATA_EXTENSION_TYPE, GROUP_SECRET_EXTENSION_TYPE, capabilities_for,
};
use crate::inbox_v2::MlsProvider;
use crate::service_context::{ExternalServices, ServiceContext};

use crate::types::ConvoMetadata;
use crate::utils::{blake2b_hex, hash_size};
use crate::{
    DeliveryService, IdentityProvider,
    conversation::{ChatError, Convo, GroupConvo, Identified},
    outcomes::{Content, ConvoOutcome},
    service_traits::KeyPackageProvider,
};

const OUTBOUND_HASH_CACHE_SIZE: usize = 25;

// #graph-hiding Phase 1: single global content-topic for ALL conversations, so the
// delivery node sees neither a per-conversation topic nor a per-user subscription set.
const GLOBAL_TOPIC: &str = "peers-global-v1";
// MLS-exporter labels: outer_key seals the MLS framing; route_tag replaces the
// cleartext group-id hint. Both members derive identical values at the same epoch.
const OUTER_WRAP_LABEL: &str = "peers/outer-wrap-v1";
const ROUTE_TAG_LABEL: &str = "peers/route-tag-v1";
const OUTER_NONCE_LEN: usize = 12;
// Length of the random, epoch-stable per-conversation graph secret (group-context ext).
const GRAPH_SECRET_LEN: usize = 32;

pub struct GroupV1Convo {
    mls_group: MlsGroup,
    convo_id: String,
    // #graph-hiding Phase 1: ALL conversations share one global content-topic
    // (GLOBAL_TOPIC), so the node sees no per-convo topic and no subscription set.
    // Routing + confidentiality of the MLS framing come from two MLS-exporter-derived,
    // member-only values, computed at construction (this epoch — same settled-epoch
    // caveat as #336):
    //   route_tag = opaque `conversation_hint` replacing hex(group_id); recipient matches it.
    //   outer_key = AEAD key that seals the MLS message bytes so the node can't read
    //               the cleartext group_id/epoch in the MLS framing.
    route_tag: String,
    outer_key: [u8; 32],
    // Cache outbound message Id's to filter out re-entrant messages
    outbound_msgs: VecDeque<String>,
    // #289: frames received for a FUTURE epoch (their commit not yet applied,
    // e.g. out-of-order Waku delivery during rapid membership changes). Plain
    // MLS rejects these with "epoch differs"; we buffer the raw bytes and
    // reprocess them once a commit advances the epoch, so nothing is lost.
    // Transient (not persisted) — the store catch-up re-supplies them after a
    // restart. Bounded to avoid unbounded growth if a commit never arrives.
    pending_future: VecDeque<Vec<u8>>,
    // #348: consecutive inbound frames that were buffered for a FUTURE epoch
    // without any commit advancing us in between. A single missed commit makes
    // every later frame arrive at cur+1 forever, so this counter climbs; a real
    // commit resets it. When it crosses FUTURE_STALL_THRESHOLD we conclude we
    // have fallen out of sync and cannot recover in-band.
    future_stall: u32,
    // #348: edge-trigger latch so we flag the desync exactly once (not on every
    // subsequent stalled frame). Reset when a commit finally advances the epoch.
    desync_flagged: bool,
}

// #289: cap on buffered future-epoch frames per group.
const PENDING_FUTURE_MAX: usize = 256;

// #348: how many consecutive future-buffered frames (with no intervening commit)
// before we conclude the epoch gap is persistent, not transient out-of-order.
const FUTURE_STALL_THRESHOLD: u32 = 5;

/// #348: the new desync state after folding in one inbound frame's observation.
struct StallStep {
    stall: u32,
    flagged: bool,
    epoch_desync: bool,
}

/// Pure, testable core of the epoch-desync detector (see `handle_frame`).
///
/// - `committed`: this frame was a commit that advanced our epoch → we are back
///   in sync, so the stall resets and the flag re-arms.
/// - `buffered`: this frame was for a FUTURE epoch (buffered, no commit) → we are
///   still behind; count it.
/// - `epoch_desync` fires exactly once, on the frame that first crosses
///   `FUTURE_STALL_THRESHOLD` (edge-triggered via `flagged`), so a stuck member
///   surfaces the notice once, not on every subsequent frame.
fn stall_step(stall: u32, flagged: bool, committed: bool, buffered: bool) -> StallStep {
    if committed {
        return StallStep { stall: 0, flagged: false, epoch_desync: false };
    }
    let stall = if buffered { stall.saturating_add(1) } else { stall };
    let epoch_desync = stall >= FUTURE_STALL_THRESHOLD && !flagged;
    StallStep { stall, flagged: flagged || epoch_desync, epoch_desync }
}

/// #349 security: is a received Commit allowed to apply its Remove proposals?
///
/// MLS gives Remove no authorization semantics of its own, so the policy lives here
/// and is decided from authenticated group state only:
///
/// * `creator` — the creator's leaf-credential content from the group-context metadata
///   extension. `None` means the group predates #349 (or is a 1-1 delegate): nothing
///   in group state says who may remove, so **nobody** may — fail closed. Such groups
///   never had a removal capability, so this takes nothing away.
/// * `committer` — the leaf credential of whoever signed this Commit (MLS-authenticated).
/// * `removals` — `(removed, proposer)` credential pairs, one per Remove proposal.
///
/// A commit with no Remove proposals is unaffected (adds, updates, self-updates).
/// A member proposing its OWN removal is a leave, not an eviction, and stays allowed
/// whoever commits it — otherwise adding GroupV1 leave (#108) would deadlock.
fn removes_authorized(
    creator: Option<&[u8]>,
    committer: &[u8],
    removals: &[(Option<Vec<u8>>, Option<Vec<u8>>)],
) -> bool {
    if removals.is_empty() {
        return true;
    }
    let Some(creator) = creator else {
        return false;
    };
    if committer == creator {
        return true;
    }
    removals
        .iter()
        .all(|(removed, proposer)| match (removed, proposer) {
            (Some(removed), Some(proposer)) => removed == proposer,
            _ => false,
        })
}

/// #349/#437: the group creator's leaf-credential content, read from a group's
/// authenticated group-context metadata extension (`ConvoMetaInfo::creator`).
/// `None` for a 1-1 delegate (no metadata) or a pre-#349 group (no recorded
/// creator). Authenticated: GroupContext extensions are covered by the
/// confirmation tag and identical for every member, so a peer cannot forge this.
/// Free function so both #349's removal gate and #437's replace-on-desync author
/// check can read it from any loaded `MlsGroup` (not just a live `GroupV1Convo`).
fn creator_credential_of(group: &MlsGroup) -> Option<Vec<u8>> {
    group
        .extensions()
        .iter()
        .find_map(|ext| {
            if let Extension::Unknown(ext_type, UnknownExtension(bytes)) = ext
                && *ext_type == GROUP_METADATA_EXTENSION_TYPE
            {
                return ConvoMetaInfo::from_extension_bytes(bytes).ok();
            }
            None
        })
        .map(|meta| meta.creator().to_vec())
        .filter(|creator| !creator.is_empty())
}

/// #437 security: may an incoming re-add welcome REPLACE our existing group state?
///
/// Replacement — adopting a strictly-newer-epoch welcome for a group we already hold
/// — is a #350 recovery, and only the creator drives one (remove-then-add). So it is
/// allowed only when the welcome's authenticated author (`StagedWelcome::welcome_sender`,
/// whose signature openmls has verified) signed with the SAME key as the `creator`
/// recorded in our existing group's authenticated group-context metadata.
///
/// The recorded `creator` is a signer id = `hex(creator's Ed25519 verifying key)` (the
/// leaf `BasicCredential`), so we decode it and compare against the author's raw
/// `signature_key`. Binding to the key, not the credential bytes, is what makes this
/// unforgeable: a peer can copy the creator's id into a credential, but cannot sign a
/// leaf with the creator's private key, so its `signature_key` will not match. A
/// `creator == None` (pre-#349 group / 1-1 delegate) or an un-decodable creator id fails
/// closed: never replace, so a forged/replayed higher-epoch welcome cannot clobber a
/// group that has no usable creator anchor.
fn replace_authorized(creator: Option<&[u8]>, author_key: &[u8]) -> bool {
    let Some(creator) = creator else {
        return false;
    };
    match std::str::from_utf8(creator)
        .ok()
        .and_then(|s| hex::decode(s).ok())
    {
        Some(creator_key) => !creator_key.is_empty() && creator_key == author_key,
        None => false,
    }
}

impl std::fmt::Debug for GroupV1Convo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupV1Convo")
            .field("convo_id", &self.convo_id)
            .field("mls_epoch", &self.mls_group.epoch())
            .finish_non_exhaustive()
    }
}

impl GroupV1Convo {
    // Create a new conversation with the creator as the only participant.
    // No group-metadata extension: this is the DirectV1 (1-1) delegate path, and
    // the *absence* of the metadata extension is what distinguishes a 1-1 from a
    // real group when a joiner classifies an incoming GroupV1 welcome (see
    // `read_metadata` + `InboxV2::handle_frame`).
    pub fn new<S: ExternalServices>(cx: &mut ServiceContext<S>) -> Result<Self, ChatError> {
        Self::new_inner(cx, None)
    }

    // Create a new *group* conversation carrying a name/description in an MLS
    // group-context extension (mirrors GroupV2's `group_config`), so joiners
    // receive the group's identity in the Welcome and it survives a restart with
    // the persisted MLS state. Used by `Core::create_group_convo_v1`.
    pub fn new_with_meta<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        name: &str,
        desc: &str,
    ) -> Result<Self, ChatError> {
        Self::new_inner(cx, Some((name, desc)))
    }

    fn new_inner<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        meta: Option<(&str, &str)>,
    ) -> Result<Self, ChatError> {
        let config = Self::mls_create_config(cx, meta);
        let mls_group = MlsGroup::new(
            &cx.mls_provider,
            &cx.mls_identity,
            &config,
            cx.mls_identity.get_credential(),
        )
        .unwrap();
        let convo_id = hex::encode(mls_group.group_id().as_slice());
        let (outer_key, route_tag) = Self::seal_material(&mls_group);
        // Phase 1: every convo subscribes the single global topic (idempotent).
        Self::subscribe(&mut cx.ds, GLOBAL_TOPIC)?;

        Ok(Self {
            mls_group,
            convo_id,
            route_tag,
            outer_key,
            outbound_msgs: VecDeque::new(),
            pending_future: VecDeque::new(),
            future_stall: 0,
            desync_flagged: false,
        })
    }

    // Constructs a new conversation upon receiving a MlsWelcome message.
    pub fn new_from_welcome<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        welcome: Welcome,
    ) -> Result<Self, ChatError> {
        // NB: a duplicate welcome for a group we already joined makes `.build()`
        // return `Err(GroupAlreadyExists)`. These MUST propagate as errors (the
        // inbound pipeline + JS treat "already exists" as a benign no-op) — an
        // `.unwrap()` here panics on a worker thread and SIGSEGVs the whole
        // process. This fires routinely via the store catch-up replaying an old
        // welcome into a phone that already holds the group.
        let join_builder =
            StagedWelcome::build_from_welcome(&cx.mls_provider, &Self::mls_join_config(), welcome)
                .map_err(ChatError::generic)?;

        // #437 replace-on-desync: an MLS re-add (the #350 desync recovery) reuses the
        // SAME group_id. A desynced/evicted member still holds that group_id locally,
        // so without this the fresh re-add welcome hits the GroupAlreadyExists path
        // above and is dropped as a benign duplicate — stranding the member out of the
        // group forever (they keep failing to send: "used a group after being evicted").
        //
        // Adopting a newer welcome for a group we already hold is a state REPLACEMENT,
        // so it is gated like #349's removal — an MLS epoch is only a number, not proof
        // the incoming state descends from ours, and adds are not creator-gated, so
        // epoch alone would let any member fork the group and force-replace our state
        // with a valid higher-epoch welcome. We replace only when BOTH hold:
        //   (a) strictly-NEWER epoch than our stuck local copy (a genuine recovery, not a
        //       store-replayed duplicate of the original welcome, which is same/older), and
        //   (b) the welcome was AUTHORED by the same creator recorded in our existing
        //       group's authenticated group-context metadata (#349 `creator`) — i.e. the
        //       only party #350 lets drive a remove-then-add.
        // Anything else keeps the fail-as-error path so a stale replay or a non-creator
        // fork can never clobber a healthy group.
        let group_info = join_builder.processed_welcome().unverified_group_info();
        let incoming_gid = group_info.group_id().clone();
        let incoming_epoch = group_info.epoch();
        let existing = MlsGroup::load(cx.mls_provider.storage(), &incoming_gid)
            .map_err(ChatError::generic)?;
        let newer_epoch = existing
            .as_ref()
            .is_some_and(|g| incoming_epoch > g.epoch());

        let mls_group = if newer_epoch {
            // Recovery candidate. Building the StagedWelcome VALIDATES the welcome and
            // writes NOTHING to storage (persistence is entirely in `into_group`), so we
            // can authenticate the author and only then commit — an unauthorized welcome
            // is dropped with our old group untouched.
            let creator = existing.as_ref().and_then(creator_credential_of);
            let staged = join_builder
                .replace_old_group()
                .build()
                .map_err(ChatError::generic)?;
            // Bind to the author's authenticated SIGNING KEY, not credential bytes: the
            // welcome sender is the member who committed the re-add, and openmls has
            // verified they signed with this `signature_key`. An impersonator can put the
            // creator's id in a credential but cannot sign a leaf with the creator's key,
            // so its signature_key won't match — closing credential-byte spoofing.
            let author_key = staged
                .welcome_sender()
                .map(|leaf| leaf.signature_key().as_slice().to_vec())
                .map_err(ChatError::generic)?;
            if !replace_authorized(creator.as_deref(), &author_key) {
                // Pre-#349 group (no recorded creator) or a non-creator author → refuse.
                // Surface as an "already exists" error so the inbound pipeline treats it
                // as the benign duplicate it must not act on (matches the replay path).
                return Err(ChatError::generic(
                    "group with this groupid already exists: re-add welcome not authored by creator",
                ));
            }
            debug!(
                group = %hex::encode(incoming_gid.as_slice()),
                "groupv1: adopting creator-authored newer re-add welcome over desynced group (#437)"
            );
            staged
                .into_group(&cx.mls_provider)
                .map_err(ChatError::generic)?
        } else {
            join_builder
                .build()
                .map_err(ChatError::generic)?
                .into_group(&cx.mls_provider)
                .map_err(ChatError::generic)?
        };

        let convo_id = hex::encode(mls_group.group_id().as_slice());
        let (outer_key, route_tag) = Self::seal_material(&mls_group);
        // Phase 1: every convo subscribes the single global topic (idempotent).
        Self::subscribe(&mut cx.ds, GLOBAL_TOPIC)?;

        Ok(Self {
            mls_group,
            convo_id,
            route_tag,
            outer_key,
            outbound_msgs: VecDeque::new(),
            pending_future: VecDeque::new(),
            future_stall: 0,
            desync_flagged: false,
        })
    }

    pub fn load<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        convo_id: String,
        group_id: GroupId,
    ) -> Result<Self, ChatError> {
        let mls_group = MlsGroup::load(cx.mls_provider.storage(), &group_id)
            .map_err(ChatError::generic)?
            .ok_or_else(|| ChatError::NoConvo("mls group not found".into()))?;

        let (outer_key, route_tag) = Self::seal_material(&mls_group);
        Self::subscribe(&mut cx.ds, GLOBAL_TOPIC)?;

        Ok(GroupV1Convo {
            mls_group,
            convo_id,
            route_tag,
            outer_key,
            outbound_msgs: VecDeque::new(),
            pending_future: VecDeque::new(),
            future_stall: 0,
            desync_flagged: false,
        })
    }

    // Configure the delivery service to listen on an already-derived topic.
    fn subscribe(ds: &mut impl DeliveryService, topic: &str) -> Result<(), ChatError> {
        ds.subscribe(topic).map_err(ChatError::generic)?;

        Ok(())
    }

    // #graph-hiding Phase 1: derive the (outer_key, route_tag) pair from the MLS
    // exporter at the current epoch. Both members compute identical values while at
    // the same epoch. pub(crate) so `Core::assemble` can recompute after loading a
    // persisted group (it now only needs the route_tag/outer_key, not a per-convo topic).
    // #graph-hiding Phase 1: the single global content-topic every conversation shares.
    pub(crate) fn global_topic() -> &'static str {
        GLOBAL_TOPIC
    }

    // #graph-hiding Phase 1b: derive (outer_key, route_tag) from the epoch-STABLE
    // group-context secret (member-only, identical across epochs + for late joiners),
    // NOT the per-epoch exporter — so routing/unsealing survive epoch skew (the wall
    // that killed the exporter spikes).
    pub(crate) fn seal_material(mls_group: &MlsGroup) -> ([u8; 32], String) {
        let secret = Self::conversation_secret(mls_group);
        let mut key = [0u8; 32];
        key.copy_from_slice(
            &Blake2b::<U32>::new()
                .chain_update(OUTER_WRAP_LABEL)
                .chain_update(&secret)
                .finalize(),
        );
        let tag = hex::encode(
            Blake2b::<U16>::new()
                .chain_update(ROUTE_TAG_LABEL)
                .chain_update(&secret)
                .finalize(),
        );
        (key, tag)
    }

    // Read the epoch-stable graph secret from the group context. Absent only on
    // pre-Phase-1b groups (created before this change): those fall back to a value
    // derived from the group_id so construction never fails (they simply won't
    // interop with Phase-1b peers, which is expected — it's a flag-day change).
    fn conversation_secret(mls_group: &MlsGroup) -> Vec<u8> {
        mls_group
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
            .unwrap_or_else(|| mls_group.group_id().as_slice().to_vec())
    }

    // #graph-hiding Phase 1: seal `plaintext` (the encoded EncryptedPayload) under the
    // per-epoch outer key. Wire = [12-byte random nonce][ChaCha20-Poly1305 ciphertext].
    // Hides the MLS framing (group_id/epoch) from the delivery node.
    fn seal(outer_key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(outer_key));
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

    // Inverse of `seal`. Returns None if this key doesn't open the blob (wrong convo
    // or wrong epoch) — the caller treats that as "not for this conversation".
    fn unseal(outer_key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < OUTER_NONCE_LEN {
            return None;
        }
        let (nonce_bytes, ct) = sealed.split_at(OUTER_NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(outer_key));
        cipher.decrypt(Nonce::from_slice(nonce_bytes), ct).ok()
    }

    fn mls_create_config<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        meta: Option<(&str, &str)>,
    ) -> MlsGroupCreateConfig {
        // #427 repin: use the crate-wide CIPHER_SUITE const (upstream #193's plumbing),
        // not the provider's first supported suite. The const itself stays MLS_128 — the
        // fork defers upstream's XWING flip for wire/storage compat (see inbox_v2).
        // (cx is still needed for #349's creator credential.)
        let builder = MlsGroupCreateConfig::builder()
            .ciphersuite(crate::inbox_v2::CIPHER_SUITE)
            .use_ratchet_tree_extension(true); // This is handy for now, until there is central store for this data

        // #graph-hiding Phase 1b: every conversation (1:1 and group) carries a random,
        // epoch-stable secret in its group context; the sealed-envelope route_tag +
        // outer_key derive from it (see `seal_material`). A named group additionally
        // carries its metadata extension.
        let mut secret = [0u8; GRAPH_SECRET_LEN];
        rand::rng().fill_bytes(&mut secret);
        let mut exts = vec![Extension::Unknown(
            GROUP_SECRET_EXTENSION_TYPE,
            UnknownExtension(secret.to_vec()),
        )];
        if let Some((name, desc)) = meta {
            // #349 security: record the creator's leaf-credential content in the
            // (authenticated, epoch-stable) group context. This is the SAME value
            // `MlsGroup::new` puts in the creator's own leaf below, so it compares
            // byte-for-byte against `processed.credential()` on a Commit the creator
            // sends — which is how `process_frame` decides whether a Remove is
            // authorized. Without it, MLS grants every member the power to evict
            // every other member.
            let creator = cx
                .mls_identity
                .get_credential()
                .credential
                .serialized_content()
                .to_vec();
            exts.push(Extension::Unknown(
                GROUP_METADATA_EXTENSION_TYPE,
                UnknownExtension(
                    ConvoMetaInfo::new_with_creator(name, desc, creator).to_extension_bytes(),
                ),
            ));
        }
        let extensions =
            Extensions::from_vec(exts).expect("failed to build group context extensions");
        builder
            .capabilities(capabilities_for(meta.is_some()))
            .with_group_context_extensions(extensions)
            .build()
    }

    fn mls_join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder().build()
    }

    // #211: pub(crate) so `Core::assemble` can re-subscribe every persisted
    // conversation on open (derive its topic without loading the MLS group).
    pub(crate) fn delivery_address_from_id(convo_id: &str) -> String {
        let hash = Blake2b::<U6>::new()
            .chain_update("delivery_addr|")
            .chain_update(convo_id)
            .finalize();
        hex::encode(hash)
    }

    fn delivery_address(&self) -> String {
        // Phase 1: publish on the single global topic (same one everyone subscribes).
        GLOBAL_TOPIC.to_string()
    }

    // #graph-hiding Phase 1: shared impl behind the `Convo::try_route` trait method
    // (below) and the DirectV1 delegate. Does the opaque `hint` name THIS conversation,
    // and if so can we open the sealed blob? Returns the inner EncryptedPayload bytes.
    pub(crate) fn route_and_unseal(&self, hint: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        if hint != self.route_tag {
            return None;
        }
        Self::unseal(&self.outer_key, sealed)
    }

    // #339: S-independent accessor for the persisted route_tag (the `Convo::route_tag`
    // trait method is generic over S, which can't be inferred at persistence sites).
    pub(crate) fn graph_route_tag(&self) -> Option<String> {
        Some(self.route_tag.clone())
    }

    /// Read the group's name/description out of the MLS group-context extension,
    /// if present. `None` for a plain group (e.g. the DirectV1 1-1 delegate,
    /// which is created without the extension) — that absence is also the signal
    /// a joiner uses to classify an incoming welcome as a 1-1 vs a real group.
    pub(crate) fn read_metadata(&self) -> Option<ConvoMetadata> {
        self.mls_group
            .extensions()
            .iter()
            .find_map(|ext| {
                if let Extension::Unknown(ext_type, UnknownExtension(bytes)) = ext
                    && *ext_type == GROUP_METADATA_EXTENSION_TYPE
                {
                    return ConvoMetaInfo::from_extension_bytes(bytes).ok();
                }
                None
            })
            .map(Into::into)
    }

    /// #349 security: the group creator's leaf-credential content, as recorded in
    /// the group-context metadata extension at creation. `None` for a 1-1 delegate
    /// (no metadata extension) and for any group created before #349 — both of which
    /// the removal gate treats as "no member is authorized to remove".
    ///
    /// Authenticated: GroupContext extensions are covered by the confirmation tag and
    /// are identical for every member, so this cannot be forged by a peer. It can only
    /// change through a GroupContextExtensions commit, which this client never sends.
    fn creator_credential(&self) -> Option<Vec<u8>> {
        creator_credential_of(&self.mls_group)
    }

    /// The leaf-credential content at `index` in the CURRENT (pre-merge) roster.
    /// `None` if the leaf is blank/absent.
    fn credential_at(&self, index: LeafNodeIndex) -> Option<Vec<u8>> {
        self.mls_group
            .members()
            .find(|m| m.index == index)
            .map(|m| m.credential.serialized_content().to_vec())
    }

    /// #349: one `(removed, proposer)` credential pair per Remove proposal carried by
    /// a staged commit, resolved against the pre-merge roster (the removed leaf still
    /// exists there). A proposal whose sender is not a group member (external /
    /// new-member senders cannot propose Remove) yields `None` for the proposer, which
    /// the gate treats as unauthorized.
    fn staged_removals(&self, commit: &StagedCommit) -> Vec<(Option<Vec<u8>>, Option<Vec<u8>>)> {
        commit
            .remove_proposals()
            .map(|p| {
                let removed = self.credential_at(p.remove_proposal().removed());
                let proposer = match p.sender() {
                    Sender::Member(index) => self.credential_at(*index),
                    _ => None,
                };
                (removed, proposer)
            })
            .collect()
    }

    /// Fetch a signer's KeyPackage from the registry. Members are signer
    /// (installation) ids; resolving an account to its signers is the caller's
    /// concern, above the core.
    fn key_package_for_signer(
        &self,
        signer: IdentIdRef,
        provider: &impl MlsProvider,
        registry: &impl KeyPackageProvider,
    ) -> Result<KeyPackage, ChatError> {
        let retrieved = registry
            .retrieve(signer.as_str())
            .map_err(|e| ChatError::Generic(e.to_string()))?;
        let Some(keypkg_bytes) = retrieved else {
            return Err(ChatError::Protocol(format!(
                "no keypackage for signer {signer}"
            )));
        };

        let key_package_in = KeyPackageIn::tls_deserialize(&mut keypkg_bytes.as_slice())?;
        let keypkg = key_package_in.validate(provider.crypto(), ProtocolVersion::Mls10)?; //TODO: P3 - Hardcoded Protocol Version
        Ok(keypkg)
    }

    fn send_message<S: ExternalServices>(
        &mut self,
        content: &[u8],
        cx: &mut ServiceContext<S>,
    ) -> Result<(), ChatError> {
        // #235: exactly one encrypt path — build the envelope, then publish it
        // over the node. `encrypt_content` builds the same envelope but hands it
        // back for a non-node transport instead of publishing.
        let env = self.build_content_envelope(cx, content)?;
        cx.ds
            .publish(env)
            .map_err(|e| ChatError::Delivery(e.to_string()))
    }

    /// #235: causal + MLS-encrypt `content` and wrap it into the addressed
    /// envelope, advancing MLS/causal state, WITHOUT publishing. Shared by
    /// `send_message` (node publish) and `encrypt_content` (off-node carry).
    fn build_content_envelope<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        let sender_id = cx.mls_identity.id().as_str();
        let reliable = cx.causal.on_send(&self.convo_id, sender_id, content);
        let wire = reliable.encode_to_vec();

        let mls_message_out = self
            .mls_group
            .create_message(&cx.mls_provider, &cx.mls_identity, &wire)
            .map_err(ChatError::generic)?;

        let msg_bytes = mls_message_out.to_bytes().map_err(ChatError::generic)?;
        Ok(self.build_payload(msg_bytes))
    }

    /// Wrap already-encrypted `msg_bytes` into the addressed envelope and record
    /// the self-echo dedup hash. Does NOT publish. (#235: split out of the old
    /// `send_payload` so the same wrap serves both the node and off-node paths.)
    fn build_payload(&mut self, msg_bytes: Vec<u8>) -> crate::types::AddressedEnvelope {
        // Hash and Cache to detect (drop) our own echoed messages inbound.
        let msg_hash = blake2b_hex::<hash_size::MessageId>(&[&msg_bytes]);
        self.outbound_msgs.push_back(msg_hash);
        if self.outbound_msgs.len() > OUTBOUND_HASH_CACHE_SIZE {
            let _ = self.outbound_msgs.remove(0);
        }

        // #graph-hiding Phase 1: build the EncryptedPayload as before, then OUTER-seal
        // it so the node can't read the MLS framing (group_id/epoch), and address it to
        // the global topic with the opaque route_tag as the hint (no cleartext group id).
        let enc = EncryptedPayload {
            encryption: Some(encrypted_payload::Encryption::Plaintext(Plaintext {
                payload: msg_bytes.into(),
            })),
        };
        let sealed = Self::seal(&self.outer_key, &enc.encode_to_vec());
        crate::types::AddressedEnvelope::new(GLOBAL_TOPIC.to_string(), self.route_tag.clone(), &sealed)
    }

    // Publish outbound payloads to the DeliveryService (build + publish). Used by
    // the commit path and anywhere that needs to publish already-encrypted bytes.
    fn send_payload<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        msg_bytes: Vec<u8>,
    ) -> Result<(), ChatError> {
        let env = self.build_payload(msg_bytes);
        cx.ds
            .publish(env)
            .map_err(|e| ChatError::Delivery(e.to_string()))
    }
}

impl Identified for GroupV1Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        &self.convo_id
    }
}

// #289: out-of-order / future-epoch frame handling.
impl GroupV1Convo {
    /// Process one raw MLS frame against the current epoch.
    /// - past epoch  → dropped (already applied / stale), `Ok(None)`;
    /// - future epoch → buffered for later (its commit hasn't arrived), `Ok(None)`;
    /// - current application message → its `Content`;
    /// - current commit → merged (advancing the epoch), sets `*committed`, `Ok(None)`.
    /// Plain MLS would return "epoch differs" for the future case and lose the
    /// message; buffering + replay (see `drain_pending`) is the #289 fix.
    fn process_frame<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        bytes: &[u8],
        committed: &mut bool,
        buffered_future: &mut bool,
    ) -> Result<Option<Content>, ChatError> {
        let mls_message = MlsMessageIn::tls_deserialize_exact_bytes(bytes)
            .map_err(ChatError::generic)?;
        let protocol_message: ProtocolMessage = mls_message
            .try_into_protocol_message()
            .map_err(ChatError::generic)?;

        let cur = self.mls_group.epoch();
        let msg_epoch = protocol_message.epoch();
        if msg_epoch < cur {
            return Ok(None); // past epoch — already superseded
        }
        if msg_epoch > cur {
            // Future epoch: the commit that advances us here hasn't been applied
            // yet (out-of-order delivery). Buffer and reprocess after it lands.
            // #348: signal to the caller that THIS inbound frame stalled at a
            // future epoch, so a persistent stall (never a real commit) can be
            // distinguished from transient out-of-order and surfaced as desync.
            *buffered_future = true;
            self.buffer_future(bytes.to_vec());
            return Ok(None);
        }

        let processed = self
            .mls_group
            .process_message(&cx.mls_provider, protocol_message)
            .map_err(ChatError::generic)?;
        let cred_bytes = processed.credential().serialized_content().to_vec();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(msg) => {
                let reliable = ReliablePayload::decode(msg.into_bytes().as_slice())?;
                cx.causal.on_receive(&self.convo_id, &reliable);
                Ok(Some(Content {
                    bytes: reliable.content.to_vec(),
                    encoded_credential: cred_bytes,
                }))
            }
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                // #349 security: MLS carries NO authorization for Remove — any member
                // can craft a RemoveProposal for any other, and plain `merge_staged_commit`
                // applies it. The "creator-only" policy therefore has to be enforced HERE,
                // on RECEIPT, against authenticated group state; a check on the sender's
                // own device is only a UI affordance and an instrumented client skips it.
                // The group state we trust is the creator's leaf credential recorded in the
                // group-context metadata extension at creation (see `mls_create_config`).
                if !removes_authorized(
                    self.creator_credential().as_deref(),
                    &cred_bytes,
                    &self.staged_removals(&commit),
                ) {
                    // Drop, don't error: an unauthorized commit is as uninteresting as a
                    // stale one, and erroring would abort the whole inbound batch. Every
                    // honest member drops it identically, so they stay in sync with each
                    // other at this epoch — it is the forger that strands itself.
                    debug!(
                        convo_id = %self.convo_id,
                        "#349: dropped a Commit carrying Remove proposals from a non-creator"
                    );
                    return Ok(None);
                }
                self.mls_group
                    .merge_staged_commit(&cx.mls_provider, *commit)
                    .map_err(ChatError::generic)?;
                *committed = true;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn buffer_future(&mut self, bytes: Vec<u8>) {
        if self.pending_future.iter().any(|b| b == &bytes) {
            return; // the store catch-up may re-supply the same frame — dedup
        }
        if self.pending_future.len() >= PENDING_FUTURE_MAX {
            self.pending_future.pop_front(); // drop oldest under pressure
        }
        self.pending_future.push_back(bytes);
    }

    /// After a commit advanced the epoch, reprocess buffered future-epoch frames
    /// that are now applicable. A drained commit can unblock further frames, so
    /// loop until a full pass makes no progress. Returns recovered app messages.
    fn drain_pending<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
    ) -> Result<Vec<Content>, ChatError> {
        let mut recovered = Vec::new();
        while !self.pending_future.is_empty() {
            let batch: Vec<Vec<u8>> = self.pending_future.drain(..).collect();
            let before = recovered.len();
            let mut committed_again = false;
            for bytes in batch {
                // #348: pass a throwaway for `buffered_future` — frames that are
                // STILL in the future at drain time must not count toward the
                // stall (they are re-buffered, not a fresh inbound stall).
                if let Some(c) = self.process_frame(cx, &bytes, &mut committed_again, &mut false)? {
                    recovered.push(c);
                }
                // future frames are re-buffered by process_frame; past ones dropped
            }
            // No new content and no commit merged this pass → remaining frames are
            // all still in the future; stop (avoid reprocessing them forever).
            if recovered.len() == before && !committed_again {
                break;
            }
        }
        Ok(recovered)
    }
}

impl<S: ExternalServices> Convo<S> for GroupV1Convo {
    fn send_content(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<(), ChatError> {
        self.send_message(content, cx)
    }

    fn encrypt_content(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        self.build_content_envelope(cx, content)
    }

    fn handle_frame(
        &mut self,
        cx: &mut ServiceContext<S>,
        encoded_payload: EncryptedPayload,
    ) -> Result<ConvoOutcome, ChatError> {
        let bytes = match encoded_payload.encryption {
            Some(encrypted_payload::Encryption::Plaintext(pt)) => pt.payload,
            _ => {
                return Err(ChatError::ProtocolExpectation(
                    "None",
                    "Some(Encryption::Plaintext)".into(),
                ));
            }
        };

        // Bail early if we sent this message
        let msg_hash = blake2b_hex::<hash_size::MessageId>(&[bytes.as_ref()]);
        if self.outbound_msgs.contains(&msg_hash) {
            debug!("Dropping message, sent from self");
            return Ok(ConvoOutcome::empty(self.convo_id.to_string()));
        }

        // #289: past → dropped, future → buffered, current → processed. A future
        // frame no longer errors ("epoch differs") and is no longer lost.
        let mut committed = false;
        let mut buffered = false;
        let content = self.process_frame(cx, bytes.as_ref(), &mut committed, &mut buffered)?;

        // A commit advanced the epoch — reprocess any buffered future-epoch frames
        // that are now applicable and surface the recovered messages.
        let extra = if committed {
            self.drain_pending(cx)?
        } else {
            Vec::new()
        };

        // #348: fold this frame's (committed, buffered) observation into the stall
        // state; `epoch_desync` is edge-triggered once we cross the threshold.
        let step = stall_step(self.future_stall, self.desync_flagged, committed, buffered);
        self.future_stall = step.stall;
        self.desync_flagged = step.flagged;
        let epoch_desync = step.epoch_desync;

        Ok(ConvoOutcome {
            convo_id: self.id().to_string(),
            content,
            extra,
            members_changed: false,
            epoch_desync,
        })
    }

    fn wakeup(&mut self, _: &mut ServiceContext<S>) -> Result<ConvoOutcome, ChatError> {
        Ok(ConvoOutcome::empty(self.id().to_string()))
    }

    fn try_route(&self, hint: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        self.route_and_unseal(hint, sealed)
    }

    fn route_tag(&self) -> Option<String> {
        Some(self.route_tag.clone())
    }

    // #189 (repin): members() now lives on the base Convo trait (a direct
    // conversation lists participants too), not GroupConvo.
    fn members(&self) -> Result<Vec<Vec<u8>>, ChatError> {
        Ok(self
            .mls_group
            .members()
            .map(|m| m.credential.serialized_content().to_vec())
            .collect())
    }
}

impl<S: ExternalServices> GroupConvo<S> for GroupV1Convo {
    // add_members returns:
    //   commit      — the Commit message Alice broadcasts to all members
    //   welcome     — the Welcome message sent privately to each new joiner
    //   _group_info — used for external joins; ignore for now
    fn add_member(
        &mut self,
        cx: &mut ServiceContext<S>,
        members: &[IdentIdRef],
    ) -> Result<(), ChatError> {
        // Adding zero members is a no-op, not an error. The app creates groups
        // creator-only (participants empty) and adds members later via the Add
        // Members screen, so this path is hit on every group create. Guard it:
        // `MlsGroup::add_members(&[])` returns `EmptyInput(AddMembers)`, which the
        // `.unwrap()` below would turn into a panic → SIGSEGV. (GroupV2's
        // consensus add_member tolerated empty input; plain MLS does not.)
        if members.is_empty() {
            return Ok(());
        }

        if members.len() > 50 {
            // This is a temporary limit that originates from the the De-MLS epoch time.
            return Err(ChatError::Protocol(
                "Cannot add more than 50 Members at a time".into(),
            ));
        }

        // Members are signer (installation) ids: one KeyPackage each, one MLS
        // leaf each. A caller inviting an account passes every signer id the
        // account's directory bundle lists.
        let mut keypkgs = Vec::with_capacity(members.len());
        for ident in members {
            keypkgs.push(self.key_package_for_signer(ident, &cx.mls_provider, &cx.registry)?);
        }

        // NB: never `.unwrap()` an MLS op on a worker thread — an Err panics and
        // SIGSEGVs the whole process (same footgun as new_from_welcome). Surface
        // it as a ChatError instead.
        let (commit, welcome, _group_info) = self
            .mls_group
            .add_members(
                &cx.mls_provider,
                &cx.mls_identity,
                keypkgs.iter().as_slice(),
            )
            .map_err(ChatError::generic)?;

        self.mls_group
            .merge_pending_commit(&cx.mls_provider)
            .map_err(ChatError::generic)?;

        // TODO: (P3) Evaluate privacy/performance implications of an aggregated Welcome for multiple users
        for signer_id in members {
            cx.mls_provider
                .invite_user(&mut cx.ds, signer_id, &welcome)?;
        }

        self.send_payload(cx, commit.to_bytes()?)
    }

    /// #188 (repin): always empty — `add_member` merges its own commit, so an
    /// added member is on the roster by the time the call returns.
    fn pending_members(&self) -> Result<Vec<Vec<u8>>, ChatError> {
        Ok(Vec::new())
    }

    // #349: remove one or more members by signer id. Symmetric to add_member,
    // but produces an MLS RemoveProposal+Commit (no Welcome) that advances the
    // epoch and ejects the targets; every remaining member applies the commit
    // and the removed leaf can no longer decrypt. A member's leaf credential
    // content IS its signer id bytes (BasicCredential::new(id.as_str().as_bytes),
    // see inbox_v2::identity), so we resolve leaves by matching that content.
    fn remove_member(
        &mut self,
        cx: &mut ServiceContext<S>,
        targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        self.remove_member_impl(cx, targets, true)
    }

    // #349 TEST HOOK: the same removal WITHOUT the sender-side creator check —
    // i.e. exactly what an instrumented/patched client can send, since that check
    // runs on the attacker's own device. Exists so the receive-side gate (the real
    // boundary) can be proven against a genuinely forged commit. Never called in
    // production; the trait default is `UnsupportedFunction`.
    #[doc(hidden)]
    fn remove_member_unchecked_for_test(
        &mut self,
        cx: &mut ServiceContext<S>,
        targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        self.remove_member_impl(cx, targets, false)
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        self.read_metadata()
    }

    // #433: the recorded creator id is the creator's leaf-credential content, which
    // for our BasicCredential is the ASCII-hex address string (the same value
    // `replace_authorized` hex-decodes). Surface it verbatim; `None` when the group
    // records no creator (pre-#349) or the bytes aren't valid UTF-8.
    fn creator(&self) -> Option<String> {
        self.creator_credential()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| !s.is_empty())
    }

    // #graph-hiding Phase 1b test hook: expose the live MLS epoch so the
    // epoch-stability test can PROVE a commit advanced the epoch (and then assert
    // the route_tag/outer_key are unchanged across it). Not used in production.
    #[doc(hidden)]
    fn mls_epoch_for_test(&self) -> u64 {
        self.mls_group.epoch().as_u64()
    }
}

impl GroupV1Convo {
    // #349: remove one or more members. Symmetric to add_member, but produces an
    // MLS RemoveProposal+Commit (no Welcome) that advances the epoch and ejects the
    // targets; every remaining member applies the commit and the removed leaf can
    // no longer decrypt.
    //
    // `enforce_creator` is the sender-side half of the creator-only policy. It is
    // NOT the security boundary — `process_frame`'s receive-side check is, because
    // an instrumented client simply deletes this one. It is here so an honest client
    // fails loudly instead of publishing a Commit every other member will drop,
    // which would advance only its own epoch and strand it out of the group.
    fn remove_member_impl<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        targets: &[Vec<u8>],
        enforce_creator: bool,
    ) -> Result<(), ChatError> {
        if targets.is_empty() {
            return Ok(());
        }

        if enforce_creator {
            let own = self
                .mls_group
                .own_leaf_node()
                .map(|leaf| leaf.credential().serialized_content().to_vec());
            match (self.creator_credential(), own) {
                (Some(creator), Some(own)) if creator == own => {}
                // Distinguish the two refusals: a group created before #349 carries no
                // creator in its context, so NO member can be authorized on receipt and
                // removal is unavailable for that group — a different fact from "you are
                // not the creator", and the app surfaces it differently.
                (None, _) => {
                    return Err(ChatError::Protocol(
                        "remove_member: this group has no recorded creator (created before \
                         member removal was supported), so removal is unavailable"
                            .into(),
                    ));
                }
                _ => {
                    return Err(ChatError::Protocol(
                        "remove_member: only the group creator may remove members".into(),
                    ));
                }
            }
        }

        // Targets are LEAF CREDENTIAL contents (serialized DelegateCredential bytes) — the
        // exact `serialized_content()` an MLS leaf carries. The caller (client facade)
        // resolves the account → its leaf credential(s) via the directory, because the
        // account address and the signer id are NOT the leaf credential (that mismatch was
        // the bug the on-device test caught). Match by raw bytes.
        let leaves: Vec<LeafNodeIndex> = self
            .mls_group
            .members()
            .filter(|m| {
                targets
                    .iter()
                    .any(|t| t.as_slice() == m.credential.serialized_content())
            })
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(ChatError::Protocol(
                "remove_member: no matching group member for the given credential(s)".into(),
            ));
        }

        // NB: never `.unwrap()` an MLS op on a worker thread — surface the error.
        let (commit, _welcome, _group_info) = self
            .mls_group
            .remove_members(&cx.mls_provider, &cx.mls_identity, &leaves)
            .map_err(ChatError::generic)?;

        self.mls_group
            .merge_pending_commit(&cx.mls_provider)
            .map_err(ChatError::generic)?;

        self.send_payload(cx, commit.to_bytes()?)
    }
}

// #graph-hiding Phase 1b — crypto unit tests for the outer seal that hides the MLS
// framing (group_id/epoch) from the delivery node. These reach the PRIVATE
// `seal`/`unseal` directly (same-module child), so they test the AEAD contract in
// isolation from MLS: authenticated confidentiality (right key opens, wrong key /
// tampered / truncated blobs are rejected) and random-nonce non-determinism.
#[cfg(test)]
mod seal_tests {
    use super::{GroupV1Convo, OUTER_NONCE_LEN};

    const K1: [u8; 32] = [7u8; 32];
    const K2: [u8; 32] = [9u8; 32];
    const MSG: &[u8] = b"the quick brown fox jumps over the lazy dog";

    // (a) Round-trip: the same key that sealed a message opens it back to the
    // exact plaintext.
    #[test]
    fn seal_roundtrips_with_matching_key() {
        let sealed = GroupV1Convo::seal(&K1, MSG);
        assert_eq!(
            GroupV1Convo::unseal(&K1, &sealed),
            Some(MSG.to_vec()),
            "unseal(k, seal(k, m)) must equal Some(m)"
        );
    }

    // (b) Wrong key: a different outer key cannot open the blob (this is exactly
    // "the message is not for this conversation" on the receive path).
    #[test]
    fn unseal_with_wrong_key_fails() {
        let sealed = GroupV1Convo::seal(&K1, MSG);
        assert_eq!(
            GroupV1Convo::unseal(&K2, &sealed),
            None,
            "unseal(k2, seal(k1, m)) must be None (wrong-key rejection)"
        );
    }

    // (c) Tamper: flipping ANY single byte of the sealed blob (nonce region or
    // ciphertext/tag region) must make it unopenable — AEAD integrity. We sweep
    // every byte position, not just one, so a partial-integrity regression is caught.
    #[test]
    fn tampering_any_byte_fails_unseal() {
        let sealed = GroupV1Convo::seal(&K1, MSG);
        // Sanity: the pristine blob opens.
        assert!(GroupV1Convo::unseal(&K1, &sealed).is_some());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01; // flip the low bit at position i
            assert_eq!(
                GroupV1Convo::unseal(&K1, &bad),
                None,
                "flipping byte {i} of the sealed blob must break unseal (AEAD integrity)"
            );
        }
    }

    // (d) Nonce uniqueness: sealing the SAME message twice yields DIFFERENT wire
    // bytes (fresh random 12-byte nonce each time), yet both still unseal to the
    // original — proving we never reuse a (key, nonce) pair for identical plaintext.
    #[test]
    fn seal_uses_a_fresh_random_nonce() {
        let a = GroupV1Convo::seal(&K1, MSG);
        let b = GroupV1Convo::seal(&K1, MSG);
        assert_ne!(
            a, b,
            "two seals of the same message must differ (random per-message nonce)"
        );
        // The difference must be in the nonce prefix (first 12 bytes), which then
        // makes the ciphertext differ too.
        assert_ne!(
            &a[..OUTER_NONCE_LEN],
            &b[..OUTER_NONCE_LEN],
            "the 12-byte nonce prefix must differ between two seals"
        );
        assert_eq!(GroupV1Convo::unseal(&K1, &a), Some(MSG.to_vec()));
        assert_eq!(GroupV1Convo::unseal(&K1, &b), Some(MSG.to_vec()));
    }

    // (e) Too-short input: a blob shorter than the nonce length can't even carry a
    // nonce, so unseal must reject it rather than panic on the split.
    #[test]
    fn unseal_rejects_too_short_input() {
        for len in 0..OUTER_NONCE_LEN {
            let short = vec![0u8; len];
            assert_eq!(
                GroupV1Convo::unseal(&K1, &short),
                None,
                "a {len}-byte blob (< {OUTER_NONCE_LEN}) must unseal to None"
            );
        }
        // Exactly nonce-length but no ciphertext/tag is also unopenable (no AEAD tag).
        let nonce_only = vec![0u8; OUTER_NONCE_LEN];
        assert_eq!(
            GroupV1Convo::unseal(&K1, &nonce_only),
            None,
            "a nonce-only blob (no ciphertext/tag) must unseal to None"
        );
    }
}

// #348: the epoch-desync detector's decision logic (`stall_step`) in isolation —
// no MLS/group state. Locks the two properties that matter: transient
// out-of-order does NOT trip it, and a persistent gap fires exactly once.
#[cfg(test)]
mod stall_tests {
    use super::{stall_step, FUTURE_STALL_THRESHOLD};

    // Feed a sequence of (committed, buffered) observations; return the count of
    // frames on which epoch_desync fired, plus the final (stall, flagged).
    fn run(seq: &[(bool, bool)]) -> (u32, (u32, bool)) {
        let mut stall = 0u32;
        let mut flagged = false;
        let mut fired = 0u32;
        for &(committed, buffered) in seq {
            let s = stall_step(stall, flagged, committed, buffered);
            stall = s.stall;
            flagged = s.flagged;
            if s.epoch_desync {
                fired += 1;
            }
        }
        (fired, (stall, flagged))
    }

    // Transient out-of-order: a few future frames, then the bridging commit lands
    // BEFORE the threshold → never fires, and the commit resets the stall.
    #[test]
    fn transient_reorder_never_fires() {
        let n = (FUTURE_STALL_THRESHOLD - 1) as usize;
        let mut seq = vec![(false, true); n]; // n future-buffered (< threshold)
        seq.push((true, false)); // commit advances us
        let (fired, (stall, flagged)) = run(&seq);
        assert_eq!(fired, 0, "transient reorder must not flag desync");
        assert_eq!((stall, flagged), (0, false), "commit resets the stall");
    }

    // Persistent gap: threshold future frames with no commit → fires EXACTLY once
    // (edge-triggered), and stays quiet on further stalled frames.
    #[test]
    fn persistent_gap_fires_once() {
        let extra = 3usize;
        let seq = vec![(false, true); FUTURE_STALL_THRESHOLD as usize + extra];
        let (fired, (_stall, flagged)) = run(&seq);
        assert_eq!(fired, 1, "desync must fire exactly once at the threshold");
        assert!(flagged, "stays flagged after firing (no re-spam)");
    }

    // Recovery: after firing, a commit re-arms; a second persistent gap fires again.
    #[test]
    fn recovers_and_can_refire_after_commit() {
        let gap = || vec![(false, true); FUTURE_STALL_THRESHOLD as usize];
        let mut seq = gap();
        seq.push((true, false)); // recovered (re-add / caught-up commit)
        seq.extend(gap()); // desync again later
        let (fired, _) = run(&seq);
        assert_eq!(fired, 2, "a commit re-arms the edge trigger");
    }

    // Frames that are neither commit nor future-buffer (normal current-epoch
    // traffic) don't move the counter.
    #[test]
    fn current_epoch_frames_are_inert() {
        let (fired, (stall, _)) = run(&[(false, false); 20]);
        assert_eq!((fired, stall), (0, 0), "in-sync traffic never stalls");
    }
}

// #349 security — the removal-authorization gate that runs on RECEIPT.
//
// This is the property the whole feature rests on: MLS has no authorization for
// Remove, so if these tests go green-to-red, any group member can evict any other
// member and every honest client will apply it. The gate is a pure function of
// authenticated group state (the creator recorded in the group context, the
// MLS-authenticated committer credential, and the staged Remove proposals), so it
// is testable without a live MLS group.
#[cfg(test)]
mod remove_auth_tests {
    use super::removes_authorized;

    const CREATOR: &[u8] = b"creator-leaf-credential";
    const MALLORY: &[u8] = b"mallory-leaf-credential";
    const VICTIM: &[u8] = b"victim-leaf-credential";

    fn pair(removed: &[u8], proposer: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        (Some(removed.to_vec()), Some(proposer.to_vec()))
    }

    // The attack from the review: a non-creator member commits a Remove for someone
    // else. Must NOT be applied.
    #[test]
    fn non_creator_cannot_evict_another_member() {
        assert!(
            !removes_authorized(Some(CREATOR), MALLORY, &[pair(VICTIM, MALLORY)]),
            "a non-creator's eviction of another member must be rejected on receipt"
        );
    }

    // ...including when it is the CREATOR being evicted (group takeover).
    #[test]
    fn non_creator_cannot_evict_the_creator() {
        assert!(
            !removes_authorized(Some(CREATOR), MALLORY, &[pair(CREATOR, MALLORY)]),
            "a member must not be able to evict the group creator"
        );
    }

    // The legitimate path stays open.
    #[test]
    fn creator_may_evict() {
        assert!(
            removes_authorized(Some(CREATOR), CREATOR, &[pair(VICTIM, CREATOR)]),
            "the recorded creator must still be able to remove a member"
        );
    }

    // Fail closed on a group whose context records no creator (pre-#349 groups and
    // the 1-1 delegate): nothing in authenticated state says who may remove, so nobody may.
    #[test]
    fn absent_creator_authorizes_nobody() {
        assert!(
            !removes_authorized(None, CREATOR, &[pair(VICTIM, CREATOR)]),
            "with no creator in group state the gate must fail closed"
        );
        assert!(!removes_authorized(None, MALLORY, &[pair(VICTIM, MALLORY)]));
    }

    // Commits with no Remove proposals (adds, updates, key rotations) are untouched —
    // the gate must not break ordinary group traffic, incl. on pre-#349 groups.
    #[test]
    fn commits_without_removes_are_unaffected() {
        assert!(removes_authorized(Some(CREATOR), MALLORY, &[]));
        assert!(removes_authorized(None, MALLORY, &[]));
    }

    // A member proposing its own removal is a leave (#108), allowed whoever commits it.
    #[test]
    fn self_removal_is_a_leave_and_stays_allowed() {
        assert!(
            removes_authorized(Some(CREATOR), MALLORY, &[pair(VICTIM, VICTIM)]),
            "a member's own leave proposal must still be committable by anyone"
        );
    }

    // ...but a non-creator must not smuggle an eviction alongside a genuine leave.
    #[test]
    fn a_leave_does_not_launder_an_eviction_in_the_same_commit() {
        assert!(
            !removes_authorized(
                Some(CREATOR),
                MALLORY,
                &[pair(VICTIM, VICTIM), pair(CREATOR, MALLORY)]
            ),
            "every Remove in the commit must be authorized, not just the first"
        );
    }

    // An unresolvable removed/proposer leaf (blank leaf, external sender — neither can
    // legitimately drive a Remove) is never treated as a self-leave.
    #[test]
    fn unresolvable_leaves_are_not_self_removals() {
        assert!(!removes_authorized(
            Some(CREATOR),
            MALLORY,
            &[(Some(VICTIM.to_vec()), None)]
        ));
        assert!(!removes_authorized(
            Some(CREATOR),
            MALLORY,
            &[(None, Some(MALLORY.to_vec()))]
        ));
        assert!(!removes_authorized(Some(CREATOR), MALLORY, &[(None, None)]));
    }

    // The comparison is exact bytes — a prefix of the creator credential is not the
    // creator (guards against a truncating/`starts_with` regression).
    #[test]
    fn committer_match_is_exact() {
        assert!(!removes_authorized(
            Some(CREATOR),
            &CREATOR[..CREATOR.len() - 1],
            &[pair(VICTIM, CREATOR)]
        ));
        assert!(!removes_authorized(
            Some(CREATOR),
            b"creator-leaf-credential-x",
            &[pair(VICTIM, CREATOR)]
        ));
    }
}

#[cfg(test)]
mod replace_auth_tests {
    use super::replace_authorized;

    // The recorded creator anchor is a signer id = hex(Ed25519 verifying key); the author
    // passed to the gate is the welcome sender's RAW signature_key bytes.
    const CREATOR_KEY: &[u8] = &[0xAAu8; 32];
    const MALLORY_KEY: &[u8] = &[0xBBu8; 32];

    fn creator_id(key: &[u8]) -> Vec<u8> {
        hex::encode(key).into_bytes()
    }

    // Legitimate #350 recovery: the creator's own re-add welcome — signed with the
    // creator's key — may replace our stale/desynced state so we rejoin.
    #[test]
    fn creator_key_authors_replace() {
        assert!(
            replace_authorized(Some(&creator_id(CREATOR_KEY)), CREATOR_KEY),
            "a welcome signed with the recorded creator key must be allowed to replace"
        );
    }

    // The review's hijack: adds are not creator-gated, so a non-creator can fork the group
    // and ship a valid higher-epoch welcome — but it is signed with THEIR key, which does
    // not match the recorded creator key, so it must be refused. This also defeats
    // credential-byte spoofing: copying the creator's id into a credential doesn't help,
    // the gate only trusts the authenticated signing key.
    #[test]
    fn non_creator_key_cannot_replace() {
        assert!(
            !replace_authorized(Some(&creator_id(CREATOR_KEY)), MALLORY_KEY),
            "a welcome signed with a non-creator key must never replace our group (#437)"
        );
    }

    // Fail closed with no recorded creator (pre-#349 group / 1-1 delegate).
    #[test]
    fn absent_creator_never_replaces() {
        assert!(!replace_authorized(None, CREATOR_KEY));
        assert!(!replace_authorized(None, MALLORY_KEY));
    }

    // A malformed / non-hex / empty creator id fails closed rather than matching anything.
    #[test]
    fn malformed_creator_id_fails_closed() {
        assert!(!replace_authorized(Some(b"not-hex-zzzz"), CREATOR_KEY));
        assert!(!replace_authorized(Some(b""), &[]));
    }

    // Exact key match — a truncated creator key is not the creator.
    #[test]
    fn key_match_is_exact() {
        assert!(!replace_authorized(
            Some(&creator_id(CREATOR_KEY)),
            &CREATOR_KEY[..CREATOR_KEY.len() - 1]
        ));
    }
}
