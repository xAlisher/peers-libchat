use crate::causal_history::{CausalHistoryStore, MissingMessage};
use crate::conversation::{
    ConversationIdRef, DirectV1Convo, GroupV1Convo, GroupV2Convo, Identified,
};
use crate::service_context::{ExternalServices, ServiceContext};
use crate::types::ConvoMetadata;
use crate::{
    DeliveryService, GroupV2Clock, GroupV2Config, IdentityProvider, RegistrationService,
    WakeupService,
};
use crate::{
    conversation::{Convo, GroupConvo},
    errors::ChatError,
    inbox_v2::{
        InboxV2, MlsEphemeralPqProvider, MlsIdentityProvider, deserialize_storage,
        serialize_storage,
    },
    outcomes::{ConvoOutcome, InboxOutcome, PayloadOutcome},
    proto::{EncryptedPayload, EnvelopeV1, Message},
};
use crypto::{Identity, PublicKey};
use openmls::group::{GroupId, MlsGroup};
use openmls::prelude::OpenMlsProvider as _;
use shared_traits::{IdentId, IdentIdRef};
use std::collections::HashMap;
use std::fmt::Debug;
use storage::{ChatStore, ConversationKind, ConversationStore, MlsStateStore};
use tracing::{info, instrument};

pub use crate::conversation::ConversationId;

// This is the main entry point to the conversations api.
// `Core` manages lifetimes of objects to process and generate payloads.
//
// Fully synchronous and single-threaded: it owns its services outright (no
// interior mutability, no shared ownership) and drives the inbox/conversation
// primitives with plain `&mut self`.
pub struct Core<S: ExternalServices> {
    services: ServiceContext<S>,
    pq_inbox: InboxV2,
    // Cache of loaded conversations
    cached_convos: HashMap<String, ConvoTypeOwned<S>>,
    // #graph-hiding Phase 1: opaque route_tag → convo_id. Lets inbound messages on the
    // global topic reach conversations that aren't currently cached (store catch-up into
    // a freshly-launched app). Built at assemble from stored GroupV1s; updated as new
    // conversations are registered.
    route_index: HashMap<String, String>,
}

// Constructors live on the `(DS, RS, CS)` form: `S` can't be inferred backwards
// through `S::DS`, so the bundle is built from the three args here.
impl<IP, DS, RS, WS, CS> Core<(IP, DS, RS, WS, CS)>
where
    IP: IdentityProvider + 'static,
    DS: DeliveryService + 'static,
    RS: RegistrationService + 'static,
    WS: WakeupService + 'static,
    CS: ChatStore + 'static,
{
    /// Opens or creates a `Core` with the given storage configuration.
    ///
    /// If an identity exists in storage, it will be restored.
    /// Otherwise, a new identity will be created with the given name and saved.
    pub fn new_from_store(
        ident: IP,
        delivery: DS,
        registration: RS,
        wakeup_service: WS,
        mut store: CS,
    ) -> Result<Self, ChatError> {
        let identity = if let Some(identity) = store.load_identity()? {
            identity
        } else {
            let identity = Identity::new(ident.id().as_str().to_string());
            store.save_identity(&identity)?;
            identity
        };

        Self::assemble(
            ident,
            identity,
            delivery,
            registration,
            wakeup_service,
            store,
        )
    }

    /// Creates a new in-memory `Core` (for testing).
    ///
    /// Uses in-memory SQLite database. Each call creates a new isolated database.
    pub fn new_with_name(
        ident: IP,
        delivery: DS,
        registration: RS,
        wakeup_service: WS,
        store: CS,
    ) -> Result<Self, ChatError> {
        let identity = Identity::new(ident.id().as_str().to_string());
        let mut core = Self::assemble(
            ident,
            identity,
            delivery,
            registration,
            wakeup_service,
            store,
        )?;

        core.register_keypackage()?;
        Ok(core)
    }

    pub fn set_group_v2_clock(&mut self, clock: GroupV2Clock) {
        self.services.demls_clock = clock;
    }

    /// Overrides the GroupV2 (de-mls) timing/policy config. Applies to
    /// conversations created/joined after the call; a creator's phase
    /// durations reach joiners inside the welcome's `ConversationSync`.
    pub fn set_group_v2_config(&mut self, config: GroupV2Config) {
        self.services.demls_config = config;
    }

    /// Test hook: drop all in-memory cached conversations, keeping the persistent
    /// `route_index` and store. Simulates a conversation not being currently open
    /// (or a fresh app start before it's re-cached), so inbound delivery must go
    /// through the #graph-hiding Phase 1 slow path (route_index → load → unseal).
    #[doc(hidden)]
    pub fn clear_convo_cache_for_test(&mut self) {
        self.cached_convos.clear();
    }

    /// Test hook: current MLS epoch of a cached group conversation, so the
    /// #graph-hiding Phase 1b epoch-stability test can prove a membership change
    /// actually advanced the epoch. `None` if the convo isn't cached as a group.
    #[doc(hidden)]
    pub fn group_epoch_for_test(&self, convo_id: &str) -> Option<u64> {
        match self.cached_convos.get(convo_id)? {
            ConvoTypeOwned::Group(c) => Some(c.mls_epoch_for_test()),
            ConvoTypeOwned::Direct(_) => None,
        }
    }

    /// Builds the inbox/account/MLS/causal state, subscribes both inbound
    /// addresses, and assembles the service bundle — shared by both constructors.
    fn assemble(
        ident: IP,
        identity: Identity,
        mut delivery: DS,
        registration: RS,
        wakeup_service: WS,
        store: CS,
    ) -> Result<Self, ChatError> {
        // InboxV2 rendezvous is signer-scoped: it subscribes under the hex of
        // the signer's verifying key — the same string the account → device
        // directory lists and the registries key key-packages under, so it is
        // exactly what an inviter can derive for this installation. The MLS
        // credential below still carries the full `id()`.
        let ident_id = IdentId::new(hex::encode(ident.public_key().as_ref()));
        let mls_identity = MlsIdentityProvider::new(ident);
        // Restore openmls' own key-value store if this store has ever
        // checkpointed one, so groups created in an earlier session are still
        // loadable (`MlsGroup::load` reads straight out of this provider). A
        // store with no blob yet is a first run: start empty.
        let mls_provider = match store.load_mls_state()? {
            Some(blob) => MlsEphemeralPqProvider::from_storage(deserialize_storage(&blob)?)
                .map_err(ChatError::generic)?,
            None => MlsEphemeralPqProvider::new().map_err(ChatError::generic)?,
        };
        let causal = CausalHistoryStore::new();
        let pq_inbox = InboxV2::new(ident_id);

        // Subscribe to the InboxV2 rendezvous address.
        delivery
            .subscribe(&pq_inbox.delivery_address())
            .map_err(ChatError::generic)?;

        // #graph-hiding Phase 1: all GroupV1/Direct conversations share ONE global
        // content-topic, so a restored session simply subscribes it once (this also
        // supersedes the #211 per-conversation re-subscribe: the periodic store
        // catch-up on the global topic pulls missed messages for every convo without a
        // send). Inbound frames are demultiplexed to conversations by their opaque
        // route_tag in `handle_payload_inner`.
        if let Err(e) = delivery.subscribe(GroupV1Convo::global_topic()) {
            info!("global-topic subscribe on open failed: {e}");
        }
        // #graph-hiding Phase 1: build the route_tag -> convo_id index for stored
        // GroupV1 conversations, so store catch-up into a freshly-launched app can route
        // inbound sealed messages to convos that haven't been opened yet (the #211
        // property). GroupV2 is skipped (not reloadable); Unknown has no route.
        let mut route_index: HashMap<String, String> = HashMap::new();
        match store.load_conversations() {
            Ok(metas) => {
                for meta in metas {
                    if meta.kind != ConversationKind::GroupV1 {
                        continue;
                    }
                    // #339: fast path — use the persisted route_tag, no MLS-group load.
                    if let Some(tag) = meta.route_tag {
                        route_index.insert(tag, meta.local_convo_id);
                        continue;
                    }
                    // Fallback for pre-#339 rows (no persisted tag): load the group and
                    // derive the tag from its group-context secret.
                    let Ok(gid_bytes) = hex::decode(&meta.local_convo_id) else {
                        continue;
                    };
                    let gid = GroupId::from_slice(&gid_bytes);
                    if let Ok(Some(g)) = MlsGroup::load(mls_provider.storage(), &gid) {
                        let (_key, tag) = GroupV1Convo::seal_material(&g);
                        route_index.insert(tag, meta.local_convo_id);
                    }
                }
            }
            Err(e) => info!("route index build failed: {e}"),
        }

        Ok(Self {
            services: ServiceContext {
                ds: delivery,
                registry: registration,
                store,
                mls_identity,
                mls_provider,
                causal,
                identity,
                wakeup_service,
                demls_clock: GroupV2Clock::default(),
                demls_config: GroupV2Config::default(),
            },
            pq_inbox,
            cached_convos: HashMap::new(),
            route_index,
        })
    }
}

impl<'a, S: ExternalServices + 'static> Core<S> {
    pub fn ds(&mut self) -> &mut S::DS {
        &mut self.services.ds
    }

    pub fn store(&self) -> &S::CS {
        &self.services.store
    }

    pub fn identity(&self) -> &Identity {
        &self.services.identity
    }

    /// The signer id this core receives InboxV2 invites under — the hex of the
    /// signer's verifying key.
    pub fn ident_id(&'a self) -> IdentIdRef<'a> {
        self.pq_inbox.ident_id()
    }

    /// Submit the local account's MLS KeyPackage to the registration service.
    /// Idempotent on the server side (registries that retain history will keep
    /// the most recent N submissions; older entries are pruned).
    pub fn register_keypackage(&mut self) -> Result<(), ChatError> {
        self.pq_inbox.register(&mut self.services)?;
        // The key package's private init key lives in the MLS provider's
        // storage; a peer's welcome is undecryptable without it, so checkpoint
        // right away rather than waiting for the next conversation operation.
        self.persist_mls_state()
    }

    /// Checkpoints the MLS provider's state into the (encrypted) store.
    ///
    /// The MLS provider keeps group state in memory; without this the state is
    /// gone at the next open and every conversation created in an earlier
    /// session fails to load. Every MLS-mutating entry point on `Core` calls
    /// this itself; it is public so an embedder can also checkpoint explicitly
    /// (e.g. before a process is about to be killed).
    pub fn persist_mls_state(&mut self) -> Result<(), ChatError> {
        let blob = serialize_storage(self.services.mls_provider.storage())?;
        self.services.store.save_mls_state(&blob)?;
        Ok(())
    }

    pub fn installation_name(&self) -> &str {
        self.services.identity.get_name()
    }

    pub fn installation_key(&self) -> PublicKey {
        self.services.identity.public_key()
    }

    pub fn create_direct_convo(
        &mut self,
        members: &[IdentIdRef],
    ) -> Result<ConversationId, ChatError> {
        self.create_direct_convo_v1(members)
    }

    pub fn create_direct_convo_v1(
        &mut self,
        members: &[IdentIdRef],
    ) -> Result<ConversationId, ChatError> {
        let convo = DirectV1Convo::new(&mut self.services, members)?;
        let convo_id = convo.id().to_string();
        // A DirectV1 delegates to a GroupV1, so it is persisted (and rebuilt by
        // `load_mls_convo`) as one. Without this row the conversation exists
        // only in this session's cache and a later run reports `NoConvo`.
        self.services
            .store
            .save_conversation(&storage::ConversationMeta {
                local_convo_id: convo_id.clone(),
                remote_convo_id: "0".into(),
                kind: ConversationKind::GroupV1,
                route_tag: convo.graph_route_tag(), // #339
            })?;
        self.register_convo(ConvoTypeOwned::Direct(Box::new(convo)))?;
        self.persist_mls_state()?;

        Ok(convo_id)
    }

    pub fn create_group_convo(
        &mut self,
        participants: &[IdentIdRef],
    ) -> Result<ConversationId, ChatError> {
        // #103: default groups to GroupV1 (plain MLS), which persists and reloads
        // across a node restart via `persist_mls_state` + `load_mls_convo`. GroupV2
        // (de-mls) has no load path yet (see `group_v2_not_reloadable`), so a group
        // created with it dies on restart. Long-term de-mls `resume` work: #187.
        self.create_group_convo_v1(participants, "", "")
    }

    pub fn create_group_convo_v1(
        &mut self,
        participants: &[IdentIdRef],
        name: &str,
        desc: &str,
    ) -> Result<ConversationId, ChatError> {
        // TODO: (P1) Ensure errors are handled properly. This is a high chance for
        // desynchronized state: MlsGroup persistence, conversation persistence, and
        // invite delivery all happen separately.
        let mut convo = GroupV1Convo::new_with_meta(&mut self.services, name, desc)?;
        self.services
            .store
            .save_conversation(&storage::ConversationMeta {
                local_convo_id: convo.id().to_string(),
                remote_convo_id: "0".into(),
                kind: ConversationKind::GroupV1,
                route_tag: convo.graph_route_tag(), // #339 (epoch-stable; unchanged by add_member below)
            })?;
        convo.add_member(&mut self.services, participants)?;
        let convo_id = convo.id().to_string();

        self.register_convo(ConvoTypeOwned::Group(Box::new(convo)))?;
        self.persist_mls_state()?;

        Ok(convo_id)
    }

    pub fn create_group_convo_v2(
        &mut self,
        participants: &[IdentIdRef],
        name: &str,
        desc: &str,
    ) -> Result<ConversationId, ChatError> {
        // TODO: (P1) Ensure errors are handled properly. This is a high chance for
        // desynchronized state: MlsGroup persistence, conversation persistence, and
        // invite delivery all happen separately.
        let convo = GroupV2Convo::new(&mut self.services, name, desc, participants)?;
        let convo_id = convo.id().to_string();

        // Recorded so the conversation is still listed after a restart. NOTE:
        // a GroupV2 cannot yet be *rebuilt* from this row — de-mls'
        // `Conversation` only has `create`/`join`, no load — so `load_convo`
        // reports an explicit `UnsupportedConvoType` rather than a misleading
        // `NoConvo`. See the GroupV2 arm in `load_convo`.
        self.services
            .store
            .save_conversation(&storage::ConversationMeta {
                local_convo_id: convo_id.clone(),
                remote_convo_id: "0".into(),
                kind: ConversationKind::GroupV2,
                route_tag: None, // #339: GroupV2 is not on the sealed global-topic path
            })?;
        self.register_convo(ConvoTypeOwned::Group(Box::new(convo)))?;
        self.persist_mls_state()?;

        Ok(convo_id)
    }

    /// Add members to an existing group conversation.
    pub fn group_add_member(
        &mut self,
        convo_id: &str,
        members: &[IdentIdRef],
    ) -> Result<(), ChatError> {
        let result = self.group_add_member_inner(convo_id, members);
        // Checkpoint even on failure: a partially applied add still mutated the
        // MLS state, and losing that would desynchronize us from the peers that
        // did receive the commit.
        self.persist_mls_state()?;
        result
    }

    fn group_add_member_inner(
        &mut self,
        convo_id: &str,
        members: &[IdentIdRef],
    ) -> Result<(), ChatError> {
        if self.cached_convos.contains_key(convo_id) {
            let convo = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

            match convo {
                ConvoTypeOwned::Group(group_convo) => {
                    group_convo.add_member(&mut self.services, members)
                }
                ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                    convo.id().into(),
                    "Add Member".into(),
                )),
            }
        } else {
            let mut convo = self.load_group_convo(convo_id)?;
            convo.add_member(&mut self.services, members)
        }
    }

    /// Leave a group conversation: remove OURSELVES from its roster.
    ///
    /// Only possible for a group still live in this session — a GroupV2 from an
    /// earlier session cannot be rebuilt (see [`group_v2_not_reloadable`]), and
    /// the cache-miss path surfaces that explicitly.
    pub fn group_leave(&mut self, convo_id: &str) -> Result<(), ChatError> {
        let result = self.group_leave_inner(convo_id);
        // Checkpoint even on failure, for the same reason as group_add_member:
        // a partially applied leave still mutated the MLS state.
        self.persist_mls_state()?;
        result
    }

    fn group_leave_inner(&mut self, convo_id: &str) -> Result<(), ChatError> {
        if self.cached_convos.contains_key(convo_id) {
            let convo = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

            match convo {
                ConvoTypeOwned::Group(group_convo) => group_convo.leave(&mut self.services),
                ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                    convo.id().into(),
                    "Leave Group".into(),
                )),
            }
        } else {
            let mut convo = self.load_group_convo(convo_id)?;
            convo.leave(&mut self.services)
        }
    }

    /// #349: remove other members from a group. Authorization is NOT decided here —
    /// it is enforced by every receiver in `GroupV1Convo::process_frame` against the
    /// creator recorded in authenticated group state; the local checks (here and in
    /// the app) only stop an honest client from publishing a commit that would be
    /// dropped. Like group_add_member, checkpoints even on failure — a partially
    /// applied remove still mutated MLS state and must not be lost.
    pub fn group_remove_member(
        &mut self,
        convo_id: &str,
        targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        let result = self.group_remove_member_inner(convo_id, targets, true);
        self.persist_mls_state()?;
        result
    }

    /// #349 TEST HOOK: publish a removal with the SENDER-side creator check skipped,
    /// modelling an instrumented client. Never wired to the FFI surface; exists so a
    /// test can prove the receive-side gate rejects a genuinely forged Remove commit.
    #[doc(hidden)]
    pub fn group_remove_member_unchecked_for_test(
        &mut self,
        convo_id: &str,
        targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        let result = self.group_remove_member_inner(convo_id, targets, false);
        self.persist_mls_state()?;
        result
    }

    fn group_remove_member_inner(
        &mut self,
        convo_id: &str,
        targets: &[Vec<u8>],
        enforce_creator: bool,
    ) -> Result<(), ChatError> {
        if self.cached_convos.contains_key(convo_id) {
            let convo = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

            match convo {
                ConvoTypeOwned::Group(group_convo) => {
                    if enforce_creator {
                        group_convo.remove_member(&mut self.services, targets)
                    } else {
                        group_convo.remove_member_unchecked_for_test(&mut self.services, targets)
                    }
                }
                ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                    convo.id().into(),
                    "Remove Member".into(),
                )),
            }
        } else {
            let mut convo = self.load_group_convo(convo_id)?;
            if enforce_creator {
                convo.remove_member(&mut self.services, targets)
            } else {
                convo.remove_member_unchecked_for_test(&mut self.services, targets)
            }
        }
    }

    /// Each member's MLS leaf-credential content (hex-encoded); errors if
    /// `convo_id` names a direct (non-group) conversation.
    pub fn group_members(&mut self, convo_id: &str) -> Result<Vec<Vec<u8>>, ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        convo.members()
    }

    /// Each member invited here and still awaiting the group's commit, in the
    /// same encoding as [`Self::group_members`]. A direct conversation has no
    /// pending members and reports none.
    pub fn group_pending_members(&mut self, convo_id: &str) -> Result<Vec<Vec<u8>>, ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        match convo {
            ConvoTypeOwned::Group(group_convo) => group_convo.pending_members(),
            ConvoTypeOwned::Direct(_) => Ok(Vec::new()),
        }
    }

    pub fn list_conversations(&self) -> Result<Vec<ConversationId>, ChatError> {
        // Check Legacy load_convo store
        let records = self.services.store.load_conversations()?;
        let mut convos: Vec<ConversationId> =
            records.into_iter().map(|r| r.local_convo_id).collect();

        // Add cached mls convos
        for convo in self.cached_convos.keys() {
            convos.push(convo.to_string());
        }

        // A conversation can live in both the store and the in-memory cache (a
        // DirectV1 join persists to the store and is also cached), so drop
        // duplicates across the two. `Vec::dedup` only removes *consecutive*
        // repeats and `cached_convos` iterates in nondeterministic HashMap
        // order, so dedup through a set instead.
        let mut seen = std::collections::HashSet::new();
        convos.retain(|c| seen.insert(c.clone()));
        Ok(convos)
    }

    pub fn take_missing_messages(&self) -> Vec<MissingMessage> {
        self.services.causal.take_missing()
    }

    /// Encrypt and publish `content` to an existing conversation.
    pub fn send_content(&mut self, convo_id: &str, content: &[u8]) -> Result<(), ChatError> {
        let result = self.send_content_inner(convo_id, content);
        self.persist_mls_state()?;
        result
    }

    fn send_content_inner(&mut self, convo_id: &str, content: &[u8]) -> Result<(), ChatError> {
        if self.cached_convos.contains_key(convo_id) {
            let convo = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;
            convo.send_content(&mut self.services, content)
        } else {
            let mut convo = self.load_convo(convo_id)?;
            convo.send_content(&mut self.services, content)
        }
    }

    /// #235: encrypt `content` for `convo_id` and return the outbound envelope
    /// (delivery_address + wire bytes) WITHOUT publishing — the caller carries it
    /// over a non-node transport (e.g. BLE). Advances + checkpoints MLS/causal
    /// state exactly as `send_content` would, so it must NOT be followed by a
    /// second encrypt of the same message (dual-send = encrypt once, send the
    /// same bytes over both transports). Only 1:1 / GroupV1 convos support it.
    pub fn encrypt_for_convo(
        &mut self,
        convo_id: &str,
        content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        let result = self.encrypt_for_convo_inner(convo_id, content);
        self.persist_mls_state()?;
        result
    }

    fn encrypt_for_convo_inner(
        &mut self,
        convo_id: &str,
        content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        if self.cached_convos.contains_key(convo_id) {
            let convo = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;
            convo.encrypt_content(&mut self.services, content)
        } else {
            let mut convo = self.load_convo(convo_id)?;
            convo.encrypt_content(&mut self.services, content)
        }
    }

    /// Decode bytes and send to protocol for processing, then checkpoint: an
    /// inbound frame can create a conversation (a welcome), merge a commit or
    /// ratchet a group forward, all of which live in the MLS provider's state.
    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<PayloadOutcome, ChatError> {
        let result = self.handle_payload_inner(payload);
        self.persist_mls_state()?;
        result
    }

    // Decode bytes and send to protocol for processing.
    #[instrument(name = "core.handle_frame", skip_all, fields(user_id = %self.services.mls_identity.display_name()))]
    fn handle_payload_inner(&mut self, payload: &[u8]) -> Result<PayloadOutcome, ChatError> {
        let env = EnvelopeV1::decode(payload)?;
        let hint = env.conversation_hint;

        // Inbox frames keep their own cleartext id and are not sealed/global.
        if hint == self.pq_inbox.id() {
            return self.dispatch_to_inbox2(&env.payload);
        }

        // Legacy / non-sealed path (GroupV2 de-mls, etc.): the hint is a real convo_id.
        // GroupV1 sealed messages carry an opaque route_tag here (never a convo_id), so
        // they fall through to the tag paths below — the two key spaces are disjoint.
        if self.cached_convos.contains_key(&hint) || self.services.store.has_conversation(&hint)? {
            return self.dispatch_to_convo(&hint, &env.payload).map(Into::into);
        }

        // #graph-hiding Phase 1: conversation messages arrive on the single global topic
        // with an opaque route_tag `hint` and a SEALED payload (no cleartext group id on
        // the wire). Match the tag against cached convos and unseal; the inner bytes are
        // the original EncryptedPayload. Collect the first match, then dispatch (so we
        // don't hold an immutable borrow of cached_convos across the &mut dispatch).
        let routed = self.cached_convos.iter().find_map(|(cid, convo)| {
            let inner = match convo {
                ConvoTypeOwned::Group(c) => c.try_route(&hint, &env.payload),
                ConvoTypeOwned::Direct(c) => c.try_route(&hint, &env.payload),
            };
            inner.map(|bytes| (cid.clone(), bytes))
        });
        if let Some((cid, inner)) = routed {
            return self.dispatch_to_convo(&cid, &inner).map(Into::into);
        }

        // Slow path: a known conversation that isn't currently cached (e.g. store
        // catch-up into a freshly-launched app — the #211 property). Resolve the opaque
        // tag → convo_id via the index, load the convo to unseal, then dispatch.
        if let Some(cid) = self.route_index.get(&hint).cloned() {
            let inner = {
                let convo = self.load_convo(&cid)?;
                convo.try_route(&hint, &env.payload)
            };
            if let Some(inner) = inner {
                return self.dispatch_to_convo(&cid, &inner).map(Into::into);
            }
        }
        Ok(PayloadOutcome::Empty)
    }

    // Dispatch encrypted payload to the post-quantum inbox.
    fn dispatch_to_inbox2(&mut self, payload: &[u8]) -> Result<PayloadOutcome, ChatError> {
        if let Some((convo, class)) = self.pq_inbox.handle_frame(&mut self.services, payload)? {
            let convo_id = convo.id().to_string();
            // #437: a welcome for a convo we ALREADY hold reaches here only when the
            // native welcome path adopted a STRICTLY-NEWER epoch (a #350 re-add
            // resync) — a genuine duplicate welcome errors earlier as
            // GroupAlreadyExists and never gets this far. So an existing id here is
            // the recovery case: overwrite the stale cached convo in place instead of
            // erroring "Convo already exists", and still surface it as a
            // new_conversation so the app maps it to the existing thread, fires
            // group_ready, and clears the desync notice.
            if self.cached_convos.contains_key(&convo_id) {
                self.replace_convo(ConvoTypeOwned::Group(convo));
            } else {
                self.register_convo(ConvoTypeOwned::Group(convo))?;
            }

            Ok(PayloadOutcome::Inbox(InboxOutcome {
                new_conversation: crate::NewConversation { convo_id, class },
                initial: None,
            }))
        } else {
            Ok(PayloadOutcome::Empty)
        }
    }

    // Dispatch encrypted payload to its corresponding conversation.
    fn dispatch_to_convo(
        &mut self,
        convo_id: &str,
        enc_payload_bytes: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        let enc_payload = EncryptedPayload::decode(enc_payload_bytes)?;

        if self.cached_convos.contains_key(convo_id) {
            let convo_type = self
                .cached_convos
                .get_mut(convo_id)
                .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

            convo_type.handle_frame(&mut self.services, enc_payload)
        } else {
            let mut convo = self.load_convo(convo_id)?;
            convo.handle_frame(&mut self.services, enc_payload)
        }
    }

    pub fn wakeup(&mut self, convo_id: ConversationIdRef) -> Result<PayloadOutcome, ChatError> {
        let result = self.wakeup_inner(convo_id);
        self.persist_mls_state()?;
        result
    }

    fn wakeup_inner(&mut self, convo_id: ConversationIdRef) -> Result<PayloadOutcome, ChatError> {
        info!(convos = ?self.cached_convos.keys().collect::<Vec<_>>(), id = ?self.services.mls_identity.id(), "Cached Convos");

        match convo_id {
            c if c == self.pq_inbox.id() => todo!(),
            c if self.cached_convos.contains_key(c) => self.wakeup_convo(c).map(Into::into),
            _ => Ok(PayloadOutcome::Empty),
        }
    }

    // Dispatch encrypted payload to its corresponding conversation
    fn wakeup_convo(&mut self, convo_id: ConversationIdRef) -> Result<ConvoOutcome, ChatError> {
        let Some(convo) = self.cached_convos.get_mut(convo_id) else {
            return Err(ChatError::generic("No Convo Found"));
        };
        let convo = match convo {
            ConvoTypeOwned::Group(c) => c.as_mut(),
            ConvoTypeOwned::Direct(c) => c.as_mut(),
        };

        convo.wakeup(&mut self.services)
    }

    fn register_convo(&mut self, convo: ConvoTypeOwned<S>) -> Result<(), ChatError> {
        let id = convo.id().to_string();
        // #graph-hiding Phase 1: index this convo's route_tag so inbound sealed messages
        // can reach it even after it's evicted or in a later session.
        let tag = match &convo {
            ConvoTypeOwned::Group(c) => c.route_tag(),
            ConvoTypeOwned::Direct(c) => c.route_tag(),
        };
        if let Some(tag) = tag {
            self.route_index.insert(tag, id.clone());
        }
        let res = self.cached_convos.insert(id, convo);

        match res {
            Some(_) => Err(ChatError::generic("Convo already exists. Cannot save")),
            None => Ok(()),
        }
    }

    /// #437: overwrite an already-cached convo with a freshly-adopted one — the
    /// #350 desync re-add resync path. Unlike `register_convo` this EXPECTS the id
    /// to already exist (the stale, epoch-desynced copy) and replaces it in place,
    /// refreshing the route_index too. Used only for a re-add welcome the native
    /// layer accepted at a strictly-newer epoch, so it never masks the accidental
    /// duplicate that `register_convo` guards against on the create paths.
    fn replace_convo(&mut self, convo: ConvoTypeOwned<S>) {
        let id = convo.id().to_string();
        // #437: the route_tag is derived per-epoch, so the convo we're replacing has a
        // STALE tag that would otherwise linger in the index pointing at this id. Drop it
        // before indexing the fresh one, so a later frame can't resolve via the dead tag.
        let stale_tag = self.cached_convos.get(&id).and_then(|old| match old {
            ConvoTypeOwned::Group(c) => c.route_tag(),
            ConvoTypeOwned::Direct(c) => c.route_tag(),
        });
        if let Some(stale_tag) = stale_tag {
            self.route_index.remove(&stale_tag);
        }
        let tag = match &convo {
            ConvoTypeOwned::Group(c) => c.route_tag(),
            ConvoTypeOwned::Direct(c) => c.route_tag(),
        };
        if let Some(tag) = tag {
            self.route_index.insert(tag, id.clone());
        }
        self.cached_convos.insert(id, convo);
    }

    /// Rebuilds a conversation from storage — the one site that branches on
    /// `ConversationKind`.
    fn load_convo(&mut self, convo_id: &str) -> Result<Box<dyn Convo<S>>, ChatError> {
        let record = self.load_conversation_meta(convo_id)?;
        Ok(match record.kind {
            ConversationKind::GroupV1 => Box::new(self.load_mls_convo(&record.local_convo_id)?),
            ConversationKind::GroupV2 => return Err(group_v2_not_reloadable()),
            ConversationKind::Unknown(_) => {
                return Err(ChatError::UnsupportedConvoType(record.kind.as_str().into()));
            }
        })
    }

    /// Rebuilds a group conversation; errors if `convo_id` names a non-group.
    fn load_group_convo(&mut self, convo_id: &str) -> Result<Box<dyn GroupConvo<S>>, ChatError> {
        let record = self.load_conversation_meta(convo_id)?;
        match record.kind {
            ConversationKind::GroupV1 => Ok(Box::new(self.load_mls_convo(&record.local_convo_id)?)),
            ConversationKind::GroupV2 => Err(group_v2_not_reloadable()),
            ConversationKind::Unknown(_) => {
                Err(ChatError::UnsupportedConvoType(record.kind.as_str().into()))
            }
        }
    }

    /// Rebuilds a group conversation from storage so an operation can run against it.
    fn load_mls_convo(&mut self, convo_id: &str) -> Result<GroupV1Convo, ChatError> {
        let group_id_bytes = hex::decode(convo_id).map_err(ChatError::generic)?;
        let group_id = GroupId::from_slice(&group_id_bytes);
        GroupV1Convo::load(&mut self.services, convo_id.to_string(), group_id)
    }

    /// Loads a conversation's metadata from storage.
    fn load_conversation_meta(
        &self,
        convo_id: &str,
    ) -> Result<storage::ConversationMeta, ChatError> {
        self.services
            .store
            .load_conversation(convo_id)?
            .ok_or_else(|| ChatError::NoConvo(convo_id.into()))
    }

    pub fn convo_metadata(
        &mut self,
        convo_id: ConversationIdRef,
    ) -> Result<ConvoMetadata, ChatError> {
        let unsupported = || {
            ChatError::UnsupportedConvoType(
                "metadata is not available for this legacy convo_type".into(),
            )
        };
        match self.cached_convos.get(convo_id) {
            Some(ConvoTypeOwned::Group(group_convo)) => {
                group_convo.metadata().ok_or_else(unsupported)
            }
            Some(ConvoTypeOwned::Direct(_)) => Err(ChatError::UnsupportedFunction(
                convo_id.into(),
                "implementation coming".into(),
            )),
            // #103: after a restart `cached_convos` is empty — groups load lazily
            // on their first operation. Without loading here, a GroupV1 that
            // reloads perfectly still reports `NoConvo` ("was not found"), which
            // the #112 liveness probe reads as a DEAD group → the app shows the
            // "Group ended when the app restarted" screen for a group that is in
            // fact fully operable. Load it and read its metadata. (A GroupV2 still
            // can't reload — `load_group_convo` returns `group_v2_not_reloadable`,
            // correctly surfacing as dead for the legacy type.)
            None => self
                .load_group_convo(convo_id)?
                .metadata()
                .ok_or_else(unsupported),
        }
    }

    /// #433: the group's recorded creator as its address hex, or `None` when no
    /// creator is recorded (pre-#349 GroupV1, GroupV2, or a direct convo). Mirrors
    /// [`Self::convo_metadata`]'s lazy-load-on-restart so a reloaded GroupV1 still
    /// answers instead of reporting the group dead.
    pub fn convo_creator(
        &mut self,
        convo_id: ConversationIdRef,
    ) -> Result<Option<String>, ChatError> {
        match self.cached_convos.get(convo_id) {
            Some(ConvoTypeOwned::Group(group_convo)) => Ok(group_convo.creator()),
            Some(ConvoTypeOwned::Direct(_)) => Ok(None),
            None => Ok(self.load_group_convo(convo_id)?.creator()),
        }
    }
}

/// A GroupV2 row exists in the store (so the conversation is still listed), but
/// the de-mls `Conversation` behind it only offers `create`/`join` — there is no
/// load path, so it cannot be rebuilt in a later session. Say so explicitly
/// instead of surfacing a misleading "not found".
fn group_v2_not_reloadable() -> ChatError {
    ChatError::UnsupportedConvoType(
        "group_v2 cannot be rebuilt from storage: de-mls has no load path (rejoin the group)".into(),
    )
}

enum ConvoTypeOwned<S: ExternalServices> {
    Direct(Box<dyn Convo<S>>),
    Group(Box<dyn GroupConvo<S>>),
}

impl<S: ExternalServices> Debug for ConvoTypeOwned<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(arg0) => f.debug_tuple("Pairwise").field(&arg0.id()).finish(),
            Self::Group(arg0) => f.debug_tuple("Group").field(&arg0.id()).finish(),
        }
    }
}

impl<S: ExternalServices> Identified for ConvoTypeOwned<S> {
    fn id(&self) -> ConversationIdRef<'_> {
        match self {
            ConvoTypeOwned::Direct(convo) => convo.id(),
            ConvoTypeOwned::Group(group_convo) => group_convo.id(),
        }
    }
}

impl<S: ExternalServices> Convo<S> for ConvoTypeOwned<S> {
    fn send_content(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<(), ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.send_content(cx, content),
            ConvoTypeOwned::Direct(convo) => convo.send_content(cx, content),
        }
    }

    fn encrypt_content(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.encrypt_content(cx, content),
            ConvoTypeOwned::Direct(convo) => convo.encrypt_content(cx, content),
        }
    }

    fn handle_frame(
        &mut self,
        cx: &mut ServiceContext<S>,
        enc: EncryptedPayload,
    ) -> Result<ConvoOutcome, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.handle_frame(cx, enc),
            ConvoTypeOwned::Direct(convo) => convo.handle_frame(cx, enc),
        }
    }

    fn wakeup(&mut self, service_ctx: &mut ServiceContext<S>) -> Result<ConvoOutcome, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.wakeup(service_ctx),
            ConvoTypeOwned::Direct(convo) => convo.wakeup(service_ctx),
        }
    }

    fn members(&self) -> Result<Vec<Vec<u8>>, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.members(),
            ConvoTypeOwned::Direct(convo) => convo.members(),
        }
    }
}
