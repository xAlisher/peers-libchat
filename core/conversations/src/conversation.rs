mod direct_v1;
pub mod group_v1;
mod group_v2;
pub mod mls_extensions;

pub use crate::errors::ChatError;
use crate::outcomes::ConvoOutcome;
use crate::proto::EncryptedPayload;
use crate::service_context::{ExternalServices, ServiceContext};
use crate::types::ConvoMetadata;
pub use direct_v1::DirectV1Convo;
pub use group_v1::GroupV1Convo;
pub use group_v2::{GroupV2Clock, GroupV2Convo};
use shared_traits::IdentIdRef;

pub type ConversationId = String;
pub type ConversationIdRef<'a> = &'a str;

/// Behaviour shared by every conversation kind.
pub(crate) trait Convo<S: ExternalServices>: Identified + Send {
    fn send_content(&mut self, cx: &mut ServiceContext<S>, content: &[u8])
    -> Result<(), ChatError>;

    /// #235: encrypt `content` for this conversation and return the outbound
    /// envelope WITHOUT publishing it, so the caller can carry it over a
    /// non-node transport (e.g. BLE). Advances MLS/causal state exactly like
    /// `send_content` (the caller must checkpoint after). Default: unsupported —
    /// only the GroupV1/Direct path implements it for now (group_v2/de-mls
    /// publishes internally; see #235).
    fn encrypt_content(
        &mut self,
        _cx: &mut ServiceContext<S>,
        _content: &[u8],
    ) -> Result<crate::types::AddressedEnvelope, ChatError> {
        Err(ChatError::UnsupportedConvoType(
            "encrypt_content is only supported for 1:1 / GroupV1 conversations".into(),
        ))
    }

    /// Decrypts and processes an incoming encrypted frame.
    ///
    /// Returns the [`ConvoOutcome`] describing what the frame produced; its
    /// `content` is `None` for protocol-only frames (placeholders, MLS
    /// commits). Errors only on decryption or frame-parsing failure.
    fn handle_frame(
        &mut self,
        cx: &mut ServiceContext<S>,
        enc: EncryptedPayload,
    ) -> Result<ConvoOutcome, ChatError>;

    /// Advances any time-driven protocol work (de-mls consensus deadlines) and
    /// reports what it observed, mirroring [`Self::handle_frame`].
    fn wakeup(&mut self, service_ctx: &mut ServiceContext<S>) -> Result<ConvoOutcome, ChatError>;

    /// Each current member's MLS leaf-credential content (hex-encoded), self
    /// included.
    fn members(&self) -> Result<Vec<Vec<u8>>, ChatError>;

    /// #graph-hiding Phase 1: on the single global content-topic there is no cleartext
    /// conversation id — inbound messages carry an opaque `hint` (route_tag) and a sealed
    /// payload. Return the inner (unsealed) EncryptedPayload bytes iff `hint` names THIS
    /// conversation and its key opens the blob; otherwise `None`. Default: not routable
    /// this way (only GroupV1 / its Direct delegate implement it).
    fn try_route(&self, _hint: &str, _sealed: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// #graph-hiding Phase 1: the opaque route_tag this conversation is addressed by
    /// on the global topic, so `Core` can index tag → convo_id and route inbound
    /// messages to conversations that aren't currently cached (e.g. store catch-up
    /// into a freshly-launched app — the #211 property). `None` for kinds that don't
    /// use the sealed global-topic path.
    fn route_tag(&self) -> Option<String> {
        None
    }
}

/// Group-only operations.
pub(crate) trait GroupConvo<S: ExternalServices>: Convo<S> + std::fmt::Debug + Send {
    fn add_member(
        &mut self,
        cx: &mut ServiceContext<S>,
        members: &[IdentIdRef],
    ) -> Result<(), ChatError>;

    /// Each member this conversation invited and the group has not committed
    /// yet, in the same encoding as [`Self::members`]. Covers only invites
    /// [`Self::add_member`] made here, and is empty for a conversation kind
    /// whose add takes effect within that call.
    fn pending_members(&self) -> Result<Vec<Vec<u8>>, ChatError>;

    /// Test-only: the current MLS epoch counter, exposed so the graph-hiding
    /// epoch-stability test can prove an epoch change actually occurred across an
    /// add/remove. Default `0` for kinds without an MLS epoch (e.g. GroupV2).
    #[doc(hidden)]
    fn mls_epoch_for_test(&self) -> u64 {
        0
    }

    /// Remove SELF from the group (leave). Default: unsupported — only the
    /// conversation kinds that model self-removal override this.
    fn leave(&mut self, _cx: &mut ServiceContext<S>) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().to_string(),
            "Leave Group".into(),
        ))
    }

    /// #349: remove OTHER members from the group (by signer id), producing an MLS
    /// Commit that advances the epoch and ejects them. Default: unsupported —
    /// only conversation kinds that model plain-MLS removal override this.
    fn remove_member(
        &mut self,
        _cx: &mut ServiceContext<S>,
        _targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().to_string(),
            "Remove Member".into(),
        ))
    }

    /// #349 TEST HOOK: [`Self::remove_member`] with the SENDER-side creator check
    /// skipped — the forged removal an instrumented client can send, because that
    /// check runs on the attacker's own device. Used only to prove the receive-side
    /// authorization gate; never reachable from the app's FFI surface.
    #[doc(hidden)]
    fn remove_member_unchecked_for_test(
        &mut self,
        _cx: &mut ServiceContext<S>,
        _targets: &[Vec<u8>],
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().to_string(),
            "Remove Member".into(),
        ))
    }

    // All GroupConvos MUST return ConvoMetadata
    // the return type is Option<_> to support legacy ConvoTypes which
    // are being phased out.
    fn metadata(&self) -> Option<ConvoMetadata>;

    /// #433: the group's recorded creator as its address hex string, or `None` when
    /// the group records no creator (a GroupV1 created before #349, or a GroupV2).
    /// Read from the authenticated group-context metadata extension (see
    /// `ConvoMetaInfo::creator`), so every member reads the identical value.
    fn creator(&self) -> Option<String>;
}

pub(crate) trait Identified {
    fn id(&self) -> ConversationIdRef<'_>;
}
