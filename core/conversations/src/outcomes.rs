//! Observations a single inbound payload produces.
//!
//! - [`ConvoOutcome`] — an optional [`Content`] on a single existing
//!   conversation, plus whether a commit changed its membership.
//! - [`InboxOutcome`] — a newly observed conversation, optionally with an
//!   initial [`ConvoOutcome`].
//! - [`PayloadOutcome`] — the union of the above, plus `Empty`.

use storage::ConversationKind;

use crate::conversation::ConversationId;

#[derive(Debug, Clone)]
pub struct Content {
    pub bytes: Vec<u8>,
    /// Hex-encoded [`DelegateCredential`] of the sender, if present in the message.
    /// Empty when the sender did not attach a credential.
    pub encoded_credential: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ConvoOutcome {
    pub convo_id: ConversationId,
    pub content: Option<Content>,
    /// #289: additional messages surfaced when applying an inbound commit
    /// unblocked previously-buffered *future-epoch* frames (out-of-order
    /// delivery over lossy Waku). Emitted after `content`, in the order they
    /// were reprocessed. Normally empty.
    pub extra: Vec<Content>,
    pub members_changed: bool,
    /// #348: the local member observed it is stuck behind the group's MLS epoch
    /// and cannot bridge the gap in-band (a persistent future-epoch stall, not a
    /// transient out-of-order blip). Edge-triggered: set once when the stall is
    /// first detected. The application surfaces a "you've fallen out of sync"
    /// notice so the user can ask to be re-added.
    pub epoch_desync: bool,
}

impl ConvoOutcome {
    pub fn empty(convo_id: ConversationId) -> Self {
        Self {
            convo_id,
            content: None,
            extra: Vec::new(),
            members_changed: false,
            epoch_desync: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewConversation {
    pub convo_id: ConversationId,
    pub class: ConversationClass,
}

#[derive(Debug, Clone)]
pub struct InboxOutcome {
    pub new_conversation: NewConversation,
    pub initial: Option<ConvoOutcome>,
}

#[derive(Debug, Clone, Default)]
pub enum PayloadOutcome {
    #[default]
    Empty,
    Convo(ConvoOutcome),
    Inbox(InboxOutcome),
}

impl From<ConvoOutcome> for PayloadOutcome {
    fn from(c: ConvoOutcome) -> Self {
        Self::Convo(c)
    }
}

impl From<InboxOutcome> for PayloadOutcome {
    fn from(i: InboxOutcome) -> Self {
        Self::Inbox(i)
    }
}

/// Stable across protocol versions of the same conversation shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationClass {
    Private,
    Group,
}

impl ConversationClass {
    /// `Unknown(_)` yields `None`.
    pub fn from_kind(kind: &ConversationKind) -> Option<Self> {
        match kind {
            ConversationKind::GroupV1 | ConversationKind::GroupV2 => Some(Self::Group),
            ConversationKind::Unknown(_) => None,
        }
    }
}
