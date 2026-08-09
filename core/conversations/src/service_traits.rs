/// Service traits define the functionality which must be externally supplied by
/// platform clients. Platforms can alter the behaviour of the chat core by supplying
/// different implementations.
use shared_traits::IdentityProvider;
use std::{
    fmt::{Debug, Display},
    time::Duration,
};

use crate::{ConversationId, types::AddressedEnvelope};

/// A Delivery service is responsible for payload transport.
/// This interface allows Conversations to send payloads on the wire as well as
/// register interest in delivery_addresses. Client implementations are responsible
/// for providing the inbound payloads to Core::handle_payload.
pub trait DeliveryService: Debug {
    type Error: Display + Debug;
    fn publish(&mut self, envelope: AddressedEnvelope) -> Result<(), Self::Error>;
    fn subscribe(&mut self, delivery_address: &str) -> Result<(), Self::Error>;
    /// #237: enable/disable the underlying delivery networking WITHOUT tearing the
    /// transport down (so an embedded node's MLS engine stays alive for off-node
    /// transports like BLE). Default no-op for transports that don't support it
    /// (e.g. the in-process test transport).
    fn set_active(&mut self, _active: bool) -> Result<(), Self::Error> {
        Ok(())
    }
    /// #292: force an immediate catch-up/refresh of missed inbound (e.g. an embedded
    /// node's store pull), called on app foreground. Default no-op for transports that
    /// deliver synchronously (e.g. the in-process test transport).
    fn catchup_now(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    /// #239: drain envelopes that were buffered instead of published (delivery
    /// paused) — lets the caller recover e.g. an offline group-create welcome to
    /// carry it over BLE. Each item is `(delivery_address, wire_bytes)`. Default:
    /// nothing buffered.
    fn take_pending_outbound(&mut self) -> Vec<(String, Vec<u8>)> {
        Vec::new()
    }
}

/// Manages key bundle storage for MLS group creation/addition while contacts are
/// offline.
///
/// Implement this to provide a contact registry — ach participant publishes their key package
/// on registration; others fetch it to initiate a conversation.
///
/// `register` receives an [`IdentityProvider`] (not just a name) so
/// implementations that need to authenticate the submission — e.g. a network
/// service that verifies the bundle is signed by the correct account — can
/// sign or attest with the caller's key material.
pub trait RegistrationService: Debug {
    type Error: Display + Debug;
    fn register(
        &mut self,
        identity: &dyn IdentityProvider,
        key_bundle: Vec<u8>,
    ) -> Result<(), Self::Error>;
    fn retrieve(&self, device_id: &str) -> Result<Option<Vec<u8>>, Self::Error>;
}

/// Read-only view of a contact registry. Not part of the public API.
/// Satisfied automatically by any `RegistrationService` implementation.
pub trait KeyPackageProvider: Debug {
    type Error: Display + Debug;
    fn retrieve(&self, device_id: &str) -> Result<Option<Vec<u8>>, Self::Error>;
}

impl<T: RegistrationService> KeyPackageProvider for T {
    type Error = T::Error;
    fn retrieve(&self, device_id: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        RegistrationService::retrieve(self, device_id)
    }
}

pub trait WakeupService: Debug {
    fn wakeup_in(&mut self, duration: Duration, convo_id: ConversationId);
}
