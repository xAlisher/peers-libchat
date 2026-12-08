//! Offline contact-card export/import (`#239`) layered over [`HttpAuthClient`]
//! and [`ContactRegistry`].
//!
//! Allows two Android devices to exchange verified AccountLog + KeyPackage cards
//! over BLE and establish an MLS conversation with zero HTTP registry calls.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use account_log::{
    AccountRecord, Ed25519VerifyingKey as AccountVerifyingKey, EncodedAccountLog, SignedAccountLog,
};
use components::{ContactRegistry, ContactRegistryError, HttpAccountError, HttpAuthClient};
use crypto::{Ed25519Signature, Ed25519VerifyingKey};
use libchat::{IdentityProvider, RegistrationService};
use logos_account::{AccountAddr, AccountProvider, AccountPublisher, ChatRead};
use parking_lot::Mutex;

use crate::transport::AndroidTransport;

#[derive(Default)]
struct DirectoryState {
    own_account: Option<String>,
    own_device: Option<String>,
    own_kp: Option<(Vec<u8>, Vec<u8>)>,
    own_account_log: Option<(Vec<u8>, Vec<u8>)>,
    seeded_accounts: HashMap<AccountAddr, SignedAccountLog>,
    seeded_keypackages: HashMap<String, Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct OfflineDirectory {
    state: Arc<Mutex<DirectoryState>>,
}

impl std::fmt::Debug for OfflineDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineDirectory").finish_non_exhaustive()
    }
}

pub struct ExportedContact {
    pub account: String,
    pub device: String,
    pub kp_payload: Vec<u8>,
    pub kp_sig: Vec<u8>,
    pub bundle_payload: Vec<u8>,
    pub bundle_sig: Vec<u8>,
}

impl OfflineDirectory {
    pub fn set_own_account(&self, addr: &AccountAddr, signed_log: &SignedAccountLog) {
        let mut s = self.state.lock();
        s.own_account = Some(addr.to_string());
        s.own_account_log = Some((
            signed_log.payload.as_bytes().to_vec(),
            signed_log.signature.as_ref().to_vec(),
        ));
    }

    pub fn set_own_keypackage(&self, device_hex: String, kp_payload: Vec<u8>, kp_sig: Vec<u8>) {
        let mut s = self.state.lock();
        s.own_device = Some(device_hex);
        s.own_kp = Some((kp_payload, kp_sig));
    }

    pub fn export_contact(&self) -> Option<ExportedContact> {
        let s = self.state.lock();
        let account = s.own_account.clone()?;
        let device = s.own_device.clone()?;
        let (kp_payload, kp_sig) = s.own_kp.clone()?;
        let (bundle_payload, bundle_sig) = s.own_account_log.clone()?;
        Some(ExportedContact {
            account,
            device,
            kp_payload,
            kp_sig,
            bundle_payload,
            bundle_sig,
        })
    }

    /// Verify both signatures (`account -> device` via AccountLog, `device -> kp_payload`
    /// via Ed25519) and seed the local offline caches.
    pub fn import_contact(
        &self,
        account_hex: &str,
        device_hex: &str,
        kp_payload: Vec<u8>,
        kp_sig: Vec<u8>,
        bundle_payload: Vec<u8>,
        bundle_sig: Vec<u8>,
    ) -> Result<(), String> {
        let addr = AccountAddr::from_str(account_hex.trim())
            .map_err(|e| format!("invalid account address: {e}"))?;

        let device_bytes: [u8; 32] = hex::decode(device_hex.trim())
            .map_err(|e| format!("invalid device hex: {e}"))?
            .try_into()
            .map_err(|_| "device key must be 32 bytes".to_string())?;
        let device_vk = Ed25519VerifyingKey::from_canonical_bytes(&device_bytes)
            .map_err(|e| format!("invalid device verifying key: {e}"))?;
        let account_device_vk = AccountVerifyingKey::from_canonical_slice(&device_bytes)
            .map_err(|e| format!("invalid account device verifying key: {e}"))?;

        let sig_bytes: [u8; 64] = bundle_sig
            .try_into()
            .map_err(|_| "account log signature must be 64 bytes".to_string())?;
        let encoded_log = EncodedAccountLog::from_bytes(bundle_payload)
            .map_err(|e| format!("malformed account log payload: {e}"))?;
        let signed_log = SignedAccountLog {
            payload: encoded_log,
            signature: sig_bytes.into(),
        };
        let record = AccountRecord::new(addr.clone(), signed_log.clone())
            .map_err(|e| format!("account log verification failed: {e}"))?;
        if !record.chat_signers().contains(&account_device_vk) {
            return Err("account log does not endorse the supplied device key".into());
        }

        let kp_sig_bytes: [u8; 64] = kp_sig
            .try_into()
            .map_err(|_| "keypackage signature must be 64 bytes".to_string())?;
        device_vk
            .verify(&kp_payload, &Ed25519Signature::from(kp_sig_bytes))
            .map_err(|_| "keypackage signature verification failed".to_string())?;
        if kp_payload.len() < 8 {
            return Err("keypackage payload too short".into());
        }
        let raw_kp = kp_payload[8..].to_vec();

        let mut s = self.state.lock();
        s.seeded_accounts.insert(addr, signed_log);
        s.seeded_keypackages
            .insert(device_hex.trim().to_ascii_lowercase(), raw_kp);
        Ok(())
    }

    fn seeded_account(&self, addr: &AccountAddr) -> Option<SignedAccountLog> {
        self.state.lock().seeded_accounts.get(addr).cloned()
    }

    fn seeded_keypackage(&self, device_id: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .seeded_keypackages
            .get(&device_id.to_ascii_lowercase())
            .cloned()
    }
}

#[derive(Clone, Debug)]
pub struct OfflineAuthProvider {
    inner: HttpAuthClient,
    dir: OfflineDirectory,
}

impl OfflineAuthProvider {
    pub fn new(inner: HttpAuthClient, dir: OfflineDirectory) -> Self {
        Self { inner, dir }
    }
}

impl AccountProvider for OfflineAuthProvider {
    type Error = HttpAccountError;

    fn fetch(&self, addr: &AccountAddr) -> Result<Option<SignedAccountLog>, Self::Error> {
        if let Some(seeded) = self.dir.seeded_account(addr) {
            return Ok(Some(seeded));
        }
        self.inner.fetch(addr)
    }
}

impl AccountPublisher for OfflineAuthProvider {
    type Error = HttpAccountError;

    fn publish(&mut self, addr: &AccountAddr, log: &SignedAccountLog) -> Result<(), Self::Error> {
        self.inner.publish(addr, log)?;
        self.dir.set_own_account(addr, log);
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct OfflineRegistry {
    inner: ContactRegistry<AndroidTransport>,
    dir: OfflineDirectory,
}

impl OfflineRegistry {
    pub fn new(inner: ContactRegistry<AndroidTransport>, dir: OfflineDirectory) -> Self {
        Self { inner, dir }
    }
}

impl RegistrationService for OfflineRegistry {
    type Error = ContactRegistryError;

    fn register(
        &mut self,
        identity: &dyn IdentityProvider,
        key_bundle: Vec<u8>,
    ) -> Result<(), Self::Error> {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ContactRegistryError::Clock)?
            .as_millis() as u64;
        let mut payload = Vec::with_capacity(8 + key_bundle.len());
        payload.extend_from_slice(&timestamp_ms.to_le_bytes());
        payload.extend_from_slice(&key_bundle);
        let signature = identity.sign(&payload);
        let device_hex = hex::encode(identity.signer_key().as_bytes());
        self.dir
            .set_own_keypackage(device_hex, payload, signature.as_ref().to_vec());
        self.inner.register(identity, key_bundle)
    }

    fn retrieve(&self, device_id: &str) -> Result<Option<Vec<u8>>, Self::Error> {
        if let Some(kp) = self.dir.seeded_keypackage(device_id) {
            return Ok(Some(kp));
        }
        self.inner.retrieve(device_id)
    }
}
