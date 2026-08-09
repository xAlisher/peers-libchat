use std::{
    collections::HashMap,
    fmt::Debug,
    sync::{Arc, Mutex},
};

use crypto::{Ed25519Signature, Ed25519VerifyingKey};
use libchat::{IdentityProvider, RegistrationService};
use logos_account::{AccountDirectory, DeviceSet, SignedDeviceBundle, verify_bundle};

use super::store::{encode_payload, verify_keypackage_publication};

/// A Contact Registry used for Tests.
/// This implementation stores bundle bytes and then returns them when
/// retrieved.
///
/// Like the real `keypackage-registry`, one object serves both roles: a
/// keypackage store ([`RegistrationService`]) keyed by `device_id`, and an
/// account → device directory ([`AccountDirectory`]) keyed by the hex account key.
#[derive(Clone, Default)]
pub struct EphemeralRegistry {
    key_packages: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    installations: Arc<Mutex<HashMap<String, SignedDeviceBundle>>>,
    // #239: same offline-bootstrap surface as ContactRegistry, so the contact-export
    // /import path is exercised headlessly (no node, no HTTP).
    // 491: the snapshot is the SIGNED key-package publication (device_id, payload, sig),
    // matching ContactRegistry, so the device-binding check is tested headlessly too.
    my_keypackage_pub: Arc<Mutex<Option<(String, Vec<u8>, Vec<u8>)>>>,
    my_bundle: Arc<Mutex<Option<SignedDeviceBundle>>>,
}

impl EphemeralRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// #239 + 491: our contact card `(account, device, kp_payload, kp_sig,
    /// bundle_payload, bundle_sig)` for a peer to add us offline. `kp_payload` is the
    /// signed key-package publication; `kp_sig` proves this device published it.
    pub fn export_contact(&self) -> Option<(String, String, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> {
        let (device_id, kp_payload, kp_sig) = self.my_keypackage_pub.lock().unwrap().clone()?;
        let bundle = self.my_bundle.lock().unwrap().clone()?;
        Some((
            hex::encode(bundle.account_pub.as_ref()),
            device_id,
            kp_payload,
            kp_sig,
            bundle.payload.clone(),
            bundle.signature.as_ref().to_vec(),
        ))
    }

    /// #239 + 491: verify + seed a peer's card so an offline create can add them. The
    /// bundle binds account -> devices; the key-package publication is bound to
    /// `device_id` (GHSA-xxgx-7757-3qq6 Layer 1b).
    pub fn import_contact(
        &self,
        account_hex: &str,
        device_id: &str,
        kp_payload: Vec<u8>,
        kp_sig: Vec<u8>,
        bundle_payload: Vec<u8>,
        bundle_sig: Vec<u8>,
    ) -> Result<(), String> {
        let account_bytes: [u8; 32] = hex::decode(account_hex)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "account not 32 bytes".to_string())?;
        let account_pub =
            Ed25519VerifyingKey::from_bytes(&account_bytes).map_err(|_| "bad account key".to_string())?;
        let sig_arr: [u8; 64] = bundle_sig
            .try_into()
            .map_err(|_| "bundle signature not 64 bytes".to_string())?;
        let bundle = SignedDeviceBundle {
            account_pub,
            payload: bundle_payload,
            signature: Ed25519Signature::from(sig_arr),
        };
        // verifies the bundle binds account -> devices, exactly like a fetch would.
        let set = verify_bundle(&bundle.account_pub, &bundle).map_err(|e| e.to_string())?;
        // 491: bind the key package to `device_id` before seeding it.
        let key_package = verify_keypackage_publication(&set, device_id, &kp_payload, &kp_sig)?;
        self.key_packages
            .lock()
            .unwrap()
            .insert(device_id.to_lowercase(), key_package);
        self.installations
            .lock()
            .unwrap()
            .insert(account_hex.to_lowercase(), bundle);
        Ok(())
    }
}

impl Debug for EphemeralRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let registry = self.key_packages.lock().unwrap();
        let truncated: Vec<(&String, String)> = registry
            .iter()
            .map(|(k, v)| {
                let hex = if v.len() <= 8 {
                    hex::encode(v)
                } else {
                    format!(
                        "{}..{}",
                        hex::encode(&v[..4]),
                        hex::encode(&v[v.len() - 4..])
                    )
                };
                (k, hex)
            })
            .collect();
        f.debug_struct("EphemeralRegistry")
            .field("registry", &truncated)
            .finish()
    }
}

impl RegistrationService for EphemeralRegistry {
    type Error = String;

    fn register(
        &mut self,
        identity: &dyn IdentityProvider,
        key_bundle: Vec<u8>,
    ) -> Result<(), <Self as RegistrationService>::Error> {
        // Keyed by device id — the hex of the signer's verifying key — exactly
        // like the HTTP registry, so tests exercise the deployed keying.
        let device_id = hex::encode(identity.public_key().as_ref());
        // 491: snapshot the SIGNED key-package publication so an exported card binds
        // the key package to this device. ts=0 keeps the test double deterministic.
        let payload = encode_payload(0, &key_bundle);
        let sig = identity.sign(&payload);
        *self.my_keypackage_pub.lock().unwrap() =
            Some((device_id.clone(), payload, sig.as_ref().to_vec())); // #239 + 491
        self.key_packages.lock().unwrap().insert(device_id, key_bundle);
        Ok(())
    }

    fn retrieve(
        &self,
        device_id: &str,
    ) -> Result<Option<Vec<u8>>, <Self as RegistrationService>::Error> {
        Ok(self.key_packages.lock().unwrap().get(device_id).cloned())
    }
}

/// Account → device directory, verifying each bundle on `fetch` exactly as the
/// HTTP client does so callers exercise the same trust path without a server.
impl AccountDirectory for EphemeralRegistry {
    type Error = String;

    fn publish(
        &mut self,
        bundle: &SignedDeviceBundle,
    ) -> Result<(), <Self as AccountDirectory>::Error> {
        *self.my_bundle.lock().unwrap() = Some(bundle.clone()); // #239
        self.installations
            .lock()
            .unwrap()
            .insert(hex::encode(bundle.account_pub.as_ref()), bundle.clone());
        Ok(())
    }

    fn fetch(
        &self,
        account: &Ed25519VerifyingKey,
    ) -> Result<Option<DeviceSet>, <Self as AccountDirectory>::Error> {
        let Some(bundle) = self
            .installations
            .lock()
            .unwrap()
            .get(&hex::encode(account.as_ref()))
            .cloned()
        else {
            return Ok(None);
        };
        verify_bundle(account, &bundle)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}
