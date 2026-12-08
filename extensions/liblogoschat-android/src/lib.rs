//! Thin C-ABI `cdylib` wrapper over `logos_generic_chat` + `EmbeddedLogosDelivery`
//! for the Peers Android app (`logos-chat-android`).
//!
//! Preserves the `liblogoschat.h` flat C ABI so the Android JNI bridge
//! (`logoschat_jni.c`) and Kotlin runtime (`NodeBridge.kt` / `NodeRuntime.kt`)
//! bind by symbol name without ABI churn while running on modern Logos v0.4.0
//! (AccountLog + X-Wing PQ MLS + GroupV3 + Peers Phase 1b graph-hiding).

mod offline;
mod transport;

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::ptr;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use account_log::{
    AccountLogDraft, AccountRecord, Ed25519SigningKey as AccountSigningKey,
    Ed25519VerifyingKey as AccountVerifyingKey, SignedAccountLog,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use components::{CachedAuth, ContactRegistry, HttpAuthClient, RegistryPublishMode};
use crossbeam_channel::Receiver;
use crypto::Ed25519SigningKey;
use embedded_logos_delivery::{EmbeddedLogosDelivery, P2pConfig};
use libchat::SyncState;
use logos_account::{Account, AccountAddr, AccountProvider, ChatRead, ChatWrite};
use logos_chat::REGISTRY_ENDPOINT;
use logos_generic_chat::{
    ChatClient, ChatClientBuilder, ClientError, DbKey, Event, GroupMetadata, Installation,
    PendingInstallation, SqliteStore, StorageConfig,
};
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::offline::{OfflineAuthProvider, OfflineDirectory, OfflineRegistry};
use crate::transport::AndroidTransport;

const AUTH_CACHE_TTL: Duration = Duration::from_secs(30 * 60);

/// Default Peers relay on cluster 2 (`logos.test`) for reliable mobile Edge delivery.
const DEFAULT_SERVICE_NODE: &str =
    "/dns4/msg.logos.live/tcp/30304/p2p/16Uiu2HAmNdX1s7wRhygyWKmYiUst84329TSz3byLEP6FjcoxDbH4";
const DEFAULT_SERVICE_NODE_WSS: &str =
    "/dns4/msg.logos.live/tcp/8000/wss/p2p/16Uiu2HAmNdX1s7wRhygyWKmYiUst84329TSz3byLEP6FjcoxDbH4";

type AndroidClient =
    ChatClient<AndroidTransport, OfflineRegistry, CachedAuth<OfflineAuthProvider>, SqliteStore>;

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl Into<String>) {
    let s = msg.into();
    let c = CString::new(s).unwrap_or_else(|_| CString::new("error (nul in message)").unwrap());
    LAST_ERROR.with(|e| *e.borrow_mut() = Some(c));
}

/// Returns the last error string set on THIS thread, or "" if none.
#[unsafe(no_mangle)]
pub extern "C" fn logoschat_last_error() -> *const c_char {
    LAST_ERROR.with(|e| match &*e.borrow() {
        Some(c) => c.as_ptr(),
        None => c"".as_ptr(),
    })
}

/// Free a `*mut c_char` returned by any `logoschat_*` function.
///
/// # Safety
/// `ptr` must be a pointer previously returned by this library (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn to_c_string(s: impl Into<Vec<u8>>) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn parse_db_key(raw: &str) -> DbKey {
    if raw.len() == 64
        && let Ok(bytes) = hex::decode(raw)
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return DbKey::from_encryption_key(arr);
    }
    let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
    DbKey::from_encryption_key(digest)
}

fn build_p2p_config(db_path: &str) -> P2pConfig {
    let mode = match std::env::var("LOGOS_DELIVERY_MODE").as_deref() {
        Ok("Core") => "Core".to_string(),
        _ => "Edge".to_string(),
    };
    let preset = std::env::var("LOGOS_CHAT_DELIVERY_PRESET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "logos.test".to_string());
    let preset_mode = std::env::var("LOGOS_DELIVERY_PRESET_MODE").is_ok();
    let service_node = if preset_mode {
        None
    } else {
        match std::env::var("LOGOS_DELIVERY_SERVICE_NODE") {
            Ok(v) if v.trim().is_empty() => None,
            Ok(v) => Some(v),
            Err(_) => Some(DEFAULT_SERVICE_NODE.to_string()),
        }
    };
    let mut extra_entry_nodes = Vec::new();
    if let Some(ref node) = service_node
        && !node.starts_with("/ip4/127.0.0.1/")
        && !node.starts_with("/ip6/::1/")
        && node == DEFAULT_SERVICE_NODE
    {
        let wss = std::env::var("LOGOS_DELIVERY_SERVICE_NODE_WSS")
            .unwrap_or_else(|_| DEFAULT_SERVICE_NODE_WSS.to_string());
        if !wss.trim().is_empty() {
            extra_entry_nodes.push(wss);
        }
    }
    let local_storage_path = Path::new(db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("logos-delivery-storage").to_string_lossy().into_owned());

    P2pConfig {
        preset,
        mode,
        port: 0,
        log_level: "ERROR".into(),
        service_node,
        extra_entry_nodes,
        local_storage_path,
    }
}

/// Build an in-memory signed AccountLog endorsing `delegate_vk` under `account_key`,
/// used as a fallback for offline `export_contact()` when HTTP fetch is unavailable.
fn sign_local_account_log(
    account_key: &AccountSigningKey,
    delegate_vk: &AccountVerifyingKey,
) -> Option<SignedAccountLog> {
    let mut draft = AccountLogDraft::new();
    draft
        .push(account_log::AccountEntry::add(
            account_log::Context::literal("chat.signer"),
            account_log::EntryData::Ed25519Key(delegate_vk.to_bytes()),
        ))
        .ok()?;
    let payload = draft.log().encode().ok()?;
    let signature = account_key.sign(payload.as_bytes());
    Some(SignedAccountLog { payload, signature })
}

// ── Network-free address minting (M0' smoke) ────────────────────────────────

/// Mint a fresh account and return its hex address (64 hex chars). No network,
/// no node. Caller frees with `logoschat_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn logoschat_gen_address() -> *mut c_char {
    let key = AccountSigningKey::generate();
    let addr = AccountAddr::from(&key.verifying_key());
    to_c_string(addr.to_string())
}

// ── Full client handle ──────────────────────────────────────────────────────

pub type EventCallback =
    unsafe extern "C" fn(event_type: c_int, json: *const c_char, user_data: *mut c_void);

const EVENT_CONVERSATION_STARTED: c_int = 1;
const EVENT_MESSAGE_RECEIVED: c_int = 2;
const EVENT_MEMBERS_CHANGED: c_int = 3;
const EVENT_INBOUND_ERROR: c_int = 4;
const EVENT_CONVERSATION_DESYNCED: c_int = 5;

struct SendPtr {
    cb: EventCallback,
    user_data: *mut c_void,
}
unsafe impl Send for SendPtr {}

struct Handle {
    client: AndroidClient,
    transport: AndroidTransport,
    directory: OfflineDirectory,
    events: Option<Receiver<Event>>,
    pump: Option<JoinHandle<()>>,
}

fn open_internal(
    db_path: &str,
    db_key_str: &str,
    registry_url: Option<&str>,
    seeds: Option<([u8; 32], [u8; 32])>,
) -> Result<Handle, String> {
    let p2p = build_p2p_config(db_path);
    if let Some(ref storage_dir) = p2p.local_storage_path {
        let _ = std::fs::create_dir_all(storage_dir);
    }
    let embedded =
        EmbeddedLogosDelivery::start(p2p).map_err(|e| format!("delivery start failed: {e}"))?;
    let transport = AndroidTransport::new(embedded);
    let directory = OfflineDirectory::default();

    let registry_url = registry_url
        .filter(|u| !u.trim().is_empty())
        .unwrap_or(REGISTRY_ENDPOINT)
        .to_string();
    let http_auth = HttpAuthClient::new(registry_url.clone());
    let auth_provider = OfflineAuthProvider::new(http_auth, directory.clone());
    let contact_registry = ContactRegistry::new(
        transport.clone(),
        registry_url,
        RegistryPublishMode::Http,
    );
    let registry = OfflineRegistry::new(contact_registry, directory.clone());

    let db_key = parse_db_key(db_key_str);
    let mut store = SqliteStore::new(StorageConfig::EncryptedWithKey {
        path: db_path.to_string(),
        key: db_key,
    })
    .map_err(|e| format!("sqlite store open failed: {e}"))?;

    let installation = match seeds {
        Some((account_seed, delegate_seed)) => {
            open_seeded_installation(&mut store, &auth_provider, &directory, account_seed, delegate_seed)?
        }
        None => Installation::load_or_create(&mut store, || {
            let pending = PendingInstallation::generate();
            let mut account = Account::new(auth_provider.clone());
            let key = AccountVerifyingKey::from_canonical_slice(&pending.endorsement_request())
                .map_err(|e| ClientError::Transport(e.to_string()))?;
            let signed = account
                .update()
                .endorse_chat_signer(&key)
                .publish()
                .map_err(ClientError::from)?;
            directory.set_own_account(&account.addr(), &signed);
            Ok(pending.complete(account.addr()))
        })
        .map_err(|e| format!("open installation failed: {e}"))?,
    };

    // Ensure own account log is cached for `export_contact()` on warm restarts too.
    if directory.export_contact().is_none()
        && let Ok(Some(signed)) = auth_provider.fetch(installation.account())
    {
        directory.set_own_account(installation.account(), &signed);
    }

    let (client, events) = ChatClientBuilder::new(installation)
        .transport(transport.clone())
        .registration(registry)
        .auth(CachedAuth::new(auth_provider, AUTH_CACHE_TTL))
        .storage(store)
        .build()
        .map_err(|e| format!("chat client build failed: {e}"))?;

    Ok(Handle {
        client,
        transport,
        directory,
        events: Some(events),
        pump: None,
    })
}

fn open_seeded_installation(
    store: &mut SqliteStore,
    auth_provider: &OfflineAuthProvider,
    directory: &OfflineDirectory,
    account_seed: [u8; 32],
    delegate_seed: [u8; 32],
) -> Result<Installation, String> {
    let account_key = AccountSigningKey::from_seed(&account_seed);
    let account_addr = AccountAddr::from(&account_key.verifying_key());
    let delegate_key = Ed25519SigningKey::from_seed(&delegate_seed);
    let delegate_vk = AccountVerifyingKey::from_canonical_slice(delegate_key.verifying_key().as_ref())
        .map_err(|e| format!("invalid delegate key: {e}"))?;

    if let Some(existing) = Installation::load(store).map_err(|e| format!("load installation: {e}"))? {
        // Populate our own AccountLog for offline BLE `export_contact()`.
        match auth_provider.fetch(&account_addr) {
            Ok(Some(signed)) => directory.set_own_account(&account_addr, &signed),
            _ => {
                if let Some(local_log) = sign_local_account_log(&account_key, &delegate_vk) {
                    directory.set_own_account(&account_addr, &local_log);
                }
            }
        }
        return Ok(existing);
    }

    // Store has no saved installation (first run or backup restore after wiping store.db).
    // Check if the registry already holds an endorsement for this delegate key so we
    // never fail with a duplicate-endorsement error on restore.
    let already_endorsed = match auth_provider.fetch(&account_addr) {
        Ok(Some(signed)) => {
            if let Ok(record) = AccountRecord::new(account_addr.clone(), signed.clone())
                && record.chat_signers().contains(&delegate_vk)
            {
                directory.set_own_account(&account_addr, &signed);
                true
            } else {
                false
            }
        }
        Ok(None) => false,
        Err(e) => {
            warn!(error = %e, "could not query account log before endorsing; attempting publish");
            false
        }
    };

    if !already_endorsed {
        let mut account = Account::from_signing_key(account_key, auth_provider.clone());
        let signed = account
            .update()
            .endorse_chat_signer(&delegate_vk)
            .publish()
            .map_err(|e| format!("publish account endorsement failed: {e}"))?;
        directory.set_own_account(&account_addr, &signed);
    }

    let installation = Installation::make(delegate_key, account_addr);
    installation
        .save(store)
        .map_err(|e| format!("save installation failed: {e}"))?;
    Ok(installation)
}

/// # Safety
/// `db_path` and `db_key` must be valid C strings; `registry_url` valid or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_open(
    db_path: *const c_char,
    db_key: *const c_char,
    registry_url: *const c_char,
) -> *mut c_void {
    let Some(db_path) = cstr(db_path) else {
        set_last_error("db_path is null or not UTF-8");
        return ptr::null_mut();
    };
    let Some(db_key) = cstr(db_key) else {
        set_last_error("db_key is null or not UTF-8");
        return ptr::null_mut();
    };
    match open_internal(db_path, db_key, cstr(registry_url), None) {
        Ok(handle) => Box::into_raw(Box::new(handle)) as *mut c_void,
        Err(e) => {
            set_last_error(format!("open failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `db_path`, `db_key`, `identity_path` valid C strings; `registry_url` valid or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_open_persistent(
    db_path: *const c_char,
    db_key: *const c_char,
    registry_url: *const c_char,
    identity_path: *const c_char,
) -> *mut c_void {
    let (Some(db_path), Some(db_key), Some(id_path)) =
        (cstr(db_path), cstr(db_key), cstr(identity_path))
    else {
        set_last_error("db_path/db_key/identity_path null or not UTF-8");
        return ptr::null_mut();
    };

    let (account_seed, delegate_seed) = match std::fs::read(id_path) {
        Ok(bytes) if bytes.len() == 64 => {
            let mut a = [0u8; 32];
            let mut d = [0u8; 32];
            a.copy_from_slice(&bytes[..32]);
            d.copy_from_slice(&bytes[32..]);
            (a, d)
        }
        _ => {
            let a_key = AccountSigningKey::generate();
            let d_key = Ed25519SigningKey::generate();
            let a: [u8; 32] = *a_key.seed();
            let d = d_key.seed();
            let mut d_arr = [0u8; 32];
            d_arr.copy_from_slice(d.as_slice());
            let mut blob = Vec::with_capacity(64);
            blob.extend_from_slice(&a);
            blob.extend_from_slice(&d_arr);
            if let Err(e) = std::fs::write(id_path, &blob) {
                set_last_error(format!("could not persist identity to {id_path}: {e}"));
                return ptr::null_mut();
            }
            (a, d_arr)
        }
    };

    match open_internal(
        db_path,
        db_key,
        cstr(registry_url),
        Some((account_seed, delegate_seed)),
    ) {
        Ok(handle) => Box::into_raw(Box::new(handle)) as *mut c_void,
        Err(e) => {
            set_last_error(format!("open_persistent failed: {e}"));
            ptr::null_mut()
        }
    }
}

unsafe fn handle<'a>(h: *mut c_void) -> Option<&'a mut Handle> {
    if h.is_null() {
        None
    } else {
        Some(unsafe { &mut *(h as *mut Handle) })
    }
}

/// # Safety
/// `h` must be a handle from `logoschat_open` / `logoschat_open_persistent`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_get_address(h: *mut c_void) -> *mut c_char {
    match unsafe { handle(h) } {
        Some(h) => to_c_string(h.client.addr().to_string()),
        None => {
            set_last_error("null handle");
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` must be a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_installation_name(h: *mut c_void) -> *mut c_char {
    match unsafe { handle(h) } {
        Some(h) => to_c_string(h.client.installation_name()),
        None => {
            set_last_error("null handle");
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `peer_address` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_create_conversation(
    h: *mut c_void,
    peer_address: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(peer) = cstr(peer_address) else {
        set_last_error("peer_address is null or not UTF-8");
        return ptr::null_mut();
    };
    match h.client.create_direct_conversation(peer) {
        Ok(id) => to_c_string(id.to_string()),
        Err(e) => {
            set_last_error(format!("create_conversation failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `name`/`desc` valid C strings (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_create_group(
    h: *mut c_void,
    name: *const c_char,
    desc: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let name = cstr(name).unwrap_or("");
    let desc = cstr(desc).unwrap_or("");
    match h
        .client
        .create_group_conversation(&[], GroupMetadata::new(name, desc))
    {
        Ok(id) => to_c_string(id.to_string()),
        Err(e) => {
            set_last_error(format!("create_group failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id`/`peer_address` valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_add_group_member(
    h: *mut c_void,
    convo_id: *const c_char,
    peer_address: *const c_char,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let (Some(convo), Some(peer)) = (cstr(convo_id), cstr(peer_address)) else {
        set_last_error("convo_id/peer_address null or not UTF-8");
        return -1;
    };
    match h.client.add_group_participants(convo, &[peer]) {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("add_group_member failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id`/`peer_address` valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_remove_group_member(
    h: *mut c_void,
    convo_id: *const c_char,
    peer_address: *const c_char,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let (Some(convo), Some(peer)) = (cstr(convo_id), cstr(peer_address)) else {
        set_last_error("convo_id/peer_address null or not UTF-8");
        return -1;
    };
    match h.client.remove_group_participants(convo, &[peer]) {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("remove_group_member failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_leave_group(h: *mut c_void, convo_id: *const c_char) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id null or not UTF-8");
        return -1;
    };
    let self_addr = h.client.addr().to_string();
    match h.client.remove_group_participants(convo, &[self_addr.as_str()]) {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("leave_group failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` must be a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_set_delivery_active(h: *mut c_void, active: c_int) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    match h.transport.set_active(active != 0) {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("set_delivery_active failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` must be a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_catchup_now(h: *mut c_void) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    match h.transport.catchup_now() {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("catchup_now failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` must be a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_export_contact(h: *mut c_void) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    match h.directory.export_contact() {
        Some(card) => to_c_string(
            serde_json::json!({
                "account": card.account,
                "device": card.device,
                "kpPayload": BASE64.encode(&card.kp_payload),
                "kpSig": BASE64.encode(&card.kp_sig),
                "bundlePayload": BASE64.encode(&card.bundle_payload),
                "bundleSig": BASE64.encode(&card.bundle_sig),
            })
            .to_string(),
        ),
        None => {
            set_last_error("no contact to export (identity not registered this session)");
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `card_json` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_import_contact(
    h: *mut c_void,
    card_json: *const c_char,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let Some(json) = cstr(card_json) else {
        set_last_error("card_json is null or not UTF-8");
        return -1;
    };
    let v: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(format!("bad contact card json: {e}"));
            return -1;
        }
    };
    let dec = |k: &str| -> Result<Vec<u8>, String> {
        let s = v[k].as_str().ok_or_else(|| format!("missing field {k}"))?;
        BASE64.decode(s).map_err(|e| e.to_string())
    };
    let account = v["account"].as_str().unwrap_or("");
    let device = v["device"].as_str().unwrap_or("");
    let (kp_payload, kp_sig, bp, sig) = match (
        dec("kpPayload"),
        dec("kpSig"),
        dec("bundlePayload"),
        dec("bundleSig"),
    ) {
        (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
        _ => {
            set_last_error("contact card has malformed base64 fields");
            return -1;
        }
    };
    match h
        .directory
        .import_contact(account, device, kp_payload, kp_sig, bp, sig)
    {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("import_contact failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` a valid handle; `peer_account` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_create_conversation_offline(
    h: *mut c_void,
    peer_account: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(peer) = cstr(peer_account) else {
        set_last_error("peer_account is null or not UTF-8");
        return ptr::null_mut();
    };
    let (res, mut captured) = h
        .transport
        .with_capture(|| h.client.create_direct_conversation(peer));
    let convo_id = match res {
        Ok(id) => id.to_string(),
        Err(e) => {
            set_last_error(format!("create_conversation_offline failed: {e}"));
            return ptr::null_mut();
        }
    };
    captured.extend(h.transport.take_pending_outbound());
    let welcome: Vec<String> = captured
        .into_iter()
        .map(|env| BASE64.encode(&env.data))
        .collect();
    to_c_string(serde_json::json!({ "convoId": convo_id, "welcome": welcome }).to_string())
}

/// # Safety
/// `h` must be a valid handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_list_conversations(h: *mut c_void) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    match h.client.list_all_conversations() {
        Ok(ids) => {
            let ids: Vec<String> = ids.into_iter().map(|i| i.to_string()).collect();
            to_c_string(serde_json::to_string(&ids).unwrap_or_else(|_| "[]".into()))
        }
        Err(e) => {
            set_last_error(format!("list_conversations failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_group_metadata(
    h: *mut c_void,
    convo_id: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id is null or not UTF-8");
        return ptr::null_mut();
    };
    match h.client.group_metadata(convo) {
        Ok(meta) => to_c_string(format!(
            r#"{{"name":{},"desc":{}}}"#,
            json_str(&meta.name),
            json_str(&meta.desc)
        )),
        Err(e) => {
            set_last_error(format!("group_metadata failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_group_creator(
    h: *mut c_void,
    convo_id: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id is null or not UTF-8");
        return ptr::null_mut();
    };
    // GroupV3 does not record a distinguished creator; verify the conversation exists
    // and return "" ("no creator recorded"), distinct from null (unknown convo).
    match h.client.convo_type(convo) {
        Ok(_) => to_c_string(""),
        Err(e) => {
            set_last_error(format!("group_creator failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_group_members(
    h: *mut c_void,
    convo_id: *const c_char,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id is null or not UTF-8");
        return ptr::null_mut();
    };
    match h.client.members(convo) {
        Ok(members) => {
            let entries: Vec<String> = members
                .iter()
                .map(|m| {
                    format!(
                        r#"{{"account":{},"device":{}}}"#,
                        json_str(&m.account.to_string()),
                        json_str(&m.signer_key.to_string())
                    )
                })
                .collect();
            to_c_string(format!("[{}]", entries.join(",")))
        }
        Err(e) => {
            set_last_error(format!("group_members failed: {e}"));
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string; `content` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_send_message(
    h: *mut c_void,
    convo_id: *const c_char,
    content: *const u8,
    len: usize,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id null or not UTF-8");
        return -1;
    };
    let bytes = if content.is_null() || len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(content, len) }
    };
    match h.client.send_message(convo, bytes) {
        Ok(_) => 0,
        Err(e) => {
            set_last_error(format!("send_message failed: {e}"));
            -1
        }
    }
}

/// # Safety
/// `h` a valid handle; `convo_id` a valid C string; `content` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_encrypt_for_convo(
    h: *mut c_void,
    convo_id: *const c_char,
    content: *const u8,
    len: usize,
) -> *mut c_char {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return ptr::null_mut();
    };
    let Some(convo) = cstr(convo_id) else {
        set_last_error("convo_id null or not UTF-8");
        return ptr::null_mut();
    };
    let bytes = if content.is_null() || len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(content, len) }
    };
    let (res, captured) = h
        .transport
        .with_capture(|| h.client.send_message(convo, bytes));
    if let Err(e) = res {
        set_last_error(format!("encrypt_for_convo failed: {e}"));
        return ptr::null_mut();
    }
    let Some(env) = captured.into_iter().last() else {
        set_last_error("encrypt_for_convo produced no outbound envelope");
        return ptr::null_mut();
    };
    let data_b64 = BASE64.encode(&env.data);
    to_c_string(format!(
        r#"{{"deliveryAddress":{},"dataB64":{}}}"#,
        json_str(&env.delivery_address),
        json_str(&data_b64),
    ))
}

/// # Safety
/// `h` a valid handle; `data` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_ingest_ciphertext(
    h: *mut c_void,
    data: *const u8,
    len: usize,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    if data.is_null() || len == 0 {
        set_last_error("ingest_ciphertext: empty data");
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    match h.transport.ingest_ciphertext(bytes) {
        Ok(()) => 0,
        Err(e) => {
            set_last_error(format!("ingest_ciphertext failed: {e}"));
            -1
        }
    }
}

fn event_json(ev: &Event) -> Option<(c_int, String)> {
    match ev {
        Event::ConversationStarted { convo_id, class } => Some((
            EVENT_CONVERSATION_STARTED,
            format!(
                r#"{{"convoId":{},"class":{}}}"#,
                json_str(convo_id),
                json_str(&format!("{class:?}"))
            ),
        )),
        Event::MessageReceived {
            convo_id,
            content,
            sender,
            ..
        } => {
            let text = String::from_utf8_lossy(content);
            Some((
                EVENT_MESSAGE_RECEIVED,
                format!(
                    r#"{{"convoId":{},"content":{},"senderAccount":{},"senderLocal":{}}}"#,
                    json_str(convo_id),
                    json_str(&text),
                    json_str(&sender.account().to_string()),
                    json_str(&sender.signer().to_string())
                ),
            ))
        }
        Event::ConversationMembersChanged { convo_id } => Some((
            EVENT_MEMBERS_CHANGED,
            format!(r#"{{"convoId":{}}}"#, json_str(convo_id)),
        )),
        Event::GroupSyncChanged {
            convo_id,
            state: SyncState::Forked { .. },
        } => Some((
            EVENT_CONVERSATION_DESYNCED,
            format!(r#"{{"convoId":{}}}"#, json_str(convo_id)),
        )),
        Event::ConversationRejoined { convo_id } => Some((
            EVENT_CONVERSATION_STARTED,
            format!(
                r#"{{"convoId":{},"class":"Group"}}"#,
                json_str(convo_id)
            ),
        )),
        Event::InboundError { message } => Some((
            EVENT_INBOUND_ERROR,
            format!(r#"{{"message":{}}}"#, json_str(message)),
        )),
        _ => None,
    }
}

/// # Safety
/// `h` a valid handle; `cb` a valid function pointer; `user_data` valid until `logoschat_shutdown`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_set_event_callback(
    h: *mut c_void,
    cb: EventCallback,
    user_data: *mut c_void,
) -> c_int {
    let Some(h) = (unsafe { handle(h) }) else {
        set_last_error("null handle");
        return -1;
    };
    let Some(rx) = h.events.take() else {
        set_last_error("event callback already registered");
        return -1;
    };
    let sink = SendPtr { cb, user_data };
    let pump = thread::spawn(move || {
        let sink = sink;
        while let Ok(ev) = rx.recv() {
            let Some((ty, json)) = event_json(&ev) else {
                continue;
            };
            if let Ok(cjson) = CString::new(json) {
                unsafe { (sink.cb)(ty, cjson.as_ptr(), sink.user_data) };
            }
        }
    });
    h.pump = Some(pump);
    0
}

/// # Safety
/// `h` must be a handle from `logoschat_open` / `logoschat_open_persistent` (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn logoschat_shutdown(h: *mut c_void) {
    if h.is_null() {
        return;
    }
    let handle = unsafe { Box::from_raw(h as *mut Handle) };
    drop(handle);
}
