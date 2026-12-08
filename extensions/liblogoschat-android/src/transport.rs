//! Pausable, capture-capable wrapper around [`EmbeddedLogosDelivery`] for Android.
//!
//! Supports:
//! - `#237`: pausing/resuming Waku delivery (`set_active`) while keeping the MLS
//!   engine alive for offline BLE transport.
//! - `#235` / `#239`: capturing outbound envelopes (`with_capture`) without
//!   publishing them over Waku, and injecting inbound BLE ciphertext
//!   (`ingest_ciphertext`) directly into the client's worker queue.
//! - `#292`: immediate Store catch-up across all subscribed delivery addresses.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use embedded_logos_delivery::{DeliveryError, EmbeddedLogosDelivery};
use libchat::{AddressedEnvelope, DeliveryMsgId, DeliveryService, PublishedId};
use logos_generic_chat::{DeliveryReport, InboundPayload, Transport};
use parking_lot::Mutex;
use tracing::warn;

/// Lookback window used on the first `catchup_now` call after node startup.
const INITIAL_CATCHUP_LOOKBACK_SECS: i64 = 300;
/// Overlap subtracted from the last catch-up timestamp to tolerate clock skew.
const CATCHUP_OVERLAP_SECS: i64 = 15;

struct TransportState {
    active: AtomicBool,
    capture_outbound: AtomicBool,
    subscribed: Mutex<BTreeSet<String>>,
    captured: Mutex<Vec<AddressedEnvelope>>,
    last_catchup_ns: AtomicI64,
}

#[derive(Clone)]
pub struct AndroidTransport {
    inner: EmbeddedLogosDelivery,
    state: Arc<TransportState>,
}

impl std::fmt::Debug for AndroidTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AndroidTransport")
            .field("active", &self.state.active.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

struct CaptureGuard<'a>(&'a AtomicBool);
impl Drop for CaptureGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

impl AndroidTransport {
    pub fn new(inner: EmbeddedLogosDelivery) -> Self {
        Self {
            inner,
            state: Arc::new(TransportState {
                active: AtomicBool::new(true),
                capture_outbound: AtomicBool::new(false),
                subscribed: Mutex::new(BTreeSet::new()),
                captured: Mutex::new(Vec::new()),
                last_catchup_ns: AtomicI64::new(0),
            }),
        }
    }

    /// Pause (`active == false`) or resume (`active == true`) Waku network delivery.
    pub fn set_active(&mut self, active: bool) -> Result<(), DeliveryError> {
        let prev = self.state.active.swap(active, Ordering::AcqRel);
        if prev == active {
            return Ok(());
        }
        let topics: Vec<String> = self.state.subscribed.lock().iter().cloned().collect();
        if active {
            for addr in topics {
                if let Err(e) = self.inner.subscribe(&addr) {
                    warn!(delivery_address = %addr, error = %e, "re-subscribe on resume failed");
                }
            }
        } else {
            for addr in topics {
                if let Err(e) = self.inner.unsubscribe(&addr) {
                    warn!(delivery_address = %addr, error = %e, "unsubscribe on pause failed");
                }
            }
        }
        Ok(())
    }

    /// Trigger an immediate Store catch-up across every subscribed delivery address.
    pub fn catchup_now(&self) -> Result<(), DeliveryError> {
        if !self.state.active.load(Ordering::Acquire) {
            return Ok(());
        }
        let topics: Vec<String> = self.state.subscribed.lock().iter().cloned().collect();
        if topics.is_empty() {
            return Ok(());
        }
        let now = now_ns();
        let prev = self.state.last_catchup_ns.load(Ordering::Acquire);
        let since_ns = if prev > 0 {
            prev.saturating_sub(CATCHUP_OVERLAP_SECS * 1_000_000_000)
        } else {
            now.saturating_sub(INITIAL_CATCHUP_LOOKBACK_SECS * 1_000_000_000)
        };
        self.inner.catchup_topics(&topics, since_ns)?;
        self.state.last_catchup_ns.store(now, Ordering::Release);
        Ok(())
    }

    /// Inject raw wire ciphertext received out-of-band (e.g. BLE) into the client's
    /// inbound processing channel.
    pub fn ingest_ciphertext(&self, data: Vec<u8>) -> Result<(), String> {
        self.inner
            .inbound_sender()
            .try_send(InboundPayload {
                data,
                delivery_info: None,
            })
            .map_err(|e| format!("inbound queue rejected ciphertext: {e}"))
    }

    /// Run `f` while intercepting every outbound [`AddressedEnvelope`] instead of
    /// publishing it over Waku.
    pub fn with_capture<F, R>(&self, f: F) -> (R, Vec<AddressedEnvelope>)
    where
        F: FnOnce() -> R,
    {
        self.state.captured.lock().clear();
        self.state.capture_outbound.store(true, Ordering::Release);
        let _guard = CaptureGuard(&self.state.capture_outbound);
        let res = f();
        let envs = std::mem::take(&mut *self.state.captured.lock());
        (res, envs)
    }

    /// Drain any envelopes buffered while delivery was paused.
    pub fn take_pending_outbound(&self) -> Vec<AddressedEnvelope> {
        std::mem::take(&mut *self.state.captured.lock())
    }
}

impl DeliveryService for AndroidTransport {
    type Error = DeliveryError;

    fn publish(&mut self, envelope: AddressedEnvelope) -> Result<PublishedId, DeliveryError> {
        if self.state.capture_outbound.load(Ordering::Acquire)
            || !self.state.active.load(Ordering::Acquire)
        {
            self.state.captured.lock().push(envelope);
            return Ok(PublishedId::Unknown);
        }
        self.inner.publish(envelope)
    }

    fn subscribe(&mut self, delivery_address: &str) -> Result<(), DeliveryError> {
        self.state
            .subscribed
            .lock()
            .insert(delivery_address.to_string());
        if !self.state.active.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner.subscribe(delivery_address)
    }

    fn fetch_messages(
        &mut self,
        delivery_address: &str,
        delivery_msg_ids: &[DeliveryMsgId],
    ) -> Result<(), DeliveryError> {
        if !self.state.active.load(Ordering::Acquire) {
            return Ok(());
        }
        self.inner
            .fetch_messages(delivery_address, delivery_msg_ids)
    }
}

impl Transport for AndroidTransport {
    fn inbound(&mut self) -> Receiver<InboundPayload> {
        self.inner.inbound()
    }

    fn delivery_reports(&mut self) -> Receiver<DeliveryReport> {
        self.inner.delivery_reports()
    }
}
