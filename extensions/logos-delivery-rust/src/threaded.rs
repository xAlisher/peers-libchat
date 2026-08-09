use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use crossbeam_channel::{Receiver, Sender};
use tracing::{debug, error, info};

use crate::wrapper::LogosNodeCtx;

// ── Error ────────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    #[error("node startup failed: {0}")]
    StartupFailed(String),
    #[error("publish failed: {0}")]
    PublishFailed(String),
    #[error("subscribe failed: {0}")]
    SubscribeFailed(String),
    #[error("unsubscribe failed: {0}")]
    UnsubscribeFailed(String),
    #[error("send channel closed")]
    ChannelClosed,
}

// ── Internals ────────────────────────────────────────────────────────────────

/// A node operation to run on the serialized node thread. `Publish` carries the
/// content topic + raw payload (not a pre-built message JSON) so the node thread
/// can build the right wire form for whichever delivery path is active.
#[derive(Debug)]
enum NodeOp {
    Publish {
        content_topic: String,
        payload: Vec<u8>,
    },
    Subscribe(String),   // content_topic
    Unsubscribe(String), // content_topic
    CatchupNow,          // #292: force an immediate store pull on all active topics
}

#[derive(Debug)]
struct NodeCmd {
    op: NodeOp,
    reply: mpsc::SyncSender<Result<(), DeliveryError>>,
}

type SubscriberList<T> = Arc<Mutex<Vec<Sender<T>>>>;

// ── P2pConfig ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub preset: String,
    pub port: u16,
    pub log_level: String,
}

impl Default for P2pConfig {
    // Generate a P2pConfig that connects to the `logos.dev` network and  uses a randomly assigned port.
    // Random port avoids conflicts with other services on the machine, and allows multiple instances
    // to run in parallel.
    fn default() -> Self {
        /// The logos-delivery network preset joined by default.
        const DEFAULT_NETWORK_PRESET: &str = "logos.dev";
        /// Default to an OS assigned port, that is available
        const DEFAULT_PORT: u16 = 0;
        Self {
            preset: DEFAULT_NETWORK_PRESET.into(),
            port: DEFAULT_PORT,
            log_level: "ERROR".into(),
        }
    }
}

// ── Wire types ──────────────────────────────────────────────────────────────

/// Outbound message sent to the logos-delivery node (plain path).
#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct WakuMessage {
    #[serde(rename = "contentTopic")]
    content_topic: String,
    /// Base64-encoded payload.
    payload: String,
    ephemeral: bool,
}

/// Outbound message for a reliable channel: the channel already owns the content
/// topic, so `channel_send` takes only `{payload, ephemeral}`.
#[derive(Debug, serde::Serialize)]
struct ChannelMessage {
    /// Base64-encoded payload.
    payload: String,
    ephemeral: bool,
}

/// A process-unique, non-empty SDS participant id. Must be non-empty (an empty
/// id disables SDS repair participation upstream) and distinct per node instance
/// so two participants on one channel are told apart.
fn new_sender_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id() as u64;
    format!("sender-{pid:08x}-{nanos:016x}-{seq:04x}")
}

/// Top-level event envelope received from the logos-delivery node callback.
///
/// Covers both delivery paths:
/// - plain relay/filter: `{"eventType":"message_received","message":{contentTopic,payload}}`
/// - SDS reliable channel: `{"eventType":"channel_message_received","channelId","senderId","payload":"<base64>"}`
///   (a repaired message is surfaced upstream as an ordinary
///   `channel_message_received` — there is no separate "repaired" event).
///
/// The channel path carries no `contentTopic`; we recover it from `channelId`,
/// which the wrapper sets equal to the content topic (see [`ThreadedDeliveryWrapper`]).
#[derive(Debug, serde::Deserialize, Clone)]
pub struct WakuEvent {
    #[serde(rename = "eventType")]
    event_type: String,
    /// Present on `message_received` (plain path).
    message: Option<ReceivedMessage>,
    /// Present on `channel_message_received`; equals the content topic.
    #[serde(rename = "channelId")]
    channel_id: Option<String>,
    /// Present on `channel_message_received` (base64 or byte array).
    payload: Option<WakuPayload>,
}

impl WakuEvent {
    /// The raw upstream `eventType` (e.g. `message_received`,
    /// `channel_message_received`).
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// The received message, whichever delivery path produced it.
    pub fn into_received(self) -> Option<ReceivedMessage> {
        match self.event_type.as_str() {
            "message_received" => self.message,
            // channelId == content_topic; a repaired message lands here too.
            "channel_message_received" => Some(ReceivedMessage {
                content_topic: self.channel_id?,
                payload: self.payload?,
            }),
            _ => None,
        }
    }
}

/// Message payload from a `message_received` event.
#[derive(Debug, serde::Deserialize, Clone)]
pub struct ReceivedMessage {
    #[serde(rename = "contentTopic")]
    content_topic: String,
    /// The node may deliver the payload as either a base64 string or a JSON
    /// array of byte values.
    payload: WakuPayload,
}

impl ReceivedMessage {
    pub fn content_topic(&self) -> &str {
        &self.content_topic
    }

    /// Decode the payload to raw bytes, whichever wire form the node used.
    pub fn into_payload(self) -> Option<Vec<u8>> {
        self.payload.decode()
    }
}

/// Untagged union that handles both payload representations.
#[derive(Debug, serde::Deserialize, Clone)]
#[serde(untagged)]
enum WakuPayload {
    Base64(String),
    Bytes(Vec<u8>),
}

impl WakuPayload {
    fn decode(self) -> Option<Vec<u8>> {
        match self {
            WakuPayload::Base64(s) => BASE64.decode(s).ok(),
            WakuPayload::Bytes(b) => Some(b),
        }
    }
}

// ── Store query (missed-welcome catch-up, #228) ───────────────────────────────

/// Response envelope from `waku_store_query`. Only the fields we replay.
#[derive(Debug, serde::Deserialize)]
struct StoreResponse {
    #[serde(rename = "statusCode")]
    status_code: Option<i32>,
    messages: Option<Vec<StoreEntry>>,
}

#[derive(Debug, serde::Deserialize)]
struct StoreEntry {
    message: Option<StoreMessage>,
}

/// A stored message; the node returns the payload as a JSON byte array (proven
/// on-device 2026-07-26) which deserializes to [`WakuPayload::Bytes`].
#[derive(Debug, serde::Deserialize)]
struct StoreMessage {
    #[serde(rename = "contentTopic")]
    content_topic: Option<String>,
    payload: Option<WakuPayload>,
}

/// A process-unique store-query request id (nwaku may cache/dedupe by requestId).
fn new_request_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("catchup-{:08x}-{seq:08x}", std::process::id())
}

// ── ThreadedDeliveryWrapper ─────────────────────────────────────────────────

/// Owns the embedded node on a dedicated thread. Generic over the inbound item
/// type `T`: a caller-supplied mapper turns each raw [`WakuEvent`] into an
/// `Option<T>` on the callback thread, so filtering and decoding happen inline
/// with no relay thread. Cheap to clone — all clones share the same node.
pub struct ThreadedDeliveryWrapper<T = WakuEvent> {
    outbound: mpsc::SyncSender<NodeCmd>,
    #[allow(dead_code)]
    subscribers: SubscriberList<T>,
    inbound_rx: Option<Receiver<T>>,
    /// #237: delivery on/off. When false, publishes are dropped and the node is
    /// unsubscribed from every tracked topic (no filter inbound, no lightpush) —
    /// so "Logos off" genuinely stops Waku messaging while the node/MLS engine
    /// stays alive for BLE. Shared across clones (they drive the same node).
    active: Arc<AtomicBool>,
    /// #237: every content topic the client asked to subscribe to. Kept so a
    /// pause can unsubscribe them all and a resume can re-subscribe them.
    topics: Arc<Mutex<HashSet<String>>>,
    /// #239: envelopes published while paused are buffered here (content_topic,
    /// payload) instead of dropped, so an offline group-create's welcome can be
    /// drained and carried to the new peer over BLE. Drained by `take_pending`.
    pending: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
}

// Manual impls so `T` carries no `Clone`/`Debug` bound at the struct level —
// `Sender<T>`/`Receiver<T>` are `Clone` for every `T`.
impl<T> Clone for ThreadedDeliveryWrapper<T> {
    fn clone(&self) -> Self {
        Self {
            outbound: self.outbound.clone(),
            subscribers: self.subscribers.clone(),
            inbound_rx: self.inbound_rx.clone(),
            active: self.active.clone(),
            topics: self.topics.clone(),
            pending: self.pending.clone(),
        }
    }
}

impl<T> std::fmt::Debug for ThreadedDeliveryWrapper<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadedDeliveryWrapper")
            .field("has_inbound", &self.inbound_rx.is_some())
            .finish_non_exhaustive()
    }
}

impl<T> ThreadedDeliveryWrapper<T> {
    /// Start the embedded logos-delivery node. `map` runs on the node's event
    /// callback for every received event; return `Some(item)` to enqueue it for
    /// [`Self::inbound_queue`], or `None` to drop it. It must be non-blocking.
    pub fn start<F>(cfg: P2pConfig, map: F) -> Result<Self, DeliveryError>
    where
        T: Clone + Send + 'static,
        F: FnMut(WakuEvent) -> Option<T> + Send + 'static,
    {
        let (out_tx, out_rx) = mpsc::sync_channel::<NodeCmd>(256);
        let subscribers: SubscriberList<T> = Arc::new(Mutex::new(Vec::new()));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), DeliveryError>>();
        // Create the inbound channel before spawning so the receiver is
        // registered inside the thread, before any event callback fires.
        let (inbound_tx, inbound_rx) = crossbeam_channel::bounded::<T>(1024);

        let subs_for_thread = subscribers.clone();

        let handle = thread::Builder::new()
            .name("logos-node".into())
            .spawn(move || {
                if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    Self::node_thread(cfg, out_rx, subs_for_thread, inbound_tx, ready_tx, map);
                })) {
                    let msg = panic
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "unknown panic".into());
                    error!("logos-node thread panicked: {msg}");
                }
            })
            .map_err(|e| DeliveryError::StartupFailed(e.to_string()))?;

        // On failure, the node thread drops LogosNodeCtx (stop+destroy against
        // a half-initialized Nim node). Join it so the process doesn't begin
        // teardown mid-destroy — that race SIGSEGVs inside the Nim async loop.
        let ready = ready_rx.recv().unwrap_or_else(|_| {
            Err(DeliveryError::StartupFailed(
                "node thread exited before ready".into(),
            ))
        });
        if let Err(e) = ready {
            let _ = handle.join();
            return Err(e);
        }

        Ok(Self {
            outbound: out_tx,
            subscribers,
            inbound_rx: Some(inbound_rx),
            active: Arc::new(AtomicBool::new(true)),
            topics: Arc::new(Mutex::new(HashSet::new())),
            pending: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Queue `op` on the node thread and block until it acknowledges.
    fn send_cmd(&self, op: NodeOp) -> Result<(), DeliveryError> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.outbound
            .send(NodeCmd {
                op,
                reply: reply_tx,
            })
            .map_err(|_| DeliveryError::ChannelClosed)?;
        reply_rx.recv().map_err(|_| DeliveryError::ChannelClosed)?
    }

    /// Start delivering messages on `content_topic`. Blocks until acknowledged.
    /// #237: the topic is always tracked (so a resume can re-subscribe it); the
    /// node subscription only fires while delivery is active — subscribing while
    /// paused just records it.
    pub fn subscribe(&self, content_topic: &str) -> Result<(), DeliveryError> {
        debug!(?content_topic, "Subscribe");
        self.topics
            .lock()
            .unwrap()
            .insert(content_topic.to_string());
        if self.active.load(Ordering::Relaxed) {
            self.send_cmd(NodeOp::Subscribe(content_topic.to_string()))
        } else {
            Ok(())
        }
    }

    /// Stop delivering messages on `content_topic`. Blocks until acknowledged.
    pub fn unsubscribe(&self, content_topic: &str) -> Result<(), DeliveryError> {
        debug!(?content_topic, "Unsubscribe");
        self.topics.lock().unwrap().remove(content_topic);
        self.send_cmd(NodeOp::Unsubscribe(content_topic.to_string()))
    }

    /// Publish `payload` on `content_topic`. Blocks until the node acknowledges.
    /// #237: a no-op while delivery is paused ("Logos off") — the caller routes the
    /// message over another transport (BLE/mesh); it must NOT hit Waku.
    pub fn publish(&self, content_topic: &str, payload: &[u8]) -> Result<(), DeliveryError> {
        if !self.active.load(Ordering::Relaxed) {
            // #239: buffer instead of dropping, so an offline create's welcome can
            // be drained and sent over BLE.
            debug!(content_topic, "Publish buffered (delivery paused)");
            self.pending
                .lock()
                .unwrap()
                .push((content_topic.to_string(), payload.to_vec()));
            return Ok(());
        }
        debug!(content_topic, payload_len = payload.len(), "Publish");
        self.send_cmd(NodeOp::Publish {
            content_topic: content_topic.to_string(),
            payload: payload.to_vec(),
        })
    }

    /// #239: drain envelopes buffered while paused (content_topic, payload).
    pub fn take_pending(&self) -> Vec<(String, Vec<u8>)> {
        std::mem::take(&mut *self.pending.lock().unwrap())
    }

    /// #237: turn Waku delivery on/off without tearing down the node (so the MLS
    /// engine stays available for BLE). Pausing unsubscribes every tracked topic
    /// (stops filter inbound) and makes `publish` a no-op (stops lightpush);
    /// resuming re-subscribes them. Idempotent. Best-effort per topic.
    pub fn set_active(&self, active: bool) -> Result<(), DeliveryError> {
        if self.active.swap(active, Ordering::Relaxed) == active {
            return Ok(());
        }
        let topics: Vec<String> = self.topics.lock().unwrap().iter().cloned().collect();
        info!(active, topic_count = topics.len(), "delivery set_active");
        for t in topics {
            let op = if active {
                NodeOp::Subscribe(t)
            } else {
                NodeOp::Unsubscribe(t)
            };
            if let Err(e) = self.send_cmd(op) {
                debug!("set_active topic op failed: {e}");
            }
        }
        Ok(())
    }

    /// #292: force an immediate store catch-up on every active topic. Called on app
    /// foreground so messages/reactions that landed while the node was frozen surface
    /// at once, instead of waiting for the next periodic (~20s) pull. No-op while
    /// delivery is paused (nothing subscribed). Blocks until the node thread acks enqueue.
    pub fn catchup_now(&self) -> Result<(), DeliveryError> {
        if !self.active.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.send_cmd(NodeOp::CatchupNow)
    }

    /// Take the inbound queue of mapped items. Callable once.
    pub fn inbound_queue(&mut self) -> Receiver<T> {
        self.inbound_rx
            .take()
            .expect("inbound_queue called more than once")
    }

    fn node_thread<F>(
        cfg: P2pConfig,
        out_rx: mpsc::Receiver<NodeCmd>,
        subscribers: SubscriberList<T>,
        inbound_tx: Sender<T>,
        ready_tx: mpsc::Sender<Result<(), DeliveryError>>,
        map: F,
    ) where
        T: Clone + Send + 'static,
        F: FnMut(WakuEvent) -> Option<T> + Send + 'static,
    {
        // Transport selection. The SDS reliable-channel path (automatic
        // missed-message repair) is implemented in full below, but is GATED OFF
        // by default and enabled with LOGOS_DELIVERY_CHANNELS=1.
        //
        // Why gated: the channel path is not yet functional end-to-end with any
        // available native binary (see docs/build-fork-tree.md, node "SDS
        // reliable channels"):
        //   1. the shipped prebuilt liblogosdelivery predates upstream #4051, so
        //      channel_send fails outright ("no provider registered for input
        //      signature"); and
        //   2. even against a post-#4051 lib the SDS ingest silently parks the
        //      first message instead of emitting `channel_message_received`.
        // Both are below this layer (in the native lib). Defaulting to channels
        // would silently drop traffic, so plain relay/filter stays the default
        // until channel delivery is proven with an updated lib + fleet. Flip the
        // default here (to `!… PLAIN`) once that day comes.
        let use_channels = matches!(
            std::env::var("LOGOS_DELIVERY_CHANNELS").as_deref(),
            Ok("1") | Ok("true")
        );

        // Optional inbound-event tracing for headless diagnostics.
        let trace_events = std::env::var("LOGOS_DELIVERY_TRACE").is_ok();

        // SDS repair requires a NON-EMPTY, per-participant sender id (an empty id
        // disables repair participation upstream). Unique per node instance.
        let sender_id = new_sender_id();

        // discv5UdpPort defaults to 9000 in libwaku, so a second instance with
        // a distinct --port still collides on UDP. Bind it to tcp_port so a
        // single --port knob keeps both ports distinct across instances.
        //
        // This flat config shape routes through `parseFlatConf` upstream, which
        // still builds the full stack WITH the reliable-channel manager
        // (`channelsConf: Opt.some`) — so channels are available without a
        // structured `channelsOverrides` block (which cannot be mixed with these
        // bare kernel fields). SDS defaults apply: 5s ack timeout, 5 retransmits
        // (~25s repair window), causal history 2.
        // #211: a MOBILE node cannot sustain a gossipsub relay mesh. Behind NAT it
        // has zero inbound connections (metrics: relay In=0/Out=3), so fleet peers
        // PRUNE it out of the mesh within ~30s (proven: connected stays 3 but mesh
        // peers go 3->0; scripts/mesh_diag.c). gossipsub forwards real messages ONLY
        // to MESH peers, so chat/MLS welcomes silently never arrive (#195/#209).
        // Edge/filter mode has NO relay-mesh dependency: it holds stable filter
        // service-peer subscriptions (proven: 2-3 filter peers steady 75s;
        // scripts/edge_diag.c) and sends via lightpush (scripts/send_diag.c: SEND
        // ret=0). Default to Edge for the mobile client; LOGOS_DELIVERY_MODE=Core
        // forces the old relay mode for debugging/comparison.
        let mode = match std::env::var("LOGOS_DELIVERY_MODE").as_deref() {
            Ok("Core") => "Core",
            _ => "Edge",
        };
        // #219: pin the Edge client to OUR OWN self-hosted delivery node instead of
        // the flaky public logos.dev fleet (fleet outage: docs/fleet-outage-2026-07-26.md,
        // logos-delivery#4064). Our node is a real, inbound-reachable cluster-2 relay
        // that serves ALL 8 shards + filter + lightpush, so a client anchored to it
        // gets reliable delivery even when fleet shards are down.
        //
        // PROVEN on-device (create ret=0, our node in the filter-peer set, messages
        // received): the working shape is clusterId+numShardsInNetwork + discv5Discovery
        // OFF + staticnodes=[our node] (NOT the `preset`, and NOT the `filternode` key
        // which the client ignored). discv5 off keeps us off flaky fleet discovery;
        // peer-exchange through our node still finds the rest of cluster-2 as backup.
        // Override the node via LOGOS_DELIVERY_SERVICE_NODE; set it empty (or
        // LOGOS_DELIVERY_PRESET_MODE=1) to fall back to the old preset/fleet behaviour.
        const DEFAULT_SERVICE_NODE: &str =
            "/dns4/msg.logos.live/tcp/30304/p2p/16Uiu2HAmNdX1s7wRhygyWKmYiUst84329TSz3byLEP6FjcoxDbH4";
        // #221: the SAME node reachable over secure WebSocket (same peerId), for
        // clients on networks that block the raw libp2p TCP port. Live + valid cert.
        const DEFAULT_SERVICE_NODE_WSS: &str =
            "/dns4/msg.logos.live/tcp/8000/wss/p2p/16Uiu2HAmNdX1s7wRhygyWKmYiUst84329TSz3byLEP6FjcoxDbH4";
        let service_node = std::env::var("LOGOS_DELIVERY_SERVICE_NODE")
            .unwrap_or_else(|_| DEFAULT_SERVICE_NODE.to_string());
        // The store peer used for missed-welcome catch-up (#228). Same node we
        // anchor filter/lightpush to; empty in preset/fleet mode → catch-up is off.
        let store_peer = service_node.clone();
        let preset_mode = std::env::var("LOGOS_DELIVERY_PRESET_MODE").is_ok();
        let config = if preset_mode || service_node.is_empty() {
            serde_json::json!({
                "logLevel": cfg.log_level,
                "mode": mode,
                "preset": cfg.preset,
                "tcpPort": cfg.port,
                "discv5UdpPort": cfg.port,
            })
        } else {
            // #221: reach the SAME node over TCP and — as a fallback for networks
            // that block the raw libp2p TCP port — WSS. Both multiaddrs carry the
            // same peerId, so libp2p treats them as one peer and keeps whichever
            // transport connects. The filter/lightpush/store ANCHOR below stays on
            // the TCP multiaddr (proven on-device), so a normal network is
            // unchanged; the WSS addr only adds a reach path. Override the WSS addr
            // with LOGOS_DELIVERY_SERVICE_NODE_WSS (set it empty to drop it).
            let service_node_wss = std::env::var("LOGOS_DELIVERY_SERVICE_NODE_WSS")
                .unwrap_or_else(|_| DEFAULT_SERVICE_NODE_WSS.to_string());
            let mut static_peers = vec![service_node.clone()];
            if !service_node_wss.is_empty() {
                static_peers.push(service_node_wss);
            }
            serde_json::json!({
                "logLevel": cfg.log_level,
                "mode": mode,
                "clusterId": 2,
                "numShardsInNetwork": 8,
                "discv5Discovery": false,
                "peerExchange": false,
                "staticnodes": static_peers,
                // Designated service peers — CONFIRMED on-device to route lightpush +
                // filter to our node (a lightpush with lightpushnode set reached our
                // node's protocol handler; staticnodes alone still load-balanced to
                // fleet peers). This is what actually anchors delivery to our node.
                // Kept on TCP (the proven path); WSS above is only a reach fallback.
                "filternode": service_node,
                "lightpushnode": service_node,
                "tcpPort": cfg.port,
                "discv5UdpPort": cfg.port,
            })
        };
        let config_json = config.to_string();

        let mut node = match LogosNodeCtx::new(&config_json) {
            Ok(n) => n,
            Err(e) => {
                let _ = ready_tx.send(Err(DeliveryError::StartupFailed(e)));
                return;
            }
        };

        // Register the inbound sender before installing the event callback so
        // there is no window where the callback is live but the channel is not
        // yet in the subscriber list.
        subscribers.lock().unwrap().push(inbound_tx);

        // Share the mapper between the live event callback and store catch-up:
        // both turn a WakuEvent into an inbound item via the same filter/decode.
        let map = Arc::new(Mutex::new(map));
        let map_for_cb = map.clone();
        let subs_for_cb = subscribers.clone();
        let event_closure = move |_ret: i32, data: &str| {
            let Ok(event) = serde_json::from_str::<WakuEvent>(data) else {
                return;
            };
            if trace_events {
                eprintln!("[TRACE] event {data}");
            }
            // Mode-aware transport filter. When routing through channels, the
            // plain `message_received` event carries the raw SDS wire bytes
            // (segmented + enveloped) — the decoded app payload only arrives via
            // `channel_message_received`. Drop the other transport's events so
            // the app never sees raw wire bytes (channel mode) or duplicate
            // channel payloads (plain mode).
            match (use_channels, event.event_type()) {
                (true, "message_received") => return,
                (false, "channel_message_received") => return,
                _ => {}
            }
            let Some(item) = ({
                let mut m = match map_for_cb.lock() {
                    Ok(g) => g,
                    Err(e) => {
                        error!("mapper mutex poisoned: {e}");
                        return;
                    }
                };
                m(event)
            }) else {
                return;
            };
            let mut guard = match subs_for_cb.lock() {
                Ok(g) => g,
                Err(e) => {
                    error!("subscriber mutex poisoned: {e}");
                    return;
                }
            };
            guard.retain(|tx| match tx.try_send(item.clone()) {
                Ok(()) => true,
                Err(crossbeam_channel::TrySendError::Full(_)) => true,
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => false,
            });
        };
        node.set_event_callback(event_closure);

        if let Err(e) = node.start() {
            let _ = ready_tx.send(Err(DeliveryError::StartupFailed(e)));
            return;
        }
        info!(
            "logos-delivery node started (preset={}, transport={}, sender_id={})",
            cfg.preset,
            if use_channels { "sds-channels" } else { "plain" },
            sender_id,
        );

        // FIXME: This unconditional sleep is a stand-in for proper
        // peer-connectivity detection. The right approach is to listen for a
        // `peer_connected` (or equivalent status-change) event from the node
        // callback and only proceed once at least one peer is reachable,
        // falling back to a configurable timeout. logos-delivery would need to
        // surface such an event via its callback mechanism for this to work.
        thread::sleep(Duration::from_secs(3));

        let _ = ready_tx.send(Ok(()));

        // Share the node with detached store-catch-up threads. Arc also makes
        // teardown safe: the node's Drop (stop+destroy) only runs once the loop
        // AND any in-flight catch-up thread have released their handle, so a
        // catch-up store_query can never race the async destroy.
        let node = Arc::new(node);

        // #211: the receiver's filter subscription goes dormant on mobile (NAT /
        // idle / screen-off), so inbound messages pile up in the store and only
        // surface when the user SENDS (a lightpush revives the connection). Fix:
        // PULL from the store periodically — every CATCHUP_TICK, for every active
        // topic — so missed messages arrive WITHOUT the user having to send (a store
        // query doesn't depend on the filter subscription being alive). Catch-up
        // still ALSO fires on (re)subscribe. Per-topic timestamps + a minimum
        // interval replace the old once-per-session guard while still breaking the
        // replay→re-subscribe→catch-up feedback loop the guard prevented (#228).
        const CATCHUP_TICK: Duration = Duration::from_secs(20);
        // Never re-pull a topic more often than this — debounces subscribe storms
        // (incl. replay-driven re-subscribes) and caps store-query load.
        const CATCHUP_MIN_INTERVAL_NS: u64 = 18 * 1_000_000_000;
        let now_ns = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        };
        // topic -> wall-clock (ns) of its last catch-up start (absent = never).
        let mut last_catchup: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        // Topics currently subscribed (delivery active). A pause unsubscribes every
        // topic, so this empties and the periodic pull stops while "Logos off".
        let mut active_topics: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        // #211: content hashes of messages already replayed by a store catch-up
        // this session. The periodic pull re-queries an overlapping window every
        // tick, so without this it would re-feed the same (already-decrypted or
        // own) messages to the lib every ~20s — the benign but noisy "cannot
        // decrypt own messages" churn. Shared with the detached catch-up threads.
        let seen_hashes: Arc<Mutex<std::collections::HashSet<u64>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));

        loop {
            let cmd = match out_rx.recv_timeout(CATCHUP_TICK) {
                Ok(cmd) => cmd,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    // Periodic store pull for every active topic due for a refresh.
                    let now = now_ns();
                    let due: Vec<String> = active_topics
                        .iter()
                        .filter(|t| {
                            last_catchup.get(*t).map_or(true, |&last| {
                                now.saturating_sub(last) >= CATCHUP_MIN_INTERVAL_NS
                            })
                        })
                        .cloned()
                        .collect();
                    for topic in due {
                        let start_ns =
                            Self::catchup_start_ns(last_catchup.get(&topic).copied(), now);
                        last_catchup.insert(topic.clone(), now);
                        let node = node.clone();
                        let subscribers = subscribers.clone();
                        let map = map.clone();
                        let store_peer = store_peer.clone();
                        let seen = seen_hashes.clone();
                        thread::spawn(move || {
                            Self::store_catch_up(
                                &node, &store_peer, &topic, start_ns, &subscribers, &map, &seen,
                            );
                        });
                    }
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            // #292: CatchupNow — force an immediate store pull on every active topic,
            // bypassing the periodic tick AND the debounce (called on app foreground so
            // reactions/messages that arrived while the node was frozen surface at once
            // instead of on the next ~20s tick). Same spawn as the periodic path.
            if matches!(cmd.op, NodeOp::CatchupNow) {
                let now = now_ns();
                let topics: Vec<String> = active_topics.iter().cloned().collect();
                info!(topic_count = topics.len(), "delivery catchup_now");
                for topic in topics {
                    let start_ns =
                        Self::catchup_start_ns(last_catchup.get(&topic).copied(), now);
                    last_catchup.insert(topic.clone(), now);
                    let node = node.clone();
                    let subscribers = subscribers.clone();
                    let map = map.clone();
                    let store_peer = store_peer.clone();
                    let seen = seen_hashes.clone();
                    thread::spawn(move || {
                        Self::store_catch_up(
                            &node, &store_peer, &topic, start_ns, &subscribers, &map, &seen,
                        );
                    });
                }
                let _ = cmd.reply.try_send(Ok(()));
                continue;
            }
            // Track the active-topic set so the periodic pull knows what to refresh.
            match &cmd.op {
                NodeOp::Subscribe(t) => {
                    active_topics.insert(t.clone());
                }
                NodeOp::Unsubscribe(t) => {
                    active_topics.remove(t);
                }
                _ => {}
            }
            // A (re)subscribe triggers catch-up too, debounced by the min interval so
            // a replay-driven re-subscribe can't feedback-loop (#228).
            let catch_up_topic = match &cmd.op {
                NodeOp::Subscribe(t) => {
                    let now = now_ns();
                    let due = last_catchup.get(t).map_or(true, |&last| {
                        now.saturating_sub(last) >= CATCHUP_MIN_INTERVAL_NS
                    });
                    if due {
                        Some((t.clone(), Self::catchup_start_ns(last_catchup.get(t).copied(), now)))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let result = if use_channels {
                // ── SDS reliable-channel path (channelId == content_topic) ──
                //
                // A reliable channel does NOT subscribe to Waku itself — its
                // ingress listener filters the node's existing
                // `MessageReceivedEvent` broker stream by content topic. So the
                // node must ALSO hold a plain messaging subscription for the
                // topic, or nothing ever reaches the channel. `ensure` wires
                // both: the Waku subscription (feeds the broker) + the SDS
                // channel (unwraps/repairs). Idempotent.
                //
                // `strict_sub` surfaces a subscribe failure on the explicit
                // Subscribe op but tolerates it on the publish path (a repeat
                // subscribe may already be active).
                let ensure = |topic: &str, strict_sub: bool| -> Result<(), String> {
                    if let Err(e) = node.subscribe(topic) {
                        if strict_sub {
                            return Err(e);
                        }
                    }
                    node.channel_create(topic, topic, &sender_id)
                        .map(|_| ())
                        .or_else(|e| {
                            if e.contains("already exists") {
                                Ok(())
                            } else {
                                Err(e)
                            }
                        })
                };
                match cmd.op {
                    NodeOp::Subscribe(topic) => {
                        ensure(&topic, true).map_err(DeliveryError::SubscribeFailed)
                    }
                    NodeOp::Unsubscribe(topic) => {
                        let _ = node.channel_close(&topic);
                        node.unsubscribe(&topic)
                            .map_err(DeliveryError::UnsubscribeFailed)
                    }
                    NodeOp::Publish {
                        content_topic,
                        payload,
                    } => match ensure(&content_topic, false) {
                        Ok(()) => {
                            let msg = ChannelMessage {
                                payload: BASE64.encode(&payload),
                                ephemeral: false,
                            };
                            match serde_json::to_string(&msg) {
                                Ok(json) => node
                                    .channel_send(&content_topic, &json)
                                    .map(|_| ())
                                    .map_err(DeliveryError::PublishFailed),
                                Err(e) => Err(DeliveryError::PublishFailed(e.to_string())),
                            }
                        }
                        Err(e) => Err(DeliveryError::PublishFailed(e)),
                    },
                    // #292: CatchupNow is handled + `continue`d before this match.
                    NodeOp::CatchupNow => unreachable!("CatchupNow handled before op execution"),
                }
            } else {
                // ── Plain relay/filter path (no backfill) ──
                match cmd.op {
                    NodeOp::Subscribe(topic) => node
                        .subscribe(&topic)
                        .map_err(DeliveryError::SubscribeFailed),
                    NodeOp::Unsubscribe(topic) => node
                        .unsubscribe(&topic)
                        .map_err(DeliveryError::UnsubscribeFailed),
                    NodeOp::Publish {
                        content_topic,
                        payload,
                    } => {
                        let msg = WakuMessage {
                            content_topic,
                            payload: BASE64.encode(&payload),
                            ephemeral: false,
                        };
                        match serde_json::to_string(&msg) {
                            Ok(json) => node
                                .send(&json)
                                .map(|_| ())
                                .map_err(DeliveryError::PublishFailed),
                            Err(e) => Err(DeliveryError::PublishFailed(e.to_string())),
                        }
                    }
                    // #292: CatchupNow is handled + `continue`d before this match.
                    NodeOp::CatchupNow => unreachable!("CatchupNow handled before op execution"),
                }
            };
            // Ack the caller BEFORE catch-up so the subscribe returns promptly;
            // the catch-up then runs (serially) on this node thread.
            let ok = result.is_ok();
            let _ = cmd.reply.try_send(result);
            if ok {
                if let Some((topic, start_ns)) = catch_up_topic {
                    last_catchup.insert(topic.clone(), now_ns());
                    // Detach: catch-up must not block the command loop (the first,
                    // inbox subscribe can wait on the store peer connection).
                    let node = node.clone();
                    let subscribers = subscribers.clone();
                    let map = map.clone();
                    let store_peer = store_peer.clone();
                    let seen = seen_hashes.clone();
                    thread::spawn(move || {
                        Self::store_catch_up(
                            &node, &store_peer, &topic, start_ns, &subscribers, &map, &seen,
                        );
                    });
                }
            }
        }

        info!("logos-node command loop finished");
    }

    /// #211: the store look-back start (ns) for a topic — a full 30-day sweep the
    /// first time (`last == None`), else incremental from the last catch-up minus a
    /// margin, floored at 30 days (the store peer's retention bound). Keeps the
    /// periodic re-pull from re-replaying 30 days of history every tick.
    fn catchup_start_ns(last: Option<u64>, now: u64) -> u64 {
        const DAY_NS: u64 = 24 * 3600 * 1_000_000_000;
        const MARGIN_NS: u64 = 60 * 1_000_000_000;
        let floor = now.saturating_sub(30 * DAY_NS);
        match last {
            None => floor,
            Some(t) => t.saturating_sub(MARGIN_NS).max(floor),
        }
    }

    /// Replay history for `content_topic` from the store `peer` over the window
    /// [`start_ns`, now] so a client whose filter subscription was dormant still
    /// receives what it missed (#228 missed-welcome catch-up; #211 periodic pull).
    /// Best-effort — never fails the caller. Runs on a detached thread; each
    /// recovered message is fed through the SAME mapper + inbound fan-out as a live
    /// message, so MLS de-dupes replays and an already-seen message is benign.
    fn store_catch_up<F>(
        node: &LogosNodeCtx,
        peer: &str,
        content_topic: &str,
        start_ns: u64,
        subscribers: &SubscriberList<T>,
        map: &Arc<Mutex<F>>,
        seen: &Arc<Mutex<std::collections::HashSet<u64>>>,
    ) where
        T: Clone,
        F: FnMut(WakuEvent) -> Option<T>,
    {
        use std::hash::{Hash, Hasher};
        if peer.is_empty() {
            return; // preset/fleet mode has no designated store peer
        }
        use std::time::{SystemTime, UNIX_EPOCH};
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        // #211: [start_ns, end_ns] window — start supplied by the caller (30-day
        // sweep on first catch-up, incremental on periodic re-pulls).
        let end_ns = now_ns.saturating_add(3600 * 1_000_000_000);
        // PROVEN on-device (2026-07-26): query by contentTopics only (NO
        // pubsubTopic — that filter silently returns 0) plus a time window.
        let query = serde_json::json!({
            "requestId": new_request_id(),
            "includeData": true,
            "contentTopics": [content_topic],
            "timeStart": start_ns,
            "timeEnd": end_ns,
            "paginationLimit": 50,
            "paginationForward": false,
        })
        .to_string();

        // One retry: the first subscribe can land before the store peer connection
        // is fully up; the 15s request timeout usually absorbs the dial.
        let mut resp = None;
        for attempt in 0..2 {
            match node.store_query(&query, peer, 15_000) {
                Ok(r) => {
                    resp = Some(r);
                    break;
                }
                Err(e) => {
                    debug!("store catch-up query failed (attempt {attempt}): {e}");
                    if attempt == 0 {
                        thread::sleep(Duration::from_secs(3));
                    }
                }
            }
        }
        let Some(resp) = resp else { return };
        let parsed: StoreResponse = match serde_json::from_str(&resp) {
            Ok(p) => p,
            Err(e) => {
                debug!("store catch-up parse failed: {e}");
                return;
            }
        };
        if parsed.status_code != Some(200) {
            debug!("store catch-up non-200: {:?}", parsed.status_code);
            return;
        }
        let messages = parsed.messages.unwrap_or_default();
        let mut replayed = 0usize;
        for entry in messages {
            let Some(m) = entry.message else { continue };
            let (Some(ct), Some(payload)) = (m.content_topic, m.payload) else {
                continue;
            };
            // #211: skip a message this session's catch-up already replayed, so the
            // overlapping re-query window doesn't re-feed it to the lib every tick.
            // Key on (topic, raw payload) — dedup before decode, cheap + exact.
            let key = {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                ct.hash(&mut h);
                match &payload {
                    WakuPayload::Base64(s) => s.hash(&mut h),
                    WakuPayload::Bytes(b) => b.hash(&mut h),
                }
                h.finish()
            };
            match seen.lock() {
                Ok(mut g) => {
                    if !g.insert(key) {
                        continue; // already replayed this session
                    }
                }
                Err(_) => return,
            }
            // Rebuild a plain message-received event and run it through the SAME
            // mapper the live callback uses (content-topic filter + payload
            // decode), then fan out to the inbound queue like a live message.
            let event = WakuEvent {
                event_type: "message_received".to_string(),
                message: Some(ReceivedMessage {
                    content_topic: ct,
                    payload,
                }),
                channel_id: None,
                payload: None,
            };
            let item = {
                let mut m = match map.lock() {
                    Ok(g) => g,
                    Err(_) => return,
                };
                m(event)
            };
            let Some(item) = item else { continue };
            let mut guard = match subscribers.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            guard.retain(|tx| match tx.try_send(item.clone()) {
                Ok(()) => true,
                Err(crossbeam_channel::TrySendError::Full(_)) => true,
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => false,
            });
            replayed += 1;
        }
        if replayed > 0 {
            info!("store catch-up: replayed {replayed} message(s) for {content_topic}");
        }
    }
}
