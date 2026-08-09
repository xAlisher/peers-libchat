//! Raw FFI declarations matching liblogosdelivery.h (trampoline pattern).
//!
//! No `#[link]` attribute — build.rs handles linking to liblogosdelivery.
#![allow(unused)]

use std::os::raw::{c_char, c_int, c_void};
use std::slice;

pub const RET_OK: i32 = 0;

pub type FFICallBack = unsafe extern "C" fn(c_int, *const c_char, usize, *const c_void);

unsafe extern "C" {
    pub fn logosdelivery_create_node(
        config_json: *const c_char,
        cb: FFICallBack,
        user_data: *const c_void,
    ) -> *mut c_void;

    pub fn logosdelivery_start_node(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
    ) -> c_int;

    pub fn logosdelivery_stop_node(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
    ) -> c_int;

    pub fn logosdelivery_destroy(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
    ) -> c_int;

    pub fn logosdelivery_subscribe(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        content_topic: *const c_char,
    ) -> c_int;

    pub fn logosdelivery_unsubscribe(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        content_topic: *const c_char,
    ) -> c_int;

    /// `message_json`: `{"contentTopic": "...", "payload": "<base64>", "ephemeral": false}`
    pub fn logosdelivery_send(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        message_json: *const c_char,
    ) -> c_int;

    pub fn logosdelivery_set_event_callback(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
    );

    pub fn logosdelivery_get_node_info(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        node_info_id: *const c_char,
    ) -> c_int;

    /// nwaku historical store query (libwaku's raw `waku_store_query`, exported by
    /// the same .so). `json_query` is a **camelCase** store query, e.g.
    /// `{"requestId":"..","includeData":true,"contentTopics":["/logos-chat/1/../proto"],
    /// "timeStart":<ns>,"timeEnd":<ns>,"paginationLimit":50,"paginationForward":false}`.
    /// `peer_addr` is the store peer multiaddr to query; `timeout_ms` the request
    /// timeout. The response JSON (`{"statusCode":200,"messages":[{"message":{payload,
    /// contentTopic,..}}]}`) is delivered to `cb`.
    ///
    /// PROVEN on-device (2026-07-26): a `pubsubTopic` filter silently returns 0 —
    /// query by `contentTopics` only (the node autoshards) plus a `timeStart`/`timeEnd`
    /// window. Used for missed-welcome catch-up (#228).
    pub fn waku_store_query(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        json_query: *const c_char,
        peer_addr: *const c_char,
        timeout_ms: c_int,
    ) -> c_int;

    // ── SDS reliable channels ──────────────────────────────────────────────
    //
    // Backed by `reliable_channel.nim` + sds-0.3.0 (causal history, missingDeps,
    // sender-driven retransmission = automatic missed-message repair). Creating a
    // channel subscribes its `content_topic` and routes received/repaired messages
    // to a `channel_message_received` event.

    /// Create (or restore) a reliable channel. `channel_id` is a free-form string
    /// key; `content_topic` is the Waku content topic the channel rides on;
    /// `sender_id` identifies this participant for SDS (must be NON-EMPTY, or
    /// repair participation is disabled). Returns the channel id on success.
    pub fn logosdelivery_channel_create(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        channel_id: *const c_char,
        content_topic: *const c_char,
        sender_id: *const c_char,
    ) -> c_int;

    /// Send on a reliable channel. `message_json`: `{"payload":"<base64>","ephemeral":false}`
    /// (no contentTopic — the channel already owns it). Returns the request id.
    pub fn logosdelivery_channel_send(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        channel_id: *const c_char,
        message_json: *const c_char,
    ) -> c_int;

    /// Close a reliable channel. Persisted SDS state survives (re-create restores).
    pub fn logosdelivery_channel_close(
        ctx: *mut c_void,
        cb: FFICallBack,
        user_data: *const c_void,
        channel_id: *const c_char,
    ) -> c_int;
}

// ── Trampoline ───────────────────────────────────────────────────────────────

pub unsafe extern "C" fn trampoline<C>(
    return_val: c_int,
    buffer: *const c_char,
    buffer_len: usize,
    data: *const c_void,
) where
    C: FnMut(i32, &str),
{
    if data.is_null() {
        return;
    }
    let closure = unsafe { &mut *(data as *mut C) };
    if buffer.is_null() || buffer_len == 0 {
        closure(return_val, "");
        return;
    }
    let bytes = unsafe { slice::from_raw_parts(buffer as *const u8, buffer_len) };
    let s = String::from_utf8_lossy(bytes);
    closure(return_val, &s);
}

pub fn get_trampoline<C>(_: &C) -> FFICallBack
where
    C: FnMut(i32, &str),
{
    trampoline::<C>
}
