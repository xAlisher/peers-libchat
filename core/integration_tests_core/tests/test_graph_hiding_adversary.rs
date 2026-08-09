//! #graph-hiding Phase 1b — ADVERSARY test for the sealed-envelope / graph-hiding
//! security property.
//!
//! Threat model: an honest-but-curious delivery node sees exactly what is published
//! to the delivery layer — for every message, the `content_topic` (== the
//! `delivery_address`) and the raw envelope `payload` bytes. It does NOT hold any
//! client's MLS keys or seal keys. The claim under test is the NEGATIVE one:
//! from (content_topic, payload) alone the node CANNOT recover the conversation
//! graph.
//!
//! We drive real conversations through the in-process `LocalBroadcaster`, capture
//! EVERY published `(content_topic, payload)` pair via `all_published()` (the exact
//! node's-eye view — independent of any consumer's cursor/subscription/self-echo
//! filter), decode each `EnvelopeV1` with `prost`, and assert the four properties
//! plus a positive control proving the byte-search is not vacuous.
//!
//! What this DOES prove: the node cannot map wire traffic to real conversations
//! from the topic, the conversation_hint, or the sealed payload contents.
//! What this does NOT address: timing / traffic-analysis correlation, message-size
//! side channels, or the invite/inbox rendezvous bootstrap path (which rides a
//! per-recipient inbox topic, out of scope here — see the report notes).

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::TestHarness;
use prost::Message as _;
use tracing::info;

/// The single global content-topic every GroupV1/DirectV1 conversation shares.
/// (Mirrors `GLOBAL_TOPIC` in core/conversations/src/conversation/group_v1.rs;
/// the test asserts against the literal so a change to the constant is caught.)
const GLOBAL_TOPIC: &str = "peers-global-v1";

/// True iff `needle` occurs as a contiguous byte-subsequence of `haystack`.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Case-insensitive ASCII substring search (for the hex form of the group id).
fn contains_ascii_ci(haystack: &[u8], needle: &str) -> bool {
    let hay = haystack.to_ascii_lowercase();
    let need = needle.to_ascii_lowercase().into_bytes();
    contains_bytes(&hay, &need)
}

/// Assert the raw group id (both its raw bytes and its ASCII hex, case-insensitive)
/// does NOT appear anywhere in `wire`.
fn assert_group_id_absent(wire: &[u8], gid_raw: &[u8], gid_hex: &str, ctx: &str) {
    assert!(
        !contains_bytes(wire, gid_raw),
        "LEAK: raw group_id bytes appear in published wire bytes ({ctx})"
    );
    assert!(
        !contains_ascii_ci(wire, gid_hex),
        "LEAK: group_id hex appears in published wire bytes ({ctx})"
    );
    // Also guard against the hex being carried uppercase.
    assert!(
        !contains_ascii_ci(wire, &gid_hex.to_ascii_uppercase()),
        "LEAK: group_id hex (uppercase) appears in published wire bytes ({ctx})"
    );
}

#[test]
fn adversary_cannot_recover_conversation_graph() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    // ---- POSITIVE CONTROL (make the suite trustworthy) --------------------
    // Prove the byte-search WOULD catch a leak, so an "absent" assertion later
    // is not vacuous. We inject a known group-id into a synthetic envelope and
    // confirm every search variant finds it.
    {
        let gid_raw: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        let gid_hex = hex::encode(gid_raw); // "deadbeef01020304"
        let leaky = EnvelopeV1 {
            conversation_hint: gid_hex.clone(), // a node that DID leak the id here
            salt: 0,
            payload: {
                let mut p = b"prefix".to_vec();
                p.extend_from_slice(gid_raw); // ...and in the (unsealed) payload
                p.into()
            },
        };
        let leaky_wire = leaky.encode_to_vec();
        assert!(
            contains_bytes(&leaky_wire, gid_raw),
            "positive control: raw-byte search must find an embedded group_id"
        );
        assert!(
            contains_ascii_ci(&leaky_wire, &gid_hex),
            "positive control: hex search must find an embedded group_id hex"
        );
        assert!(
            contains_ascii_ci(&leaky_wire, &gid_hex.to_ascii_uppercase()),
            "positive control: hex search must be case-insensitive"
        );
        // And confirm the detector is not a constant-true: a random id it does
        // NOT contain must NOT be found.
        assert!(
            !contains_bytes(&leaky_wire, &[0xAA; 16]),
            "positive control: search must not report a false positive"
        );
        info!("positive control passed: byte-search detects an injected group_id");
    }

    // ---- Two distinct conversations for the SAME sending client -----------
    let mut harness = TestHarness::<3>::new(|_, _| {});

    let raya_addr = harness.raya().addr();
    let pax_addr = harness.pax().addr();

    // Convo A: a 1:1 (DirectV1) Saro <-> Raya.
    let convo_a = harness
        .saro()
        .create_direct_convo_v1(&[&raya_addr])
        .expect("saro create direct convo A");
    harness.process_until_label("raya join A", |h| h.raya().convo_count() == 1);

    // Convo B: a named group (GroupV1) Saro + Pax.
    let convo_b = harness
        .saro()
        .create_group_convo_v1(&[&pax_addr], "grp", "desc")
        .expect("saro create group convo B");
    harness.process_until_label("pax join B", |h| h.pax().convo_count() == 1);

    // convo_id == hex(mls_group.group_id()) — the value the node must NOT be able
    // to recover from the wire. These are what a real test/app knows per convo.
    assert_ne!(convo_a, convo_b, "the two conversations must have distinct ids");
    let gid_a_raw = hex::decode(&convo_a).expect("convo_a is hex(group_id)");
    let gid_b_raw = hex::decode(&convo_b).expect("convo_b is hex(group_id)");
    assert_ne!(gid_a_raw, gid_b_raw, "the two group_ids must differ");

    // Settle both convos with a warm-up so they are fully established, then verify
    // real delivery works (this is a genuine, functioning graph — not a stub).
    harness.saro().send_content(&convo_a, b"warm-a").expect("send warm A");
    harness.saro().send_content(&convo_b, b"warm-b").expect("send warm B");
    harness.process_until(|h| {
        h.raya().check(&convo_a, b"warm-a") && h.pax().check(&convo_b, b"warm-b")
    });

    // ---- Capture the node's-eye view, isolating each convo's app message ----
    // Snapshot the published-count, send ONE app message on A, then ONE on B, with
    // no intervening processing, so the newly-appended global-topic envelopes are
    // exactly Saro's two application messages — one per conversation. This lets us
    // tie a captured hint to a known convo_id.
    let base = harness.saro().ds().all_published().len();

    harness.saro().send_content(&convo_a, b"secret-to-A").expect("send A");
    let after_a = harness.saro().ds().all_published().len();

    harness.saro().send_content(&convo_b, b"secret-to-B").expect("send B");
    let all = harness.saro().ds().all_published();
    let after_b = all.len();

    // Exactly one new published envelope per send (send_content publishes one
    // sealed app message; no commit/welcome on this path).
    assert_eq!(after_a - base, 1, "one wire message for the A send");
    assert_eq!(after_b - after_a, 1, "one wire message for the B send");

    let (topic_a, wire_a) = all[base].clone();
    let (topic_b, wire_b) = all[after_a].clone();
    let env_a = EnvelopeV1::decode(wire_a.as_slice()).expect("decode envelope A");
    let env_b = EnvelopeV1::decode(wire_b.as_slice()).expect("decode envelope B");
    let hint_a = env_a.conversation_hint.clone();
    let hint_b = env_b.conversation_hint.clone();

    // ===================== PROPERTY 1: SINGLE TOPIC ========================
    // Every conversation message rides the ONE global content-topic — there is no
    // per-conversation topic selector. We check both isolated app messages AND the
    // full population of conversation-layer messages (the commit published during
    // group setup also rides the sealed global path).
    assert_eq!(topic_a, GLOBAL_TOPIC, "A app message must ride the global topic");
    assert_eq!(topic_b, GLOBAL_TOPIC, "B app message must ride the global topic");

    // The legacy per-conversation delivery address (Blake2b6("delivery_addr|"||id))
    // must NEVER appear as a topic — proving there is no per-convo topic selector.
    for id in [&convo_a, &convo_b] {
        let legacy = legacy_per_convo_topic(id);
        assert!(
            all.iter().all(|(t, _)| *t != legacy),
            "a per-conversation topic ({legacy}) must never appear on the wire"
        );
        // Nor may the raw convo_id/group_id hex ever be used as a topic.
        assert!(
            all.iter().all(|(t, _)| t != id),
            "the convo_id must never appear as a topic"
        );
    }

    // Report the full set of topics seen (global conversation topic + any
    // per-recipient inbox topics from the bootstrap/invite path).
    let mut topics: Vec<String> = all.iter().map(|(t, _)| t.clone()).collect();
    topics.sort();
    topics.dedup();
    info!(?topics, "all content-topics observed on the wire");
    assert!(
        topics.contains(&GLOBAL_TOPIC.to_string()),
        "the global conversation topic must be present"
    );

    // ============ PROPERTY 2: NO CLEARTEXT CONVO ID IN THE HINT ============
    assert_ne!(
        hint_a, convo_a,
        "conversation_hint (A) must NOT equal the convo_id (= hex group_id)"
    );
    assert_ne!(
        hint_b, convo_b,
        "conversation_hint (B) must NOT equal the convo_id (= hex group_id)"
    );
    // The hint must not even contain the group id as a substring.
    assert!(
        !contains_ascii_ci(hint_a.as_bytes(), &convo_a),
        "conversation_hint (A) must not contain the group_id hex"
    );
    assert!(
        !contains_ascii_ci(hint_b.as_bytes(), &convo_b),
        "conversation_hint (B) must not contain the group_id hex"
    );

    // ============ PROPERTY 3: NO GROUP ID ANYWHERE ON THE WIRE =============
    // Search EVERY published envelope's raw bytes for BOTH group_ids (raw + hex,
    // case-insensitive). The MLS framing carries the group_id in cleartext; if the
    // outer seal failed to hide it, it would surface here.
    for (i, (topic, wire)) in all.iter().enumerate() {
        assert_group_id_absent(wire, &gid_a_raw, &convo_a, &format!("msg#{i} topic={topic} vs A"));
        assert_group_id_absent(wire, &gid_b_raw, &convo_b, &format!("msg#{i} topic={topic} vs B"));
    }

    // ================ PROPERTY 4: UNLINKABILITY ACROSS CONVOS ==============
    // Distinct conversations from the SAME sender produce distinct opaque hints,
    // and grouping the wire by (topic, hint) yields only opaque buckets that
    // cannot be mapped to a real group_id (follows from #2 + #3).
    assert_ne!(
        hint_a, hint_b,
        "two distinct conversations must publish distinct conversation_hints"
    );

    // A node bucketing all conversation-layer (global-topic) traffic by hint sees
    // only opaque route-tags; none equals or contains either group_id.
    let mut buckets: Vec<String> = all
        .iter()
        .filter(|(t, _)| t == GLOBAL_TOPIC)
        .filter_map(|(_, w)| EnvelopeV1::decode(w.as_slice()).ok())
        .map(|e| e.conversation_hint)
        .collect();
    buckets.sort();
    buckets.dedup();
    info!(bucket_count = buckets.len(), ?buckets, "opaque (topic,hint) buckets on global topic");
    assert!(
        buckets.len() >= 2,
        "at least two opaque buckets expected (one per conversation)"
    );
    for b in &buckets {
        assert_ne!(*b, convo_a, "no opaque bucket may equal a real group_id (A)");
        assert_ne!(*b, convo_b, "no opaque bucket may equal a real group_id (B)");
    }

    // ---- Non-vacuity on REAL data: the search operates on live wire bytes ---
    // The decoded hint we assert-absent-of-group-id IS itself present in the raw
    // published envelope — proving Property 3's search runs over real content, not
    // an empty buffer.
    assert!(
        contains_ascii_ci(&wire_a, &hint_a),
        "sanity: the decoded hint must be found inside its own raw envelope"
    );

    // ---- Byte-level evidence for a human reviewer -------------------------
    info!("================ BYTE-LEVEL EVIDENCE (convo A) ================");
    info!(content_topic = %topic_a, "content_topic the node sees");
    info!(convo_id = %convo_a, "convo_id (= hex group_id) the node must NOT recover");
    info!(conversation_hint = %hint_a, "conversation_hint (opaque route_tag) on the wire");
    info!(
        payload_len = env_a.payload.len(),
        payload_prefix = %hex::encode(&env_a.payload[..env_a.payload.len().min(24)]),
        "sealed payload (ChaCha20-Poly1305: [12B nonce][ciphertext]) — pseudorandom"
    );
    info!(
        group_id_raw_present = contains_bytes(&wire_a, &gid_a_raw),
        group_id_hex_present = contains_ascii_ci(&wire_a, &convo_a),
        "group_id absence in the full published envelope A"
    );
    info!("==============================================================");

    println!("ADVERSARY EVIDENCE (convo A)");
    println!("  content_topic       = {topic_a}");
    println!("  convo_id (group_id) = {convo_a}");
    println!("  conversation_hint   = {hint_a}");
    println!("  hint == convo_id?     {}", hint_a == convo_a);
    println!(
        "  group_id raw in wire? {}",
        contains_bytes(&wire_a, &gid_a_raw)
    );
    println!(
        "  group_id hex in wire? {}",
        contains_ascii_ci(&wire_a, &convo_a)
    );
    println!("  sealed payload len  = {}", env_a.payload.len());
    println!(
        "  sealed payload[..24]= {}",
        hex::encode(&env_a.payload[..env_a.payload.len().min(24)])
    );
    println!("  --- convo B ---");
    println!("  convo_id (group_id) = {convo_b}");
    println!("  conversation_hint   = {hint_b}");
    println!("  hint_a == hint_b?     {}", hint_a == hint_b);
}

/// Reproduces `GroupV1Convo::delivery_address_from_id` (the LEGACY per-conversation
/// delivery address that Phase 1b replaced with the single global topic), so the
/// test can assert it NEVER appears on the wire. Kept in sync by construction:
/// Blake2b-48("delivery_addr|" || convo_id), hex-encoded.
fn legacy_per_convo_topic(convo_id: &str) -> String {
    use blake2::digest::consts::U6;
    use blake2::{Blake2b, Digest};
    let hash = Blake2b::<U6>::new()
        .chain_update("delivery_addr|")
        .chain_update(convo_id)
        .finalize();
    hex::encode(hash)
}
