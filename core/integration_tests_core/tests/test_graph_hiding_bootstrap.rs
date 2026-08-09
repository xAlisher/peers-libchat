//! #graph-hiding Phase 1b — BOOTSTRAP / invite-path wire analysis.
//!
//! The adversary test covers steady-state application messages. This test extends the
//! same honest-but-curious node model to the GROUP-CREATION + Welcome/invite flow, and
//! makes two claims — one positive, one an HONEST disclosure of a residual leak:
//!
//!   POSITIVE: across the entire bootstrap (create group -> Welcome to Raya, add member
//!   -> Welcome to Pax, plus the sealed commits on the global topic) the raw group_id
//!   (bytes AND hex, case-insensitive) never appears anywhere on the wire. The MLS
//!   Welcome encrypts its GroupInfo, so the group_id is not exposed even at join time.
//!
//!   RESIDUAL (disclosed, not hidden): the invite rides a per-recipient INBOX topic
//!   `delivery_address_for(recipient)` and carries `conversation_hint =
//!   conversation_id_for(recipient)` — BOTH deterministic functions of the RECIPIENT's
//!   signer id alone. So a node CAN observe "someone is inviting <this recipient>"
//!   (who-is-being-invited linkability), keyed to the recipient. It still cannot learn
//!   WHICH group (group_id absent) nor WHO the inviter is (no sender field on the wire).
//!   We assert this residual explicitly so the boundary is pinned by a test, not prose.

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::TestHarness;
use prost::Message as _;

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

/// Reproduces `inbox_v2::delivery_address_for` (the per-recipient inbox topic):
/// Blake2b-32 (U4) of "InboxV2|" || "delivery_address|" || recipient_id, hex-encoded.
fn inbox_delivery_address(id: &str) -> String {
    use blake2::digest::consts::U4;
    use blake2::{Blake2b, Digest};
    let h = Blake2b::<U4>::new()
        .chain_update("InboxV2|")
        .chain_update("delivery_address|")
        .chain_update(id)
        .finalize();
    hex::encode(h)
}

/// Reproduces `inbox_v2::conversation_id_for` (the inbox-frame hint):
/// Blake2b-48 (U6) of "InboxV2|" || "conversation_id|" || recipient_id, hex-encoded.
fn inbox_conversation_id(id: &str) -> String {
    use blake2::digest::consts::U6;
    use blake2::{Blake2b, Digest};
    let h = Blake2b::<U6>::new()
        .chain_update("InboxV2|")
        .chain_update("conversation_id|")
        .chain_update(id)
        .finalize();
    hex::encode(h)
}

#[test]
fn bootstrap_and_invite_path_do_not_leak_group_id() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<3>::new(|_, _| {});
    let raya_addr = harness.raya().addr();
    let pax_addr = harness.pax().addr();

    // Full bootstrap: create a named group (Welcome -> Raya), then add Pax
    // (Welcome -> Pax). Both a create-time and an add-time invite are exercised.
    let convo = harness
        .saro()
        .create_group_convo_v1(&[&raya_addr], "grp", "desc")
        .expect("saro create group");
    harness.process_until_label("raya join", |h| h.raya().convo_count() == 1);
    harness
        .saro()
        .group_add_member(&convo, &[&pax_addr])
        .expect("saro add pax");
    harness.process_until_label("pax join", |h| h.pax().convo_count() == 1);

    let gid_raw = hex::decode(&convo).expect("convo_id is hex(group_id)");

    // Snapshot everything the node saw during bootstrap.
    let all = harness.saro().ds().all_published();
    assert!(!all.is_empty(), "bootstrap must have published wire traffic");

    // ===================== POSITIVE: NO GROUP ID ON THE WIRE ===============
    // Search EVERY published envelope — including the two Welcome/invite frames on
    // the inbox topics — for the group_id (raw + hex, both cases).
    for (i, (topic, wire)) in all.iter().enumerate() {
        assert!(
            !contains_bytes(wire, &gid_raw),
            "LEAK: raw group_id bytes appear in bootstrap msg #{i} (topic={topic})"
        );
        assert!(
            !contains_ascii_ci(wire, &convo),
            "LEAK: group_id hex appears in bootstrap msg #{i} (topic={topic})"
        );
        assert!(
            !contains_ascii_ci(wire, &convo.to_ascii_uppercase()),
            "LEAK: group_id hex (uppercase) appears in bootstrap msg #{i} (topic={topic})"
        );
    }

    // Enumerate the topics the node saw.
    let mut topics: Vec<String> = all.iter().map(|(t, _)| t.clone()).collect();
    topics.sort();
    topics.dedup();

    // The global conversation topic (sealed commits) must be present...
    assert!(
        topics.contains(&GLOBAL_TOPIC.to_string()),
        "the global conversation topic must appear (sealed commits ride it)"
    );

    // ===================== RESIDUAL: PER-RECIPIENT INBOX TOPICS ============
    // Both invitees' deterministic inbox topics MUST be present — this is the
    // disclosed residual: the node sees a frame addressed to each recipient's inbox.
    let raya_inbox = inbox_delivery_address(raya_addr.as_str());
    let pax_inbox = inbox_delivery_address(pax_addr.as_str());
    assert!(
        topics.contains(&raya_inbox),
        "Raya's create-time Welcome must ride her deterministic inbox topic ({raya_inbox})"
    );
    assert!(
        topics.contains(&pax_inbox),
        "Pax's add-time Welcome must ride his deterministic inbox topic ({pax_inbox})"
    );

    // The inbox topic is a pure function of the recipient's id — NOT of the group.
    assert_ne!(raya_inbox, convo, "an inbox topic must not equal the group_id");
    assert_ne!(pax_inbox, convo, "an inbox topic must not equal the group_id");

    // Confirm the invite frame on Pax's inbox carries the recipient-derived hint,
    // and that this hint is NOT the group_id (no group linkage from the hint).
    let pax_invite = all
        .iter()
        .find(|(t, _)| *t == pax_inbox)
        .map(|(_, w)| w.clone())
        .expect("an invite frame on Pax's inbox topic");
    let pax_hint = EnvelopeV1::decode(pax_invite.as_slice())
        .expect("decode invite envelope")
        .conversation_hint;
    assert_eq!(
        pax_hint,
        inbox_conversation_id(pax_addr.as_str()),
        "the invite frame's hint must be conversation_id_for(recipient) — recipient-derived"
    );
    assert_ne!(
        pax_hint, convo,
        "the invite hint must NOT be the group_id (no group linkage from the hint)"
    );

    // Honest boundary statement for a reviewer.
    println!("BOOTSTRAP WIRE ANALYSIS");
    println!("  group_id (never on wire)   = {convo}");
    println!("  topics observed            = {topics:?}");
    println!("  raya inbox topic (residual)= {raya_inbox}");
    println!("  pax  inbox topic (residual)= {pax_inbox}");
    println!("  pax invite hint (recip-derived, not group) = {pax_hint}");
    println!(
        "  RESIDUAL: node learns 'someone invited <recipient>' via the recipient's \
         deterministic inbox topic/hint; it does NOT learn the group_id or the inviter."
    );
}
