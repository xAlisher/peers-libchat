//! #graph-hiding Phase 1b — LATE-JOINER / cross-member secret agreement.
//!
//! A member added to a group AFTER creation receives the epoch-stable graph secret
//! inside the (encrypted) Welcome's GroupContext extension. This test proves the late
//! joiner derives the SAME route_tag/outer_key as the creator — i.e. the sealed-
//! envelope secret really does propagate through the Welcome — by:
//!   (1) asserting the creator's and the late joiner's published `conversation_hint`
//!       for the same group are byte-for-byte identical, and
//!   (2) showing messages flow BOTH ways (creator->joiner and joiner->creator),
//!       which can only happen if both sides share the same outer_key + route_tag.

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::{TestClient, TestHarness};
use prost::Message as _;

const GLOBAL_TOPIC: &str = "peers-global-v1";

/// Send exactly one application message and return (content_topic, conversation_hint).
fn send_and_capture_hint(sender: &mut TestClient, convo: &str, body: &[u8]) -> (String, String) {
    let base = sender.ds().all_published().len();
    sender.send_content(convo, body).expect("send_content");
    let all = sender.ds().all_published();
    assert_eq!(all.len() - base, 1, "send_content must publish exactly one envelope");
    let (topic, wire) = all[base].clone();
    let hint = EnvelopeV1::decode(wire.as_slice())
        .expect("decode EnvelopeV1")
        .conversation_hint;
    (topic, hint)
}

#[test]
fn late_joiner_derives_same_route_tag_and_messages_flow_both_ways() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<3>::new(|_, _| {});
    let raya_addr = harness.raya().addr();
    let pax_addr = harness.pax().addr();

    // Saro creates a named group with Raya; settle Raya's join.
    let convo = harness
        .saro()
        .create_group_convo_v1(&[&raya_addr], "grp", "desc")
        .expect("saro create group");
    harness.process_until_label("raya join", |h| h.raya().convo_count() == 1);

    // Pax is added AFTER creation — the late joiner. It receives the graph secret
    // via the Welcome's GroupContext extension.
    harness
        .saro()
        .group_add_member(&convo, &[&pax_addr])
        .expect("saro add pax (late joiner)");
    harness.process_until_label("pax join", |h| h.pax().convo_count() == 1);

    // ---- Creator's on-wire route_tag for this group -----------------------
    let (topic_saro, hint_saro) = send_and_capture_hint(harness.saro(), &convo, b"from-saro");
    assert_eq!(topic_saro, GLOBAL_TOPIC);
    // Deliver Saro's message to both members (incl. the late joiner Pax).
    harness.process_until(|h| {
        h.raya().check(&convo, b"from-saro") && h.pax().check(&convo, b"from-saro")
    });

    // ---- Late joiner's on-wire route_tag for the SAME group ---------------
    // (`all_published` reads the shared broadcast queue, so Pax's client sees the
    // same global wire; capturing via Pax's handle is just for clarity.)
    let (topic_pax, hint_pax) = send_and_capture_hint(harness.pax(), &convo, b"from-pax");
    assert_eq!(topic_pax, GLOBAL_TOPIC);

    // ===================== PROPERTY (1): SAME ROUTE_TAG ====================
    // The late joiner derived the identical opaque route_tag from the secret it got
    // in the Welcome — proving the GroupContext-extension secret propagated intact.
    assert_eq!(
        hint_saro, hint_pax,
        "creator and late joiner must publish the SAME route_tag for the same group \
         (saro={hint_saro}, pax={hint_pax})"
    );

    // ===================== PROPERTY (2): TWO-WAY DELIVERY ==================
    // Pax's message reaches Saro and Raya; Saro's earlier message already reached Pax.
    harness.process_until(|h| {
        h.saro().check(&convo, b"from-pax") && h.raya().check(&convo, b"from-pax")
    });
    assert!(
        harness.pax().check(&convo, b"from-saro"),
        "late joiner Pax must RECEIVE the creator's message"
    );
    assert!(
        harness.saro().check(&convo, b"from-pax"),
        "creator Saro must RECEIVE the late joiner's message"
    );
    assert!(
        harness.raya().check(&convo, b"from-pax"),
        "original member Raya must RECEIVE the late joiner's message"
    );

    println!("LATE-JOINER SECRET-AGREEMENT EVIDENCE");
    println!("  creator (saro) route_tag     = {hint_saro}");
    println!("  late joiner (pax) route_tag  = {hint_pax}");
    println!("  identical                    = {}", hint_saro == hint_pax);
}
