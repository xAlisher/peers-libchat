//! #graph-hiding Phase 1b — EPOCH-STABILITY test (the highest-value one).
//!
//! This proves the property that the earlier per-epoch MLS-exporter approach FAILED:
//! the on-wire `conversation_hint` (route_tag) must NOT change when the group's MLS
//! epoch advances (a member is added/removed). Phase 1b derives the route_tag +
//! outer_key from a random secret carried in a GroupContext extension — epoch-STABLE
//! and identical for every member — instead of the per-epoch exporter. If routing
//! depended on the epoch, a commit would silently re-tag the conversation and break
//! delivery (exactly the wall that killed the exporter spikes).
//!
//! We: create a real named group, capture the route_tag of a message BEFORE an epoch
//! change, force an epoch change by ADDING a member (a real MLS commit — verified via
//! the `group_epoch_for_test` hook, which reads the live `MlsGroup::epoch()`), then
//! send again and assert (a) the route_tag is unchanged and (b) delivery still works.

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::{TestClient, TestHarness};
use prost::Message as _;

/// The single global content-topic every GroupV1/DirectV1 conversation shares.
const GLOBAL_TOPIC: &str = "peers-global-v1";

/// Send exactly one application message on `convo` and return the
/// (content_topic, conversation_hint) the delivery node would observe for it. Relies
/// on `send_content` publishing exactly one sealed envelope (no commit on this path).
fn send_and_capture_hint(sender: &mut TestClient, convo: &str, body: &[u8]) -> (String, String) {
    let base = sender.ds().all_published().len();
    sender.send_content(convo, body).expect("send_content");
    let all = sender.ds().all_published();
    assert_eq!(
        all.len() - base,
        1,
        "send_content must publish exactly one wire envelope"
    );
    let (topic, wire) = all[base].clone();
    let hint = EnvelopeV1::decode(wire.as_slice())
        .expect("decode EnvelopeV1")
        .conversation_hint;
    (topic, hint)
}

#[test]
fn route_tag_is_stable_across_an_epoch_change() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<3>::new(|_, _| {});
    let raya_addr = harness.raya().addr();
    let pax_addr = harness.pax().addr();

    // Saro creates a real named group with Raya as the first member; settle join.
    let convo = harness
        .saro()
        .create_group_convo_v1(&[&raya_addr], "grp", "desc")
        .expect("saro create group");
    harness.process_until_label("raya join", |h| h.raya().convo_count() == 1);

    // Warm-up so the group is fully settled on both sides.
    harness.saro().send_content(&convo, b"warm").expect("send warm");
    harness.process_until(|h| h.raya().check(&convo, b"warm"));

    let epoch_before = harness
        .saro()
        .group_epoch_for_test(&convo)
        .expect("group cached on saro");

    // ---- Capture the route_tag BEFORE the epoch change --------------------
    let (topic_before, hint_before) =
        send_and_capture_hint(harness.saro(), &convo, b"before-epoch");
    assert_eq!(topic_before, GLOBAL_TOPIC, "pre-epoch send rides the global topic");
    harness.process_until(|h| h.raya().check(&convo, b"before-epoch"));

    // ---- Force an EPOCH CHANGE: add Pax (a real MLS Add commit) -----------
    harness
        .saro()
        .group_add_member(&convo, &[&pax_addr])
        .expect("saro add pax");
    harness.process_until_label("pax join", |h| h.pax().convo_count() == 1);

    let epoch_after = harness
        .saro()
        .group_epoch_for_test(&convo)
        .expect("group cached on saro");
    // PROVE the epoch actually advanced (this is a genuine epoch change, not a no-op).
    assert!(
        epoch_after > epoch_before,
        "adding a member must advance the MLS epoch (before={epoch_before}, after={epoch_after})"
    );

    // ---- Capture the route_tag AFTER the epoch change ---------------------
    let (topic_after, hint_after) = send_and_capture_hint(harness.saro(), &convo, b"after-epoch");
    assert_eq!(topic_after, GLOBAL_TOPIC, "post-epoch send rides the global topic");

    // ===================== PROPERTY (a): STABLE ROUTE_TAG ==================
    // The conversation_hint is IDENTICAL across the epoch change. This is the exact
    // property the per-epoch exporter approach could not guarantee.
    assert_eq!(
        hint_before, hint_after,
        "route_tag/conversation_hint MUST be unchanged across an epoch change \
         (before={hint_before}, after={hint_after})"
    );

    // ===================== PROPERTY (b): DELIVERY SURVIVES =================
    // The post-epoch message must still reach BOTH the pre-existing member (Raya)
    // and the newly-added member (Pax).
    harness.process_until(|h| {
        h.raya().check(&convo, b"after-epoch") && h.pax().check(&convo, b"after-epoch")
    });
    assert!(
        harness.raya().check(&convo, b"after-epoch"),
        "Raya (pre-existing member) must receive the post-epoch message"
    );
    assert!(
        harness.pax().check(&convo, b"after-epoch"),
        "Pax (added at the new epoch) must receive the post-epoch message"
    );

    // ---- Byte-level evidence for a human reviewer -------------------------
    println!("EPOCH-STABILITY EVIDENCE");
    println!("  mls_epoch before add = {epoch_before}");
    println!(
        "  mls_epoch after  add = {epoch_after}   (advanced: {})",
        epoch_after > epoch_before
    );
    println!("  route_tag before     = {hint_before}");
    println!("  route_tag after      = {hint_after}");
    println!("  route_tag unchanged  = {}", hint_before == hint_after);
}
