//! #graph-hiding Phase 1b — N-CONVERSATION unlinkability at scale.
//!
//! The adversary test proves pairwise unlinkability (2 convos). This strengthens it:
//! ONE sending client runs N>=3 conversations (a mix of 1:1 and group). We assert the
//! honest-but-curious node, bucketing all global-topic traffic by (topic, hint), sees
//! EXACTLY N distinct opaque buckets — one per conversation — all on the single global
//! topic, none of which maps to (equals or contains) any real group_id. So adding more
//! conversations yields only more opaque, mutually-unlinkable route-tags.

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::{TestClient, TestHarness};
use prost::Message as _;
use std::collections::BTreeSet;

const GLOBAL_TOPIC: &str = "peers-global-v1";

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_ci(haystack: &[u8], needle: &str) -> bool {
    let hay = haystack.to_ascii_lowercase();
    let need = needle.to_ascii_lowercase().into_bytes();
    contains_bytes(&hay, &need)
}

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
fn n_conversations_yield_n_unlinkable_opaque_buckets() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<4>::new(|_, _| {});
    let raya_addr = harness.raya().addr();
    let pax_addr = harness.pax().addr();
    let mira_addr = harness.mira().addr();

    // N = 3 conversations for the SAME sender (Saro): two 1:1s + one named group.
    let c1 = harness
        .saro()
        .create_direct_convo_v1(&[&raya_addr])
        .expect("saro create direct with raya");
    harness.process_until_label("raya join", |h| h.raya().convo_count() == 1);

    let c2 = harness
        .saro()
        .create_direct_convo_v1(&[&pax_addr])
        .expect("saro create direct with pax");
    harness.process_until_label("pax join", |h| h.pax().convo_count() == 1);

    let c3 = harness
        .saro()
        .create_group_convo_v1(&[&mira_addr], "grp", "desc")
        .expect("saro create group with mira");
    harness.process_until_label("mira join", |h| h.mira().convo_count() == 1);

    let convos = [c1.clone(), c2.clone(), c3.clone()];
    let distinct_ids: BTreeSet<&String> = convos.iter().collect();
    assert_eq!(distinct_ids.len(), 3, "the three conversations must have distinct ids");

    // ---- Send one app message on each, capturing its hint (back-to-back) ---
    let (t1, hint1) = send_and_capture_hint(harness.saro(), &c1, b"m1");
    let (t2, hint2) = send_and_capture_hint(harness.saro(), &c2, b"m2");
    let (t3, hint3) = send_and_capture_hint(harness.saro(), &c3, b"m3");
    for t in [&t1, &t2, &t3] {
        assert_eq!(t, GLOBAL_TOPIC, "every conversation message rides the global topic");
    }

    // The three per-convo hints are distinct.
    let hints: BTreeSet<String> = [hint1.clone(), hint2.clone(), hint3.clone()].into_iter().collect();
    assert_eq!(hints.len(), 3, "the three conversations must publish three distinct hints");

    // No hint equals or contains any group_id.
    for hint in [&hint1, &hint2, &hint3] {
        for c in &convos {
            assert_ne!(hint, c, "a conversation_hint must never equal a group_id");
            assert!(
                !contains_ascii_ci(hint.as_bytes(), c),
                "a conversation_hint must not contain a group_id hex"
            );
        }
    }

    // ===================== EXACTLY N OPAQUE BUCKETS =======================
    // Bucket ALL global-topic traffic (the 3 setup commits + the 3 app sends) by
    // hint. The node must see EXACTLY N=3 distinct opaque buckets — commit and app
    // message for a convo share the one epoch-stable route_tag, so buckets == convos.
    let all = harness.saro().ds().all_published();
    let mut buckets: BTreeSet<String> = BTreeSet::new();
    for (topic, wire) in all.iter().filter(|(t, _)| t == GLOBAL_TOPIC) {
        let env = EnvelopeV1::decode(wire.as_slice()).expect("decode global-topic envelope");
        // group_id (raw + hex) must be absent from every global-topic envelope.
        for c in &convos {
            let gid_raw = hex::decode(c).expect("convo_id is hex(group_id)");
            assert!(
                !contains_bytes(wire, &gid_raw),
                "LEAK: raw group_id on the wire (topic={topic})"
            );
            assert!(
                !contains_ascii_ci(wire, c),
                "LEAK: group_id hex on the wire (topic={topic})"
            );
        }
        buckets.insert(env.conversation_hint);
    }
    assert_eq!(
        buckets.len(),
        convos.len(),
        "the node must see exactly N opaque (topic,hint) buckets on the global topic \
         (N={}, observed={})",
        convos.len(),
        buckets.len()
    );
    // Every bucket is opaque: none equals a real group_id.
    for b in &buckets {
        for c in &convos {
            assert_ne!(b, c, "no opaque bucket may equal a real group_id");
        }
    }
    // The per-send hints are exactly the bucket set (sanity: buckets are the convos').
    assert_eq!(buckets, hints, "the N buckets must be exactly the N per-convo route_tags");

    // ---- The graph is genuine: every message actually delivers -----------
    harness.process_until(|h| {
        h.raya().check(&c1, b"m1") && h.pax().check(&c2, b"m2") && h.mira().check(&c3, b"m3")
    });
    assert!(harness.raya().check(&c1, b"m1"));
    assert!(harness.pax().check(&c2, b"m2"));
    assert!(harness.mira().check(&c3, b"m3"));

    println!("N-CONVERSATION UNLINKABILITY EVIDENCE (N={})", convos.len());
    println!("  global-topic opaque buckets = {buckets:?}");
    println!("  group_ids (never in buckets) = {convos:?}");
}
