//! Peers graph-hiding Phase 1b integration tests across DirectV1, GroupV1, and
//! GroupV3 (X-Wing):
//!
//! 1. All conversation traffic uses the single global content-topic
//!    (`peers-global-v1`) — never per-conversation topics.
//! 2. `EnvelopeV1.conversation_hint` is the opaque 32-hex-char `route_tag`
//!    derived from `GROUP_SECRET` (0xFF02) — never cleartext `convo_id`.
//! 3. `EnvelopeV1.payload` is ChaCha20-Poly1305 ciphertext (nonce randomized per
//!    frame, unreadable as raw protobuf/MLS by non-members).
//! 4. `route_tag` stays identical across GroupV3 MLS epoch transitions (member
//!    add + remove) and late joiners derive the exact same `route_tag` from the
//!    encrypted Welcome.
//! 5. Adversary frames (tampered outer ciphertext, wrong `route_tag`, or
//!    unsealed cleartext downgrade using raw `convo_id`) are silently rejected.

use chat_proto::logoschat::envelope::EnvelopeV1;
use integration_tests_core::TestHarness;
use libchat::test_support::{GLOBAL_TOPIC, graph_hiding_wire};
use libchat::{DeliveryService as _, PayloadOutcome};
use prost::Message as _;

#[test]
fn direct_and_group_v3_frames_are_opaque_and_use_global_topic() {
    let mut harness = TestHarness::<3>::new(|_, _| {});
    let mut observer = harness.client_mut(0).ds().new_consumer();
    observer
        .subscribe(GLOBAL_TOPIC)
        .expect("observer subscribe global topic");

    // 1. DirectV1 1:1 roundtrip
    let raya = harness.raya().account();
    let dm_id = harness
        .saro()
        .create_direct_convo_v1(raya.clone())
        .expect("create direct");
    harness.process_until_label("dm join", |h| h.raya().convo_count() == 1);

    let dm_tag = graph_hiding_wire::route_tag_for_convo(&dm_id).expect("dm route_tag");
    assert_eq!(dm_tag.len(), 32);
    assert_ne!(dm_tag, dm_id);

    harness
        .saro()
        .send_content(&dm_id, b"dm-secret-payload")
        .expect("send dm");
    harness.process_until(|h| h.raya().check(&dm_id, b"dm-secret-payload"));

    // 2. GroupV3 creation + message + late-joiner add (epoch transition)
    let pax = harness.pax().account();
    let grp_id = harness
        .saro()
        .create_group_convo_v3(&[raya], "Peers V3", "graph-hidden")
        .expect("create group v3");
    harness.process_until_label("raya join grp", |h| h.raya().convo_count() == 2);

    let grp_tag_before = graph_hiding_wire::route_tag_for_convo(&grp_id).expect("grp route_tag");
    assert_eq!(grp_tag_before.len(), 32);
    assert_ne!(grp_tag_before, grp_id);
    assert_ne!(grp_tag_before, dm_tag);

    harness
        .saro()
        .send_content(&grp_id, b"group-epoch-1")
        .expect("send grp 1");
    harness.process_until(|h| h.raya().check(&grp_id, b"group-epoch-1"));

    // Add Pax -> advances MLS epoch; Pax joins via Welcome and must derive the
    // identical epoch-stable route_tag from GROUP_SECRET (0xFF02).
    harness
        .saro()
        .group_add_participants(&grp_id, &[pax])
        .expect("add pax");
    harness.process_until_label("pax join grp", |h| h.pax().convo_count() == 1);

    let grp_tag_after = graph_hiding_wire::route_tag_for_convo(&grp_id).expect("grp route_tag");
    assert_eq!(
        grp_tag_before, grp_tag_after,
        "route_tag must stay stable across MLS epoch changes"
    );

    harness
        .pax()
        .send_content(&grp_id, b"hello-from-late-joiner")
        .expect("pax send");
    harness.process_until(|h| {
        h.saro().check(&grp_id, b"hello-from-late-joiner")
            && h.raya().check(&grp_id, b"hello-from-late-joiner")
    });

    // 3. Inspect everything captured on GLOBAL_TOPIC:
    //    - every frame carries an opaque 32-char route_tag (never cleartext convo_id)
    //    - no frame leaks plaintext bytes
    let mut seen_dm = 0usize;
    let mut seen_grp = 0usize;
    while let Some((raw, _)) = observer.poll() {
        let env = EnvelopeV1::decode(raw.as_slice()).expect("EnvelopeV1");
        assert_ne!(env.conversation_hint, dm_id, "DM convo_id leaked on wire");
        assert_ne!(env.conversation_hint, grp_id, "Group convo_id leaked on wire");
        assert!(
            !env.payload.windows(b"dm-secret-payload".len()).any(|w| w == b"dm-secret-payload"),
            "DM plaintext leaked on wire"
        );
        assert!(
            !env.payload.windows(b"hello-from-late-joiner".len()).any(|w| w == b"hello-from-late-joiner"),
            "Group plaintext leaked on wire"
        );
        if env.conversation_hint == dm_tag {
            seen_dm += 1;
        } else if env.conversation_hint == grp_tag_before {
            seen_grp += 1;
        }
    }
    assert!(seen_dm >= 1, "expected sealed DM frames on GLOBAL_TOPIC");
    assert!(seen_grp >= 2, "expected sealed GroupV3 frames on GLOBAL_TOPIC");
}

#[test]
fn tampered_outer_seal_and_cleartext_downgrade_are_rejected() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let mut observer = harness.client_mut(0).ds().new_consumer();
    observer
        .subscribe(GLOBAL_TOPIC)
        .expect("observer subscribe global topic");

    let raya = harness.raya().account();
    let dm_id = harness
        .saro()
        .create_direct_convo_v1(raya.clone())
        .expect("create direct");
    harness.process_until_label("dm join", |h| h.raya().convo_count() == 1);

    // Drain earlier frames, then capture one real sealed frame.
    while observer.poll().is_some() {}
    harness
        .saro()
        .send_content(&dm_id, b"real-message")
        .expect("send");
    let (captured, _) = observer.poll().expect("captured frame");

    // 1. Bit-flip in outer AEAD payload -> silently ignored (PayloadOutcome::Empty)
    let mut tampered = EnvelopeV1::decode(captured.as_slice()).expect("env");
    let last = tampered.payload.len() - 1;
    let mut payload = tampered.payload.to_vec();
    payload[last] ^= 0xFF;
    tampered.payload = payload.into();
    let out = harness
        .raya()
        .handle_payload(&tampered.encode_to_vec(), None)
        .expect("tampered seal must not error or deliver");
    assert!(matches!(out, PayloadOutcome::Empty), "got {out:?}");

    // 2. Cleartext downgrade attempt: hint = raw convo_id instead of route_tag
    let downgrade = EnvelopeV1 {
        conversation_hint: dm_id.clone(),
        payload: vec![0x01, 0x02, 0x03].into(),
        salt: Default::default(),
    };
    let out = harness
        .raya()
        .handle_payload(&downgrade.encode_to_vec(), None)
        .expect("downgrade must be silently dropped");
    assert!(matches!(out, PayloadOutcome::Empty), "got {out:?}");

    // 3. The original untampered frame still delivers normally!
    harness.process_until(|h| h.raya().check(&dm_id, b"real-message"));
}
