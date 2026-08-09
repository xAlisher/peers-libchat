//! #graph-hiding Phase 1 (#336/#338): the sealed global-topic path must deliver to a
//! conversation that is NOT currently cached — the store-catch-up-into-a-fresh-app
//! path (#211) whose absence caused on-device "no delivery" before the route_index fix.
//!
//! We settle a 1:1, then EVICT the receiver's in-memory conversation cache (keeping the
//! persistent route_index, exactly as after a restart before the convo is re-opened).
//! A subsequent message must still arrive, which can only happen via the slow path:
//! route_index[route_tag] -> load_convo -> unseal -> dispatch.

use integration_tests_core::TestHarness;
use tracing::info;

#[test]
fn sealed_delivery_to_uncached_convo_via_route_index() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    const WARMUP: &[u8] = b"hello";
    const AFTER_EVICT: &[u8] = b"catchup-please";

    let mut harness = TestHarness::<2>::new(|_, _| {});

    // Saro opens a 1:1 with Raya; settle until Raya has joined.
    let raya_addr = harness.raya().addr();
    let convo_id = harness
        .saro()
        .create_direct_convo_v1(&[&raya_addr])
        .expect("saro create direct convo");
    harness.process_until_label("join", |h| h.raya().convo_count() == 1);

    // Warm-up message so the convo is fully settled on both sides.
    harness.saro().send_content(&convo_id, WARMUP).expect("send warmup");
    harness.process_until(|h| h.raya().check(&convo_id, WARMUP));

    // EVICT Raya's in-memory convo cache — the convo now lives only in the store +
    // persistent route_index, NOT cached_convos (the restarted-but-not-opened state).
    // (`convo_count` reads the store, so it stays 1; the point is the *cache* is empty,
    // forcing inbound routing through the slow path.)
    harness.raya().clear_convo_cache_for_test();

    // Saro sends again; Raya must receive it via the route_index slow path.
    info!(target: "chat", "Saro -> (to uncached Raya): {AFTER_EVICT:?}");
    harness.saro().send_content(&convo_id, AFTER_EVICT).expect("send after evict");
    harness.process_until(|h| h.raya().check(&convo_id, AFTER_EVICT));

    assert!(
        harness.raya().check(&convo_id, AFTER_EVICT),
        "Raya must receive the sealed message to an UNCACHED convo via the route_index slow path"
    );
}
