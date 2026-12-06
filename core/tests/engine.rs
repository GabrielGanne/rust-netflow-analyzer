// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Protocol-agnostic engine behaviour: configuration, capacity limits,
//! background aging, and malformed-input handling.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{sample_v5_packet, sample_v9_packet, Builder, V5Flow};
use netflow_analyzer_core::cache::AgingConfig;
use netflow_analyzer_core::clock::ClockConfig;
use netflow_analyzer_core::records::FlowRecord;
use netflow_analyzer_core::scope::{Scope, SINGLE_EXPORTER};
use netflow_analyzer_core::{EngineConfig, FlowContext, PacketError, PacketMeta};

#[test]
fn rejects_unknown_version() {
    let ctx = FlowContext::new();
    let mut bogus = vec![0xFF, 0xFF];
    bogus.extend_from_slice(&[0u8; 20]);

    assert_eq!(
        ctx.process(&bogus, PacketMeta::now()),
        Err(PacketError::InvalidHeader)
    );
    assert_eq!(ctx.stats().pkts_parse_error, 1);
    assert_eq!(ctx.stats().pkts_parsed, 0);
}

#[test]
fn empty_input_is_malformed() {
    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&[], PacketMeta::now()),
        Err(PacketError::InvalidHeader)
    );
    assert_eq!(ctx.stats().pkts_parse_error, 1);
    assert_eq!(ctx.stats().pkts_parsed, 0);
}

#[test]
fn default_context_matches_new() {
    let ctx = FlowContext::default();
    assert_eq!(ctx.active_flows(), 0);
    assert_eq!(ctx.active_templates(), 0);
}

#[test]
fn cache_cap_drops_excess_flows() {
    // A 2-field template producing distinct flows, with a flow cap of 1.
    let mut cfg = EngineConfig::default();
    cfg.max_flows = 1;
    let ctx = FlowContext::with_config(cfg);

    // Template (id 270): SRC_PORT (distinguishes flows) + PROTOCOL.
    let mut b = Builder::new();
    b.put(9, 2)
        .put(3, 2)
        .put(1000, 4)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(42, 4)
        .put(0, 2)
        .put(16, 2) // 4 + 4 + 2*4
        .put(270, 2)
        .put(2, 2)
        .put(7, 2)
        .put(2, 2) // SRC_PORT
        .put(4, 2)
        .put(1, 2); // PROTOCOL

    // Two data records with different source ports => two distinct keys.
    let record_len = 3; // 2 + 1
    b.put(270, 2).put((4 + record_len * 2) as u64, 2);
    b.put(1111, 2).put(6, 1);
    b.put(2222, 2).put(6, 1);

    let processed = ctx.process(&b.buf, PacketMeta::now()).expect("parse ok");
    assert_eq!(processed, 2, "both records decoded");
    assert_eq!(ctx.active_flows(), 1, "cap keeps only one flow");
    assert_eq!(ctx.stats().flows_dropped, 1);
}

/// End-to-end proof that the flow cap bounds heap growth when a hostile or
/// high-volume exporter floods the engine with unique flows through the real
/// `process` path. This is the meaningful OOM-tolerance property: the
/// only structure that grows over the process lifetime is hard-capped.
#[test]
fn flow_cap_bounds_growth_under_flood() {
    const CAP: usize = 100;
    const FLOOD: usize = 1000;

    let mut cfg = EngineConfig::default();
    cfg.max_flows = CAP;
    let ctx = FlowContext::with_config(cfg);

    // Each record carries a distinct source IP, so every one is a new flow key.
    let records: Vec<V5Flow> = (0..FLOOD)
        .map(|i| {
            let ip = (i as u32).to_be_bytes();
            (ip, [10, 0, 0, 1], 1, 100, 1234, 80, 6)
        })
        .collect();
    let packet = sample_v5_packet(&records);

    let processed = ctx.process(&packet, PacketMeta::now()).expect("parse ok");

    assert_eq!(processed, FLOOD, "every record decodes");
    assert_eq!(ctx.active_flows(), CAP, "cache never exceeds the hard cap");
    assert_eq!(
        ctx.stats().flows_dropped as usize,
        FLOOD - CAP,
        "every flow beyond the cap is dropped and counted"
    );
}

/// Same guarantee for the template cache: a flood of unique template ids in a
/// single packet cannot grow the template map beyond `max_templates`.
#[test]
fn template_cap_bounds_growth_under_flood() {
    const CAP: usize = 100;
    const FLOOD: usize = 1000;

    let mut cfg = EngineConfig::default();
    cfg.max_templates = CAP;
    let ctx = FlowContext::with_config(cfg);

    let mut b = Builder::new();
    // NetFlow v9 header.
    b.put(9, 2) // version
        .put(FLOOD as u64, 2) // count (informational)
        .put(1000, 4) // sys uptime
        .put(1_700_000_000, 4) // unix seconds
        .put(1, 4) // sequence
        .put(42, 4); // source id

    // One template FlowSet packed with FLOOD single-field templates. Each
    // template record is 8 bytes: id(2) + field_count(2) + one specifier(4).
    let set_len = 4 + FLOOD * 8;
    b.put(0, 2) // flowset id = template
        .put(set_len as u64, 2);
    for id in 0..FLOOD {
        let template_id = 256 + id as u64; // distinct, >= FIRST_DATA_SET_ID range
        b.put(template_id, 2) // template id
            .put(1, 2) // field count
            .put(8, 2) // IPV4_SRC
            .put(4, 2); // length
    }

    ctx.process(&b.buf, PacketMeta::now()).expect("parse ok");

    assert_eq!(ctx.stats().templates_received, FLOOD as u64);
    assert_eq!(
        ctx.active_templates(),
        CAP,
        "template cache never exceeds the hard cap"
    );
    assert_eq!(
        ctx.stats().templates_dropped,
        (FLOOD - CAP) as u64,
        "every definition past the cap is counted"
    );
}

#[test]
fn unknown_template_counter_tracks_cap_drops_and_expiry() {
    let mut cfg = EngineConfig::default();
    cfg.max_templates = 1;
    let ctx = FlowContext::with_config(cfg);
    let t0 = 1_700_000_000_000_000_000;

    let mut b = Builder::new();
    b.put(9, 2)
        .put(4, 2)
        .put(1000, 4)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(42, 4)
        // Two 4-byte single-field templates; max_templates=1 drops 257.
        .put(0, 2)
        .put(20, 2)
        .put(256, 2)
        .put(1, 2)
        .put(8, 2)
        .put(4, 2)
        .put(257, 2)
        .put(1, 2)
        .put(8, 2)
        .put(4, 2)
        // Data set 256 decodes; data set 257 is unknown due to cap drop.
        .put(256, 2)
        .put(8, 2)
        .put(0x0A00_0001, 4)
        .put(257, 2)
        .put(8, 2)
        .put(0x0A00_0002, 4);

    assert_eq!(ctx.process(&b.buf, PacketMeta::at(t0)), Ok(1));
    let stats = ctx.stats();
    assert_eq!(stats.malformed_packets, 0);
    assert_eq!(stats.templates_dropped, 1);
    assert_eq!(stats.data_sets_unknown_template, 1);

    // Send data set 256 after template 256 has expired (30-minute lifetime).
    let mut expired = Builder::new();
    expired
        .put(9, 2)
        .put(1, 2)
        .put(1000, 4)
        .put(1_700_000_000 + 31 * 60, 4)
        .put(2, 4)
        .put(42, 4)
        .put(256, 2)
        .put(8, 2)
        .put(0x0A00_0001, 4);

    let after_expiry = t0 + 31 * 60 * 1_000_000_000;
    assert_eq!(
        ctx.process(&expired.buf, PacketMeta::at(after_expiry)),
        Ok(0)
    );
    let stats = ctx.stats();
    assert_eq!(stats.malformed_packets, 0);
    assert_eq!(stats.data_sets_unknown_template, 2);
}

/// Template 256 at `export_secs`, plus a data set using it when `with_template`
/// is false.
fn v9_template_or_data(export_secs: u64, with_template: bool) -> Vec<u8> {
    let mut b = Builder::new();
    b.put(9, 2)
        .put(1, 2)
        .put(1000, 4)
        .put(export_secs, 4)
        .put(1, 4)
        .put(42, 4);
    if with_template {
        b.put(0, 2)
            .put(12, 2)
            .put(256, 2)
            .put(1, 2)
            .put(8, 2)
            .put(4, 2);
    } else {
        b.put(256, 2).put(8, 2).put(0x0A00_0001, 4);
    }
    b.buf
}

#[test]
fn template_lifetime_is_configurable() {
    const T0_SECS: u64 = 1_700_000_000;
    const TWO_HOURS: u64 = 2 * 3600;
    let at = |secs: u64| PacketMeta::at(secs * 1_000_000_000);

    for (lifetime, survives) in [
        (Some(Duration::from_secs(3 * 3600)), true),
        (None, true),
        (Some(Duration::from_secs(3600)), false),
    ] {
        let mut cfg = EngineConfig::default();
        cfg.template_lifetime = lifetime;
        let ctx = FlowContext::with_config(cfg);
        ctx.process(&v9_template_or_data(T0_SECS, true), at(T0_SECS))
            .expect("template accepted");

        let later = T0_SECS + TWO_HOURS;
        let decoded = ctx
            .process(&v9_template_or_data(later, false), at(later))
            .expect("parse ok");
        assert_eq!(decoded, usize::from(survives), "lifetime {lifetime:?}");
        assert_eq!(ctx.active_templates(), usize::from(survives));
    }
}

#[test]
fn background_aging_evicts_and_emits() {
    let mut cfg = EngineConfig::default();
    cfg.aging = AgingConfig {
        idle_timeout: Duration::ZERO,
        active_timeout: Duration::from_secs(3600),
        scan_interval: Duration::from_millis(10),
    };
    let ctx = FlowContext::with_config(cfg);

    ctx.process(&sample_v9_packet(), PacketMeta::now())
        .expect("parse ok");

    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    ctx.start_aging(move |rec| {
        let _ = tx.lock().unwrap().send(rec.clone());
    });

    let record = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("aging thread evicts the idle flow");
    ctx.stop_aging();

    assert_eq!(record.proto, 6);
    assert_eq!(ctx.active_flows(), 0, "idle flow evicted");
    assert_eq!(ctx.stats().flows_output, 1);
}

#[test]
fn clock_check_drops_skewed_packet_and_tracks_domain() {
    let mut cfg = EngineConfig::default();
    cfg.clock = ClockConfig {
        sync_check_enabled: true,
        max_skew: Duration::from_nanos(10),
        fallback_to_receipt_time: false,
    };
    let ctx = FlowContext::with_config(cfg);
    let export_ns = 1_700_000_000_000_000_000;

    let result = ctx.process(&sample_v9_packet(), PacketMeta::at(export_ns + 11));
    assert_eq!(result, Err(PacketError::ClockSkewExceeded));
    assert_eq!(ctx.stats().clock_dropped_packets, 1);
    assert_eq!(ctx.stats().clock_fallback_packets, 0);
    assert_eq!(ctx.active_templates(), 0, "the entire packet is rejected");

    let state = ctx
        .clock_state(SINGLE_EXPORTER, Scope::V9Domain(42))
        .expect("domain clock state");
    assert_eq!(state.last_skew_ns, 11);
    assert_eq!(state.clock_issues, 1);
    assert!(!state.last_was_usable);
}

#[test]
fn clock_fallback_preserves_original_and_rebases_effective_times() {
    let mut cfg = EngineConfig::default();
    cfg.clock = ClockConfig {
        sync_check_enabled: true,
        max_skew: Duration::from_nanos(10),
        fallback_to_receipt_time: true,
    };
    let ctx = FlowContext::with_config(cfg);
    let export_ns = 1_700_000_000_000_000_000;
    let receipt_ns = export_ns + 1_000_000_000;

    assert_eq!(
        ctx.process(&sample_v9_packet(), PacketMeta::at(receipt_ns)),
        Ok(1)
    );
    assert_eq!(ctx.stats().clock_dropped_packets, 0);
    assert_eq!(ctx.stats().clock_fallback_packets, 1);

    let emitted: Arc<Mutex<Vec<FlowRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = emitted.clone();
    ctx.flush(move |record| sink.lock().unwrap().push(record.clone()));
    let records = emitted.lock().unwrap();
    assert_eq!(records[0].original_start_time_ns, export_ns);
    assert_eq!(records[0].original_end_time_ns, export_ns);
    assert_eq!(records[0].start_time_ns, receipt_ns);
    assert_eq!(records[0].end_time_ns, receipt_ns);
}

#[test]
fn clock_state_is_independent_per_domain() {
    let ctx = FlowContext::new();
    let first = sample_v9_packet();
    let mut second = sample_v9_packet();
    second[16..20].copy_from_slice(&43_u32.to_be_bytes());

    ctx.process(&first, PacketMeta::at(1_700_000_001_000_000_000))
        .unwrap();
    ctx.process(&second, PacketMeta::at(1_700_000_002_000_000_000))
        .unwrap();

    assert_eq!(ctx.active_clocks(), 2);
    assert_eq!(
        ctx.clock_state(SINGLE_EXPORTER, Scope::V9Domain(42))
            .unwrap()
            .last_receipt_time_ns,
        1_700_000_001_000_000_000
    );
    assert_eq!(
        ctx.clock_state(SINGLE_EXPORTER, Scope::V9Domain(43))
            .unwrap()
            .last_receipt_time_ns,
        1_700_000_002_000_000_000
    );
}

#[test]
fn distinct_exporters_do_not_share_state() {
    // The very same datagram (same domain, template id, and 5-tuple) fed under
    // two different exporter keys must not collide: separate templates, clocks,
    // and flows, and emitted records tagged with their exporter.
    let ctx = FlowContext::new();
    let packet = sample_v9_packet();

    assert_eq!(ctx.process(&packet, PacketMeta::now().exporter(1)), Ok(1));
    assert_eq!(ctx.process(&packet, PacketMeta::now().exporter(2)), Ok(1));

    assert_eq!(ctx.active_templates(), 2, "templates are per-exporter");
    assert_eq!(ctx.active_clocks(), 2, "clocks are per-exporter");
    assert_eq!(ctx.active_flows(), 2, "flows are per-exporter");
    assert!(ctx.clock_state(1, Scope::V9Domain(42)).is_some());
    assert!(ctx.clock_state(2, Scope::V9Domain(42)).is_some());

    let emitted: Arc<Mutex<Vec<FlowRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = emitted.clone();
    ctx.flush(move |record| sink.lock().unwrap().push(record.clone()));

    let mut keys: Vec<u128> = emitted.lock().unwrap().iter().map(|r| r.exporter).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![1, 2],
        "each emitted flow carries its exporter key"
    );
}

#[test]
fn purge_exporter_emits_flows_then_drops_template_and_clock_state() {
    // A per-key purge is the transport-session reset primitive: it must emit the
    // key's cached flows first, then remove its templates and clock state, while
    // leaving every other exporter's state intact.
    let ctx = FlowContext::new();
    let packet = sample_v9_packet();

    assert_eq!(ctx.process(&packet, PacketMeta::now().exporter(1)), Ok(1));
    assert_eq!(ctx.process(&packet, PacketMeta::now().exporter(2)), Ok(1));
    assert_eq!(ctx.active_flows(), 2);
    assert_eq!(ctx.active_templates(), 2);
    assert_eq!(ctx.active_clocks(), 2);

    let emitted: Arc<Mutex<Vec<FlowRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = emitted.clone();
    let drained = ctx.purge_exporter(1, move |record| sink.lock().unwrap().push(record.clone()));

    // Exporter 1's single flow was emitted through the callback...
    assert_eq!(drained, 1);
    let records = emitted.lock().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].exporter, 1);
    assert_eq!(ctx.stats().flows_output, 1);

    // ...and all of exporter 1's state is gone, while exporter 2's is untouched.
    assert_eq!(ctx.active_flows(), 1);
    assert_eq!(ctx.active_templates(), 1);
    assert_eq!(ctx.active_clocks(), 1);
    assert!(ctx.template(1, Scope::V9Domain(42), 256).is_none());
    assert!(ctx.template(2, Scope::V9Domain(42), 256).is_some());
    assert!(ctx.clock_state(1, Scope::V9Domain(42)).is_none());
    assert!(ctx.clock_state(2, Scope::V9Domain(42)).is_some());

    // Purging an unknown key is a no-op that emits nothing.
    assert_eq!(ctx.purge_exporter(99, |_| panic!("no flows to emit")), 0);

    // The purged key starts fresh: its template must be resent before its data
    // decodes again (proving the old cached template really was dropped).
    assert_eq!(ctx.process(&packet, PacketMeta::now().exporter(1)), Ok(1));
    assert_eq!(ctx.active_templates(), 2);
    assert_eq!(ctx.active_clocks(), 2);
}

#[test]
fn stop_aging_from_within_callback_does_not_deadlock() {
    // An emission callback that tears the engine down runs on the aging thread
    // itself. `stop_aging` must not try to join that thread with itself (which
    // can deadlock or panic); it detaches instead. This mirrors the misuse of
    // calling `netflow_analyzer_destroy` from a flow callback.
    let mut cfg = EngineConfig::default();
    cfg.aging = AgingConfig {
        idle_timeout: Duration::ZERO, // the decoded flow is immediately idle
        active_timeout: Duration::from_secs(3600),
        scan_interval: Duration::from_millis(10),
    };
    let ctx = Arc::new(FlowContext::with_config(cfg));
    ctx.process(&sample_v9_packet(), PacketMeta::now())
        .expect("parse ok");

    // Signalled only *after* the re-entrant stop returns, so a self-join
    // deadlock would never send.
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = Mutex::new(tx);
    let ctx_cb = ctx.clone();
    ctx.start_aging(move |_rec| {
        ctx_cb.stop_aging();
        let _ = tx.lock().unwrap().send(());
    });

    rx.recv_timeout(Duration::from_secs(10))
        .expect("stop_aging from the aging callback never returned (deadlocked)");
}
