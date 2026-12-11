// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end tests for IPFIX (RFC 7011): Template Sets and Data Sets.

mod common;

use std::sync::{Arc, Mutex};

use common::{
    flowset, ipfix_header, packet, sample_ipfix_packet, set_ipfix_total_length, template_record,
    Builder,
};
use netflow_analyzer_core::records::FlowRecord;
use netflow_analyzer_core::sampling::{SamplerSelector, SamplingRatio};
use netflow_analyzer_core::scope::{Scope, SINGLE_EXPORTER};
use netflow_analyzer_core::{FlowContext, PacketError, PacketMeta};

#[test]
fn cumulative_counters_preserve_watermarks_across_active_rollover() {
    use netflow_analyzer_core::records::presence;
    use netflow_analyzer_core::{AgingConfig, EngineConfig};
    use std::cell::RefCell;
    use std::time::Duration;
    let mut cfg = EngineConfig::default();
    cfg.aging = AgingConfig {
        active_timeout: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(30),
        ..AgingConfig::default()
    };
    let ctx = FlowContext::with_config(cfg);
    let start = 1_700_000_000_000_000_000;
    let emitted = RefCell::new(Vec::new());
    for (step, bytes, packets) in [(0, 100u64, 10u64), (1, 150, 15), (2, 120, 12), (3, 180, 18)] {
        let body = [
            7u64.to_be_bytes(),
            bytes.to_be_bytes(),
            packets.to_be_bytes(),
        ]
        .concat();
        let buf = packet(
            ipfix_header(7),
            &[
                flowset(2, &template_record(256, &[(148, 8), (85, 8), (86, 8)])),
                flowset(256, &body),
            ],
        );
        let now = start + step * 1_000_000_000;
        assert_eq!(ctx.process(&buf, PacketMeta::at(now)), Ok(1));
        ctx.age_at(now, |r| {
            emitted.borrow_mut().push((r.bytes, r.packets, r.present))
        });
    }
    ctx.flush(|r| emitted.borrow_mut().push((r.bytes, r.packets, r.present)));
    let emitted = emitted.into_inner();
    assert_eq!(emitted.iter().map(|r| r.0).sum::<u64>(), 180);
    assert_eq!(emitted.iter().map(|r| r.1).sum::<u64>(), 18);
    assert!(emitted
        .iter()
        .all(|r| r.2 & (presence::BYTES_TOTAL | presence::PACKETS_TOTAL) == 0));
}

#[test]
fn delta_counters_take_precedence_over_totals_in_either_field_order() {
    use netflow_analyzer_core::records::presence;
    for fields in [
        vec![(1, 8), (85, 8), (2, 8), (86, 8)],
        vec![(86, 8), (2, 8), (85, 8), (1, 8)],
    ] {
        let mut body = Builder::new();
        for &(id, _) in &fields {
            body.put(
                match id {
                    1 => 20,
                    85 => 120,
                    2 => 2,
                    _ => 12,
                },
                8,
            );
        }
        let buf = packet(
            ipfix_header(7),
            &[
                flowset(2, &template_record(256, &fields)),
                flowset(256, &body.buf),
            ],
        );
        let ctx = FlowContext::new();
        assert_eq!(
            ctx.decode(&buf, PacketMeta::now(), &mut |_, _, f| {
                assert_eq!((f.bytes, f.packets), (20, 2));
                assert_eq!(
                    f.present & (presence::BYTES_TOTAL | presence::PACKETS_TOTAL),
                    0
                );
            }),
            Ok(1)
        );
    }
}

#[test]
fn ipfix_uptime_uses_initialization_time_or_remains_absent() {
    use netflow_analyzer_core::records::presence;
    for with_init in [false, true] {
        let mut fields = vec![(22, 4), (21, 4)];
        let mut body = Builder::new();
        body.put(10_000, 4).put(20_000, 4);
        if with_init {
            fields.push((160, 8));
            body.put(1_699_999_900_000, 8);
        }
        let buf = packet(
            ipfix_header(7),
            &[
                flowset(2, &template_record(256, &fields)),
                flowset(256, &body.buf),
            ],
        );
        let ctx = FlowContext::new();
        assert_eq!(
            ctx.decode(&buf, PacketMeta::now(), &mut |_, _, f| {
                let expected = if with_init {
                    (1_699_999_910_000_000_000, 1_699_999_920_000_000_000)
                } else {
                    (1_700_000_000_000_000_000, 1_700_000_000_000_000_000)
                };
                assert_eq!((f.start_time_ns, f.end_time_ns), expected);
                assert_eq!(
                    f.present & (presence::START_TIME | presence::END_TIME) != 0,
                    with_init
                );
            }),
            Ok(1)
        );
    }
}

#[test]
fn cumulative_counters_are_differenced_before_sampling_reconfiguration() {
    use netflow_analyzer_core::records::presence;
    let ctx = FlowContext::new();
    for (total, interval) in [(100, 10), (150, 20)] {
        let mut options_template = Builder::new();
        options_template
            .put(300, 2)
            .put(3, 2)
            .put(1, 2)
            .put(149, 2)
            .put(4, 2)
            .put(48, 2)
            .put(1, 2)
            .put(34, 2)
            .put(4, 2);
        let mut options = Builder::new();
        options.put(7, 4).put(1, 1).put(interval, 4);
        let mut record = Builder::new();
        record.put(42, 8).put(total, 8).put(1, 1);
        let buf = packet(
            ipfix_header(7),
            &[
                flowset(3, &options_template.buf),
                flowset(300, &options.buf),
                flowset(2, &template_record(256, &[(148, 8), (85, 8), (48, 1)])),
                flowset(256, &record.buf),
            ],
        );
        assert_eq!(ctx.process(&buf, PacketMeta::now()), Ok(1));
        assert_eq!(
            ctx.decode(&buf, PacketMeta::now(), &mut |_, _, fields| {
                assert_eq!(fields.bytes, total * interval);
                assert_ne!(fields.present & presence::BYTES_TOTAL, 0);
                let ffi = fields.to_ffi(SINGLE_EXPORTER, Scope::IpfixDomain(7));
                assert_ne!(ffi.present & presence::BYTES_TOTAL, 0);
            }),
            Ok(1)
        );
    }
    ctx.flush(|record| assert_eq!(record.bytes, 2_000));
}

#[test]
fn ipfix_uptime_unwraps_at_the_export_time() {
    let init_ms = 1_690_000_000_000u64;
    let elapsed_ms = (1u64 << 32) + 20_000;
    let export_seconds = ((init_ms + elapsed_ms) / 1000) as u32;
    let mut header = ipfix_header(7);
    header[4..8].copy_from_slice(&export_seconds.to_be_bytes());
    let mut body = Builder::new();
    body.put(10_000, 4).put(20_000, 4).put(init_ms, 8);
    let buf = packet(
        header,
        &[
            flowset(2, &template_record(256, &[(22, 4), (21, 4), (160, 8)])),
            flowset(256, &body.buf),
        ],
    );
    let ctx = FlowContext::new();
    assert_eq!(
        ctx.decode(&buf, PacketMeta::now(), &mut |_, _, fields| {
            assert_eq!(
                fields.start_time_ns,
                (init_ms + (1u64 << 32) + 10_000) * 1_000_000
            );
            assert_eq!(fields.end_time_ns, (init_ms + elapsed_ms) * 1_000_000);
        }),
        Ok(1)
    );
}

#[test]
fn decodes_ipfix_packet() {
    let ctx = FlowContext::new();
    let processed = ctx
        .process(&sample_ipfix_packet(), PacketMeta::now())
        .expect("parse ok");
    assert_eq!(processed, 1);

    let collected: Arc<Mutex<Vec<FlowRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = collected.clone();
    ctx.flush(move |rec| sink.lock().unwrap().push(rec.clone()));

    let flows = collected.lock().unwrap();
    assert_eq!(flows.len(), 1);
    assert_eq!(&flows[0].src_ip[12..16], &[192, 168, 0, 1]);
    assert_eq!(&flows[0].dst_ip[12..16], &[8, 8, 8, 8]);
    assert_eq!(flows[0].proto, 17);
    assert_eq!(flows[0].start_time_ns, 1_700_000_000_000_000_000);
    assert_eq!(flows[0].end_time_ns, 1_700_000_000_000_000_000);
}

#[test]
fn options_template_and_data_are_decoded_but_not_flows() {
    // IPFIX Options Template Set (set id 3) with 2 fields, 1 of which is scope,
    // followed by one options data record. The template must be stored and the
    // record counted, but it must never enter the flow cache.
    let mut b = Builder::new();
    // IPFIX header (16 bytes).
    b.put(10, 2) // version
        .put(0, 2) // total length (patched below)
        .put(1_700_000_000, 4) // export time
        .put(5, 4) // sequence
        .put(7, 4); // observation domain id

    // Options Template Set (set id 3): template 260, field count 2, scope 1.
    b.put(3, 2) // set id = IPFIX options template
        .put(18, 2) // set length = 4 + 14
        .put(260, 2) // template id
        .put(2, 2) // total field count (incl. scope)
        .put(1, 2) // scope field count
        .put(149, 2) // scope field: observationDomainId
        .put(4, 2) // scope field length
        .put(34, 2) // option field: samplingInterval
        .put(4, 2); // option field length

    // Options Data Set (set id 260): one 8-byte record.
    b.put(260, 2) // set id = options template id
        .put(12, 2) // set length = 4 + 8
        .put(7, 4) // observationDomainId value
        .put(1000, 4); // samplingInterval value

    set_ipfix_total_length(&mut b.buf);
    let ctx = FlowContext::new();
    let processed = ctx.process(&b.buf, PacketMeta::now()).expect("parse ok");

    assert_eq!(processed, 0);
    assert_eq!(ctx.active_flows(), 0);
    assert_eq!(
        ctx.stats().templates_received,
        0,
        "options are not regular templates"
    );
    assert_eq!(ctx.stats().options_templates_received, 1);
    assert_eq!(ctx.stats().options_records_processed, 1);
    // The samplingInterval (IE 34) carried by the options record is learned as a
    // 1000/1 ratio for this exporter and observation domain (id 7). The record
    // carries no flowSamplerId/selectorId, so it is the domain-wide sampler.
    assert_eq!(ctx.active_samplers(), 1);
    assert_eq!(
        ctx.sampler_ratio(
            SINGLE_EXPORTER,
            Scope::IpfixDomain(7),
            SamplerSelector::Domain
        ),
        Some(SamplingRatio {
            numerator: 1000,
            denominator: 1
        })
    );
}

#[test]
fn options_sampling_scales_ipfix_flow_counters() {
    // One IPFIX message that advertises a domain-wide 1-in-100 sampler (via an
    // options record) and then a flow whose byte/packet counters must be scaled
    // by that rate before it is cached.
    let mut b = Builder::new();
    b.put(10, 2) // version
        .put(0, 2) // total length (patched below)
        .put(1_700_000_000, 4) // export time
        .put(5, 4) // sequence
        .put(7, 4); // observation domain id

    // Options Template Set (set id 3): template 260, scope observationDomainId
    // (IE 149), option samplingInterval (IE 34).
    b.put(3, 2)
        .put(18, 2) // set length = 4 + 14
        .put(260, 2) // template id
        .put(2, 2) // total field count
        .put(1, 2) // scope field count
        .put(149, 2) // scope: observationDomainId
        .put(4, 2)
        .put(34, 2) // option: samplingInterval
        .put(4, 2);
    // Options Data Set (set id 260): domain 7, samplingInterval 100.
    b.put(260, 2).put(12, 2).put(7, 4).put(100, 4);

    // Flow Template Set (set id 2): template 300 with IN_BYTES, IN_PKTS, PROTOCOL.
    b.put(2, 2)
        .put(20, 2) // set length = 4 + 16
        .put(300, 2)
        .put(3, 2)
        .put(1, 2) // IN_BYTES
        .put(4, 2)
        .put(2, 2) // IN_PKTS
        .put(4, 2)
        .put(4, 2) // PROTOCOL
        .put(1, 2);
    // Flow Data Set (set id 300): 1500 bytes / 10 packets, proto 6.
    b.put(300, 2)
        .put(13, 2) // set length = 4 + 9
        .put(1500, 4)
        .put(10, 4)
        .put(6, 1);

    set_ipfix_total_length(&mut b.buf);
    let ctx = FlowContext::new();
    assert_eq!(ctx.process(&b.buf, PacketMeta::now()).expect("parse ok"), 1);
    assert_eq!(
        ctx.sampler_ratio(
            SINGLE_EXPORTER,
            Scope::IpfixDomain(7),
            SamplerSelector::Domain
        ),
        Some(SamplingRatio {
            numerator: 100,
            denominator: 1
        })
    );

    let collected: Arc<Mutex<Vec<FlowRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = collected.clone();
    ctx.flush(move |rec| sink.lock().unwrap().push(rec.clone()));
    let flows = collected.lock().unwrap();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].bytes, 150_000); // 1500 * 100
    assert_eq!(flows[0].packets, 1_000); // 10 * 100
    assert_eq!(flows[0].proto, 6);
}

#[test]
fn cross_domain_sampling_rates_are_ignored() {
    // RFC 7011 §3.4.2.1: a domain-0 message may carry options records scoped to
    // other observation domains. Those rates are neither applied to the header
    // domain nor to the named one, so every domain stays unscaled.
    let mut options_template = Builder::new();
    options_template
        .put(260, 2)
        .put(2, 2)
        .put(1, 2)
        .put(149, 2) // scope: observationDomainId
        .put(4, 2)
        .put(34, 2) // option: samplingInterval
        .put(4, 2);
    let mut options = Builder::new();
    options.put(7, 4).put(10, 4).put(8, 4).put(20, 4);
    let ctx = FlowContext::new();
    let buf = packet(
        ipfix_header(0),
        &[
            flowset(3, &options_template.buf),
            flowset(260, &options.buf),
        ],
    );
    assert_eq!(ctx.process(&buf, PacketMeta::now()), Ok(0));
    assert_eq!(ctx.active_samplers(), 0);

    for domain in [0, 7, 8] {
        assert_eq!(
            ctx.sampler_ratio(
                SINGLE_EXPORTER,
                Scope::IpfixDomain(domain),
                SamplerSelector::Domain
            ),
            None
        );
    }

    for domain in [7, 8] {
        let buf = packet(
            ipfix_header(domain),
            &[
                flowset(2, &template_record(256, &[(1, 4)])),
                flowset(256, &100u32.to_be_bytes()),
            ],
        );
        assert_eq!(ctx.process(&buf, PacketMeta::now()), Ok(1));
    }
    let collected = Mutex::new(Vec::new());
    ctx.flush(|record| collected.lock().unwrap().push((record.scope, record.bytes)));
    let mut bytes = collected.into_inner().unwrap();
    bytes.sort_by_key(|(scope, _)| scope.observation_domain());
    assert_eq!(
        bytes,
        [(Scope::IpfixDomain(7), 100), (Scope::IpfixDomain(8), 100)]
    );
}

/// An IPFIX message for domain 7 made of the given `(set id, body)` Sets.
fn ipfix_message(sets: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = Builder::new();
    b.put(10, 2)
        .put(0, 2)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(7, 4);
    for &(set_id, body) in sets {
        b.put(set_id as u64, 2).put(4 + body.len() as u64, 2);
        b.buf.extend_from_slice(body);
    }
    set_ipfix_total_length(&mut b.buf);
    b.buf
}

#[test]
fn udp_template_withdrawals_are_ignored() {
    // RFC 7011 §8.4: a UDP collector must ignore Template Withdrawals. Both a
    // specific withdrawal and the "withdraw all" id (2) leave the cached
    // definition in place without consuming another slot.
    let template = [0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x08]; // 256: octetDeltaCount/8
    let data = 1500u64.to_be_bytes();
    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&ipfix_message(&[(2, &template)]), PacketMeta::now()),
        Ok(0)
    );

    let withdrawals: [&[u8]; 2] = [&[0x01, 0x00, 0x00, 0x00], &[0x00, 0x02, 0x00, 0x00]];
    for withdrawal in withdrawals {
        let msg = ipfix_message(&[(2, withdrawal), (256, &data)]);
        assert_eq!(ctx.process(&msg, PacketMeta::now()), Ok(1));
    }
    let stats = ctx.stats();
    assert_eq!(ctx.active_templates(), 1);
    assert_eq!(
        stats.templates_received, 1,
        "withdrawals are not definitions"
    );
    assert_eq!(stats.malformed_packets, 0);
}

#[test]
fn udp_options_template_withdrawals_are_ignored() {
    let template = [
        0x01, 0x04, 0x00, 0x02, 0x00, 0x01, // 260: 2 fields, 1 scope
        0x00, 0x95, 0x00, 0x04, // observationDomainId/4
        0x00, 0x22, 0x00, 0x04, // samplingInterval/4
    ];
    let data = [0, 0, 0, 7, 0, 0, 0x03, 0xE8];
    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&ipfix_message(&[(3, &template)]), PacketMeta::now()),
        Ok(0)
    );

    // Options withdrawals are 4 bytes (RFC 7011 §8.1); several in one Set must
    // stay aligned rather than being misread as a 6-byte options header.
    let withdrawals = [
        0x01, 0x04, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00,
    ];
    let msg = ipfix_message(&[(3, &withdrawals), (260, &data)]);
    assert_eq!(ctx.process(&msg, PacketMeta::now()), Ok(0));

    let stats = ctx.stats();
    assert_eq!(ctx.active_templates(), 1);
    assert_eq!(stats.options_templates_received, 1);
    assert_eq!(stats.options_records_processed, 1);
    assert_eq!(stats.malformed_packets, 0);
}

#[test]
fn netflow_v9_template_set_ids_are_ignored() {
    // RFC 7011 §3.3.2: Set IDs 0 and 1 are not used by IPFIX. Neither may
    // install a template nor replace the one defined through Set ID 2.
    let template = [0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x08]; // 256: octetDeltaCount/8
    let v9_options = [
        0x01, 0x04, 0x00, 0x04, 0x00, 0x04, // 260: 4-byte scope, 4-byte options
        0x00, 0x01, 0x00, 0x04, // scope: System/4
        0x00, 0x22, 0x00, 0x04, // samplingInterval/4
    ];
    let options_data = [0, 0, 0, 7, 0, 0, 0x03, 0xE8];
    let ctx = FlowContext::new();
    let msg = ipfix_message(&[
        (0, &template),
        (256, &[0; 8]),
        (1, &v9_options),
        (260, &options_data),
    ]);
    assert_eq!(ctx.process(&msg, PacketMeta::now()), Ok(0));
    assert_eq!(ctx.active_templates(), 0);

    let replacement = [0x01, 0x00, 0x00, 0x01, 0x00, 0x04, 0x00, 0x04]; // 256: protocolIdentifier/4
    let msg = ipfix_message(&[
        (2, &template),
        (0, &replacement),
        (256, &1500u64.to_be_bytes()),
    ]);
    assert_eq!(ctx.process(&msg, PacketMeta::now()), Ok(1));

    let stats = ctx.stats();
    assert_eq!(ctx.active_templates(), 1);
    assert_eq!(stats.templates_received, 1);
    assert_eq!(stats.options_templates_received, 0);
    assert_eq!(stats.options_records_processed, 0);
    assert_eq!(stats.malformed_packets, 0);
}

#[test]
fn trailing_bytes_beyond_total_length_are_ignored() {
    // Bytes past the declared message length must not be walked: appending
    // garbage after `total_length` leaves decoding unchanged.
    let mut packet = sample_ipfix_packet();
    packet.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03]);

    let ctx = FlowContext::new();
    assert_eq!(ctx.process(&packet, PacketMeta::now()), Ok(1));
    assert_eq!(ctx.stats().pkts_parsed, 1);
    assert_eq!(ctx.stats().pkts_parse_error, 0);
    assert_eq!(ctx.active_flows(), 1);
}

#[test]
fn total_length_claiming_more_than_datagram_is_rejected() {
    // A message whose declared `total_length` exceeds the received datagram is
    // truncated/inconsistent and must be rejected, not partially parsed.
    let mut packet = sample_ipfix_packet();
    let overstated = (packet.len() as u16) + 8;
    packet[2..4].copy_from_slice(&overstated.to_be_bytes());

    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&packet, PacketMeta::now()),
        Err(PacketError::InconsistentIpfixLength)
    );
    assert_eq!(
        ctx.stats().pkts_parsed,
        0,
        "an inconsistent message is not counted as parsed"
    );
    assert_eq!(ctx.stats().pkts_parse_error, 1);
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn total_length_below_header_is_rejected() {
    // `total_length` smaller than the 16-byte IPFIX header is impossible.
    let mut packet = sample_ipfix_packet();
    packet[2..4].copy_from_slice(&8u16.to_be_bytes());

    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&packet, PacketMeta::now()),
        Err(PacketError::InconsistentIpfixLength)
    );
    assert_eq!(ctx.stats().pkts_parse_error, 1);
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn total_length_that_truncates_a_set_is_rejected() {
    // total_length = 40 covers the template set (20) plus only the 4-byte data
    // Set header, cutting off the data Set body. That Set overruns the declared
    // message, so the whole message is rejected.
    let mut packet = sample_ipfix_packet();
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());

    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&packet, PacketMeta::now()),
        Err(PacketError::InconsistentIpfixLength)
    );
    assert_eq!(ctx.stats().pkts_parsed, 0);
    assert_eq!(ctx.stats().pkts_parse_error, 1);
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn total_length_can_shorten_the_walk() {
    // A declared length shorter than the datagram must bound the walk: here it
    // covers only the template set (header 16 + template 20 = 36), so the data
    // set that follows is not decoded.
    let mut packet = sample_ipfix_packet();
    packet[2..4].copy_from_slice(&36u16.to_be_bytes());

    let ctx = FlowContext::new();
    assert_eq!(
        ctx.process(&packet, PacketMeta::now()),
        Ok(0),
        "data set is beyond total_length"
    );
    assert_eq!(ctx.stats().pkts_parsed, 1);
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn data_sets_without_template_are_skipped_and_counted() {
    let msg = ipfix_message(&[
        (260, &[0, 0, 0, 7, 0, 0, 0x03, 0xE8]),
        (300, &1500u64.to_be_bytes()),
        (301, &2500u64.to_be_bytes()),
    ]);
    let ctx = FlowContext::new();
    assert_eq!(ctx.process(&msg, PacketMeta::now()), Ok(0));
    let stats = ctx.stats();
    assert_eq!(ctx.active_flows(), 0);
    assert_eq!(stats.malformed_packets, 0);
    assert_eq!(stats.data_sets_unknown_template, 3);
}

#[test]
fn zero_observation_domain_scope_keeps_the_header_domain() {
    // IE 149 value 0 identifies no specific Observation Domain, so the rate
    // stays with the message header's domain.
    let mut options_template = Builder::new();
    options_template
        .put(260, 2)
        .put(2, 2)
        .put(1, 2)
        .put(149, 2)
        .put(4, 2)
        .put(34, 2)
        .put(4, 2);
    let mut options = Builder::new();
    options.put(0, 4).put(10, 4);
    let ctx = FlowContext::new();
    let buf = packet(
        ipfix_header(7),
        &[
            flowset(3, &options_template.buf),
            flowset(260, &options.buf),
        ],
    );
    assert_eq!(ctx.process(&buf, PacketMeta::now()), Ok(0));
    for (domain, interval) in [(0, None), (7, Some(10))] {
        assert_eq!(
            ctx.sampler_ratio(
                SINGLE_EXPORTER,
                Scope::IpfixDomain(domain),
                SamplerSelector::Domain
            ),
            interval.map(|numerator| SamplingRatio {
                numerator,
                denominator: 1
            })
        );
    }
}

#[test]
fn conflicting_observation_domain_scopes_are_rejected() {
    // Two nonzero observationDomainId scope fields that disagree leave the
    // record's domain undefined, whichever order they appear in.
    let mut options_template = Builder::new();
    options_template
        .put(260, 2)
        .put(3, 2)
        .put(2, 2)
        .put(149, 2)
        .put(4, 2)
        .put(149, 2)
        .put(4, 2)
        .put(34, 2)
        .put(4, 2);
    for (first, second) in [(7, 8), (8, 7)] {
        let mut options = Builder::new();
        options.put(first, 4).put(second, 4).put(10, 4);
        let ctx = FlowContext::new();
        let buf = packet(
            ipfix_header(7),
            &[
                flowset(3, &options_template.buf),
                flowset(260, &options.buf),
            ],
        );
        assert_eq!(ctx.process(&buf, PacketMeta::now()), Ok(0));
        assert_eq!(ctx.active_samplers(), 0);
    }
}
