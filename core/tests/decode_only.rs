// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tests for the decode-only path (`FlowContext::decode`), which
//! emits one record per decoded data record through a sink and never touches the
//! flow cache. This is the split that lets the parser drive an external
//! aggregator.

mod common;

use common::{flowset, ipfix_header, packet, sample_v5_packet, sample_v9_packet, Builder};
use netflow_analyzer_core::elements;
use netflow_analyzer_core::records::FlowFields;
use netflow_analyzer_core::{ExporterKey, FlowContext, PacketMeta, Scope, SINGLE_EXPORTER};

#[test]
fn decode_emits_per_record_without_caching() {
    let ctx = FlowContext::new();

    let mut collected: Vec<(u32, FlowFields)> = Vec::new();
    let processed = ctx
        .decode(
            &sample_v9_packet(),
            PacketMeta::now(),
            &mut |_, scope, fields| {
                collected.push((scope.observation_domain(), *fields));
            },
        )
        .expect("parse ok");

    assert_eq!(processed, 1, "one data record decoded");
    assert_eq!(collected.len(), 1, "sink invoked once");
    // Crucially: nothing is aggregated into the flow cache.
    assert_eq!(ctx.active_flows(), 0, "decode-only must not cache flows");

    let (domain, fields) = &collected[0];
    assert_eq!(*domain, 42, "v9 source id is the observation domain");
    assert_eq!(&fields.src_ip[12..16], &[192, 168, 1, 10]);
    assert_eq!(&fields.dst_ip[12..16], &[10, 0, 0, 5]);
    assert_eq!(fields.src_port, 12345);
    assert_eq!(fields.dst_port, 443);
    assert_eq!(fields.proto, 6);
    assert_eq!(fields.bytes, 1500);
    assert_eq!(fields.packets, 10);

    // Parse/template counters still advance; flow gauges stay at zero.
    let stats = ctx.stats();
    assert_eq!(stats.pkts_parsed, 1);
    assert_eq!(stats.templates_received, 1);
    assert_eq!(stats.data_records_processed, 1);
    assert_eq!(stats.active_flows, 0);
    assert_eq!(stats.flows_output, 0);
}

#[test]
fn decode_does_not_accumulate_across_calls() {
    // The fused path would fold repeated 5-tuples into one accumulating flow.
    // The decode-only path must instead surface each record independently.
    let ctx = FlowContext::new();
    let packet = sample_v9_packet();

    let mut count = 0usize;
    let mut last = FlowFields::default();
    let mut sink = |_: ExporterKey, _: Scope, fields: &FlowFields| {
        count += 1;
        last = *fields;
    };
    ctx.decode(&packet, PacketMeta::now(), &mut sink)
        .expect("parse ok");
    ctx.decode(&packet, PacketMeta::now(), &mut sink)
        .expect("parse ok");

    assert_eq!(count, 2, "each record surfaced separately");
    assert_eq!(last.bytes, 1500, "no accumulation on the decode path");
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn decode_v5_reports_zero_domain() {
    let ctx = FlowContext::new();
    let packet = sample_v5_packet(&[([192, 168, 0, 1], [8, 8, 8, 8], 3, 400, 1111, 53, 17)]);

    let mut domains = Vec::new();
    let processed = ctx
        .decode(&packet, PacketMeta::now(), &mut |_, scope, _fields| {
            domains.push(scope.observation_domain())
        })
        .expect("parse ok");

    assert_eq!(processed, 1);
    assert_eq!(domains, vec![0], "v5 is template-less and domain-less");
    assert_eq!(ctx.active_flows(), 0);
}

#[test]
fn decode_counts_options_records_but_never_emits_them() {
    // A well-formed v9 options template + one options data record. Options data
    // is exporter metadata, not a flow, so the sink must never see it.
    let mut b = Builder::new();
    b.put(9, 2)
        .put(2, 2)
        .put(1000, 4)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(42, 4);
    b.put(1, 2)
        .put(18, 2)
        .put(260, 2)
        .put(4, 2)
        .put(4, 2)
        .put(1, 2)
        .put(4, 2)
        .put(34, 2)
        .put(4, 2);
    b.put(260, 2).put(12, 2).put(0x0000_0001, 4).put(1000, 4);

    let ctx = FlowContext::new();
    let mut emitted = 0usize;
    let processed = ctx
        .decode(&b.buf, PacketMeta::now(), &mut |_, _d, _f| emitted += 1)
        .expect("parse ok");

    assert_eq!(processed, 0, "options records are not flows");
    assert_eq!(emitted, 0, "sink is never called for options data");
    assert_eq!(ctx.stats().options_records_processed, 1);
    assert_eq!(ctx.active_flows(), 0);
}

type VisitedField = (u16, Option<u32>, Vec<u8>, bool, Option<&'static str>);
type VisitedRecord = (Scope, u16, bool, Vec<VisitedField>);

fn visit_fields(ctx: &FlowContext, bytes: &[u8]) -> (usize, Vec<VisitedRecord>) {
    let mut records = Vec::new();
    let decoded = ctx
        .decode_fields(
            bytes,
            PacketMeta::at(1_700_000_000_000_000_000).exporter(SINGLE_EXPORTER),
            &mut |_, scope, record| {
                let mut fields = Vec::new();
                record.for_each_field(|field| {
                    fields.push((
                        field.element_id(),
                        field.enterprise_number(),
                        field.value().to_vec(),
                        field.is_scope(),
                        field.element().map(|element| element.name()),
                    ))
                });
                records.push((scope, record.template_id(), record.is_options(), fields));
            },
        )
        .expect("parse ok");
    (decoded, records)
}

#[test]
fn field_visitor_exposes_unknown_enterprise_and_variable_length_fields() {
    let mut template = Builder::new();
    template
        .put(256, 2)
        .put(4, 2)
        .put(elements::OCTET_DELTA_COUNT as u64, 2)
        .put(8, 2)
        .put(0x8000 | 100, 2)
        .put(4, 2)
        .put(9, 4)
        .put(600, 2)
        .put(2, 2)
        .put(elements::INTERFACE_NAME as u64, 2)
        .put(0xffff, 2);
    let mut data = Builder::new();
    data.put(1500, 8).put(0xdead_beef, 4).put(7, 2).put(3, 1);
    data.buf.extend_from_slice(b"eth");
    let bytes = packet(
        ipfix_header(5),
        &[flowset(2, &template.buf), flowset(256, &data.buf)],
    );

    let ctx = FlowContext::new();
    let (decoded, records) = visit_fields(&ctx, &bytes);

    assert_eq!(decoded, 1);
    assert_eq!(ctx.active_flows(), 0);
    assert_eq!(
        records,
        vec![(
            Scope::IpfixDomain(5),
            256,
            false,
            vec![
                (
                    1,
                    None,
                    1500u64.to_be_bytes().to_vec(),
                    false,
                    Some("octetDeltaCount")
                ),
                (100, Some(9), vec![0xde, 0xad, 0xbe, 0xef], false, None),
                (600, None, vec![0, 7], false, None),
                (
                    elements::INTERFACE_NAME,
                    None,
                    b"eth".to_vec(),
                    false,
                    Some("interfaceName")
                ),
            ],
        )]
    );
}

#[test]
fn field_visitor_delivers_options_records_without_misreading_v9_scope_types() {
    let mut b = Builder::new();
    b.put(9, 2)
        .put(2, 2)
        .put(1000, 4)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(42, 4);
    b.put(1, 2)
        .put(18, 2)
        .put(260, 2)
        .put(4, 2)
        .put(4, 2)
        .put(1, 2)
        .put(4, 2)
        .put(34, 2)
        .put(4, 2);
    b.put(260, 2).put(12, 2).put(0x0000_0001, 4).put(1000, 4);

    let ctx = FlowContext::new();
    let (decoded, records) = visit_fields(&ctx, &b.buf);

    assert_eq!(decoded, 1, "options records are delivered and counted");
    assert_eq!(ctx.stats().options_records_processed, 1);
    assert_eq!(ctx.stats().data_records_processed, 0);
    assert_eq!(
        records,
        vec![(
            Scope::V9Domain(42),
            260,
            true,
            vec![
                (1, None, vec![0, 0, 0, 1], true, None),
                (
                    34,
                    None,
                    1000u32.to_be_bytes().to_vec(),
                    false,
                    Some("samplingInterval")
                ),
            ],
        )]
    );
}

#[test]
fn field_visitor_omits_metadata_for_v9_field_types_above_127() {
    let mut b = Builder::new();
    b.put(9, 2)
        .put(2, 2)
        .put(1000, 4)
        .put(1_700_000_000, 4)
        .put(1, 4)
        .put(42, 4);
    b.put(0, 2)
        .put(16, 2)
        .put(256, 2)
        .put(2, 2)
        .put(8, 2)
        .put(4, 2)
        .put(444, 2)
        .put(4, 2);
    b.put(256, 2).put(12, 2).put(0xC0A8_0001, 4).put(65001, 4);

    let ctx = FlowContext::new();
    let (decoded, records) = visit_fields(&ctx, &b.buf);

    assert_eq!(decoded, 1);
    assert_eq!(
        records,
        vec![(
            Scope::V9Domain(42),
            256,
            false,
            vec![
                (
                    8,
                    None,
                    vec![0xC0, 0xA8, 0, 1],
                    false,
                    Some("sourceIPv4Address")
                ),
                (444, None, 65001u32.to_be_bytes().to_vec(), false, None),
            ],
        )]
    );
}

#[test]
fn field_visitor_skips_v5_records() {
    let ctx = FlowContext::new();
    let (decoded, records) = visit_fields(&ctx, &sample_v5_packet(&[Default::default()]));
    assert_eq!(decoded, 0, "v5 records have no template to visit");
    assert!(records.is_empty());
    assert_eq!(
        ctx.stats().data_records_processed,
        1,
        "but are still counted"
    );
}

#[test]
fn field_visitor_resolves_ipfix_scope_fields_and_empty_variable_length_values() {
    let mut template = Builder::new();
    template
        .put(300, 2)
        .put(3, 2)
        .put(1, 2)
        .put(elements::OBSERVATION_DOMAIN_ID as u64, 2)
        .put(4, 2)
        .put(elements::SAMPLING_PACKET_INTERVAL as u64, 2)
        .put(4, 2)
        .put(elements::INTERFACE_DESCRIPTION as u64, 2)
        .put(0xffff, 2);
    let mut data = Builder::new();
    data.put(5, 4).put(10, 4).put(0, 1);
    let bytes = packet(
        ipfix_header(5),
        &[flowset(3, &template.buf), flowset(300, &data.buf)],
    );

    let (decoded, records) = visit_fields(&FlowContext::new(), &bytes);

    assert_eq!(decoded, 1);
    assert_eq!(
        records,
        vec![(
            Scope::IpfixDomain(5),
            300,
            true,
            vec![
                (
                    elements::OBSERVATION_DOMAIN_ID,
                    None,
                    vec![0, 0, 0, 5],
                    true,
                    Some("observationDomainId")
                ),
                (
                    elements::SAMPLING_PACKET_INTERVAL,
                    None,
                    vec![0, 0, 0, 10],
                    false,
                    Some("samplingPacketInterval")
                ),
                (
                    elements::INTERFACE_DESCRIPTION,
                    None,
                    Vec::new(),
                    false,
                    Some("interfaceDescription")
                ),
            ],
        )]
    );
}
