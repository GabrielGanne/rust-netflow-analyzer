// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! # netflow_analyzer_core
//!
//! A high-performance, zero-copy NetFlow v5, NetFlow v9, and IPFIX decoding and
//! flow aggregation engine in Rust.
//!
//! `netflow_analyzer_core` parses exported datagrams directly from caller-provided
//! byte buffers without heap allocations for packet framing. It manages template
//! definitions, tracks exporter clock skew, and folds decoded flow records into an
//! internally sharded, size-bounded cache supporting concurrent ingestion, flushing,
//! and background timeout aging.
//!
//! ## Quick Start
//!
//! ```rust
//! use netflow_analyzer_core::{FlowContext, PacketMeta};
//!
//! let ctx = FlowContext::new();
//!
//! // Fused decode + aggregation path
//! let packet: &[u8] = &[]; // Raw NetFlow or IPFIX packet bytes
//! if !packet.is_empty() {
//!     let count = ctx.process(packet, PacketMeta::now()).unwrap();
//!     println!("Decoded and cached {count} records");
//! }
//!
//! // Read diagnostic counters and active flow count
//! let stats = ctx.stats();
//! println!("Active flows in cache: {}", stats.active_flows);
//! ```
//!
//! ## Decode-Only Mode
//!
//! To bypass cache aggregation and receive decoded records directly:
//!
//! ```rust
//! use netflow_analyzer_core::{FlowContext, PacketMeta};
//!
//! let ctx = FlowContext::new();
//! let packet: &[u8] = &[];
//! if !packet.is_empty() {
//!     ctx.decode(packet, PacketMeta::now(), &mut |_exporter, scope, fields| {
//!         println!("Observed {scope:?}, bytes: {}", fields.bytes);
//!     }).unwrap();
//! }
//! ```

#![forbid(unsafe_code)]

/// Cache configurations and hard caps for flows and templates.
pub mod cache;
/// Exporter clock tracking and skew validation.
pub mod clock;
/// IANA IPFIX Information Element registry.
pub mod elements;
/// Template definitions and protocol versions.
pub mod parser;
/// Flow record representation, field bitmasks, and metadata.
pub mod records;
/// Packet sampling factors and options-template tracking.
pub mod sampling;
/// Exporter keys and protocol-tagged observation domain scopes.
pub mod scope;
/// Telemetry snapshots and diagnostic counters.
pub mod stats;

pub use cache::AgingConfig;
pub use clock::ClockConfig;
pub use records::{DataRecord, Field, FlowFields, FlowRecord, NetflowAnalyzerFlowRecord};
pub use scope::{ExporterKey, Scope, SINGLE_EXPORTER};
pub use stats::NetflowAnalyzerStats;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cache::{
    AgingHandle, FlowCache, TemplateCache, DEFAULT_MAX_FLOWS, DEFAULT_MAX_TEMPLATES,
    DEFAULT_TEMPLATE_LIFETIME,
};
use clock::{ClockDecision, ClockTracker};
use parser::{
    NetflowV5Header, ParsedHeader, ProtocolVersion, FIRST_DATA_SET_ID, FLOWSET_ID_V9_OPTIONS,
    FLOWSET_ID_V9_TEMPLATE, IPFIX_HEADER_LEN, SET_ID_IPFIX_OPTIONS, SET_ID_IPFIX_TEMPLATE,
    V5_RECORD_LEN,
};
use records::RecordTimeContext;
use sampling::{SamplingRatio, SamplingTracker};
use stats::InternalCounters;

/// Errors that can occur when processing or decoding a NetFlow/IPFIX packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketError {
    /// The NetFlow/IPFIX packet header was structurally invalid, unsupported, or truncated.
    InvalidHeader,
    /// The IPFIX message `total_length` was inconsistent with the received datagram
    /// or its Sets.
    InconsistentIpfixLength,
    /// The packet was dropped because the exporter's clock skew exceeded the configured
    /// limit (and timestamp fallback was not enabled).
    ClockSkewExceeded,
}

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHeader => write!(f, "Failed to parse NetFlow header packet structure"),
            Self::InconsistentIpfixLength => {
                write!(
                    f,
                    "IPFIX message total_length is inconsistent with the datagram"
                )
            }
            Self::ClockSkewExceeded => {
                write!(
                    f,
                    "Packet dropped because exporter clock skew exceeds limit"
                )
            }
        }
    }
}

impl std::error::Error for PacketError {}

/// Legacy error string returned when clock validation rejects an otherwise parseable packet.
#[deprecated(note = "use PacketError::ClockSkewExceeded instead")]
pub const CLOCK_SKEW_ERROR: &str = "Packet dropped because exporter clock skew exceeds limit";

/// Returns true if `body` is tiled exactly by IPFIX Sets: every Set has a valid
/// length (at least the 4-byte Set header) that fits, and the Sets consume the
/// whole slice with nothing left over. A Set that overruns the declared message,
/// or stray trailing bytes, means the declared `total_length` is inconsistent.
fn ipfix_sets_tile_exactly(mut body: &[u8]) -> bool {
    while !body.is_empty() {
        // A full 4-byte Set header (set id + length) must be present.
        if body.len() < 4 {
            return false;
        }
        let set_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if set_len < 4 || set_len > body.len() {
            return false;
        }
        body = &body[set_len..];
    }
    true
}

/// Sampling ratio advertised by a NetFlow v5 header `sampling_interval`: the
/// top 2 bits are the sampling mode and the low 14 bits the "1 in N" interval.
/// The interval is honoured whatever the mode, since exporters commonly leave
/// the mode bits clear; `0` and `1` both mean unsampled.
fn v5_sampling_ratio(sampling_interval: u16) -> SamplingRatio {
    match u64::from(sampling_interval & 0x3FFF) {
        0 | 1 => SamplingRatio::NONE,
        interval => SamplingRatio {
            numerator: interval,
            denominator: 1,
        },
    }
}

/// A NetFlow v9 suffix entry: the remaining payload length at a Set, the
/// record bounds of the suffix from that Set, and whether that Set is a data
/// set whose template was not cached.
type V9Suffix = (usize, Option<(usize, usize)>, bool);

/// Set of template IDs defined by skipped template sets during a trailing scan.
/// Keeps up to 4 distinct IDs inline with zero heap allocation and spills to a
/// 65,536-bit bitset beyond that for O(1) worst-case lookup.
enum SkippedTemplates {
    Inline { ids: [u16; 4], len: usize },
    Bitset(Vec<u64>),
}

impl SkippedTemplates {
    fn new() -> Self {
        Self::Inline {
            ids: [0; 4],
            len: 0,
        }
    }

    fn set_bit(words: &mut [u64], id: u16) {
        let idx = usize::from(id);
        words[idx / 64] |= 1 << (idx % 64);
    }

    fn contains(&self, id: u16) -> bool {
        match self {
            Self::Inline { ids, len } => ids[..*len].contains(&id),
            Self::Bitset(words) => {
                let idx = usize::from(id);
                (words[idx / 64] >> (idx % 64)) & 1 != 0
            }
        }
    }

    fn insert(&mut self, id: u16) {
        match self {
            Self::Inline { ids, len } => {
                if ids[..*len].contains(&id) {
                    return;
                }
                if *len < ids.len() {
                    ids[*len] = id;
                    *len += 1;
                    return;
                }
                let mut words = vec![0u64; 1024];
                for &existing in &ids[..*len] {
                    Self::set_bit(&mut words, existing);
                }
                Self::set_bit(&mut words, id);
                *self = Self::Bitset(words);
            }
            Self::Bitset(words) => Self::set_bit(words, id),
        }
    }
}

/// Returns false for a Template Withdrawal (a zero-field record, RFC 7011 §8.1).
///
/// Withdrawals are ignored for every transport: RFC 7011 §8.4 requires UDP
/// collectors to ignore them, and the transport-agnostic core cannot tell a
/// reliable session apart. Templates instead age out via the template lifetime
/// or are dropped by an explicit exporter purge.
fn is_definition(template: &parser::TemplateRecord) -> bool {
    !template.fields.is_empty()
}

fn v9_record_bounds(template: &parser::TemplateRecord, body: &[u8]) -> Option<(usize, usize)> {
    if let Some(width) = template.fixed_length {
        if width == 0 {
            return None;
        }
        let maximum = body.len() / width;
        let mut minimum = maximum;
        if width < 4 && body.len() % 4 == 0 {
            for padding in 1..=3.min(body.len()) {
                if (body.len() - padding) % width == 0
                    && body[body.len() - padding..].iter().all(|&byte| byte == 0)
                {
                    minimum = minimum.min((body.len() - padding) / width);
                }
            }
        }
        return Some((minimum, maximum));
    }
    let mut cursor = body;
    let mut count = 0;
    while !cursor.is_empty() {
        let (_, consumed) = FlowFields::from_record_sized(template, cursor)?;
        if consumed == 0 {
            return None;
        }
        cursor = &cursor[consumed..];
        count += 1;
    }
    Some((count, count))
}

/// Current wall-clock time as Unix nanoseconds, saturating at `u64::MAX`.
pub(crate) fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

/// Top-level engine configuration combining cache caps and aging timings.
///
/// Start from [`EngineConfig::default`] and override individual fields; the
/// struct is non-exhaustive so new settings can be added without breaking callers.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct EngineConfig {
    /// Maximum number of active flows retained in the flow cache before dropping new flows.
    pub max_flows: usize,
    /// Maximum number of templates retained in the template cache.
    pub max_templates: usize,
    /// How long a template stays usable after its latest definition or refresh;
    /// defaults to [`cache::DEFAULT_TEMPLATE_LIFETIME`]. RFC 7011 §8.4 lets UDP
    /// collectors expire templates and recommends at least 3 times the
    /// exporter's template retransmission interval.
    ///
    /// `None` never expires templates, matching TCP/SCTP Transport Sessions
    /// (RFC 7011 §8, §8.1). Template Withdrawals are ignored, so the host must
    /// then call [`FlowContext::purge_exporter`] when a session ends.
    pub template_lifetime: Option<Duration>,
    /// Timeout and scan interval parameters for the background aging thread.
    pub aging: AgingConfig,
    /// Clock synchronization and skew tolerance settings.
    pub clock: ClockConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_FLOWS,
            max_templates: DEFAULT_MAX_TEMPLATES,
            template_lifetime: Some(DEFAULT_TEMPLATE_LIFETIME),
            aging: AgingConfig::default(),
            clock: ClockConfig::default(),
        }
    }
}

/// Per-packet inputs of [`FlowContext::process`], [`FlowContext::decode`], and
/// [`FlowContext::decode_fields`].
///
/// Built with [`Self::now`] or [`Self::at`], optionally refined with
/// [`Self::exporter`], so the receipt-time source is always explicit at the
/// call site.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    /// Exporter/transport session the packet belongs to; [`SINGLE_EXPORTER`]
    /// unless set with [`Self::exporter`].
    pub exporter: ExporterKey,
    /// Unix-nanosecond receipt timestamp, or `None` for the wall clock at
    /// decode time. Capture readers should pass the packet's capture timestamp.
    pub receipt_time_ns: Option<u64>,
}

impl PacketMeta {
    /// Single exporter, received now (wall clock read at decode time).
    pub const fn now() -> Self {
        Self {
            exporter: SINGLE_EXPORTER,
            receipt_time_ns: None,
        }
    }

    /// Single exporter, received at `receipt_time_ns` Unix nanoseconds.
    pub const fn at(receipt_time_ns: u64) -> Self {
        Self {
            exporter: SINGLE_EXPORTER,
            receipt_time_ns: Some(receipt_time_ns),
        }
    }

    /// Attributes the packet to `exporter`.
    pub const fn exporter(self, exporter: ExporterKey) -> Self {
        Self { exporter, ..self }
    }

    fn receipt_time_ns(&self) -> u64 {
        self.receipt_time_ns.unwrap_or_else(now_unix_ns)
    }
}

/// The core ingestion and state-tracking engine.
///
/// A single `FlowContext` is shared (via `Arc`) across all worker threads. Its
/// caches are internally sharded, so concurrent [`Self::process`] calls update
/// flow records without a cache-wide lock. Template definitions, template
/// capacity reclamation, and template expiry sweeps share one
/// template-cache-wide mutex across all exporters.
///
/// # Time domains
///
/// Flow aging and template expiry run on the receipt time of each packet. A
/// [`PacketMeta::now`] packet, and the background worker started by
/// [`Self::start_aging`], read the wall clock. A [`PacketMeta::at`] packet
/// uses the caller's timestamp instead, which lets a capture replay or a test
/// age state deterministically through [`Self::age_at`].
///
/// Use **one** time domain per context: either [`PacketMeta::now`] with
/// [`Self::start_aging`], or [`PacketMeta::at`] with [`Self::age_at`].
/// Mixing them, for example feeding capture timestamps while the background
/// worker sweeps at wall-clock time, ages flows and templates against
/// unrelated clocks. Time moving backwards never ages state early: elapsed
/// time saturates at zero.
pub struct FlowContext {
    counters: Arc<InternalCounters>,
    templates: Arc<TemplateCache>,
    flows: Arc<FlowCache>,
    clocks: Arc<ClockTracker>,
    sampling: Arc<SamplingTracker>,
    aging_cfg: AgingConfig,
    clock_cfg: ClockConfig,
    aging: Mutex<Option<AgingHandle>>,
}

/// Per-record outputs of `FlowContext::decode_at`: normalized fields for flow
/// records, and the raw [`DataRecord`] for every v9/IPFIX record.
struct RecordSinks<'s> {
    flow: &'s mut dyn FnMut(ExporterKey, Scope, &FlowFields, SamplingRatio),
    record: &'s mut dyn FnMut(ExporterKey, Scope, &DataRecord<'_>),
}

impl FlowContext {
    /// Creates an engine using the default configuration.
    pub fn new() -> Self {
        Self::with_config(EngineConfig::default())
    }

    /// Creates an engine with explicit cache caps and aging timings.
    pub fn with_config(cfg: EngineConfig) -> Self {
        Self {
            counters: Arc::new(InternalCounters::default()),
            templates: Arc::new(TemplateCache::new(cfg.max_templates, cfg.template_lifetime)),
            flows: Arc::new(FlowCache::new(cfg.max_flows)),
            clocks: Arc::new(ClockTracker::new(cfg.max_templates)),
            sampling: Arc::new(SamplingTracker::new(cfg.max_templates)),
            aging_cfg: cfg.aging,
            clock_cfg: cfg.clock,
            aging: Mutex::new(None),
        }
    }

    /// Fused decode + aggregate: decodes one exported datagram and folds its
    /// flow records into the cache, updating template, clock, and sampling
    /// state.
    ///
    /// `meta.exporter` scopes all template, clock, and flow state and is
    /// stamped onto every emitted record, so one [`FlowContext`] can serve many
    /// exporters without their state colliding. See `docs/exporter-identity.md`
    /// for the caller contract governing how keys must be allocated and never
    /// reused. The receipt time also drives flow aging and template expiry; see
    /// the [time domains](Self#time-domains) note before combining it with
    /// [`Self::start_aging`].
    ///
    /// Returns the number of flow records decoded. A record the flow cache
    /// rejects at its `max_flows` cap is still counted: it is not cached and
    /// increments `flows_dropped` in [`Self::stats`] instead.
    /// The input is borrowed and never copied: parsing operates directly on the
    /// caller's buffer.
    pub fn process(&self, raw_bytes: &[u8], meta: PacketMeta) -> Result<usize, PacketError> {
        let receipt_time_ns = meta.receipt_time_ns();
        self.decode_at(
            meta.exporter,
            raw_bytes,
            receipt_time_ns,
            &mut |exporter, scope, fields, ratio| {
                self.flows.upsert_sampled(
                    exporter,
                    scope,
                    fields,
                    &self.counters,
                    receipt_time_ns,
                    ratio,
                );
            },
            &mut |_, _, _| {},
        )
    }

    /// Decode-only counterpart of [`Self::process`]: parses a datagram and
    /// emits each decoded flow record through `sink` as `(exporter_key, scope,
    /// &FlowFields)` **without** touching the flow cache, so it can drive an
    /// external aggregator. Template, options-template, clock, and sampling
    /// state is still updated and retained per exporter (it is required to
    /// decode later packets), but no flow aggregation, timeouts, or eviction
    /// take place. Byte and packet counters are scaled by the sampling ratio.
    /// Options data records are counted but not emitted, mirroring the fused
    /// path.
    pub fn decode(
        &self,
        raw_bytes: &[u8],
        meta: PacketMeta,
        sink: &mut dyn FnMut(ExporterKey, Scope, &FlowFields),
    ) -> Result<usize, PacketError> {
        self.decode_at(
            meta.exporter,
            raw_bytes,
            meta.receipt_time_ns(),
            &mut |exporter, scope, fields, ratio| {
                let mut fields = *fields;
                fields.bytes = ratio.expand(fields.bytes);
                fields.packets = ratio.expand(fields.packets);
                sink(exporter, scope, &fields);
            },
            &mut |_, _, _| {},
        )
    }

    /// Field-level decode-only entry point: delivers every NetFlow v9 and IPFIX
    /// data record, flow and options alike, to `sink` as a [`DataRecord`] whose
    /// fields can be walked with their IANA metadata, including unknown and
    /// enterprise-specific elements. NetFlow v5 records have no template and
    /// are not delivered.
    ///
    /// Like [`Self::decode`], template, clock, and sampling state is updated
    /// and the flow cache is never touched. Values are raw exporter bytes:
    /// sampling is not applied. Returns the number of records delivered to
    /// `sink`, options records included.
    ///
    /// Statistics are updated as on the other entry points: flow records,
    /// NetFlow v5 included, count in [`NetflowAnalyzerStats`]
    /// `data_records_processed` and options records in
    /// `options_records_processed`. The return value therefore matches
    /// neither counter, and decoding the same packet through several entry
    /// points counts its records again.
    pub fn decode_fields(
        &self,
        raw_bytes: &[u8],
        meta: PacketMeta,
        sink: &mut dyn FnMut(ExporterKey, Scope, &DataRecord<'_>),
    ) -> Result<usize, PacketError> {
        let mut delivered = 0usize;
        self.decode_at(
            meta.exporter,
            raw_bytes,
            meta.receipt_time_ns(),
            &mut |_, _, _, _| {},
            &mut |exporter, scope, record| {
                delivered += 1;
                sink(exporter, scope, record);
            },
        )?;
        Ok(delivered)
    }

    /// Core decode routine shared by every entry point. Decodes the datagram
    /// under `exporter` and the packet's protocol-tagged [`Scope`], updating
    /// template and clock state and delivering each data record to `sink`.
    fn decode_at(
        &self,
        exporter: ExporterKey,
        raw_bytes: &[u8],
        receipt_time_ns: u64,
        sink: &mut dyn FnMut(ExporterKey, Scope, &FlowFields, SamplingRatio),
        record_sink: &mut dyn FnMut(ExporterKey, Scope, &DataRecord<'_>),
    ) -> Result<usize, PacketError> {
        let mut sinks = RecordSinks {
            flow: sink,
            record: record_sink,
        };
        let (mut payload, header) = match parser::parse_packet_header(raw_bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.counters
                    .pkts_parse_error
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PacketError::InvalidHeader);
            }
        };

        // Enforce the IPFIX declared message length (RFC 7011 §3.1): the message
        // is exactly `total_length` bytes including the 16-byte header. Reject a
        // message whose declared length is impossible or exceeds the datagram,
        // and never walk trailing bytes beyond it.
        if let ParsedHeader::Ipfix(ref h) = header {
            let consistent = match (h.total_length as usize).checked_sub(IPFIX_HEADER_LEN) {
                // The declared body must fit in the datagram and be tiled exactly
                // by its Sets (no Set overrunning it, no stray trailing bytes).
                Some(body_len) if body_len <= payload.len() => {
                    payload = &payload[..body_len];
                    ipfix_sets_tile_exactly(payload)
                }
                _ => false,
            };
            if !consistent {
                self.counters
                    .pkts_parse_error
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PacketError::InconsistentIpfixLength);
            }
        }

        self.counters.pkts_parsed.fetch_add(1, Ordering::Relaxed);

        // Per-exporter, protocol-tagged scope used to key template, clock, and
        // flow state and to stamp emitted records (see docs/exporter-identity.md).
        let scope = header.scope();
        let original_export_time_ns = header.export_time_ns();
        let effective_export_time_ns = match self.clocks.observe(
            exporter,
            scope,
            original_export_time_ns,
            receipt_time_ns,
            self.clock_cfg,
        ) {
            ClockDecision::Accept {
                effective_export_time_ns,
            } => effective_export_time_ns,
            ClockDecision::Fallback {
                effective_export_time_ns,
            } => {
                self.counters
                    .clock_fallback_packets
                    .fetch_add(1, Ordering::Relaxed);
                effective_export_time_ns
            }
            ClockDecision::Drop => {
                self.counters
                    .clock_dropped_packets
                    .fetch_add(1, Ordering::Relaxed);
                return Err(PacketError::ClockSkewExceeded);
            }
        };
        let time_context = RecordTimeContext {
            original_export_time_ns,
            effective_export_time_ns,
            system_uptime_ms: header.system_uptime_ms(),
        };

        // NetFlow v5 is template-less: the payload is simply `count` fixed-size
        // records, so it takes a dedicated decode path instead of a set walk.
        if let ParsedHeader::V5(ref h) = header {
            return Ok(self.process_v5_records(
                exporter,
                scope,
                payload,
                h,
                time_context,
                sinks.flow,
            ));
        }

        let mut data_records = 0usize;
        let mut unknown_data_sets = 0u64;
        let mut v9_suffixes: Vec<V9Suffix> = Vec::new();
        let mut v9_remaining = match &header {
            ParsedHeader::V9(h) => Some(usize::from(h.count)),
            _ => None,
        };
        // Set when a template/options set fails validation or v9 padding is ambiguous. Template
        // sets are transactional (see `parse_template_set`), so a rejected set
        // applies none of its templates and the previously cached definition is
        // retained. Decoding must then stop for the rest of this packet: any
        // following data set could otherwise be decoded against a *stale* layout
        // (e.g. an old 4-byte template splitting one new 8-byte record into two),
        // silently corrupting flows.
        let mut malformed_body = false;
        // Template Set IDs are protocol-specific: NetFlow v9 uses 0 and 1, IPFIX
        // uses 2 and 3. An inapplicable ID is reserved for that protocol and
        // skipped like any other reserved Set, so it never installs a template.
        let (version, template_set_id, options_set_id) = match header {
            ParsedHeader::Ipfix(_) => (
                ProtocolVersion::Ipfix,
                SET_ID_IPFIX_TEMPLATE,
                SET_ID_IPFIX_OPTIONS,
            ),
            _ => (
                ProtocolVersion::NetflowV9,
                FLOWSET_ID_V9_TEMPLATE,
                FLOWSET_ID_V9_OPTIONS,
            ),
        };

        // Walk each FlowSet/Set in the payload. A structural inconsistency stops
        // the walk without panicking; the unconsumed remainder is detected after
        // the loop and counted as malformed.
        while payload.len() >= 4 {
            let (rest, fs) = match parser::parse_flowset_header(payload) {
                Ok(parsed) => parsed,
                Err(_) => break,
            };

            // FlowSet length includes the 4-byte header. A length below that or
            // beyond the remaining buffer signals truncation/corruption.
            let body_len = match (fs.length as usize).checked_sub(4) {
                Some(len) if len <= rest.len() => len,
                _ => break,
            };

            let (body, remainder) = rest.split_at(body_len);
            payload = remainder;

            match fs.set_id {
                id if id == template_set_id => match parser::parse_template_set(body, version) {
                    Ok((_, templates)) => {
                        v9_suffixes.clear();
                        v9_remaining = v9_remaining.and_then(|n| n.checked_sub(templates.len()));
                        for template in templates.into_iter().filter(is_definition) {
                            self.counters
                                .templates_received
                                .fetch_add(1, Ordering::Relaxed);
                            self.store_template(exporter, scope, template, receipt_time_ns);
                        }
                    }
                    Err(_) => {
                        malformed_body = true;
                        break;
                    }
                },
                // Options templates describe the layout of options data records
                // (exporter metadata). Decode and store them so their data sets
                // can later be interpreted rather than silently dropped.
                id if id == options_set_id && id == FLOWSET_ID_V9_OPTIONS => {
                    match parser::parse_v9_options_template_set(body) {
                        Ok((_, templates)) => {
                            v9_suffixes.clear();
                            v9_remaining =
                                v9_remaining.and_then(|n| n.checked_sub(templates.len()));
                            self.store_options_templates(
                                exporter,
                                scope,
                                templates,
                                receipt_time_ns,
                            );
                        }
                        Err(_) => {
                            malformed_body = true;
                            break;
                        }
                    }
                }
                id if id == options_set_id && id == SET_ID_IPFIX_OPTIONS => {
                    match parser::parse_ipfix_options_template_set(body) {
                        Ok((_, templates)) => self.store_options_templates(
                            exporter,
                            scope,
                            templates,
                            receipt_time_ns,
                        ),
                        Err(_) => {
                            malformed_body = true;
                            break;
                        }
                    }
                }
                // Without the template we cannot interpret the records yet; the
                // exporter will resend it periodically, so we skip until then.
                id if id >= FIRST_DATA_SET_ID => {
                    if let Some(template) = self.templates.get(exporter, scope, id, receipt_time_ns)
                    {
                        let mut body = body;
                        let width = template.fixed_length.unwrap_or(0);
                        if version == ProtocolVersion::NetflowV9 && (1..4).contains(&width) {
                            if let Some((minimum, maximum)) = v9_record_bounds(&template, body) {
                                if minimum != maximum {
                                    let count = v9_remaining.and_then(|remaining| {
                                        while v9_suffixes
                                            .last()
                                            .is_some_and(|(len, ..)| *len > payload.len())
                                        {
                                            v9_suffixes.pop();
                                        }
                                        if v9_suffixes
                                            .last()
                                            .is_none_or(|(len, ..)| *len != payload.len())
                                        {
                                            v9_suffixes = self.v9_suffix_bounds(
                                                exporter,
                                                scope,
                                                payload,
                                                receipt_time_ns,
                                            );
                                        }
                                        let (_, after, _) = v9_suffixes.last()?;
                                        let (after_min, after_max) = (*after)?;
                                        let lower =
                                            minimum.max(remaining.saturating_sub(after_max));
                                        let upper = maximum.min(remaining.checked_sub(after_min)?);
                                        (lower == upper).then_some(lower)
                                    });
                                    let Some(count) = count else {
                                        malformed_body = true;
                                        break;
                                    };
                                    body = &body[..count * width];
                                }
                            }
                        }
                        let records = self.process_data_set(
                            exporter,
                            scope,
                            &template,
                            body,
                            time_context,
                            &mut sinks,
                        );
                        v9_remaining = v9_remaining.and_then(|n| n.checked_sub(records));
                        if !template.is_options {
                            data_records += records;
                        }
                    } else {
                        unknown_data_sets += 1;
                        v9_remaining = None;
                    }
                }
                // Reserved/unknown set ids (e.g. 4..=255) are ignored.
                _ => {}
            }
        }

        // Partial decoding: a rejected template set, any unconsumed bytes (a
        // FlowSet/Set length that overran or truncated the message), or a
        // trailing truncated Set header all mean the body could not be fully and
        // consistently walked. A cleanly framed message ends with the payload
        // fully consumed and no rejection. Keep the records decoded so far but
        // flag the datagram as malformed rather than silently succeeding. (IPFIX
        // messages are already validated to tile exactly above, so unconsumed
        // bytes only arise for NetFlow v9.)
        if malformed_body || !payload.is_empty() {
            self.counters
                .malformed_packets
                .fetch_add(1, Ordering::Relaxed);
        }
        if payload.len() >= 4 {
            unknown_data_sets += self.count_unknown_template_sets(
                exporter,
                scope,
                version,
                payload,
                &v9_suffixes,
                receipt_time_ns,
            );
        }
        if unknown_data_sets > 0 {
            self.counters
                .data_sets_unknown_template
                .fetch_add(unknown_data_sets, Ordering::Relaxed);
        }

        self.counters
            .data_records_processed
            .fetch_add(data_records as u64, Ordering::Relaxed);

        Ok(data_records)
    }

    /// Counts the data sets left unwalked by an early stop whose template is
    /// not cached, so they are reported like those skipped during the walk.
    /// A data set whose template is defined by a skipped set earlier in the
    /// same packet is not counted, and counting stops at a template set that
    /// cannot be parsed since the templates it defines are unknown. `known`
    /// holds the NetFlow v9 suffix entries computed since the last applied
    /// template set; the template lookups they recorded are reused instead of
    /// repeated.
    fn count_unknown_template_sets(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        version: ProtocolVersion,
        mut payload: &[u8],
        mut known: &[V9Suffix],
        now_ns: u64,
    ) -> u64 {
        let mut skipped_templates = SkippedTemplates::new();
        let mut unknown = 0u64;
        while let Ok((rest, set)) = parser::parse_flowset_header(payload) {
            let Some((body, remainder)) = usize::from(set.length)
                .checked_sub(4)
                .and_then(|len| rest.split_at_checked(len))
            else {
                break;
            };
            let len = payload.len();
            payload = remainder;
            let defined = match (version, set.set_id) {
                (ProtocolVersion::Ipfix, SET_ID_IPFIX_TEMPLATE)
                | (ProtocolVersion::NetflowV9, FLOWSET_ID_V9_TEMPLATE) => {
                    parser::parse_template_set(body, version).map(|(_, t)| t)
                }
                (ProtocolVersion::Ipfix, SET_ID_IPFIX_OPTIONS) => {
                    parser::parse_ipfix_options_template_set(body).map(|(_, t)| t)
                }
                (ProtocolVersion::NetflowV9, FLOWSET_ID_V9_OPTIONS) => {
                    parser::parse_v9_options_template_set(body).map(|(_, t)| t)
                }
                (_, id) if id < FIRST_DATA_SET_ID => continue,
                (_, id) => {
                    while let Some(((entry_len, ..), rest)) = known.split_last() {
                        if *entry_len <= len {
                            break;
                        }
                        known = rest;
                    }
                    let missing = || match known.last() {
                        Some((entry_len, _, missing)) if *entry_len == len => *missing,
                        // This lookup can evict an expired template. Once evicted,
                        // even a packet processed later with a pre-expiry receipt
                        // time needs a fresh definition.
                        _ => self.templates.get(exporter, scope, id, now_ns).is_none(),
                    };
                    unknown += u64::from(!skipped_templates.contains(id) && missing());
                    continue;
                }
            };
            let Ok(templates) = defined else {
                break;
            };
            for template in templates.iter().filter(|t| is_definition(t)) {
                skipped_templates.insert(template.template_id);
            }
        }
        unknown
    }

    /// Bounds records in later Sets without applying their options or emitting
    /// flows. Unknown layouts cannot disambiguate padding in an earlier Set.
    fn v9_suffix_bounds(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        mut payload: &[u8],
        now_ns: u64,
    ) -> Vec<V9Suffix> {
        let mut sets = Vec::new();
        while !payload.is_empty() {
            let len = payload.len();
            let parsed = (|| {
                let (rest, set) = parser::parse_flowset_header(payload).ok()?;
                let length = usize::from(set.length).checked_sub(4)?;
                let body = rest.get(..length)?;
                let (bounds, missing) =
                    if matches!(set.set_id, FLOWSET_ID_V9_TEMPLATE | FLOWSET_ID_V9_OPTIONS) {
                        (None, false)
                    } else if set.set_id >= FIRST_DATA_SET_ID {
                        match self.templates.get(exporter, scope, set.set_id, now_ns) {
                            Some(template) => (v9_record_bounds(&template, body), false),
                            None => (None, true),
                        }
                    } else {
                        (Some((0, 0)), false)
                    };
                Some((&rest[length..], bounds, missing))
            })();
            match parsed {
                Some((rest, bounds, missing)) => {
                    sets.push((len, bounds, missing));
                    payload = rest;
                }
                None => {
                    sets.push((len, None, false));
                    break;
                }
            }
        }
        let mut bounds = Some((0usize, 0usize));
        let mut suffixes = vec![(0, bounds, false)];
        for (len, set_bounds, missing) in sets.into_iter().rev() {
            bounds = bounds
                .zip(set_bounds)
                .and_then(|((min, max), (lower, upper))| {
                    Some((min.checked_add(lower)?, max.checked_add(upper)?))
                });
            suffixes.push((len, bounds, missing));
        }
        suffixes
    }

    /// Records every decoded options template under `(exporter, scope)`,
    /// counting each one.
    fn store_options_templates(
        &self,
        exporter: scope::ExporterKey,
        scope: Scope,
        templates: Vec<parser::TemplateRecord>,
        now_ns: u64,
    ) {
        for template in templates.into_iter().filter(is_definition) {
            self.counters
                .options_templates_received
                .fetch_add(1, Ordering::Relaxed);
            self.store_template(exporter, scope, template, now_ns);
        }
    }

    /// Stores a template definition, counting it as dropped when the template
    /// cache is full.
    fn store_template(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        template: parser::TemplateRecord,
        now_ns: u64,
    ) {
        if !self.templates.insert(exporter, scope, template, now_ns) {
            self.counters
                .templates_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Decodes up to the header's `count` fixed-format NetFlow v5 records from
    /// the payload, scaling counters by the header's sampling interval.
    fn process_v5_records(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        payload: &[u8],
        header: &NetflowV5Header,
        time_context: RecordTimeContext,
        sink: &mut dyn FnMut(ExporterKey, Scope, &FlowFields, SamplingRatio),
    ) -> usize {
        let count = header.count as usize;
        let ratio = v5_sampling_ratio(header.sampling_interval);
        let mut decoded = 0usize;
        // Trust the header count but never read past the buffer.
        for record in parser::split_fixed_records(payload, V5_RECORD_LEN).take(count) {
            if let Some(fields) = FlowFields::from_v5_record_at(record, Some(time_context)) {
                sink(exporter, scope, &fields, ratio);
                decoded += 1;
            }
        }
        self.counters
            .data_records_processed
            .fetch_add(decoded as u64, Ordering::Relaxed);
        decoded
    }

    /// Decodes every data record in a data FlowSet body against its template.
    ///
    /// `(exporter, scope)` keys the sampling lookup and is forwarded to `sink`.
    fn process_data_set(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        template: &parser::TemplateRecord,
        body: &[u8],
        time_context: RecordTimeContext,
        sinks: &mut RecordSinks<'_>,
    ) -> usize {
        // Options data records carry exporter metadata, not observed flows, so
        // they are decoded and interpreted separately without polluting the flow
        // cache. Count both kinds here so v9 header counts can identify padding.
        let is_options = template.is_options;
        let mut count = 0usize;

        match template.fixed_length {
            Some(record_len) if record_len > 0 => {
                for record in parser::split_fixed_records(body, record_len) {
                    if let Some((fields, _)) =
                        FlowFields::from_record_sized_at(template, record, Some(time_context))
                    {
                        (sinks.record)(exporter, scope, &DataRecord::new(template, record, scope));
                        if is_options {
                            self.consume_options_record(exporter, scope, template, record);
                        } else {
                            let ratio = self.sampling_ratio(exporter, scope, &fields);
                            (sinks.flow)(exporter, scope, &fields, ratio);
                        }
                        count += 1;
                    }
                }
            }
            // Variable-length template: boundaries are only known after decoding.
            None => {
                let mut cursor = body;
                while !cursor.is_empty() {
                    match FlowFields::from_record_sized_at(template, cursor, Some(time_context)) {
                        Some((fields, consumed)) if consumed > 0 && consumed <= cursor.len() => {
                            let record = &cursor[..consumed];
                            (sinks.record)(
                                exporter,
                                scope,
                                &DataRecord::new(template, record, scope),
                            );
                            if is_options {
                                self.consume_options_record(exporter, scope, template, record);
                            } else {
                                let ratio = self.sampling_ratio(exporter, scope, &fields);
                                (sinks.flow)(exporter, scope, &fields, ratio);
                            }
                            count += 1;
                            cursor = &cursor[consumed..];
                        }
                        _ => break,
                    }
                }
            }
            // A zero-length fixed template is degenerate; nothing to do.
            _ => {}
        }

        count
    }

    /// Counts one decoded options data record and interprets the exporter
    /// metadata it carries. Currently that means learning the packet-sampling
    /// ratio (from `samplingInterval` IE 34, `samplerRandomInterval` IE 50, or
    /// the `samplingPacketInterval` / `samplingPacketSpace` pair IE 305/306) for
    /// the sampler this record configures, so flow counters can later be scaled
    /// by it.
    fn consume_options_record(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        template: &parser::TemplateRecord,
        record: &[u8],
    ) {
        self.counters
            .options_records_processed
            .fetch_add(1, Ordering::Relaxed);
        if let Some((observation, domain)) = records::sampling_with_scoped_domain(template, record)
        {
            // An observationDomainId scope naming another domain (RFC 7011
            // §3.4.2.1) is not applied: callers may key each header domain
            // under a different exporter key, so the rate could not be matched.
            // NetFlow v9 scope fields carry v9 scope types, not IPFIX IE 149.
            if matches!((scope, domain), (Scope::IpfixDomain(header), Some(named)) if header != named)
            {
                return;
            }
            self.sampling
                .observe(exporter, scope, observation.selector, observation.ratio);
        }
    }

    /// Looks up the sampling ratio for this record. Aggregation differences
    /// cumulative counters before applying it; decode-only sinks scale directly.
    ///
    /// The common unsampled case is free: when no sampling has been advertised
    /// at all, the whole cache is empty and the lookup is skipped.
    fn sampling_ratio(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        fields: &FlowFields,
    ) -> SamplingRatio {
        if self.sampling.is_empty() {
            return SamplingRatio::NONE;
        }
        self.sampling.ratio(exporter, scope, fields.sampler)
    }

    /// Starts the background aging thread. Idle flows are evicted and long-lived
    /// flows are rolled over; both events are delivered through `on_emit`.
    ///
    /// The worker sweeps every `scan_interval` at wall-clock time. Contexts fed
    /// [`PacketMeta::at`] timestamps should call [`Self::age_at`] instead (see
    /// the [time domains](Self#time-domains) note).
    ///
    /// Calling this again first stops any previously running aging thread.
    ///
    /// Aging lifecycle control — [`Self::start_aging`], [`Self::stop_aging`], and
    /// (over the FFI) `netflow_analyzer_create` / `netflow_analyzer_destroy` — is
    /// expected to be driven by a **single controlling thread**; these methods
    /// are not designed to be invoked concurrently with one another.
    ///
    /// Panics if the background worker thread cannot be spawned. Use
    /// [`Self::try_start_aging`] to handle that failure instead of unwinding
    /// (the C ABI does).
    pub fn start_aging<F>(&self, on_emit: F)
    where
        F: Fn(&FlowRecord) + Send + Sync + 'static,
    {
        self.try_start_aging(on_emit)
            .expect("failed to spawn the netflow aging thread");
    }

    /// Fallible form of [`Self::start_aging`]: returns the OS error instead of
    /// panicking when the background worker thread cannot be created. On success
    /// any previously running aging thread is stopped.
    pub fn try_start_aging<F>(&self, on_emit: F) -> std::io::Result<()>
    where
        F: Fn(&FlowRecord) + Send + Sync + 'static,
    {
        let handle = AgingHandle::spawn(
            self.flows.clone(),
            self.templates.clone(),
            self.counters.clone(),
            self.aging_cfg,
            now_unix_ns,
            on_emit,
        )?;
        // Swap the new handle in under the lock, then drop the previous one only
        // after the lock is released: dropping it joins its worker, and holding
        // `aging` across that join would deadlock a callback that locks `aging`.
        // A poisoned lock is recovered rather than propagated as a panic: the
        // guarded `Option<AgingHandle>` is always in a valid state.
        let previous = {
            let mut guard = self.aging.lock().unwrap_or_else(|e| e.into_inner());
            guard.replace(handle)
        };
        drop(previous);
        Ok(())
    }

    /// Stops the background aging thread, if running. When called by the single
    /// controlling thread (see [`Self::start_aging`]) it blocks until the worker
    /// has exited.
    ///
    /// Calling it re-entrantly from within an emission callback (on the aging
    /// thread itself) is **unsupported**, but is made non-deadlocking as a safety
    /// net so a misbehaving callback — or a `netflow_analyzer_destroy` mistakenly
    /// issued from one — cannot hang the process: a thread cannot join itself, so
    /// the handle is detached and this returns without waiting. In that case the
    /// worker is not guaranteed to have stopped when this returns, so do not rely
    /// on callback-invoked stop for shutdown.
    pub fn stop_aging(&self) {
        // Take the handle out under the lock, then stop/join it only after the
        // lock is released. Joining while holding `aging` would deadlock if the
        // worker's callback tries to lock `aging` (e.g. a re-entrant stop_aging).
        let handle = {
            let mut guard = self.aging.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(mut handle) = handle {
            handle.stop();
        }
    }

    /// Runs one aging pass at `now_ns` (Unix nanoseconds) on the calling thread:
    /// evicts idle flows and rolls over active ones through `on_emit`, exactly
    /// as one background sweep would, and drops templates expired by `now_ns`.
    ///
    /// This is the deterministic counterpart of [`Self::start_aging`] for
    /// contexts fed [`PacketMeta::at`] timestamps, such as capture replay.
    /// `on_emit` runs with no cache lock held. Returns the number of records
    /// emitted.
    pub fn age_at<F>(&self, now_ns: u64, on_emit: F) -> usize
    where
        F: Fn(&FlowRecord),
    {
        let emitted = std::cell::Cell::new(0usize);
        let counting = |record: &FlowRecord| {
            on_emit(record);
            emitted.set(emitted.get() + 1);
        };
        self.flows
            .sweep(&self.aging_cfg, &self.counters, &counting, now_ns);
        self.templates.sweep_due(now_ns);
        emitted.get()
    }

    /// Whether a background aging thread started by [`Self::start_aging`] is
    /// currently installed.
    pub fn is_aging(&self) -> bool {
        self.aging
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Emits and clears every flow still resident in the cache.
    pub fn flush<F>(&self, on_emit: F)
    where
        F: Fn(&FlowRecord),
    {
        self.flows.flush_all(&self.counters, &on_emit);
    }

    /// Purges all cached state for one exporter/transport session, reclaiming
    /// its slots in every cache. Returns the number of flows emitted.
    ///
    /// This is the transport-session reset primitive. Its resident flows are
    /// emitted through `on_emit` **first** (so traffic accumulated since the
    /// last aging sweep is not lost), then its templates, clock, and sampling
    /// state are dropped. Call it before a key is retired — for example when an
    /// exporter restarts — so the bounded caches do not fill permanently with
    /// the stale state of gone sessions. See `docs/exporter-identity.md` for the key
    /// contract and listener key-rotation rules.
    ///
    /// Purge reclaims *local* cache capacity; it does not retract a key that
    /// was already emitted as identity (see the identity model). It also does
    /// not stop the background aging thread, so a concurrent sweep of the same
    /// exporter's flows may interleave; callers needing a strict boundary must
    /// coordinate with the aging worker as the identity model describes.
    ///
    /// Purge is **not** atomic against other cache access for `exporter`. While
    /// it runs, the caller must ensure nothing else ingests or decodes packets
    /// for this key — this covers [`Self::process`] and the decode-only
    /// [`Self::decode`] and [`Self::decode_fields`] (which still update
    /// template and clock state) — whether from another thread or
    /// re-entrantly from within `on_emit`. The flow cache is drained
    /// *before* the templates and clock state are dropped, so state added for
    /// this key mid-purge can be left behind inconsistently (a flow with no
    /// matching template, say) and could contaminate a reused session. This is
    /// the same dispatch fencing the identity model requires for listener key
    /// rotation.
    ///
    /// Emission callbacks (aging sweep, [`Self::flush`], and purge itself) run
    /// with no cache lock held, so calling purge from within one does not
    /// deadlock. Be aware it re-enters the emission callback for each flow it
    /// drains, and the non-atomicity above still applies.
    pub fn purge_exporter<F>(&self, exporter: ExporterKey, on_emit: F) -> usize
    where
        F: Fn(&FlowRecord),
    {
        let emitted = self
            .flows
            .purge_exporter(exporter, &self.counters, &on_emit);
        self.templates.purge_exporter(exporter);
        self.clocks.purge_exporter(exporter);
        self.sampling.purge_exporter(exporter);
        emitted
    }

    /// Non-blocking telemetry snapshot, including the live active-flow gauge.
    pub fn stats(&self) -> NetflowAnalyzerStats {
        self.counters.get_ffi_snapshot(self.flows.len() as u64)
    }

    /// Number of active flows currently resident in the state cache.
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Number of templates currently resident in the template cache.
    pub fn active_templates(&self) -> usize {
        self.templates.len()
    }

    /// Looks up a cached template for `(exporter, scope, template_id)`.
    pub fn template(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        template_id: u16,
    ) -> Option<Arc<parser::TemplateRecord>> {
        self.templates.get_latest(exporter, scope, template_id)
    }

    /// Number of clock states currently tracked across all exporters and scopes.
    pub fn active_clocks(&self) -> usize {
        self.clocks.len()
    }

    /// Looks up the clock observation state for `(exporter, scope)`.
    pub fn clock_state(&self, exporter: ExporterKey, scope: Scope) -> Option<clock::ClockState> {
        self.clocks.get(exporter, scope)
    }

    /// Number of samplers currently tracked across all exporters and scopes.
    pub fn active_samplers(&self) -> usize {
        self.sampling.len()
    }

    /// Looks up the sampling ratio learned for a specific sampler.
    pub fn sampler_ratio(
        &self,
        exporter: ExporterKey,
        scope: Scope,
        selector: sampling::SamplerSelector,
    ) -> Option<sampling::SamplingRatio> {
        self.sampling.get(exporter, scope, selector)
    }
}

impl Default for FlowContext {
    fn default() -> Self {
        Self::new()
    }
}
