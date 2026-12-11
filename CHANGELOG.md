# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- An IPFIX options record whose `observationDomainId` scope field names a domain other than the message header's (RFC 7011 §3.4.2.1) no longer stores its sampling rate under the header domain, where it could mis-scale that domain's flows or mark its rate ambiguous. Such cross-domain rates are now ignored, since a caller keying each header domain separately could not match them to the named domain's flows; a value of `0` (no specific domain) keeps the header domain.

### Added
- `EngineConfig::template_lifetime` makes the template lifetime configurable (default `Some(cache::DEFAULT_TEMPLATE_LIFETIME)`, 30 minutes); `None` never expires templates, for TCP/SCTP Transport Sessions, where the host must purge the exporter when the session ends. In C, `NetflowAnalyzerConfig::template_lifetime_secs` (`int64_t`: `0` default, `-1` never) takes the first `reserved` slot within the still-unreleased ABI version 6; `netflow_analyzer_create` returns null for any other negative value.
- **Breaking:** `EngineConfig` is `#[non_exhaustive]`: build it from `EngineConfig::default()` and assign fields, since struct expressions (including `..EngineConfig::default()`) no longer compile outside the crate.
- `NetflowAnalyzerStats::data_sets_unknown_template` counts NetFlow v9 and IPFIX data sets skipped because no live template matched their set id. It takes the second `reserved` slot of the C struct within the still-unreleased ABI version 6.
- `NetflowAnalyzerDataRecord` shrinks from 72 to 64 bytes, one cache line: its `reserved` tail is now `[u64; 3]`. The change stays within the still-unreleased ABI version 6.
- `NetflowAnalyzerStats::templates_dropped` counts template and options template definitions rejected because the template cache already holds `max_templates` live templates. It takes the first `reserved` slot of the C struct within the still-unreleased ABI version 6.
- `elements` module generated from the vendored IANA IPFIX registries (`data/iana/`): an `elements::*` constant per Information Element and `elements::lookup` for its name, abstract data type, semantics, units, and status. `make iana-check` compares the snapshot with iana.org; `make iana-update` refreshes it and regenerates the table.
- Field-level decode-only path exposing every field of NetFlow v9 and IPFIX data and options records, including unknown and enterprise-specific elements, with their IANA metadata (for NetFlow v9, only field types 1-127, which RFC 7012 keeps compatible with IANA): `FlowContext::decode_fields` (`DataRecord`, `Field`) and `netflow_analyzer_decode_fields` (`NetflowAnalyzerDataRecord`, `NetflowAnalyzerField`). Both return the number of records delivered, options records included; statistics are updated as on the other decode entry points, so options records count in `options_records_processed` and NetFlow v5 records, which are not delivered, still count in `data_records_processed`.
- `PacketMeta` (Rust) and `NetflowAnalyzerPacketMeta` (C) carry the per-packet exporter key and optional receipt time; without a receipt time the packet is received now.

### Changed
- **Breaking:** the packet entry points are consolidated into three calls taking a `PacketMeta`, mirrored one-to-one in C:

  | Removed | Replacement |
  | --- | --- |
  | `process_packet`, `process_packet_at`, `process_packet_from`, `process_packet_from_at` | `process(bytes, meta)` |
  | `decode_packet_scoped`, `decode_packet_scoped_at`, `decode_packet_from`, `decode_packet_from_at` | `decode(bytes, meta, sink)` |
  | `decode_packet`, `decode_packet_at` (lossy domain-only sink) | `decode(bytes, meta, sink)`; `scope.observation_domain()` gives the old domain |
  | `netflow_analyzer_process_packet{,_at,_from,_from_at,_from_addr_at}` | `netflow_analyzer_process(ctx, bytes, len, &meta)` |
  | `netflow_analyzer_decode_packet{,_at,_from,_from_at,_from_addr_at}` | `netflow_analyzer_decode(ctx, bytes, len, &meta, cb, user_data)` |

  `PacketMeta::now()` / `PacketMeta::at(ns)` select the receipt time and `.exporter(key)` the exporter. In C, zero a `NetflowAnalyzerPacketMeta`, set the 16-byte big-endian `exporter_key` (a 64-bit key `k` has its first 8 bytes zero), and set `receipt_time_ns` with `NETFLOW_ANALYZER_META_RECEIPT_TIME` for a capture timestamp.
- **Breaking:** the C library is renamed from `libnetflow_analyzer_ffi` to `libnetflow_analyzer` (link with `-lnetflow_analyzer`; `pkg-config netflow-analyzer` users are unaffected), and the shared library now has the SONAME `libnetflow_analyzer.so.<ABI version>`. `make install` installs it under that name with a `libnetflow_analyzer.so` development symlink, so a library with a new ABI version no longer replaces the one an existing application was linked against.
- **Breaking:** `NetflowAnalyzerRecordCallback` drops its leading `observation_domain_id` argument, which duplicated `record->observation_domain`; it now has the same signature as the flow callback.
- C ABI packet entry points reject a `length` above `INT32_MAX` with `-1` before decoding, so the returned record count can no longer overflow `int32_t`.
- C ABI version bumped to 6 for the consolidated entry points, the packet metadata struct, the record callback signature, and the field-level decode structs (ABI version 5 was never released).
- The decoder's hand-written Information Element identifiers are replaced by the generated `elements` constants.
- Documentation: the README is an overview that links to the docs and examples. Threading and lifecycle rules moved to `docs/architecture.md`, FFI error codes and panic handling to `ffi/README.md`, and input limits to `docs/deployment-hardening.md`.

## [0.3.0] - 2026-11-05

### Changed
- `netflow_analyzer_core` forbids `unsafe` code at the crate level.
- C ABI version bumped to 4: struct layouts and function signatures are unchanged, but IPv4 addresses now carry the `::ffff:` mapped prefix and cumulative counters set the new `BYTES_TOTAL` / `PACKETS_TOTAL` presence bits.

### Fixed
- Parse NetFlow v9 field IDs as full 16-bit values; only IPFIX field specifiers consume an enterprise number when the high bit is set.
- Prefer delta counters over total counters regardless of field order. Aggregate cumulative byte/packet snapshots by their unscaled increase, retaining watermarks across active rollover and applying the current sampling rate afterward. Decode-only callbacks identify snapshots through the new `BYTES_TOTAL` / `PACKETS_TOTAL` presence bits; C struct layouts and function signatures are unchanged.
- Resolve IPFIX uptime timestamps against `systemInitTimeMilliseconds`, including 32-bit uptime rollover. Without a usable initialization time, retain export-time fallback values with the timestamp presence bits clear.
- Encode IPv4 addresses with the documented `::ffff:` mapped prefix; the UDP listener now distinguishes mapped IPv4 from native IPv6 addresses such as `::1`.
- Use NetFlow v9 header record counts to distinguish short fixed-width records from alignment padding. Ambiguous layouts stop partial decoding and increment `malformed_packets` instead of emitting guessed records.
- Avoid repeated scans of later NetFlow v9 Sets when decoding packets with many padded short records.
- `FlowContext::age_at` no longer iterates an empty flow cache, which locked and allocated a guard per map shard, and scans templates only when the earliest expiry is due. A call with nothing to age performs no allocation.
- Fixed-width NetFlow v5/v9 and IPFIX record framing iterates over borrowed slices without allocating a temporary vector; NetFlow v5 applies its header record count during iteration.
- Ignore IPFIX (Options) Template Withdrawals, as RFC 7011 §8.4 requires of UDP collectors, instead of replacing the cached definition with an empty one; the policy applies to every transport. Parse 4-byte Options Template Withdrawal records without misaligning the Set.
- Dispatch template and options template Sets by packet protocol: NetFlow v9 accepts only FlowSet IDs 0 and 1, IPFIX only Set IDs 2 and 3. Inapplicable IDs are skipped like other reserved Sets instead of installing or replacing templates.
- Documentation no longer calls the decode-only path stateless: it bypasses flow-cache aggregation but retains per-exporter template, clock, and sampling state across calls.
- Documentation scopes the no-global-mutex claim to flow-cache ingestion: template definitions, capacity reclamation, and expiry sweeps share one template-cache-wide mutex.
- Documentation: `max_templates` also caps per-scope clock state and learned sampling rates.
- Documentation: the exporter identity model describes the 128-bit key, emitted record identity, and private caches as implemented, and no longer mentions a nonexistent `max_domains` cap.
- README: caught FFI panics return `-4` (not `-1`) from integer-returning operations; documented the null, zeroed-stats, and void fallbacks.

## [0.2.0] - 2026-10-22

### Added
- Expire templates 30 minutes after their last definition, reclaiming capacity through lookup, admission, and background aging.
- Bound the UDP listener peer table, admit configured exporter IPs, retire idle peers, and rotate keys after detected restarts.
- Keep UDP listener keys per endpoint and protocol scope so one domain's restart preserves the others.
- Presence bits for the 5-tuple and flow timestamps (`NETFLOW_ANALYZER_PRESENT_SRC_IP` … `_END_TIME`), so an absent field is no longer indistinguishable from zero.
- Decode-only C contexts: `netflow_analyzer_create` accepts a null flow callback and then starts no aging thread.
- 128-bit exporter keys (`ExporterKey = u128`) with C entry points taking a 16-byte key (`*_from_addr_at`, `netflow_analyzer_purge_exporter_addr`) and `exporter_key_hi` on emitted records.
- Scale NetFlow v5 counters by the header sampling interval.
- Decode `ipDiffServCodePoint` (IE 195) and `flowStart/EndDeltaMicroseconds` (IE 158/159).
- `FlowContext::age_at` and `netflow_analyzer_age_at`: run one aging sweep at a caller-supplied time, for contexts fed through the `*_at` entry points.
- `NetflowAnalyzerConfig::manual_aging` (takes the first reserved slot; size unchanged): a callback-enabled C context that starts no wall-clock aging thread, for capture replay driven by `netflow_analyzer_age_at`. `FlowContext::is_aging` reports whether a worker is installed.
- `make install` with a `netflow-analyzer.pc` pkg-config file, and a `REUSE.toml` declaring copyright and license.

### Fixed
- IE 98 is `postIpDiffServCodePoint` (a 6-bit code point), not `postIpClassOfService` (IE 55, a ToS byte); it was wrongly shifted right by 2.
- Ignore sampling rates scoped finer than the observation domain (per interface, line card, …) that carry no `flowSamplerId`/`selectorId`, instead of applying them domain-wide.

### Changed
- Flow aging and template expiry use each packet's receipt time (Unix nanoseconds) instead of the local monotonic clock, so `*_at` timestamps drive them. Do not mix wall-clock and `*_at` entry points on one context. `FlowRecord::from_fields` takes `now_ns: u64` instead of an `Instant`.
- The aging worker waits on a condition variable instead of 100 ms sleep slices: `scan_interval` below 100 ms is honoured, and `stop_aging` / `netflow_analyzer_destroy` return without waiting for the slice to end.
- Dependencies: `nom` 8.0 (from 7.1) and `dashmap` 6.2; benchmarks use `criterion` 0.7, the newest release supporting Rust 1.82.
- C ABI version bumped to 3 (`NetflowAnalyzerFlowRecord::exporter_key_hi` takes the first reserved slot).
- Documented that `flows_output`, `flows_dropped` and `active_flows` are flow-cache counters, always `0` on the decode-only path.

## [0.1.0] - 2026-09-28

### Added
- Zero-copy NetFlow v5, NetFlow v9 (RFC 3954), and IPFIX (RFC 7011) decoding engine.
- Fused decode + aggregate ingestion pipeline (`process_packet`, `process_packet_from`, `process_packet_at`, `process_packet_from_at`).
- Stateless decode-only pipeline with per-record callbacks (`decode_packet`, `decode_packet_scoped`).
- Internally sharded, concurrent flow state cache with additive flow stitching.
- Background flow aging worker with idle eviction, active timeout rollover, and emission callbacks.
- Exporter identity isolation (`ExporterKey`, `Scope`) preventing template collisions, clock skew contamination, and flow aliasing across independent transport sessions.
- Exporter clock skew tracking and optional fallback rebasing.
- Packet sampling ratio decoding and normalization from NetFlow v9 and IPFIX options records.
- Transport session reset primitive (`purge_exporter`) to drain resident flows and reclaim template, clock, and sampling capacity without leaking state.
- Size-bounded caches with hard caps (`max_flows`, `max_templates`) and conservative pre-allocation limits against hostile input.
- Strongly typed error enum (`PacketError`) with `Display` and `std::error::Error` implementations.
- C ABI bindings (`netflow_analyzer_ffi`) producing static and dynamic libraries with C11/C++11 headers (`include/netflow-analyzer.h`), ABI versioning, and layout validation.
- Reference OS-socket UDP listener example (`core/examples/udp_listener.rs`).
- C integration example with ABI smoke tests (`examples/c_integration`).
- Crate-level and item-level documentation covering all public APIs with runnable doctests.
