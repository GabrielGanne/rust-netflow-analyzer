# netflow_analyzer_ffi

C ABI (FFI) bindings for the
[`netflow_analyzer_core`](https://github.com/GabrielGanne/rust-netflow-analyzer/tree/main/core)
NetFlow/IPFIX engine.

This crate builds a `cdylib` and `staticlib` exposing a C-callable surface for
creating an engine, processing datagrams, registering flow/record callbacks, and
reading a telemetry snapshot. The generated C header is
[`include/netflow-analyzer.h`](https://github.com/GabrielGanne/rust-netflow-analyzer/blob/main/ffi/include/netflow-analyzer.h); regenerate it with
`make header` (cbindgen).

## Quick start

Build the libraries and run the bundled C integration example:

```sh
make release      # build the staticlib/cdylib
make c-example    # compile and run examples/c_integration against it
```

Install the header, libraries and `netflow-analyzer.pc` for use as an external
dependency (`PREFIX`, `LIBDIR`, `INCLUDEDIR` and `DESTDIR` are honored):

```sh
make install PREFIX=/usr/local
pkg-config --cflags --libs netflow-analyzer
```

The shared library is installed as `libnetflow_analyzer.so.<ABI>`, its SONAME,
with a `libnetflow_analyzer.so` development symlink used at link time. An
application records the SONAME, so installing a library with a new ABI
version leaves the one it was linked against in place. Run `ldconfig` after
installing into a system library directory. `make uninstall` removes its own
`libnetflow_analyzer.so.<ABI>`, and the development files (header, static
archive, symlink, pkg-config file) only when the symlink points to that ABI.

`make release` also creates `libnetflow_analyzer.so.<ABI>` next to Cargo's
`libnetflow_analyzer.so` (in `target/release`, or the release directory of a
custom `CARGO_TARGET_DIR` / `build.target-dir`), so an application linked
directly against the build directory finds the SONAME it recorded. A plain
`cargo build --release` does not create that link.

## Packet metadata

`netflow_analyzer_process`, `netflow_analyzer_decode`, and
`netflow_analyzer_decode_fields` mirror the Rust `process`, `decode`, and
`decode_fields` and take a non-null `NetflowAnalyzerPacketMeta`. Zero it, then
set the 16-byte big-endian `exporter_key` (a raw IPv6 or IPv4-mapped exporter
address works as is) and, for a capture timestamp, `receipt_time_ns` with the
`NETFLOW_ANALYZER_META_RECEIPT_TIME` flag. An all-zero value is the reserved
single-exporter key, received now.

## Callbacks

The flow callback, the decode-only record callback
(`NetflowAnalyzerRecordCallback`), and the field-level callback
(`NetflowAnalyzerDataRecordCallback`) take only the record and `user_data`:
the observation domain, exporter key, and scope protocol are fields of the
record, so it can grow through its reserved slots without changing the
callback signature. Records and fields passed to callbacks are borrowed and
valid only for the duration of the call.
A field's `value` is non-null even when `value_length` is 0; do not dereference
it then.

`netflow_analyzer_decode_fields` returns the number of records
delivered to the callback, options records included; NetFlow v5 records have
no template, are not delivered, and are not counted. Statistics are updated as
on every decode entry point: flow records, NetFlow v5 included, count in
`data_records_processed` and options records in `options_records_processed`.
The return value therefore matches neither counter: an options-only packet
returns 1 and leaves `data_records_processed` unchanged, while a NetFlow v5
packet returns 0 and increments it. Decoding the same packet through two entry
points counts its records twice.

## Error codes and panics

Integer-returning functions return `-1` for invalid arguments, `-2` for a
malformed packet, and `-3` for a clock-skew rejection. Packet entry points
treat a `length` above `INT32_MAX` as an invalid argument and decode nothing,
so their record count always fits the `int32_t` return value. Every entry point
is guarded with `catch_unwind`, so a panic never unwinds across `extern "C"`: a
caught panic makes packet processing and decoding, `netflow_analyzer_age_at`,
and purge return `-4` (internal error), `netflow_analyzer_create` return null,
and `netflow_analyzer_get_stats` return a zeroed snapshot;
`netflow_analyzer_flush` and `netflow_analyzer_destroy` return normally with no
error report.

## Supported platforms and ABI stability

**Tier 1 (built, tested, and guaranteed):** Linux on `x86_64` and `aarch64`
(64-bit, LP64), using the platform C ABI via `extern "C"`. The generated header
is verified to compile as both **C11** and **C++11** (`cpp_compat`). Other
targets (macOS, Windows, 32-bit, big-endian) may work but are best-effort and
not covered by the tests.

The C interface is versioned:

- `NETFLOW_ANALYZER_ABI_VERSION` (a header `#define`) and the runtime
  `netflow_analyzer_abi_version()` let a consumer detect a header/library
  mismatch and refuse to run on disagreement.
- Every public struct (`NetflowAnalyzerConfig`, `NetflowAnalyzerStats`,
  `NetflowAnalyzerFlowRecord`) carries a trailing `reserved[…]` array so new
  fields can be added within that space without changing its size or layout. A
  field consumes reserved slots and bumps the ABI version (for example
  `NetflowAnalyzerStats` added `options_templates_received` /
  `options_records_processed` in ABI version 2, leaving `reserved[6]`).
- Any change that alters a public struct's size/layout or a function signature
  is an **ABI break** and bumps `NETFLOW_ANALYZER_ABI_VERSION`. So does a change
  to how an existing field is encoded (for example IPv4 addresses gaining the
  `::ffff:` mapped prefix in ABI version 4).

These invariants are enforced by the test suite (run via `make c-example` /
`./tools/test.sh`):

- `public_struct_layout_is_pinned` (Rust, `ffi/src/lib.rs`) pins each struct's
  `size_of`/`align_of` and every field offset.
- `examples/c_integration/abi_checks.c` pins the same sizes, alignments, and
  field offsets with `static_assert`, compiled as **both** C11 and
  C++11, so the two languages must agree.
- `_ABI_SIGNATURES` (Rust, `ffi/src/lib.rs`) pins every exported function's
  signature and `extern "C"` calling convention.
- `tools/check_symbols.sh` confirms the static library exports exactly the
  public `netflow_analyzer_*` symbols.

## License

Licensed under the Mozilla Public License 2.0 (MPL-2.0). See [`LICENSE`](https://github.com/GabrielGanne/rust-netflow-analyzer/blob/main/LICENSE).
