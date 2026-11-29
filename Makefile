# Automation for the NetFlow/IPFIX analyzer workspace.

CARGO  ?= cargo
HEADER := ffi/include/netflow-analyzer.h

# Directory holding Cargo's release artifacts, as reported by Cargo itself so
# that the target directory and build target (CARGO_BUILD_TARGET, build.target)
# are honored. Computed on first use only, so targets that never need it do
# not query cargo.
RELEASE_DIR = $(eval RELEASE_DIR := $(shell $(CARGO) build --release --quiet --message-format=json \
    -p netflow_analyzer_ffi | sed -n 's/.*"\([^"]*\)\/libnetflow_analyzer\.a".*/\1/p'))$(RELEASE_DIR)

.PHONY: all build release test check header c-example bench fuzz sanitize clean deny install uninstall elements-table iana-check iana-update

all: build

# Debug build of the whole workspace.
build:
	$(CARGO) build

# Optimized build (produces the staticlib/cdylib used by the C example). The
# cdylib's SONAME carries the ABI version, so the build also provides that
# name: an application linked against the build directory records it and must
# find it at run time.
release:
	$(CARGO) build --release
	ln -sf libnetflow_analyzer.so "$(RELEASE_DIR)/$(SONAME)"

# Run the Rust test suite.
test:
	$(CARGO) test

# Run dependency and security checks (licenses, bans, sources, advisories).
deny:
	$(CARGO) deny --locked check

# Full local verification, including formatting, Clippy, release tests, and
# the C ABI smoke test.
check:
	./tools/test.sh

# Regenerate the C header from the Rust sources (requires cbindgen).
# Install with: cargo install cbindgen
header:
	cbindgen --config ffi/cbindgen.toml --crate netflow_analyzer_ffi --output $(HEADER)

# Build and run the C integration test-bench against the release staticlib.
c-example: release
	$(MAKE) -C examples/c_integration run "RELEASE_DIR=$(RELEASE_DIR)"

bench:
	./tools/bench.sh

# Regenerate core/src/elements/generated.rs from the vendored registries in data/iana/.
elements-table:
	./tools/gen-ipfix-elements.py

# Compare the vendored IANA IPFIX registries with iana.org (requires network).
iana-check:
	./tools/sync-iana-ipfix.py --check

# Refresh the vendored IANA IPFIX registries and regenerate the element table.
iana-update:
	./tools/sync-iana-ipfix.py --update
	./tools/gen-ipfix-elements.py

# Run every fuzz target for FUZZ_SECONDS each (requires cargo-fuzz and the
# nightly toolchain pinned in fuzz/rust-toolchain.toml).
FUZZ_SECONDS ?= 60
fuzz:
	./tools/fuzz.sh $(FUZZ_SECONDS)

# Run the tests under Miri and the Address/Thread sanitizers (requires the
# nightly toolchain with the miri and rust-src components).
sanitize:
	./tools/sanitize.sh

# Install the C header, the static and shared libraries, and a pkg-config file
# (netflow-analyzer.pc) so C projects can consume the library as an external
# dependency. Honors PREFIX, LIBDIR, INCLUDEDIR and DESTDIR.
PREFIX     ?= /usr/local
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
VERSION    := $(shell sed -n 's/^version = "\(.*\)"/\1/p' ffi/Cargo.toml)
ABI        := $(shell sed -n 's/^pub const NETFLOW_ANALYZER_ABI_VERSION: u32 = \([0-9]*\);/\1/p' ffi/src/lib.rs)
# The shared library is installed under its SONAME, which carries the ABI
# version, so applications linked against an older ABI keep loading theirs.
SONAME     := libnetflow_analyzer.so.$(ABI)

install: release
	install -d "$(DESTDIR)$(INCLUDEDIR)" "$(DESTDIR)$(LIBDIR)/pkgconfig"
	install -m 644 $(HEADER) "$(DESTDIR)$(INCLUDEDIR)/"
	install -m 644 "$(RELEASE_DIR)/libnetflow_analyzer.a" "$(DESTDIR)$(LIBDIR)/"
	install -m 755 "$(RELEASE_DIR)/libnetflow_analyzer.so" "$(DESTDIR)$(LIBDIR)/$(SONAME)"
	ln -sf $(SONAME) "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.so"
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
	    -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
	    ffi/netflow-analyzer.pc.in > "$(DESTDIR)$(LIBDIR)/pkgconfig/netflow-analyzer.pc"

# Removes this ABI's runtime library. The development files (header, static
# archive, linker symlink, pkg-config file) are shared by every installed ABI
# and belong to the one the symlink points to, so they are removed only when
# that is this ABI, or when the symlink is gone.
uninstall:
	rm -f "$(DESTDIR)$(LIBDIR)/$(SONAME)"
	@link=$$(readlink "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.so"); \
	if [ -z "$$link" ] || [ "$$link" = "$(SONAME)" ]; then \
	    echo rm -f "$(DESTDIR)$(INCLUDEDIR)/netflow-analyzer.h" \
	        "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.a" \
	        "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.so" \
	        "$(DESTDIR)$(LIBDIR)/pkgconfig/netflow-analyzer.pc"; \
	    rm -f "$(DESTDIR)$(INCLUDEDIR)/netflow-analyzer.h" \
	        "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.a" \
	        "$(DESTDIR)$(LIBDIR)/libnetflow_analyzer.so" \
	        "$(DESTDIR)$(LIBDIR)/pkgconfig/netflow-analyzer.pc"; \
	else \
	    echo "uninstall: keeping the development files of the installed $$link"; \
	fi

# Run the reference UDP listener (Ctrl-C to stop). ADDR overrides the bind addr.
ADDR ?= 0.0.0.0:2055
udp-listener:
	$(CARGO) run -p netflow_analyzer_core --example udp_listener -- $(ADDR)

clean:
	$(CARGO) clean
	$(MAKE) -C examples/c_integration clean
