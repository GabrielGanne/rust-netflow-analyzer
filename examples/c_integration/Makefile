# Builds the C test-bench against the Rust static library.

ROOT    := ../..
INCLUDE := $(ROOT)/ffi/include
# Cargo's release artifact directory (honoring CARGO_TARGET_DIR and
# build.target-dir); the top-level Makefile passes it in.
RELEASE_DIR ?= $(shell cargo metadata --manifest-path $(ROOT)/Cargo.toml --format-version 1 \
    --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/release
STATIC  := $(RELEASE_DIR)/libnetflow_analyzer.a

CC       ?= cc
CXX      ?= c++
CFLAGS   := -Wall -Wextra -O2 -I$(INCLUDE)
CXXFLAGS := -Wall -Wextra -O2 -std=c++11 -I$(INCLUDE)
# Rust staticlibs need the system threading / dynamic-loader / math libs.
LDLIBS  := -lpthread -ldl -lm

.PHONY: all lib clean run check

all: demo

# Build the FFI crate's static and shared libraries.
lib:
	$(MAKE) -C $(ROOT) release

# Build the demo, linking in abi_checks.o. Compiling abi_checks.c as C11 fires
# its struct size/alignment/layout `static_assert`s; linking it pulls in the
# export probe, so the linker must resolve every public symbol from the archive.
demo: lib main.c abi_checks.c
	$(CC) $(CFLAGS) -std=c11 -c abi_checks.c -o abi_checks.o
	$(CC) $(CFLAGS) main.c abi_checks.o "$(STATIC)" $(LDLIBS) -o demo

# The same demo linked against the shared library straight from the build
# directory, as a consumer of the build artifact would: it records the
# versioned SONAME and must find it there at run time.
demo-shared: demo
	$(CC) $(CFLAGS) main.c abi_checks.o "-L$(RELEASE_DIR)" -lnetflow_analyzer \
	    "-Wl,-rpath,$(RELEASE_DIR)" -o demo-shared

# The header must also compile as C++11 (re-firing the layout asserts under
# C++), and the static library must export exactly the public symbols.
check: lib abi_checks.c
	$(CXX) $(CXXFLAGS) -x c++ -fsyntax-only abi_checks.c
	$(ROOT)/tools/check_symbols.sh

run: demo demo-shared check
	./demo
	./demo-shared

clean:
	rm -f demo demo-shared abi_checks.o
