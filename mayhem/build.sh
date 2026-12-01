#!/usr/bin/env bash
#
# mayhem/build.sh — build ENet's fuzz harnesses and its unit-test runner.
#
# ENet is a single header (include/enet.h, #define ENET_IMPLEMENTATION), so the "project build" is
# compiling that header into each harness TU with $SANITIZER_FLAGS — the fuzzed library code is
# instrumented, not just the harness. Re-runnable, no network.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:?STANDALONE_FUZZ_MAIN must be set (the base image provides it)}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OBJ="$SRC/build/mayhem"          # build/* is gitignored upstream, so `git clean -ffdX` removes it
mkdir -p "$OBJ"

# Socket mock: the harness supplies __wrap_recvmsg/__wrap_sendmsg (libc boundary only).
WRAP="-Wl,--wrap=recvmsg -Wl,--wrap=sendmsg"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"

# target name -> extra defines
build_target() {
  local name="$1"; shift
  # -fsanitize=fuzzer-no-link gives the library code (compiled in this TU) SanCov edges.
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "$@" -Iinclude \
      -c mayhem/enet_fuzz.c -o "$OBJ/$name.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$name.o" "$OBJ/lsan_off.o" $WRAP \
      -o "$SRC/$name"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$name.o" "$OBJ/lsan_off.o" $WRAP \
      -o "$SRC/$name-standalone"
}

build_target enet_server
# With a checksum callback, enet_protocol_send_outgoing_commands stores the u32 checksum right after
# the 2-byte minimal header (include/enet.h:3316, and the receive side reads it the same way), a
# misaligned access UBSan reports on EVERY reply — the target could never get past its first input.
# Only UBSan's `alignment` check is relaxed, only for the checksum targets; ASan and the rest of UBSan
# stay on and halting. The non-checksum targets keep `alignment` enabled.
NOALIGN=""
case " $SANITIZER_FLAGS " in *undefined*) NOALIGN="-fno-sanitize=alignment" ;; esac
build_target enet_server_checksum   -DENET_FUZZ_CHECKSUM $NOALIGN
build_target enet_server_compress   -DENET_FUZZ_COMPRESS
build_target enet_server_more_peers -DENET_FUZZ_CHECKSUM -DENET_USE_MORE_PEERS $NOALIGN
build_target enet_client            -DENET_FUZZ_CLIENT

# Upstream unit tests (test/units, what CMake's enet_test_unit builds) with NORMAL flags.
$CC -O2 $COVERAGE_FLAGS -Iinclude -Itest/units test/library.c test/units/test_main.c \
    -o "$SRC/build/enet_test_unit"
echo "built: enet_server enet_server_checksum enet_server_compress enet_server_more_peers enet_client + build/enet_test_unit"
