#!/usr/bin/env bash
#
# mayhem/test.sh — RUN ENet's own unit suite (built by mayhem/build.sh) and emit a CTRF report.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's unit suite (test/units: ENET_TIME_* macro known-answer tests, enet_time_get, and two
# real loopback client/server handshakes), built by build.sh with normal flags. Each TEST prints
# "[ RUNNING ]" then "[ PASSED  ]" or "[ FAILED  ]"; a test that never reports PASSED counts as failed,
# so a neutered binary (no output) fails every expected test.
EXPECTED=8
runner="$SRC/build/enet_test_unit"
if [ ! -x "$runner" ]; then
  echo "test runner $runner missing — mayhem/build.sh must build it" >&2
  emit_ctrf enet-unit 0 "$EXPECTED"; exit 1
fi
out="$("$runner" 2>&1)"; rc=$?
printf '%s\n' "$out"
passed=$(printf '%s\n' "$out" | grep -c '^\[ PASSED  \] TEST(' || true)
failed=$(( EXPECTED - passed ))
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
[ "$failed" -ge 0 ] || failed=0
emit_ctrf enet-unit "$passed" "$failed"
