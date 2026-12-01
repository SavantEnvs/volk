#!/usr/bin/env bash
#
# mayhem/test.sh — RUN VOLK's own googletest suite (tests/, built by mayhem/build.sh with normal
# flags as build-test/tests/volk_tests). The suite checks each kernel's implementations against
# reference values (log2, trig, sum_of_poly, rotator, multiply, conversion tables), so a neutered
# library or test binary fails here. exit 0 = pass.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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

RUNNER="$SRC/build-test/tests/volk_tests"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — mayhem/build.sh should have built it" >&2
  emit_ctrf "googletest" 0 1 0
  exit 1
fi

# Kernel dispatch must not pick up a volk_profile config from the environment.
export VOLK_CONFIGPATH="$(mktemp -d)"
LOG="$(mktemp)"
"$RUNNER" 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}

passed=$(sed -n 's/^\[  PASSED  \] \([0-9][0-9]*\) test.*/\1/p' "$LOG" | tail -n1)
failed=$(sed -n 's/^\[  FAILED  \] \([0-9][0-9]*\) test.*/\1/p' "$LOG" | tail -n1)
skipped=$(sed -n 's/^\[  SKIPPED \] \([0-9][0-9]*\) test.*/\1/p' "$LOG" | tail -n1)
ran=$(sed -n 's/^\[==========\] \([0-9][0-9]*\) tests\{0,1\} from .* ran\..*/\1/p' "$LOG" | tail -n1)
passed=${passed:-0}; failed=${failed:-0}; skipped=${skipped:-0}
rm -rf "$LOG" "$VOLK_CONFIGPATH"

# No gtest summary (runner did not run its tests), a count mismatch, or a non-zero exit is a failure.
if [ -z "$ran" ] || [ "$ran" -eq 0 ] || [ $((passed + failed + skipped)) -ne "$ran" ] || { [ "$rc" -ne 0 ] && [ "$failed" -eq 0 ]; }; then
  echo "test.sh: volk_tests produced no valid result (exit $rc, ran='${ran}')" >&2
  failed=$((failed + 1))
fi
emit_ctrf "googletest" "$passed" "$failed" "$skipped"
