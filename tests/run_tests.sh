#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

cc=${CC:-gcc}
out=${TMPDIR:-/tmp}/test_kp_compat
"$cc" -std=c11 -Wall -Wextra -O2 -Itests tests/test_kp_compat.c -o "$out"
"$out"
python3 tests/test_source_invariants.py
python3 tests/check_kpimg_frame.py
