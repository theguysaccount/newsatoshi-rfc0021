#!/usr/bin/env bash
# Newsatoshi v1.2.5 — 1-Command Independent Verification Script
#
# Re-extracts ALL 249 transition constraints (2,950 monomials), all 114,688 periodic
# selector cells, and all 4 (dummy0, dummy1) boundary assertion tables directly from
# live compiling Rust (`newsatoshi::spend` & `newsatoshi::batch_spend`), verifies a
# 0-byte diff against the committed Lean 4 proofs, audits for zero `sorry`/`native_decide`/
# custom axioms, and typechecks all 9,812 lines inside stock Lean 4 (no Mathlib).
#
# Usage:
#   ./scripts/verify-independent.sh                # Full extraction diff + Lean 4 kernel check (~2.5 min)
#   ./scripts/verify-independent.sh --with-tests   # Also runs Rust spend/consensus unit tests

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_DIR="$ROOT/node"
WITH_TESTS=0
if [[ "${1:-}" == "--with-tests" ]]; then
  WITH_TESTS=1
fi

echo "========================================================================"
echo "NEWSATOSHI v1.2.5 INDEPENDENT CRYPTOGRAPHIC & LEAN 4 VERIFIER"
echo "Repo commit : $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'unknown')"
echo "========================================================================"

for cmd in cargo lean shasum diff; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool '$cmd' not found on PATH." >&2
    exit 1
  fi
done

echo "[1/5] Toolchain versions"
rustc --version
lean --version

TMP_BAL="$(mktemp -t SpendBalance.XXXXXX.lean)"
TMP_FULL="$(mktemp -t SpendCircuitFull.XXXXXX.lean)"
trap 'rm -f "$TMP_BAL" "$TMP_FULL"' EXIT

echo ""
echo "[2/5] Re-extracting Lean 4 proofs directly from compiling Rust AIR..."
(cd "$NODE_DIR" && cargo run --release --example extract_lean_spend -- "$TMP_BAL")
diff -u "$NODE_DIR/proof/SpendBalance.lean" "$TMP_BAL"
echo "  PASS: SpendBalance.lean is byte-for-byte identical to live Rust extraction."

(cd "$NODE_DIR" && cargo run --release --example extract_lean_circuit -- "$TMP_FULL")
diff -u "$NODE_DIR/proof/SpendCircuitFull.lean" "$TMP_FULL"
echo "  PASS: SpendCircuitFull.lean (9,349 lines) is byte-for-byte identical to live Rust extraction."

echo ""
echo "[3/5] Auditing Lean 4 files for forbidden proof escapes (sorry / admit / native_decide / custom axiom)..."
python3 - "$NODE_DIR/proof/SpendBalance.lean" "$NODE_DIR/proof/SpendCircuitFull.lean" <<'PY'
import re, sys
for path in sys.argv[1:]:
    txt = open(path).read()
    # Strip block comments /- ... -/ and line comments -- ...
    clean = re.sub(r'/-.*?-/', '', txt, flags=re.S)
    clean = re.sub(r'--.*', '', clean)
    for tok in (r'\bsorry\b', r'\badmit\b', r'\bnative_decide\b', r'^\s*axiom\b'):
        m = re.search(tok, clean, flags=re.M)
        if m:
            print(f"FAIL: forbidden token {tok} found in {path}", file=sys.stderr)
            sys.exit(1)
    print(f"  PASS: {path} ({len(txt.splitlines())} lines) — 0 sorry, 0 admit, 0 native_decide, 0 custom axioms.")
PY

echo ""
echo "[4/5] Running stock Lean 4 kernel typechecker (no Mathlib) & verifying all #print axioms..."
T0=$(python3 -c 'import time; print(time.time())')
OUT_BAL="$(lean "$NODE_DIR/proof/SpendBalance.lean" 2>&1)"
T1=$(python3 -c 'import time; print(time.time())')
OUT_FULL="$(lean "$NODE_DIR/proof/SpendCircuitFull.lean" 2>&1)"
T2=$(python3 -c 'import time; print(time.time())')

printf "%s\n%s\n" "$OUT_BAL" "$OUT_FULL" | python3 - <<'PY'
import re, sys
out = sys.stdin.read()
allowed = {"propext", "Classical.choice", "Quot.sound"}
# Collapse multiline axiom lists
norm = re.sub(r'\n\s+', ' ', out)
lines = [l.strip() for l in norm.splitlines() if l.strip()]
checked = 0
for line in lines:
    if "depends on axioms:" in line:
        m = re.search(r'\[(.*?)\]', line)
        assert m, f"Unexpected axiom line: {line}"
        axs = {a.strip() for a in m.group(1).split(',') if a.strip()}
        extra = axs - allowed
        if extra:
            print(f"FAIL: non-standard axioms {extra} in: {line}", file=sys.stderr)
            sys.exit(1)
        checked += 1
    elif "does not depend on any axioms" in line:
        checked += 1
    else:
        print(f"FAIL: unexpected Lean warning/output: {line}", file=sys.stderr)
        sys.exit(1)
assert checked == 37, f"Expected 37 #print axioms checks, saw {checked}"
print(f"  PASS: All {checked} #print axioms checks strictly within {sorted(allowed)} (0 warnings).")
PY
python3 -c "print(f'  TIMING: SpendBalance.lean = {$T1-$T0:.2f}s | SpendCircuitFull.lean = {$T2-$T1:.2f}s | Total = {$T2-$T0:.2f}s')"

echo ""
echo "[5/5] SHA-256 Fingerprints"
shasum -a 256 "$NODE_DIR/proof/SpendBalance.lean" "$NODE_DIR/proof/SpendCircuitFull.lean"

if [[ "$WITH_TESTS" -eq 1 ]]; then
  echo ""
  echo "[EXTRA] Running Rust consensus & STARK spend tests..."
  (cd "$NODE_DIR" && cargo test --lib)
fi

echo ""
echo "========================================================================"
echo "ALL INDEPENDENT VERIFICATION CHECKS PASSED (0 SORRY, 0 DIFF, 0 WARNINGS)"
echo "========================================================================"
