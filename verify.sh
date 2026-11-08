#!/usr/bin/env bash
# ==============================================================================
# Verification script for ProVerif formal model
# Protocol: Authenticated Transaction-State Recovery for Blockchain-Auditable FL
# Target Paper: IEEE Sensors Journal (2026)
# ==============================================================================

set -euo pipefail

PROVERIF_CMD=""
if command -v proverif >/dev/null 2>&1; then
    PROVERIF_CMD="proverif"
elif [ -f "./proverif" ]; then
    PROVERIF_CMD="./proverif"
elif [ -f "../proverif2.05/proverif" ]; then
    PROVERIF_CMD="../proverif2.05/proverif"
else
    echo "[-] Error: ProVerif binary not found. Please install ProVerif (>= 2.05) or place 'proverif' in PATH or this directory." >&2
    exit 1
fi

MODEL_FILE="fl_blockchain_protocol.pv"
OUTPUT_FILE="proverif_results.log"

echo "[*] Using ProVerif binary: $PROVERIF_CMD"
echo "[*] Verifying formal model: $MODEL_FILE"

"$PROVERIF_CMD" "$MODEL_FILE" | tee "$OUTPUT_FILE"

echo ""
echo "=============================================================================="
echo " Verification Summary (Matching Table IX in IEEE Sensors Journal Paper)       "
echo "=============================================================================="

grep -E "RESULT.*is (true|false)" "$OUTPUT_FILE" || true
echo "=============================================================================="
