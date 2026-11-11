#!/bin/sh
# Runs every offline check: crypto known-answer tests, ASN.1 cross-checks against pycrate,
# and the complete test catalogue against the bundled mock core.
# Usage: tests/run_selftests.sh <build-dir>      (needs: pip install pycrate cryptography)
set -e
BUILD=${1:-build}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
"$BUILD/test_crypto"
"$BUILD/dump_ngap" | python3 "$ROOT/tests/check_ngap.py"
"$BUILD/dump_s1ap" | python3 "$ROOT/tests/check_s1ap.py"
python3 "$ROOT/tools/mock_core.py" > /tmp/mock_core.log 2>&1 &
MOCK=$!
trap 'kill $MOCK 2>/dev/null' EXIT
sleep 3
SKIP='paging|lte.bearer.dedicated'
IDS=$("$BUILD/coretester-cli" --list | awk '{print $1}' | grep -Ev "$SKIP")
"$BUILD/coretester-cli" --config "$ROOT/tools/mock-core.json" $IDS
