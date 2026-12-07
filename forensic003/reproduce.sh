#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  "") mode=() ;;
  --offline) mode=(--offline) ;;
  *) echo 'Usage: forensic003/reproduce.sh [--offline]' >&2; exit 2 ;;
esac
py=${SOLOTSHI_PYTHON:-python3}
"$py" -m unittest discover -s tests -p 'test_f003*.py' -q
"$py" forensic003/linguistics/acquire.py "${mode[@]}"
"$py" forensic003/linguistics/prepare.py
"$py" forensic003/linguistics/validate.py
"$py" forensic003/linguistics/audit.py --archives
for channel in correspondence knowledge poker alias timeline release; do
    "$py" "forensic003/$channel/verify.py" "${mode[@]}"
done
"$py" forensic003/correspondence/verify_supplement.py "${mode[@]}"
"$py" forensic003/build_ledger.py
"$py" forensic003/verify.py
