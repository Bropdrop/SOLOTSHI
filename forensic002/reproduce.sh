#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  "") network=() ;;
  --offline) network=(--offline) ;;
  *) echo 'Usage: forensic002/reproduce.sh [--offline]' >&2; exit 2 ;;
esac
py=${SOLOTSHI_PYTHON:-python3}
matches() {
    "$1" -c 'from importlib.metadata import version
from pathlib import Path
assert all(version(k)==v for k,v in (line.split("==") for line in Path("requirements.txt").read_text().splitlines() if line))' >/dev/null 2>&1
}
if ! matches "$py"; then
    if [[ -z "${SOLOTSHI_PYTHON:-}" ]]; then
        py=.venv/bin/python
        if [[ ! -x "$py" ]]; then python3 -m venv .venv; fi
    fi
    if ! matches "$py"; then
        if (( ${#network[@]} )); then echo 'Install the pinned requirements before offline reproduction.' >&2; exit 2; fi
        "$py" -m pip install -r requirements.txt
    fi
fi
"$py" -m unittest discover -s tests -q
"$py" forensic002/study.py "${network[@]}"
"$py" forensic002/audit.py
"$py" forensic002/validate.py
"$py" forensic002/audit_statistics.py
"$py" forensic002/rare_witnesses.py
"$py" forensic002/confounds.py
"$py" forensic002/style.py
"$py" forensic002/corroboration/verify.py "${network[@]}"
"$py" forensic002/build_ledger.py
"$py" forensic002/verify.py
