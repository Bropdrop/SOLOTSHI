#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in
    "") network=() ;;
    --offline) network=(--offline) ;;
    *) echo 'Usage: ./reproduce.sh [--offline]' >&2; exit 2 ;;
esac

# Reuse a pinned environment or create a local one on the first networked run.
matches_requirements() {
    "$1" -c 'from importlib.metadata import version
from pathlib import Path
assert all(version(k) == v for k,v in (s.split("==") for s in Path("requirements.txt").read_text().splitlines() if s))' >/dev/null 2>&1
}
if [[ -n "${SOLOTSHI_PYTHON:-}" ]]; then
    py="$SOLOTSHI_PYTHON"
elif matches_requirements python3; then
    py=python3
else
    py=.venv/bin/python
    if [[ ! -x $py ]]; then python3 -m venv .venv; fi
fi
if ! matches_requirements "$py"; then
    if (( ${#network[@]} )); then
        echo 'Offline reproduction needs the exact Python packages listed in requirements.txt.' >&2
        exit 2
    fi
    "$py" -m pip install -r requirements.txt
fi

"$py" -m unittest discover -s tests -q
"$py" scripts/acquire_sources.py "${network[@]}" --corpus-only
"$py" scripts/acquire_sources.py "${network[@]}" --ids mkproto mato-stylometry nov-incomplete takeover-metrics-csv trottier libgcrypt121
"$py" scripts/verify_targets.py "${network[@]}"
"$py" scripts/build_boundaries.py
"$py" scripts/audit_control_sources.py
"$py" scripts/inspect_poker.py --verify > .cache/poker-observations.json
"$py" scripts/extract_fingerprints.py
"$py" scripts/validate_controls.py
"$py" scripts/compare_authors.py
"$py" scripts/audit_statistics.py
"$py" scripts/audit_masking.py
"$py" scripts/describe_corpus.py
"$py" scripts/check_idioms.py
"$py" scripts/confounding.py
"$py" scripts/semantic_clones.py
"$py" scripts/semantic_fragments.py
"$py" scripts/replicate_research.py
"$py" scripts/audit_inventory.py
"$py" scripts/build_ledger.py
"$py" scripts/verify_results.py --local
