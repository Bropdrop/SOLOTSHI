"""Hash-verified acquisition for the independent historical evidence channels."""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.acquire_sources import acquire, digest
STUDY = ROOT / "forensic003"
CACHE = ROOT / ".cache/forensic003"
CHANNELS = ("correspondence", "knowledge", "poker", "alias", "timeline", "release")


def records(channel, filename):
    if channel not in CHANNELS:
        raise ValueError(f"unknown historical channel {channel}")
    return json.loads((STUDY / channel / filename).read_text())


def acquire_channel(channel, offline=False, cache=None):
    registry = records(channel, "sources.json")
    out = {}
    for record in registry:
        key = record["id"]
        if not re.fullmatch(r"[A-Za-z0-9._-]+", key) or key in out or key in {".", ".."}:
            raise ValueError(f"invalid/duplicate source id {key}")
        if not re.fullmatch("[0-9a-f]{64}", record["sha256"]):
            raise ValueError(f"invalid digest for {key}")
        out[key] = acquire(record, Path(cache) if cache is not None else CACHE / channel, offline)
    return out
