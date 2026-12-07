#!/usr/bin/env python3
"""Reproduce the supplementary Coderpunks and Linux kernel sender-index screen."""
import argparse
from collections import Counter
import gzip
import html
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from forensic003.common import CACHE, records
from scripts.acquire_sources import acquire

CANDIDATE = re.compile(r"le[\s-]*roux|paulca|paulscorpio|swprofessionals|paulc\s*@\s*sdf", re.I)
LINK = re.compile(r"""href\s*=\s*["'](\d+\.html)["']""", re.I)
POSITIVE_CONTROL = {"coderpunks": "Hal Finney", "lkml": "Linus Torvalds"}


def verify(offline=False, cache=None):
    cache = Path(cache) if cache is not None else CACHE / "correspondence"
    pages = {}
    control_found = set()
    counts = Counter()
    page_counts = Counter()
    for row in records("correspondence", "supplement-sources.json"):
        key, group = row["id"], row["group"]
        if (not re.fullmatch(r"correspondence-index-[a-z0-9.-]+", key) or key in pages
                or group not in POSITIVE_CONTROL or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])):
            raise ValueError(f"Invalid index registration {key!r}")
        data = acquire(row, cache, offline).read_bytes()
        if len(data) != row["size"]:
            raise ValueError(f"Index length mismatch for {key}")
        content = (gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data).decode("latin1")
        if not re.search(r"<title>[^<]*by author[^<]*</title>", content, re.I):
            raise ValueError(f"Unexpected archive representation for {key}")
        link_count = len(set(LINK.findall(content)))
        display = html.unescape(re.sub(r"<[^>]+>", " ", content))
        candidate_matches = len(CANDIDATE.findall(display))
        if candidate_matches or link_count != row["expected_links"]:
            raise ValueError(f"Unexpected search or coverage result for {key}")
        authors = (html.unescape(re.sub(r"<[^>]+>", "", name)).strip()
                   for name in re.findall(r"<li>\s*<(?:strong|b)>(.*?)</(?:strong|b)>", content, re.I | re.S))
        if POSITIVE_CONTROL[group] in authors:
            control_found.add(group)
        page_counts[group] += 1
        counts[group] += link_count
        pages[key] = {"numbered_links": link_count, "matching_labels_or_subjects": candidate_matches}
    if (page_counts != {"coderpunks": 15, "lkml": 6}
            or counts != {"coderpunks": 3702, "lkml": 8657}
            or control_found != set(POSITIVE_CONTROL)):
        raise ValueError("Supplementary corpus totals or sender controls failed")
    return {"indexes": len(pages), "total_numbered_links_within_indexes": sum(counts.values()),
            "links_by_group": dict(counts), "positive_sender_controls": POSITIVE_CONTROL,
            "matching_labels_or_subjects": 0, "pages": pages}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--offline", action="store_true", help="Require existing SHA-256-verified cached pages")
    cli.add_argument("--cache", type=Path, help="Override correspondence cache root (containing artifacts/)")
    args = cli.parse_args()
    print(json.dumps(verify(offline=args.offline, cache=args.cache), indent=2))
