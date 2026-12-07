"""Record a second archive acquisition against its original custody register."""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path

if __package__:
    from .acquire import HERE, canonical, sha
else:
    from acquire import HERE, canonical, sha


def compare(cache, manifest):
    source = manifest.read_bytes()
    changed = []
    counts = Counter()
    for row in json.loads(source):
        raw = (cache / row["id"]).read_bytes()
        payload = gzip.decompress(raw) if row["kind"] == "mbox" else raw
        if sha(canonical(row, payload)) != row["canonical_sha256"]:
            raise ValueError(f"Historical content changed in {row['id']}")
        counts["canonical_matches"] += 1
        if sha(raw) != row["download_sha256"]:
            changed.append({"source": row["id"], "second_download_sha256": sha(raw),
                            "second_payload_sha256": sha(payload)})
        if sha(payload) != row["payload_sha256"]:
            counts["byte_different_payloads"] += 1
    return {"register_sha256": sha(source), "matches": dict(counts),
            "byte_different_downloads": changed,
            "description": "Digests from the supplied replay cache compared with the initial acquisition. "
                           "Source IDs refer to sources.json. Unlisted downloads matched the original raw digest."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.cache, HERE / "sources.json")
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
