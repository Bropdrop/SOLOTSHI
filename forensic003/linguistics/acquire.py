"""Acquire public list archives without executing any downloaded content."""

import argparse
import calendar
import concurrent.futures
from datetime import datetime, timezone
import gzip
import hashlib
import http.client
import json
import re
from pathlib import Path
import time
import urllib.request

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[1] / ".cache/forensic003/linguistics"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source_entries():
    sources = []
    for year in (1999, 2000, 2008, 2009):
        for month in range(1, 13):
            y, m = divmod(year * 12 + month, 12)
            nxt = f"{y}-{m + 1:02d}-01"
            iso = f"{year}-{month:02d}"
            for board in ("gcc", "python-dev"):
                if board == "gcc":
                    url = f"https://gcc.gnu.org/pipermail/gcc/{year}-{calendar.month_name[month]}.txt.gz"
                else:
                    root = "https://mail.python.org/archives/list/python-dev@python.org/export"
                    url = f"{root}/python-dev@python.org-{iso}.mbox.gz?start={iso}-01&end={nxt}"
                if board == "python-dev" and iso == "2000-07":
                    # A full HyperKitty July export repeatedly ends midstream on the archive host.
                    # Query adjacent intervals at the same archive with no unsupported gaps.
                    days = [iso + "-" + d for d in ("01", "09", "17", "25")] + [nxt]
                    for start, end in zip(days, days[1:]):
                        sources.append(
                            {
                                "id": board + "-" + start,
                                "list": board,
                                "month": iso,
                                "kind": "mbox",
                                "url": url.split("?")[0] + f"?start={start}&end={end}",
                            }
                        )
                else:
                    sources.append(
                        {
                            "id": f"{board}-{iso}",
                            "list": board,
                            "month": iso,
                            "kind": "mbox",
                            "url": url,
                        }
                    )
    for board, tag, path in [
        ("gcc", "releases/gcc-2.95.3", "MAINTAINERS"),
        ("gcc", "releases/gcc-4.4.0", "MAINTAINERS"),
        ("python-dev", "v2.0", "Misc/ACKS"),
        ("python-dev", "v2.6.4", "Misc/ACKS"),
    ]:
        repo = "gcc-mirror/gcc" if board == "gcc" else "python/cpython"
        sources.append(
            {
                "id": f"{board}-{tag.split('/')[-1]}-roster",
                "list": board,
                "kind": "roster",
                "url": f"https://raw.githubusercontent.com/{repo}/{tag}/{path}",
            }
        )
    # Additional era-specific official source snapshots corroborate changed
    # mailboxes using explicit contributor or copyright records near each era.
    for board, repo, label, ref in (
        ("python-dev", "python/cpython", "v2.0", "tags/v2.0"),
        ("python-dev", "python/cpython", "v2.6.4", "tags/v2.6.4"),
        ("gcc", "gcc-mirror/gcc", "gcc-2.95.3", "tags/releases/gcc-2.95.3"),
        ("gcc", "gcc-mirror/gcc", "gcc-4.4.0", "tags/releases/gcc-4.4.0"),
    ):
        sources.append(
            {
                "id": f"{board}-{label}-auth-snapshot",
                "list": board,
                "kind": "auth-snapshot",
                "era": 0 if label in {"v2.0", "gcc-2.95.3"} else 1,
                "url": f"https://codeload.github.com/{repo}/tar.gz/refs/{ref}",
            }
        )
    for era, revision in (
        (0, "037733d457af881d6a1eec784cb7433453b8d1ec"),
        (1, "107e1f8b14e3baf7cab3b1ecdf8e3ae0e3b8cafe"),
    ):
        sources.append(
            {
                "id": f"python-dev-peps-{2000 if era == 0 else 2009}",
                "kind": "auth-snapshot",
                "list": "python-dev",
                "era": era,
                "url": f"https://codeload.github.com/python/peps/tar.gz/{revision}",
            }
        )
    sources.extend(
        [
            {
                "id": "python-dev-v2.6.4-committers",
                "list": "python-dev",
                "kind": "roster",
                "url": "https://raw.githubusercontent.com/python/cpython/v2.6.4/Misc/developers.txt",
            },
            {
                "id": "python-dev-pep-0000-2000",
                "list": "python-dev",
                "kind": "roster",
                "url": "https://raw.githubusercontent.com/python/peps/037733d457af881d6a1eec784cb7433453b8d1ec/pep-0000.txt",
            },
        ]
    )
    sources.extend(
        [
            {
                "id": "python-dev-cpython-1999-credit",
                "list": "python-dev",
                "era": 0,
                "kind": "auth-record",
                "url": "https://github.com/python/cpython/commit/e331356ff7ecc6ec560321d93a9c13ca0ccd7eff.patch",
            },
            {
                "id": "python-dev-pysvn-1.6.0",
                "list": "python-dev",
                "era": 1,
                "kind": "auth-snapshot",
                "url": "https://archive.debian.org/debian/pool/main/p/pysvn/pysvn_1.6.0.orig.tar.gz",
            },
        ]
    )
    return sources


def canonical(row, data):
    """Replace only random multipart boundary values declared by HyperKitty."""
    if row.get("kind") != "mbox" or row.get("list") != "python-dev":
        return data
    declared = re.findall(rb'boundary="(={12,}[0-9]+==)"', data, re.I)
    labels = {
        k: f"SOLOTSHI_ARCHIVE_BOUNDARY_{i:06}".encode()
        for i, k in enumerate(dict.fromkeys(declared))
    }
    return re.sub(rb"={12,}[0-9]+==", lambda m: labels.get(m[0], m[0]), data)


def retrieve(row, cache, expected, offline=False):
    p = cache / row["id"]
    if p.exists():
        raw = p.read_bytes()
    else:
        if offline:
            raise FileNotFoundError(f"Missing cached historical artifact: {p}")
        for trial in range(5):
            try:
                req = urllib.request.Request(
                    row["url"], headers={"User-Agent": "SOLOTSHI archive research"}
                )
                with urllib.request.urlopen(req, timeout=90) as response:
                    raw = response.read()
                if row["kind"] == "mbox":
                    gzip.decompress(raw)
                break
            except (OSError, EOFError, http.client.HTTPException) as exc:
                print(f"Retry {row['id']} {trial + 1}: {exc}", flush=True)
                if trial == 4:
                    raise
                time.sleep(1 + trial)
        p.write_bytes(raw)
    data = gzip.decompress(raw) if row["kind"] == "mbox" else raw
    h = sha(data)
    canonical_digest = sha(canonical(row, data))
    if expected and canonical_digest != expected["canonical_sha256"]:
        raise ValueError(f"Decompressed source mismatch: {row['id']}")
    return dict(
        row,
        payload_bytes=len(data),
        payload_sha256=h,
        canonical_sha256=canonical_digest,
        download_sha256=sha(raw),
        retrieved_utc=datetime.now(timezone.utc).date().isoformat(),
    )


def run(cache, manifest, pin, offline=False):
    cache.mkdir(parents=True, exist_ok=True)
    expected = {} if pin else {r["id"]: r for r in json.loads(manifest.read_text())}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        entries = list(
            ex.map(
                lambda s: retrieve(s, cache, expected.get(s["id"]), offline),
                source_entries(),
            )
        )
    if pin:
        manifest.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n")
    print(
        f"Verified {len(entries)} community archive/roster payloads ({sum(r['payload_bytes'] for r in entries):,} payload bytes)."
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cache", type=Path, default=CACHE)
    ap.add_argument("--manifest", type=Path, default=HERE / "sources.json")
    ap.add_argument(
        "--pin", action="store_true", help="Create initial custody register."
    )
    ap.add_argument(
        "--offline",
        action="store_true",
        help="Require every pinned artifact in the local cache.",
    )
    args = ap.parse_args()
    run(args.cache, args.manifest, args.pin, args.offline)
