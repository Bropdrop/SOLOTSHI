#!/usr/bin/env python3
"""Acquire and check independently sourced archival witnesses without running artifacts."""
import argparse
import base64
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import tarfile

from acquire_sources import acquire, logical_name, members, read_limited, ROOT
from read_rar import iter_members

KEY_FINGERPRINT = "b37dc8649437cd4dc3139dc960e973e4"
KEY_ID = bytes.fromhex("d9cace0ae7959b99")


def checked(ok, reason):
    if not ok:
        raise ValueError(reason)


def mpi(data, offset):
    bits = int.from_bytes(data[offset:offset + 2], "big")
    end = offset + 2 + (bits + 7) // 8
    val = data[offset + 2:end]
    checked(end <= len(data) and int.from_bytes(val, "big").bit_length() == bits, "bad PGP MPI")
    return val, end


def historical_key(source):
    # This is deliberately limited to the one archived PGP 2.3a key page.
    text = re.sub("<[^>]+>", " ", source.decode("ascii"))
    encoded = text.split("Version: 2.3a", 1)[1].split("=4cwk", 1)[0]
    packet = base64.b64decode("".join(encoded.split()), validate=True)
    checked(packet[:4] == b"\x99\x00\x8d\x02", "unexpected public-key packet")
    body = packet[3:144]
    checked(body[7] == 1, "expected RSA key")
    n, at = mpi(body, 8)
    e, end = mpi(body, at)
    checked(end == len(body) and n[-8:] == KEY_ID, "unexpected issuer key")
    fingerprint = hashlib.md5(n + e).hexdigest()  # PGP 2.x fingerprint definition
    checked(fingerprint == KEY_FINGERPRINT, "unexpected publisher fingerprint")
    return n, e


def check_signature(key, signature, data):
    """Strictly match an old-format PGP2 RSA/MD5 binary signature, RFC 4880 §§5,13."""
    armored = signature.decode("ascii").splitlines()
    packet = base64.b64decode("".join(armored[3:-2]), validate=True)
    checked(packet[:3] == b"\x89\x00\x95" and len(packet) == 152, "unexpected signature framing")
    body = packet[3:]
    checked(body[:3] == b"\x02\x05\x00" and body[7:15] == KEY_ID
            and body[15:17] == b"\x01\x01", "expected binary RSA/MD5 signature from publisher")
    digest = hashlib.md5(data + body[2:7]).digest()
    checked(body[17:19] == digest[:2], "legacy signature digest prefix mismatch")
    s, end = mpi(body, 19)
    n, e = key
    modulus = int.from_bytes(n, "big")
    representative = int.from_bytes(s, "big")
    checked(end == len(body) and representative < modulus, "bad RSA representative")
    recovered = pow(representative, int.from_bytes(e, "big"), modulus).to_bytes(len(n), "big")
    digest_info = bytes.fromhex("3020300c06082a864886f70d020505000410") + digest
    expected = b"\x00\x01" + b"\xff" * (len(n) - len(digest_info) - 3) + b"\x00" + digest_info
    checked(recovered == expected, "archived key/signature/content mismatch")
    return datetime.fromtimestamp(int.from_bytes(body[3:7], "big"), timezone.utc).isoformat()


def tar_files(path, strip_first=False):
    result = {}
    with tarfile.open(path) as ar:
        for item in ar:
            if item.isfile():
                name = logical_name(item.name)
                if strip_first:
                    name = name.split("/", 1)[1]
                checked(name not in result, "duplicate member")
                with ar.extractfile(item) as f:
                    result[name] = read_limited(f, item.size)
    return result


def compare(left, right):
    common = set(left) & set(right)
    return {"identical_members": sum(left[k] == right[k] for k in common),
            "different_members": sorted(k for k in common if left[k] != right[k]),
            "left_only": sorted(left.keys() - right.keys()), "right_only": sorted(right.keys() - left.keys())}


def forumblocks(blob):
    text = blob.decode("utf-8", errors="replace")
    return [html.unescape(re.sub("<[^>]+>", "", b.replace("<br />", "\n"))).replace("\xa0", " ")
            for b in re.findall('<div class="code">(.*?)</div>', text, re.S)]


def correspondence(paths, release, v13):
    pdf = str(paths["finney-correspondence"])
    def pages(first, last):
        return subprocess.check_output(["pdftotext", "-f", str(first), "-l", str(last),
                                        "-layout", pdf, "-"], timeout=30).decode("utf-8")
    first = pages(3, 4)
    entry = re.search(r"bitcoin-0\.1\.1\.rar \(filesize ([0-9,]+)\)", first)
    checked(entry is not None and "deleted the mapAddresses.count line" in first,
            "expected January 10 version and size statement")
    second = pages(7, 7)
    checked("Jan 11, 2009 at 9:31 PM" in second and "Version 0.1.3 exe attached." in second,
            "expected January 11 private distribution statement")
    pattern = re.compile(rb"\bmapAddresses\s*\.\s*count\b")
    def text_hits(files):
        return {k: [i for i, line in enumerate(b.splitlines(), 1) if pattern.search(line)]
                for k, b in files.items() if k.endswith((".h", ".cpp")) and pattern.search(b)}
    return {"jan10_stated_011_rar_bytes": int(entry[1].replace(",", "")),
            "nominal_010_rar_bytes": paths["btc010-rar"].stat().st_size,
            "nominal_010_mapAddresses_count_text_hits": text_hits(release),
            "013_mapAddresses_count_text_hits_including_comments": text_hits(v13),
            "jan11_013_executable_reported_in_private_correspondence": True}


def run(paths):
    key = historical_key(paths["e4m-key-page"].read_bytes())
    signatures = {}
    for ident in ("e4m200", "e4m201", "mkproto"):
        payload = paths[ident].read_bytes()
        signatures[ident] = check_signature(key, paths[ident + "-sig"].read_bytes(), payload)
        if ident != "mkproto":
            for extra in ("-wayback", "-github"):
                checked(payload == paths[ident + extra].read_bytes(), "separately acquired E4M copy differs")
    nov = tar_files(paths["btc-nov08"])
    rar = dict(iter_members(paths["btc-nov08-rar"], all_members=True))
    checked(nov == rar, "November RAR and TGZ members differ")
    blocks = forumblocks(paths["nov-forum"].read_bytes())
    checked(len(blocks) == 5, "expected five code blocks transcribing four files")
    joined = {"main.h": blocks[0], "main.cpp": blocks[1] + blocks[2],
              "node.h": blocks[3], "node.cpp": blocks[4]}
    forum_result = {}
    for name, transcription in joined.items():
        source = nov[name].decode("ascii").replace("\r\n", "\n")
        checked("".join(source.split()) == "".join(transcription.split()), "forum content discrepancy")
        forum_result[name] = "LF-exact" if transcription == source else "equal after deleting whitespace"
    partial = tar_files(paths["nov-incomplete"])
    transcriptions = {}
    for name, payload in partial.items():
        reference = nov[name].replace(b"\r\n", b"\n")
        transcriptions[name] = {"bytes": len(payload), "lines": len(payload.splitlines()),
                                "source_lf_bytes": len(reference), "source_lines": len(reference.splitlines()),
                                "equals_lf": payload == reference, "is_prefix_of_lf": reference.startswith(payload)}
    release = tar_files(paths["btc010"], strip_first=True)
    release_rar = dict(iter_members(paths["btc010-rar"], all_members=True))
    v13 = dict(iter_members(paths["btc013"], all_members=True))
    github = tar_files(paths["trottier"], strip_first=True)
    return {"finney_correspondence": correspondence(paths, release, v13),
            "nominal_010_tar_vs_trottier_parent": compare(release, tar_files(paths["trottier-010"], strip_first=True)),
            "e4m_matching_copies": ["Bitcoin Takeover", "archived e4m.net", "SophiaAtkinson/E4M at pinned commit"],
            "pgp2_fingerprint": KEY_FINGERPRINT, "valid_pgp2_signature_times_utc": signatures,
            "november_rar_tgz_identical_members": sorted(nov), "november_forum_transcription": forum_result,
            "incomplete_november_tar_members": transcriptions, "incomplete_tar_missing": sorted(nov.keys() - partial.keys()),
            "bitcoin_010_tar_vs_010_rar": compare(release, release_rar),
            "bitcoin_010_tar_vs_trottier": compare(release, github), "bitcoin_013_rar_vs_trottier": compare(v13, github)}


def verify_anchors(rows, paths):
    findings = json.loads((ROOT / "evidence/provenance-findings.json").read_text())["findings"]
    registry = {row["id"]: row for row in rows}
    needed = {ref["artifact"] for f in findings for ref in f["sources"]}
    selected = {key: dict(members(paths[key], registry[key]["format"])) for key in needed}
    for finding in findings:
        for ref in finding["sources"]:
            row = registry[ref["artifact"]]
            source = selected[row["id"]][ref["path"]]
            first, last = ref["lines"]
            checked(row["sha256"] == ref["artifact_sha256"], "incorrect cited archive")
            checked(hashlib.sha256(source).hexdigest() == ref["file_sha256"], "incorrect cited file")
            checked(1 <= first <= last <= len(source.splitlines()), "incorrect cited line interval")
        for ref in finding["documentary_artifacts"]:
            row = registry[ref["artifact"]]
            checked(row["sha256"] == ref["artifact_sha256"] and row["url"] == ref["url"],
                    "incorrect documentary witness")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=ROOT / ".cache")
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    rows = json.loads((ROOT / "evidence/targets.json").read_text())
    paths = {row["id"]: acquire(row, args.cache, offline=args.offline) for row in rows}
    verify_anchors(rows, paths)
    result = run(paths)
    print(json.dumps(result, indent=2, sort_keys=True))
    expected = json.loads((ROOT / "evidence/target-verification.json").read_text())
    checked(result == expected, "archival verification differs from recorded observations")


if __name__ == "__main__":
    main()
