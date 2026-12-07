#!/usr/bin/env python3
"""Verify the January release evidence from pinned bytes. Historical code is read only."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
import gzip
from hashlib import md5, sha1, sha256
from html import unescape
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from urllib.parse import urlencode
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from forensic003.common import acquire_channel
from scripts.read_rar import iter_members

KEY = "D3027CC21FEA4A5DB809BA9FF73B1993C40AC6B9"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat().replace("+00:00", "Z")


def page(path):
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data.decode("utf8", errors="replace")


def visible(path):
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", page(path))).split())


def thread(month):
    packets = re.split(rb"(?m)^From (?!:)", gzip.decompress(month.read_bytes()))[1:]
    matches = []
    for packet in packets:
        msg = BytesParser(policy=policy.default).parsebytes(packet.partition(b"\n")[2])
        if str(msg.get("Subject", "")).strip() == "Bitcoin v0.1 released":
            matches.append(msg)
    first = matches[0]
    require("downloads.sourceforge.net/bitcoin/bitcoin-0.1.0.rar" in first.get_body().get_content(),
            "announcement source URL")
    return ({"matching_posts": len(matches), "announcement_utc": utc(first["Date"].datetime.timestamp())},
            {str(msg["Message-ID"]) for msg in matches})


def signed_packet(raw, message, work, gpg):
    # RFC 3156 signs the first MIME entity including its Content-Type headers, in CRLF.
    # The separator's own preceding line break is outside that entity.
    boundary = b"--" + message.get_boundary().encode("ascii")
    parts = raw.replace(b"\r\n", b"\n").split(boundary)
    require(len(parts) == 4 and parts[1].startswith(b"\n") and parts[1].endswith(b"\n"), "MIME boundaries")
    signed = parts[1][1:-1].replace(b"\n", b"\r\n")
    (work / "payload").write_bytes(signed)
    (work / "sig").write_bytes(message.get_payload(1).get_payload(decode=True))
    run = subprocess.run(gpg + ["--verify", str(work / "sig"), str(work / "payload")],
                         check=True, capture_output=True, timeout=30)
    statuses = [x.split() for x in run.stdout.decode().splitlines() if x.startswith("[GNUPG:] VALIDSIG ")]
    require(len(statuses) == 1 and statuses[0][2] == KEY, "unexpected historical signing key")
    return {"fingerprint": statuses[0][2], "signed_utc": utc(int(statuses[0][4])),
            "signature_hash_algorithm": int(statuses[0][9]), "payload_sha256": sha256(signed).hexdigest()}


def mailbox(path, key, public_ids):
    checked = []
    archive_types = Counter()
    ids = Counter()
    members = {}
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(path) as z:
        work = Path(tmp)
        gpg = ["gpg", "--no-options", "--homedir", tmp, "--batch", "--no-autostart",
               "--no-auto-key-retrieve", "--status-fd", "1"]
        subprocess.run(gpg + ["--import", str(key)], capture_output=True, check=True, timeout=30)
        for item in z.infolist():
            name = item.filename.rsplit("/", 1)[-1]
            if not name.startswith("2009.") or not name.endswith(".mbox"):
                continue
            require(item.file_size < 32_000, "unexpected mailbox member size")
            raw = z.read(item)
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            archive_types[msg.get_content_type()] += 1
            ids[str(msg["Message-ID"])] += 1
            text = msg.get_body().get_content()
            if msg.get_content_type() == "multipart/signed":
                signed = signed_packet(raw, msg, work, gpg)
                checked.append(signed)
            else:
                signed = None
            for keypart, words in (
                    ("12:52", ["Be sure to upgrade to v0.1.3"]),
                    ("21:29", ["I was running 0.1.1"]),
                    ("21:40", ["help said 0.1.1", "really 0.1.0", "Upon opening version 0.1.3"])):
                if name.startswith("2009.01.12 " + keypart):
                    require(all(w in text for w in words), "release observation in participant mailbox")
                    members[keypart] = {"header_date_utc": utc(msg["Date"].datetime.timestamp()),
                                        "member_sha256": sha256(raw).hexdigest(), "signature": signed}
    require(set(members) == {"12:52", "21:29", "21:40"}, "all three January 12 members")
    require(all(members[k]["signature"] for k in ("21:29", "21:40")), "witness signatures")
    return {"individual_message_files": sum(archive_types.values()), "distinct_message_ids": len(ids),
            "files_matching_public_list": sum(count for mid, count in ids.items() if mid in public_ids),
            "distinct_ids_matching_public_list": len(set(ids) & public_ids),
            "verified_outgoing_signatures": len(checked),
            "mime_types": dict(archive_types), "release_messages": members}


def pe_about(exe):
    """Read only the COFF timestamp and references to the About dialog's format string."""
    pe, = struct.unpack_from("<I", exe, 60)
    require(exe[:2] == b"MZ" and exe[pe:pe + 4] == b"PE\0\0", "PE signatures")
    machine, sections, stamp = struct.unpack_from("<HHI", exe, pe + 4)
    opt_size, = struct.unpack_from("<H", exe, pe + 20)
    require(machine == 0x14c and struct.unpack_from("<H", exe, pe + 24)[0] == 0x10b, "i386 PE32")
    base, = struct.unpack_from("<I", exe, pe + 24 + 28)
    images = []
    for i in range(sections):
        hdr = pe + 24 + opt_size + 40 * i
        rva, size, raw = struct.unpack_from("<III", exe, hdr + 12)
        flags, = struct.unpack_from("<I", exe, hdr + 36)
        images.append((raw, size, rva, flags))
    fmt = b"version 0.%d.%d Alpha\0"
    require(exe.count(fmt) == 1, "one candidate About string")
    string_offset = exe.index(fmt)
    addresses = [base + rva + string_offset - raw for raw, size, rva, _ in images
                 if raw <= string_offset < raw + size]
    require(len(addresses) == 1, "unambiguous About string VA")
    pointer = struct.pack("<I", addresses[0])
    sites = []
    for raw, size, _, flags in images:
        if not flags & 0x20000000:
            continue
        for ref in re.finditer(re.escape(pointer), exe[raw:raw + size]):
            offset = raw + ref.start()
            # Three consecutive MOV imm32 stores to [esp+12], [esp+8], [esp+4].
            preceding = exe[offset - 20:offset]
            require(len(preceding) == 20 and preceding[:4] == bytes.fromhex("c744240c")
                    and preceding[8:12] == bytes.fromhex("c7442408")
                    and preceding[16:] == bytes.fromhex("c7442404"), "unexpected format argument layout")
            minor, = struct.unpack_from("<I", preceding, 4)
            major, = struct.unpack_from("<I", preceding, 12)
            sites.append({"format_pointer_file_offset": offset, "arguments": [major, minor]})
    require(len(sites) == 2 and sites[0]["arguments"] == sites[1]["arguments"], "both About sites agree")
    return {"sha256": sha256(exe).hexdigest(), "size": len(exe), "coff_utc": utc(stamp),
            "format_string_file_offset": string_offset, "format_argument_sites": sites}


def release(path):
    members = dict(iter_members(path, all_members=True))
    source_version = re.search(rb"^static const int VERSION = (\d+);", members["src/serialize.h"], re.M)
    require(source_version is not None, "version constant")
    version = int(source_version[1])
    require(b'"version 0.%d.%d Alpha", VERSION/100, VERSION%100' in members["src/ui.cpp"],
            "About dialog version expression")
    label = members["readme.txt"].splitlines()[0].decode("ascii")
    require(label.encode("ascii") == members["src/readme.txt"].splitlines()[0], "two readme labels agree")
    binary = pe_about(members["bitcoin.exe"])
    require(binary["format_argument_sites"][0]["arguments"] == list(divmod(version, 100)),
            "source and executable About versions")
    return {"regular_files": len(members), "rar_bytes": path.stat().st_size, "md5": md5(path.read_bytes()).hexdigest(),
            "readme_label": label, "source_version": version, "inferred_display": "version 0.%d.%d Alpha" % divmod(version, 100),
            "binary": binary}


def verify(offline):
    paths = acquire_channel("release", offline)
    def p(name):
        return paths["release-" + name]
    sf = page(p("sf-jan6"))
    require('release_id=640697' in sf and '>bitcoin.pdf</a>' in sf and "bitcoin-0.1." not in sf,
            "prelaunch SourceForge listing")
    require('bitcoin-0.1.3.rar' in page(p("bitcoin-site-jan31")), "January public website release link")
    require("Satoshi_Nakamoto.zip" in page(p("trammell-post")), "archived mailbox source")
    require("same md5sum" in visible(p("forum-2011")), "2011 catalog report")
    require(all(digest(p("nominal-010").read_bytes()).hexdigest() in visible(p("forum-2012")) for digest in (md5, sha1)),
            "2012 recovery checksum")
    digest = sha256(p("nominal-010").read_bytes()).hexdigest()
    earlier, later = visible(p("forum-march2019")), visible(p("forum-august2022"))
    require(digest not in earlier and "SHA1:" in earlier and digest in later
            and "August 08, 2019" in later, "checksum publication changes between frozen snapshots")
    pdf = subprocess.run(["pdftotext", "-layout", str(p("finney-mails")), "-"], check=True,
                         capture_output=True, timeout=30).stdout.decode("utf8")
    flattened = " ".join(pdf.split())
    for phrase in ("bitcoin-0.1.1.rar (filesize 2,132,686)", "How's v0.1.2 going?", "Version 0.1.3 exe attached.",
                   "the same build as in bitcoin-0.1.1.rar"):
        require(phrase in flattened, "correspondence release sequence")
    a, b = release(p("nominal-010")), release(p("013"))
    require((a["source_version"], b["source_version"]) == (101, 103) and a["rar_bytes"] == 2_132_686,
            "release byte and version witnesses")
    public, ids = thread(p("january-list"))
    return {"mailing_list": public, "participant_mailbox": mailbox(p("trammell-mailbox"), p("trammell-public-key"), ids),
            "nominal_010": a, "nominal_013": b, "archive_length_difference": a["rar_bytes"] - b["rar_bytes"]}


def probe_catalogs():
    # These live services return changing timestamps and sometimes different HTTP errors.
    # They are supplementary to the pinned records, never prerequisites for verification.
    start = "https://sourceforge.net/projects/bitcoin/files/"
    stats = "stats/json?start_date=2009-01-01&end_date=2009-01-31"
    queries = {"project_monthly_count": start + stats}
    for rev in ("0.1.0", "0.1.1", "0.1.3"):
        queries["file_stats_" + rev] = start + f"Bitcoin/bitcoin-{rev}/bitcoin-{rev}.rar/" + stats
    for name, url in {"old_download": "prdownloads.sourceforge.net/bitcoin/bitcoin-0.1.0.rar",
                      "rss": "sourceforge.net/export/rss2_projfiles.php?group_id=244765",
                      "eu_mirror": "heanet.dl.sourceforge.net/sourceforge/bitcoin/*",
                      "us_mirror": "internap.dl.sourceforge.net/sourceforge/bitcoin/*"}.items():
        queries["cdx_" + name] = "https://web.archive.org/cdx/search/cdx?" + urlencode({
            "url": url, "to": "2010", "output": "json", "limit": 200,
            "fl": "timestamp,original,statuscode,digest,length"})

    def probe(item):
        name, url = item
        with tempfile.TemporaryDirectory() as tmp:
            body = Path(tmp) / "response"
            res = subprocess.run(["curl", "-sSL", "--max-time", "30", "--max-filesize", "2000000",
                                  "-w", "%{http_code}", "-o", str(body), url], capture_output=True)
            data = body.read_bytes() if body.exists() else b""
            facts = {"url": url, "http": res.stdout.decode(), "curl_exit": res.returncode,
                     "sha256": sha256(data).hexdigest()}
            if res.returncode == 0 and facts["http"] == "200":
                obj = json.loads(data)
                if isinstance(obj, list):
                    facts["capture_rows"] = len(obj[1:])
                elif isinstance(obj, dict):
                    facts["total"] = obj.get("total")
                    facts["period"] = obj.get("period")
            return name, facts
    with ThreadPoolExecutor(max_workers=4) as workers:
        return dict(workers.map(probe, queries.items()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--offline", action="store_true", help="Use only initially hash-verified cached bytes")
    cli.add_argument("--probe", action="store_true", help="Requery live SourceForge/Wayback catalogs only")
    args = cli.parse_args()
    if args.offline and args.probe:
        cli.error("--probe performs network requests")
    print(json.dumps(probe_catalogs() if args.probe else verify(args.offline), indent=2))
