#!/usr/bin/env python3
"""Check historical release custody, email exhibits and publication boundaries."""
import argparse
import gzip
import hashlib
import json
import re
import subprocess
import sys
from datetime import timezone
from email.parser import BytesHeaderParser
from email.policy import default
from email.utils import parsedate_to_datetime
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common import acquire_channel, records

sys.path.insert(0, str(HERE.parents[1] / "scripts"))
from verify_targets import check_signature, historical_key


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pdf(path, first=None):
    args = ["-f", str(first), "-l", str(first)] if first else []
    return subprocess.check_output(["pdftotext", *args, "-layout", str(path), "-"],
                                   timeout=30).decode("utf-8")


def compact(text):
    return " ".join(text.split())


def check_release(paths):
    distribution = paths["e4m201"].read_bytes()
    key = historical_key(paths["e4m-key"].read_bytes())
    stamp = check_signature(key, paths["e4m-sig"].read_bytes(), distribution)
    require(stamp == "1999-09-19T10:59:53+00:00", "E4M signature time")
    record = next(r for r in records("knowledge", "sources.json") if r["id"] == "knowledge-e4m201")
    with ZipFile(paths["e4m201"]) as z:
        for member, digest in record["members"].items():
            require(sha(z.read(member)) == digest, member)
        manual = z.read("e4m201/doc/manual.sdf").decode("latin1").splitlines()
        require('DOC_AUTHOR         "Paul Le Roux"' in manual[4], "signed manual byline")
        require("key setup counter of 1000" in manual[545], "KDF parameter")
        require("cryptlib" in manual[830] and "Eric Young" in manual[836], "manual credits")
    return stamp


def check_messages(paths):
    first = pdf(paths["back-ab1"], 6)
    paper = pdf(paths["back-stat"])
    dai = paths["dai-md"].read_text()
    require("8/20/2008 6:30:39 PM (UTC+01:00)" in first, "AB1 initial message rendering")
    require("20 Aug 2008 at 19:38" in paper, "statement quotation rendering")
    require("17/7/2023" in paper and "google mail’s native export" in compact(paper),
            "witness account of export")
    month = re.search(r"Abstract: (.*?)\n\nsatoshi@", first, re.S)
    transcribed = re.search(r"    Abstract: (.*?)\n\n    Satoshi", dai, re.S)
    require(month and transcribed, "August abstracts")
    # Poppler inserts a line break within 'double-spending' on this exhibit page.
    abstract = compact(month[1].replace("double-\n", "double-"))
    require(abstract == compact(transcribed[1]), "agreement across recipients")
    fingerprint = sha(abstract.encode("utf-8"))
    require(fingerprint == "6dd156197af8ee359d0852a236997e843b2f8e39a20ca326d17883420d82d9bd",
            "abstract comparison")
    for phrase in ["longest chain", "honest nodes", "broadcasted", "rejoin", "double-spending"]:
        require(phrase in abstract, phrase)
    require("C++ implementation" in compact(first), "self-report of implementation")
    require("wasn't aware of the b-money page" in compact(pdf(paths["back-ab1"], 3)), "Back reply")
    require("was announced on the cypherpunks mailing list in 1998" in dai, "Dai reply")
    testimony = compact(pdf(paths["dai-witness"]))
    require("entirety of my communications with Satoshi" in testimony and
            "I did not directly supply any code to Satoshi" in testimony, "Dai source confirmation")
    transport = re.compile(r"^(Received|DKIM-Signature|Authentication-Results|Message-ID):", re.I | re.M)
    require(not transport.search(pdf(paths["back-ab1"])), "transport fields in public AB1 rendition")
    embedded = subprocess.check_output(["pdfdetach", "-list", str(paths["back-ab1"])], timeout=30)
    require(embedded.strip() == b"0 embedded files", "embedded contents of public AB1")
    require("forwards me the relevant emails" in compact(pdf(paths["dai-press"], 8)), "press witness")
    require(json.loads(paths["cdx"].read_bytes()) == [], "successful capture query")
    metadata = subprocess.check_output(["pdfinfo", "-rawdates", str(paths["draft-oct"])], timeout=30)
    require(b"D:20081003134958-07'00'" in metadata, "October document metadata")
    require("Bitcoin: A Peer-to-Peer Electronic Cash System" in compact(pdf(paths["draft-oct"], 1)),
            "October document title")
    require(sha(paths["draft-oct"].read_bytes()) in paths["draft-hash"].read_text(), "2015 published digest")
    return {"august_abstract_words": len(abstract.split()), "august_abstract_sha256": fingerprint}


def check_publication(paths):
    observed = {}
    envelope = rb"(?m)^From [^\n]+  (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [^\n]*\n"
    for month, count in [("august", 216), ("september", 126), ("october", 58)]:
        data = gzip.decompress(paths["mbox-" + month].read_bytes())
        parts = re.split(envelope, data)
        require(not parts[0] and len(parts) - 1 == count, month)
        matches = []
        for part in parts[1:]:
            h = BytesHeaderParser(policy=default).parsebytes(part)
            if (re.search(r"satoshi|nakamoto", str(h["From"]), re.I)
                    or re.search("bitcoin", str(h["Subject"]), re.I)
                    or b"upload.ae/file/6157" in part.lower()):
                matches.append(part)
        require(len(matches) == int(month == "october"), month + " matching messages")
        if matches:
            h = BytesHeaderParser(policy=default).parsebytes(matches[0])
            stamp = parsedate_to_datetime(str(h["Date"])).astimezone(timezone.utc).isoformat()
            require(stamp == "2008-10-31T18:10:00+00:00", "October announcement date")
            require(sha(matches[0]) == "e5a376f21de2d1e25dced6d093d9fe7ba9c723b48b6400ead7cd97b4b102f307",
                    "October archive message bytes")
        observed[month] = {"messages": count, "matching_messages": len(matches)}
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    raw = acquire_channel("knowledge", args.offline)
    paths = {k.removeprefix("knowledge-"): v for k, v in raw.items()}
    findings = records("knowledge", "findings.json")
    require(all(f["sources"] and set(f["sources"]) <= set(raw) for f in findings),
            "unregistered finding sources")
    output = {"checked_sources": len(paths), "findings": len(findings),
              "e4m_signature_utc": check_release(paths), **check_messages(paths),
              "metzdowd_months": check_publication(paths)}
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
