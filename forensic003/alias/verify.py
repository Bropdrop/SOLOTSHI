#!/usr/bin/env python3
"""Verify the recorded alias claims against pinned public text and metadata."""
import argparse
import csv
import gzip
from datetime import datetime, timezone
import html
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from forensic003.common import acquire_channel, records


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.depth += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.depth -= 1

    def handle_data(self, value):
        if not self.depth:
            self.parts.append(value)


def render(raw):
    parser = PlainText()
    parser.feed(raw)
    return " ".join(" ".join(parser.parts).split()).casefold()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def verify(offline=False, cache=None):
    paths = acquire_channel("alias", offline, cache)
    files = {k.removeprefix("alias-"): v for k, v in paths.items()}
    findings = records("alias", "findings.json")
    require(all(set(r["sources"]) <= paths.keys() for r in findings), "unknown evidence source")

    with ZipFile(files["e4m"]) as archive:
        for name in ("e4m201/readme.txt", "e4m201/doc/license.txt"):
            data = archive.read(name).lower()
            require(b"paul le roux" in data and b"solotshi" not in data and b"satoshi" not in data, name)

    archived = files["atavist-2016"].read_text()
    current = json.loads(files["atavist-migrated"].read_text())[0]
    require('property="article:published_time" content="2016-03-24' in archived, "capture date metadata")
    require(current["date_gmt"].startswith("2016-03-18"), "current publisher date metadata")
    text = render(archived)
    require("child to be known in future as: paul calder le roux" in text, "birth-entry attribution")
    require("forwarded me a copy" in text and "diplomatic passport" in text and "solotshi" not in text, "2016 text")

    chain = [json.loads(files[key].read_text()) for key in ("hn-story", "hn-parent", "hn-name", "hn-reply")]
    require(all(b["parent"] == a["id"] for a, b in zip(chain, chain[1:])), "broken HN thread")
    require(chain[0]["url"] == "https://mastermind.atavist.com/he-always-had-a-dark-side", "thread origin")
    for entry, stamp, phrase in zip(chain[-2:], ["17:06:48", "17:23:25"], ["paul solotshi calder le roux", 'first read it as "satoshi"']):
        actual = datetime.fromtimestamp(entry["time"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        require(actual == "2016-03-29T" + stamp and phrase in html.unescape(entry["text"]).casefold(), "reader record")

    wiki = json.loads(files["wiki-change"].read_text())["query"]["pages"]
    a, b = next(iter(wiki.values()))["revisions"]
    prior, post = (r["slots"]["main"]["*"].casefold() for r in (a, b))
    require(a["revid"] == b["parentid"] and b["revid"] == 718463698 and "solotshi" not in prior, "revision chain")
    require(re.search(r'solotshi[^\n]+?<ref name=ref06', post) and 'https://mastermind.atavist.com/he-always-had-a-dark-side' in post, "derivative citation")

    news = render(files["bitcoin-news"].read_text())
    require("solotshi" in news and "4chan" in news, "2019 theory")
    wire_bytes = files["ratliff-2019"].read_bytes()
    if wire_bytes.startswith(b"\x1f\x8b"):
        wire_bytes = gzip.decompress(wire_bytes)
    wired = render(wire_bytes.decode()).replace("’", "'")
    for phrase in ["paul solotshi calder le roux", "hadn't even picked", "likely a congolese name",
                   "selected by the official", "issued in august 2008", "two weeks before"]:
        require(phrase in wired, "WIRED reporting: " + phrase)

    for k, number in [("docket-2012", "1:12-cr-00489"), ("docket-2014", "1:14-cr-00075")]:
        raw = files[k].read_text()
        data = json.loads(raw)
        require(data["docket_number"] == number and "solotshi" not in raw.casefold(), number)
        require(any(re.search(r'paul calder le\s*roux', e["description"], re.I) for e in data["docket_entries"]), number)
    output = subprocess.run(["pdftotext", "-layout", str(files["uk-judgment"]), "-"], check=True, capture_output=True)
    text = " ".join(output.stdout.decode().split()).casefold()
    require("on 20 august 2008, satoshi contacted dr back by email" in text and "solotshi" not in text, "judgment")
    require(list(csv.reader(io.StringIO(files["archive-query"].read_text()))) == [["identifier"]], "IA search")
    require(json.loads(files["hn-query"].read_text()) == {"hits": [], "nbHits": 0}, "HN search")
    return {"sources": len(files), "findings": len(findings), "first_public_transcription_located": "2016-03-29T17:06:48Z",
            "first_public_comparison_located": "2016-03-29T17:23:25Z", "pre_bitcoin_bridge": "none recovered"}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--offline", action="store_true")
    cli.add_argument("--cache", type=Path)
    args = cli.parse_args()
    print(json.dumps(verify(args.offline, args.cache), indent=2))
