#!/usr/bin/env python3
"""Verify historical public distribution records. This program computes no authorship features."""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime
import gzip
from hashlib import sha256
import html
import json
from pathlib import Path
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from forensic003.common import CACHE, acquire_channel, records
from forensic003.correspondence.representation import c2_rows, verified_representation

PREFIX = "correspondence-"
# Hashes identify contact mailboxes published by the historical E4M project.
PRIMARY_CONTACT = "3d7ce984d716d78dfe8cc9e28de2ec6c09dc69fc9da1574f2c00bc1be433ffc4"
VENDOR_CONTACT = "2668808a1153524f5bdb448e2f18c03b90253f86bb32de2fb64c101353255280"
UNKNOWN_CONTACT = "95b9e49b5a8a1abe071189802ccf2ce7a6c842621186b50c6a0f223fb2afc8db"
CANDIDATE = re.compile(rb"(?im)^From:[^\r\n]*(?:paulca|pleroux|paul[ ._-]+(?:calder[ ._-]+)?le[ ._-]*roux|swprofessionals)")
# Google Groups uses numeric envelopes; conventional mbox retains a weekday/date.
# A message body can begin a line with "From " followed by a URL on the next line.
BOUNDARY = re.compile(rb"(?m)^From (?:-?\d+|[^\r\n]+? (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
                      rb"[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} (?:\S+ )?\d{4})\r?\n"
                      rb"(?=[A-Za-z][A-Za-z0-9-]*:)")
HEADER_END = re.compile(rb"\r?\n\r?\n")
UTC = timezone.utc


def key(buf):
    return sha256(buf).hexdigest()


def display(value):
    return " ".join(str(make_header(decode_header(value or ""))).split())


def utc(value):
    try:
        d = parsedate_to_datetime(value)
        return d.astimezone(UTC).isoformat().replace("+00:00", "Z") if d.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def mailbox(stream):
    """Keep one trailing message plus a 2 MiB chunk. No complete giant mbox is loaded."""
    pending = b""
    while block := stream.read(2 * 1024 * 1024):
        parts = BOUNDARY.split(pending + block)
        pending = parts.pop()
        for part in parts:
            if part.strip():
                yield part
    if pending.strip():
        yield pending


def hdr(message):
    sep = HEADER_END.search(message)
    return message if sep is None else message[:sep.start()]


def observed_body(msg, initial):
    # MIME/quotation flags are scope diagnostics only. No stylometric rates or prose emitted.
    payload = msg.get_payload(decode=True)
    if payload is None:
        payload = b""
    quoted = bool(re.search(rb"(?m)^[\t ]*>", payload))
    sig = b"-----BEGIN PGP SIGNATURE-----"
    if re.search(rb"(?m)^[\t >]*>[\t >]*" + sig, payload):
        armor = "quoted signature"
    elif sig in payload or b"multipart/signed" in initial.lower():
        armor = "signature material requires independent verification"
    else:
        armor = "no signature armor observed"
    return {"quoted_line_marker_present": quoted, "signature_scope": armor}


def news_snapshot(path, fmt, group):
    rows = []
    total = 0
    years = Counter()
    archive = zipfile.ZipFile(path) if fmt == "zip" else None
    stream = archive.open(group + ".mbox") if archive else gzip.open(path, "rb")
    with stream:
        for buf in mailbox(stream):
            total += 1
            head = hdr(buf)
            dateline = re.search(rb"(?im)^Date:[^\r\n]*?\b((?:19|20)\d{2})\b", head)
            if dateline:
                years[dateline[1].decode()] += 1
            if not CANDIDATE.search(head):
                continue
            msg = message_from_bytes(buf)
            name, address = parseaddr(display(msg.get("From")))
            addrkey = key(address.strip().casefold().encode())
            if addrkey == PRIMARY_CONTACT and name.casefold() == "paul le roux":
                tier = "name and publisher contact"
            elif addrkey == VENDOR_CONTACT and name.casefold() == "paul le roux":
                tier = "name and vendor contact"
            elif addrkey == PRIMARY_CONTACT:
                tier = "publisher contact only"
            elif addrkey == UNKNOWN_CONTACT:
                tier = "unconfirmed similar handle"
            else:
                tier = "other name or address match requiring review"
            rows.append({"message_id": msg.get("Message-ID"), "date_utc": utc(msg.get("Date")),
                         "subject": display(msg.get("Subject")), "date_as_recorded": msg.get("Date"),
                         "channel": msg.get("Newsgroups"),
                         "tier": tier, "record_sha256": key(buf), **observed_body(msg, head)})
    if archive:
        archive.close()
    return {"records_scanned": total, "visible_header_years": dict(sorted(years.items())), "candidate_records": sorted(rows, key=lambda r: (r["date_utc"] or "", r["message_id"] or ""))}


def pipermail(path, collection, curated):
    rows = []
    with gzip.open(path, "rb") as stream:
        for buf in mailbox(stream):
            m = message_from_bytes(buf)
            if not re.fullmatch(r"[^()]+\(Satoshi Nakamoto\)", display(m.get("From")), re.I):
                continue
            dt = utc(m["Date"])
            ts = datetime.fromisoformat(dt)
            possible = []
            for item in curated:
                if item["source"] != collection:
                    continue
                fields = item["original_date"].split()
                month_day_time = " ".join(fields[:4] + fields[5:])
                local = datetime.strptime(month_day_time, "%a %b %d %H:%M:%S %Y")
                offsets = {"EDT": -4, "EST": -5, "CET": 1}
                original = local.replace(tzinfo=timezone(timedelta(hours=offsets[fields[4]])))
                if original == ts:
                    possible.append(item)
            if len(possible) != 1:
                raise ValueError(f"no unique catalog original_date match to {m['Message-ID']}")
            entry, = possible
            rows.append({"message_id": m["Message-ID"], "date_utc": dt, "subject": display(m["Subject"]),
                         "channel": collection, "catalog_id": entry["satoshi_id"],
                         "catalog_utc_minus_header_seconds": int((datetime.fromisoformat(entry["date"]) - ts).total_seconds()),
                         "record_sha256": key(buf), **observed_body(m, hdr(buf))})
    return rows


def distribution_digest(path):
    page = html.unescape(re.sub(r"<[^>]+>", "", path.read_text(errors="replace")))
    rows = []
    for section in re.split(r"(?m)^-{20,}\s*$", page):
        # Each inner article starts with a small header, independent of the outer digest.
        part = re.search(r"(?m)^(?:Subject: |From: )", section)
        if not part:
            continue
        chunks = re.split(r"\n[ \t]*\n", section[part.start():], maxsplit=1)
        if len(chunks) != 2 or "Paul Le Roux" not in section:
            continue
        headers, body = chunks
        # Some 1999 digest articles wrap a long Subject without RFC whitespace.
        fields = re.findall(r"(?m)^(From|Subject|Date):[ \t]*([^\n]*(?:\n(?![A-Za-z-]+:)[^\n]+)*)", headers)
        inner = dict(fields)
        if not all(k in inner for k in ("From", "Subject", "Date")):
            continue
        if "(Paul Le Roux)" in inner["From"]:
            scope = "named inner From header"
        elif re.search(r"(?m)^Paul Le Roux[ \t]*$", body):
            scope = "first-person announcement with unquoted name sign-off, redacted inner From"
        elif re.search(r"(?m)^>+[ \t]*Paul Le Roux[ \t]*$", body):
            scope = "other poster quoting the signed-off announcement"
        else:
            continue
        rows.append({"embedded_subject": " ".join(inner["Subject"].split()),
                     "embedded_date_utc": utc(inner["Date"]), "attribution_scope": scope})
    return rows


def audit(paths):
    files = {i.removeprefix(PREFIX): p for i,p in paths.items()}
    canonical = json.loads(files["sni"].read_text())
    curated = [r for r in canonical if r.get("satoshi_id") and r.get("sent_from") == "Satoshi Nakamoto"]
    posts = [p for f in ("metz-2008-10", "metz-2008-11", "metz-2009-01", "p2p-2009-02")
             for p in pipermail(files[f], "p2p-research" if f.startswith("p2p") else "cryptography", curated)]
    ids = [p["catalog_id"] for p in posts]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate catalog linkage")
    curated_only = [{"catalog_id":r["satoshi_id"],"catalog_date_utc":r["date"],"subject":r["subject"],"url":r["url"]}
                    for r in curated if r["satoshi_id"] not in ids]
    news = {f:news_snapshot(files[f],fmt,group) for f,fmt,group in (
        ("scram-legacy","zip","alt.security.scramdisk"),("scram-2014","gz","alt.security.scramdisk"),
        ("sci-legacy","zip","sci.crypt"),("cypher-gateway","zip","mail.cypherpunks"))}
    primary_news = news["scram-legacy"]["candidate_records"]
    other_news = news["scram-2014"]["candidate_records"]
    unique = {r["message_id"]:r for r in other_news + primary_news}
    # Sender indexes from a separate contemporary mailing list. Exclude subject-only mentions.
    catalog = {}
    for i in range(1,25):
        markup = files[f"c2-{i:02}"].read_text(errors="replace")
        for day, post_id, href, subject, sender in c2_rows(markup):
            catalog[post_id] = (day, sender)
    compact = lambda s: re.sub(r"[^a-z0-9]","",s.casefold())
    needles = ("paulleroux","paulcalderleroux","paulca","pleroux","swprofessionals")
    c2_hits = sorted(i for i,(d,sender) in catalog.items() if any(n in compact(sender) for n in needles))
    cp = {}
    for yr in range(1995,1999):
        hits = count = 0
        for line in files[f"cypher-{yr}"].open("rb"):
            if line.lower().startswith(b"from:"):
                count += 1
                hits += int(bool(CANDIDATE.search(line)))
        cp[yr] = {"from_lines_examined": count, "matching_from_lines": hits}
    contacts = {}
    for k in ("publisher-key","vendor-site"):
        addresses = set(re.findall(rb"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}",files[k].read_bytes()))
        keys = {key(a.lower()) for a in addresses}
        contacts[k] = PRIMARY_CONTACT in keys if k=="publisher-key" else VENDOR_CONTACT in keys
    digests = {n:distribution_digest(files[n]) for n in ("digest-273","digest-786","digest-788")}
    n = {k:v for k,v in news.items() if k.startswith("scram")}
    return {
        "C003-01":{"catalog_by_channel": dict(Counter(r["source"] for r in curated)),
                   "curated_all_rows_including_other_senders":len(canonical),
                   "first_announcement_mirror_title_and_byline": all(x in files["mailarchive-first"].read_text() for x in ("<title>Bitcoin P2P e-cash paper", 'itemprop="name">Satoshi Nakamoto</span>')),"archived_messages":sorted(posts,key=lambda p:p["catalog_id"])},
        "C003-02":{"curated_only":curated_only,"first_historical_link_current_download_page":"<title>Bitcoin download | SourceForge.net" in files["sf-primary-link"].read_text()},
        "C003-03":{"archives":n,"unique_candidate_ids":len(unique),
                   "same_ids_in_both_exports":len({r["message_id"] for r in primary_news} & {r["message_id"] for r in other_news}),
                   "tier_counts":dict(Counter(r["tier"] for r in unique.values())),"publisher_contact_checks":contacts},
        "C003-04":{"c2_distinct_indexed_messages":len(catalog),"c2_visible_start":min(day for day,_ in catalog.values()),
                   "c2_visible_end":max(day for day,_ in catalog.values()),"c2_matching_senders":c2_hits,
                   "cypherpunks_annual_texts":{str(k):v for k,v in cp.items()},"mail_cypherpunks_gateway":news["cypher-gateway"]},
        "C003-05":{"embedded_records":digests,"sci_crypt_archive":news["sci-legacy"]},
        "C003-06":{"quote_only_signature_ids":sorted(i for i,r in unique.items() if r["signature_scope"]=="quoted signature"),
                   "scram_unquoted_signature_candidates":sorted(i for i,r in unique.items()
                       if r["signature_scope"]=="signature material requires independent verification")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline",action="store_true")
    parser.add_argument("--cache", type=Path, help="alternate acquisition directory")
    parser.add_argument("--check-discovery", action="store_true", help="also verify the dated projections of mutable modern search snapshots")
    args=parser.parse_args()
    if args.check_discovery:
        for r in records("correspondence", "sources.json"):
            if r.get("optional_discovery"):
                verified_representation(r, args.cache or CACHE / "correspondence", args.offline)
    results=audit(acquire_channel("correspondence",args.offline,cache=args.cache))
    for row in records("correspondence","findings.json"):
        if row["id"] in results and results.pop(row["id"]) != row["measurements"]:
            raise ValueError(f"historical correspondence finding mismatch: {row['id']}")
    if results:
        raise ValueError("unguarded computed correspondence findings")
    print("Verified correspondence custody, archive bounds and provenance counts.")

if __name__=="__main__":
    main()
