"""Select list-matched, nonoverlapping public control correspondence."""

from collections import Counter, defaultdict
from datetime import timezone
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr, parsedate_to_datetime
import gzip
import hashlib
import json
from pathlib import Path
import re
import tarfile
import unicodedata

if __package__:
    from .acquire import CACHE, HERE, sha, canonical
else:
    from acquire import CACHE, HERE, sha, canonical

WORDS = re.compile(r"[a-zA-Z]+(?:'[a-zA-Z]+)*")
FUNCTION = set(
    """a an the and or but if then so because as than though while of to in on at for from by with without into over under about is am are was were be been being have has had do does did can could may might must shall should will would i me my we us our you your he she it its they them their this that these those there here some any all no not just more most only also very which who what when where how""".split()
)
BANNED = re.compile(
    r"\b(?:satoshi|nakamoto|le roux|leroux|mailer daemon|buildbot|patchwork|bugzilla|autobuilder|administrator|notification)\b"
)
SUBJECT_EXCLUDE = re.compile(
    r"\b(?:digest|newsletter|patch|automated|autobuild|cvs commit|svn commit|commit notification|bugzilla)\b|^\s*(?:fwd?|forward):",
    re.I,
)
FORWARD = re.compile(
    r"^-{2,}.*(?:original|forwarded) message|^begin forwarded|^forwarded message|^_{8,}\s*$",
    re.I,
)
ATTRIBUTION = re.compile(
    r"(?:\b(?:wrote|writes|said|says|asked)\s*[:>]\s*$)|^\s*(?:on|at)\s.+\b(?:am|pm|gmt|utc|\d{4})[, :]\s*$",
    re.I,
)
CODE = re.compile(
    r"^\s*(?:[>|:#*%$]|\+{2,}|-{3,}|@@|diff\s|index:|---\s|[a-zA-Z0-9._/-]+\.(?:c|h|cpp|py):\d|(?:if|while|for|return|import|from [\w.]+ import|def)\s*[(;]|[a-z]+\s+[\w*]+\s*\([^)]*\)\s*;)|[{}]|::|==|!=|=>|->|/\*|\*/"
)
FOOTER = re.compile(
    r"^\s*(?:--\s*$|best regards\b|kind regards\b|regards[,!.]?\s*$|cheers[,!.]?\s*$|thanks[,!]?\s*$|thanks in advance\b|unsubscribe\b|to unsubscribe\b|_{10,}|-----begin pgp signature|sent from my\b|python-dev mailing list|this email and any attachments)",
    re.I,
)
EMAIL_URL = re.compile(r"(?:https?://|ftp://|www\.)\S+|\b[\w.+-]+@[\w.-]+\b", re.I)
ENVELOPE = re.compile(
    rb"(?m)^From [^\r\n]+?\s(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) [^\r\n]+\r?\n"
)
MID = re.compile(r"<([^<>\s]+@[^<>\s]+)>")
PUNCT = {
    c: k
    for k, chars in {
        "comma": ",",
        "period": ".",
        "colon": ":",
        "semicolon": ";",
        "question": "?",
        "exclamation": "!",
        "parenthesis": "()",
        "quotation": '"“”',
        "apostrophe": "'",
        "hyphen": "-",
    }.items()
    for c in chars
}


def tag(s):
    return hashlib.sha256(s.encode()).hexdigest()


def normalized(s):
    return " ".join(
        re.findall(
            r"[a-z0-9]+",
            unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower(),
        )
    )


def decoded(s):
    try:
        return str(make_header(decode_header(s or "")))
    except (LookupError, ValueError, UnicodeError):
        return str(s or "")


def envelope_parts(payload):
    matches = ENVELOPE.finditer(payload)
    last = next(matches, None)
    if last is None:
        if payload.strip():
            raise ValueError("Nonempty mbox without recognizable envelope")
        return
    for match in matches:
        yield payload[last.end() : match.start()]
        last = match
    yield payload[last.end() :]


class Threads:
    def __init__(self):
        self.parent = {}

    def root(self, k):
        while k != self.parent.setdefault(k, k):
            self.parent[k] = self.parent[self.parent[k]]
            k = self.parent[k]
        return k

    def join(self, a, b):
        x, y = self.root(a), self.root(b)
        if x != y:
            self.parent[max(x, y)] = min(x, y)


def plain(record):
    if record.get_filename() or record.get_content_disposition() == "attachment":
        return ""
    if record.get_content_maintype() == "multipart":
        for part in record.get_payload():
            text = plain(part)
            if text:
                return text
        return ""
    if record.get_content_type() != "text/plain":
        return ""
    data = record.get_payload(decode=True)
    if not isinstance(data, bytes):
        return ""
    try:
        return data.decode(record.get_content_charset() or "utf-8")
    except (LookupError, UnicodeError):
        return data.decode("cp1252", errors="replace")


def sample(text, sender):
    text = text.replace("’", "'").replace("\r\n", "\n").replace("\r", "\n")
    kept = []
    lines = text.splitlines()
    for ix, line in enumerate(lines):
        stripped = line.strip()
        if FORWARD.search(stripped) or re.match(
            r"^(?:From|Subject|To|Sent):\s+\S", stripped, re.I
        ):
            break
        if FOOTER.search(line) or normalized(stripped) in {
            sender,
            sender.split()[0],
            sender.split()[-1],
        }:
            break
        if ATTRIBUTION.search(stripped) or stripped.endswith(" wrote:"):
            # When the following quotation has a visible prefix we can remove it while
            # retaining a later unprefixed reply. Ambiguous plain quotation stays excluded.
            following = next((v.strip() for v in lines[ix + 1 :] if v.strip()), "")
            if re.match(r"(?:[>|]|[A-Z]{1,6}[>|])", following):
                continue
            break
        if re.match(r"^\s*(?:[A-Z]{1,6}[>|]|[>|]|\w+>>|\[snip\])", line) or CODE.search(
            line
        ):
            continue
        if (
            line.startswith(("\t", "    "))
            or "-----BEGIN PGP" in line
            or stripped.lower().startswith("hash: ")
        ):
            continue
        clean = EMAIL_URL.sub(" ", stripped)
        if not clean or len(WORDS.findall(clean)) < 2:
            continue
        kept.append(clean)
    text = " ".join(kept)
    matches = list(WORDS.finditer(text))
    if len(matches) < 50:
        return None
    # Include punctuation directly following the last selected word, without borrowing a 51st word.
    end = matches[50].start() if len(matches) > 50 else len(text)
    text = text[:end].rstrip()
    words = [x.group().lower() for x in matches[:50]]
    if len(FUNCTION.intersection(words)) < 5:
        return None
    return text, words


def hist(text, words):
    return {
        "function": dict(Counter(w if w in FUNCTION else "_other" for w in words)),
        "punctuation": dict(Counter(PUNCT[c] for c in text if c in PUNCT)),
        "length": dict(
            Counter(
                str(n) if n <= 10 else ("11-12" if n <= 12 else "13+")
                for n in (len(w.replace("'", "")) for w in words)
            )
        ),
    }


def bare_subject(s):
    return re.sub(
        r"^(?:(?:re|fwd?|aw)\s*(?:\[\d+\])?:\s*|\[(?:gcc|python-dev)\]\s*)+",
        "",
        s.lower().strip(),
    ).strip()


def attribution_addresses(manifest, candidates):
    """Bind an observed historical sender name/mailbox to a named line in a project snapshot."""
    index = defaultdict(dict)
    for item in manifest:
        if item["kind"] not in {"auth-snapshot", "auth-record"}:
            continue
        candidates_by_email = defaultdict(set)
        for name, email in candidates.get((item["list"], item["era"]), ()):
            candidates_by_email[email].add(name)
        hits = {}

        def inspect_member(path, body):
            if b"@" not in body or b"\0" in body[:8192]:
                return
            for no, line in enumerate(body.splitlines(), 1):
                if b"@" not in line or len(line) > 650:
                    continue
                decoded_line = line.decode("utf-8", "replace").lower()
                for match in re.finditer(
                    r"[a-z0-9_.+-]+@[a-z0-9.-]+[a-z0-9]", decoded_line
                ):
                    email = match[0]
                    for name in candidates_by_email.get(email, ()):
                        if (name, email) in hits:
                            continue
                        # Adjacent name/address, in either order. This also prevents a
                        # different author on the same multi-author PEP line from qualifying.
                        before = normalized(decoded_line[: match.start()]).split()
                        after = normalized(decoded_line[match.end() :]).split()
                        words = name.split()
                        if (
                            before[-len(words) :] != words
                            and after[: len(words)] != words
                        ):
                            continue
                        hits[name, email] = {
                            "source": item["id"],
                            "path": path,
                            "line": no,
                            "line_sha256": sha(line),
                        }

        if item["kind"] == "auth-record":
            inspect_member(item["id"], (CACHE / item["id"]).read_bytes())
        else:
            with tarfile.open(CACHE / item["id"], "r|gz") as tar:
                for member in tar:
                    if member.isfile() and member.size <= 12_000_000:
                        inspect_member(member.name, tar.extractfile(member).read())
        index[item["list"], item["era"]].update(hits)
    return index


def readlists(manifest):
    threads = Threads()
    rosters = defaultdict(list)
    candidates = defaultdict(set)
    for r in manifest:
        if r["kind"] == "roster":
            for line in (
                (CACHE / r["id"]).read_bytes().decode("utf-8", "replace").splitlines()
            ):
                rosters[r["list"]].append(
                    (r["id"], " " + normalized(line) + " ", line.lower())
                )
    cache_roster = {}
    seen_ids = set()
    data = []
    tallies = Counter()
    for r in manifest:
        if r["kind"] != "mbox":
            continue
        board = r["list"]
        payload = canonical(r, gzip.decompress((CACHE / r["id"]).read_bytes()))
        if sha(payload) != r["canonical_sha256"]:
            raise ValueError(f"Archive payload changed: {r['id']}")
        for ordinal, raw in enumerate(envelope_parts(payload), 1):
            tallies["mbox_records"] += 1
            msg = message_from_bytes(raw)
            ids = MID.findall(str(msg.get("Message-ID", "")))
            if len(ids) != 1:
                continue
            mid = ids[0].lower()
            subj = decoded(msg.get("Subject"))
            try:
                dt = parsedate_to_datetime(str(msg["Date"]))
                if dt.tzinfo:
                    dt = dt.astimezone(timezone.utc)
                dt = dt.date()
            except (TypeError, ValueError, OverflowError, IndexError):
                continue
            if dt.year not in {1999, 2000, 2008, 2009}:
                continue
            thread_subject = normalized(bare_subject(subj))
            if thread_subject:
                threads.join(mid, f"subject:{board}:{dt.year}:{thread_subject}")
            for parent in MID.findall(
                str(msg.get("References") or "")
                + " "
                + str(msg.get("In-Reply-To") or "")
            ):
                threads.join(mid, parent.lower())
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            if (
                SUBJECT_EXCLUDE.search(subj)
                or str(msg.get("Auto-Submitted", "no")).lower() != "no"
            ):
                continue
            fn, email = parseaddr(decoded(msg.get("From")))
            name = normalized(fn)
            email = email.strip().lower()
            if len(name.split()) < 2 or "@" not in email or BANNED.search(name):
                continue
            if (board, name) not in cache_roster:
                cache_roster[board, name] = [
                    (rid, line)
                    for rid, canon, line in rosters[board]
                    if " " + name + " " in canon
                ]
            matched = cache_roster[board, name]
            if not matched:
                continue
            sample_text = sample(plain(msg), name)
            if not sample_text:
                continue
            text, words = sample_text
            candidates[board, 0 if dt.year < 2001 else 1].add((name, email))
            data.append(
                dict(
                    mid=mid,
                    name=name,
                    display=fn,
                    email=email,
                    board=board,
                    date=dt.isoformat(),
                    era=0 if dt.year < 2001 else 1,
                    source=r["id"],
                    ordinal=ordinal,
                    raw_sha256=sha(raw),
                    text_sha256=tag(text),
                    words=words,
                    hist=hist(text, words),
                    rosters=sorted({rid for rid, _ in matched}),
                    authaddr=sorted({rid for rid, line in matched if email in line}),
                )
            )
    tallies["unique_message_ids_in_window"] = len(seen_ids)
    tallies["roster_named_english_samples_before_deduplication"] = len(data)
    index = attribution_addresses(manifest, candidates)
    for row in data:
        row["snapshot_association"] = index[row["board"], row["era"]].get(
            (row["name"], row["email"])
        )
        row["thread"] = tag(threads.root(row["mid"]))
    return data, tallies


def choose(data, tallies):
    # Identical 12-word passages can be cross-posts, quotations or templates.
    # Remove both potential donors; do not assign duplicated prose to either.
    seen = {}
    suspect = set()
    for i, r in enumerate(data):
        words = r.pop("words")
        shingles = {
            hashlib.blake2b(
                " ".join(words[s : s + 12]).encode(), digest_size=9
            ).digest()
            for s in range(len(words) - 11)
        }
        for h in shingles:
            if h in seen:
                suspect.update((i, seen[h]))
            else:
                seen[h] = i
    tallies["messages_excluded_shared_12gram"] = len(suspect)
    authors = defaultdict(lambda: defaultdict(lambda: [[], []]))
    for i, r in enumerate(data):
        if i not in suspect:
            authors[r["name"]][r["board"]][r["era"]].append(r)
    used = set()
    endpoints = []
    names = {}
    board_count = Counter()
    qualified = defaultdict(set)
    for name in sorted(authors, key=tag):
        accepted = False
        for board, (early, late) in sorted(authors[name].items()):
            addresses = [{r["email"] for r in era} for era in (early, late)]
            common = addresses[0] & addresses[1]
            era_eligible = []
            for era, samples in enumerate((early, late)):
                eligible = []
                for r in samples:
                    expected = "2.95" if era == 0 else "4.4"
                    verified = board == "gcc" and any(
                        expected in ref for ref in r["authaddr"]
                    )
                    if r["email"] in common or verified or r["snapshot_association"]:
                        eligible.append(r)
                era_eligible.append(eligible)
            if not common and not all(era_eligible):
                continue
            if all(len({r["thread"] for r in group}) >= 8 for group in era_eligible):
                qualified[name].add(board)
            if accepted or board_count[board] >= 24:
                continue
            tentative = set()
            picked = []
            for group in era_eligible:
                part = []
                for r in sorted(group, key=lambda r: tag(r["mid"])):
                    if r["thread"] in used or r["thread"] in tentative:
                        continue
                    part.append(r)
                    tentative.add(r["thread"])
                    if len(part) == 8:
                        break
                picked.append(part)
            if any(len(g) < 8 for g in picked):
                continue
            used.update(tentative)
            accepted = True
            board_count[board] += 1
            a = tag("author:" + name)[:18]
            names[a] = {
                "name": early[0]["display"],
                "normalized_name": name,
                "list": board,
            }
            for era, group in enumerate(picked):
                features = defaultdict(Counter)
                messages = []
                for r in group:
                    for family, freq in r["hist"].items():
                        features[family].update(freq)
                    same = r["email"] in common
                    messages.append(
                        {
                            "source": r["source"],
                            "mbox_record": r["ordinal"],
                            "date": r["date"],
                            "message_id_hash": tag(r["mid"]),
                            "thread_hash": r["thread"],
                            "record_sha256": r["raw_sha256"],
                            "sample_sha256": r["text_sha256"],
                            "roster": r["rosters"],
                            "address_basis": "same address observed in both eras"
                            if same
                            else (r["snapshot_association"] or r["authaddr"]),
                        }
                    )
                endpoints.append(
                    {
                        "id": tag(f"{a}:{era}")[:18],
                        "author": a,
                        "list": board,
                        "era": era,
                        "features": dict(features),
                        "messages": messages,
                    }
                )
    tallies[
        "named_authors_independently_eligible_on_both_lists_before_thread_assignment"
    ] = sum(len(v) == 2 for v in qualified.values())
    tallies["eligible_authors_before_thread_assignment_by_list"] = {
        b: sum(b in v for v in qualified.values()) for b in ("gcc", "python-dev")
    }
    return {"tallies": dict(tallies), "authors": names, "endpoints": endpoints}


def main():
    data, tallies = readlists(json.loads((HERE / "sources.json").read_text()))
    result = choose(data, tallies)
    (HERE / "corpus.json").write_text(
        json.dumps(result, sort_keys=True, indent=1) + "\n"
    )
    print(result["tallies"], len(result["authors"]), flush=True)


if __name__ == "__main__":
    main()
