"""Pin period archive records independently of mutable HTML presentation."""
from hashlib import sha256
import html
import json
from pathlib import Path
import re
import subprocess
import tempfile

def cf_visible(markup):
    """Reconstruct displayed address. Keeps the random per-request key outside identity."""
    def replace(m):
        data = bytes.fromhex(m[1])
        return html.escape(bytes(value ^ data[0] for value in data[1:]).decode("utf-8", "replace"))
    return re.sub(r'<(?:span|a)\b[^>]*data-cfemail="([0-9a-fA-F]+)"[^>]*>.*?</(?:span|a)>', replace, markup, flags=re.S)


def visible(markup):
    return html.unescape(re.sub(r"<[^>]+>", "", cf_visible(markup)))


def c2_rows(markup):
    # Break at physical list items, so a missing field cannot borrow the next sender.
    spans = []
    for item in re.split(r"<li>\s*", markup):
        row = re.match(r'<span class="date">([^<]+)</span>\s*<span class="subject">\s*<a name="(\d+)" href="([^"]+)">(.*?)</a></span>\s*<span class="sender">([^\r\n]*)</span>[ \t]*(?:\r?\n|$)', item, re.S)
        if not row:
            if item.startswith('<span class="date">'):
                raise ValueError("unreadable period index row")
            continue
        day, entry, href, title, sender = row.groups()
        spans.append([day, entry, href, visible(title), visible(sender)])
    if not spans:
        raise ValueError("empty period index")
    return spans


def projection(mode, data):
    markup = data.decode("utf-8", "replace")
    if mode == "c2-dated-index-v1":
        obj = c2_rows(markup)
    elif mode == "mail-archive-message-v1":
        # Preserve inner headers, all body text and embedded links. Exclude buttons,
        # navigation, and the service's randomized contact footer.
        section = re.search(r'<div class="msgHead">(.*?)<div class="msgButtons ', markup, re.S)
        if not section:
            raise ValueError("archive message structure unavailable")
        obj = cf_visible(section[1])
    elif mode == "search-discovery-v1":
        total = re.search(r"<h2>(\d+) matches</h2>", markup)
        urls = re.findall(r'<span class=subject><a href="([^"]+)">', markup)
        dates = re.findall(r'<span class=date><a [^>]*>([^<]+)</a>', markup)
        if not total or len(dates) != len(urls):
            raise ValueError("unreadable search snapshot")
        obj = [int(total[1]), list(zip(urls, dates))]
    elif mode == "response-title-v1":
        title = re.search(r"<title>(.*?)</title>", markup, re.S)
        if not title:
            raise ValueError("missing HTML title")
        obj = visible(title[1])
    else:
        raise ValueError(f"unknown historical projection {mode}")
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


def verified_representation(record, cache, offline):
    """Return the raw HTML only after exact raw or exact canonical hash verification."""
    directory = Path(cache) / "artifacts"
    directory.mkdir(parents=True, exist_ok=True)
    dest = directory / record["id"]

    def check(path):
        raw = path.read_bytes()
        return sha256(projection(record["representation"], raw)).hexdigest() == record["canonical_sha256"]

    if dest.exists():
        if not check(dest):
            raise ValueError(f"historical representation mismatch: {record['id']}")
        return dest
    if offline:
        raise FileNotFoundError(f"offline cache missing {record['id']}")
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        candidate = Path(temp)/"download"
        subprocess.run(["curl","-fsSL","--proto","=https","--proto-redir","=https",
                        "--retry","2","--max-time","90","--max-filesize","10485760",
                        "-o",str(candidate),record["url"]],check=True)
        if not check(candidate):
            raise ValueError(f"historical representation mismatch: {record['id']}")
        candidate.replace(dest)
    return dest
