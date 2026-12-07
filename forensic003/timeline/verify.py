"""Check dated timeline anchors and the provenance of the disputed 2022 message."""
import argparse
import base64
from datetime import date, datetime, timezone
import gzip
import hashlib
import html
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from forensic003.common import acquire_channel

HERE = Path(__file__).resolve().parent


def check(value, message):
    if not value:
        raise ValueError(message)


def plain(path):
    raw = path.read_bytes()
    if raw.startswith(b'\x1f\x8b'):
        raw = gzip.decompress(raw)
    source = raw.decode("utf-8", "replace")
    source = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", source, flags=re.I | re.S)
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", source)).split())


def hash256(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def take(stream, n):
    data = stream.read(n)
    check(len(data) == n, "unexpected end of block")
    return data


def compact(stream):
    first = take(stream, 1)[0]
    if first < 253:
        return first
    return int.from_bytes(take(stream, {253:2, 254:4, 255:8}[first]), "little")


def block(path, expected):
    raw = path.read_bytes()
    header = raw[:80]
    check(len(header) == 80 and hash256(header)[::-1].hex() == expected, "block hash")
    stream = io.BytesIO(raw)
    stream.seek(80)
    transactions = []
    for _ in range(compact(stream)):
        start = stream.tell()
        check(take(stream, 4) == bytes([1,0,0,0]), "unexpected transaction version")
        inputs = []
        for _ in range(compact(stream)):
            txid = take(stream,32)[::-1].hex()
            index = int.from_bytes(take(stream,4),"little")
            take(stream,compact(stream))
            take(stream,4)
            inputs.append((txid,index))
        outputs = []
        for _ in range(compact(stream)):
            value = int.from_bytes(take(stream,8), "little")
            outputs.append((value,take(stream,compact(stream))))
        take(stream,4)
        transactions.append((hash256(raw[start:stream.tell()]), inputs, outputs))
    check(stream.tell() == len(raw), "unparsed historical block bytes")
    nodes = [t[0] for t in transactions]
    while len(nodes) > 1:
        if len(nodes)%2:
            nodes.append(nodes[-1])
        nodes = [hash256(nodes[i]+nodes[i+1]) for i in range(0,len(nodes),2)]
    check(nodes == [header[36:68]], "block Merkle root")
    return transactions, datetime.fromtimestamp(struct.unpack_from("<I",header,68)[0],timezone.utc).isoformat()


def written_address(key):
    check(len(key)==65 and key[0]==4, "expected uncompressed public key")
    versioned = b'\0' + hashlib.new("ripemd160",hashlib.sha256(key).digest()).digest()
    full = versioned + hash256(versioned)[:4]
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    acc = int.from_bytes(full,'big')
    text = ""
    while acc:
        acc,tail = divmod(acc,58)
        text = alphabet[tail] + text
    return "1"*(len(full)-len(full.lstrip(b'\0'))) + text


def der_integer(raw):
    value = raw.lstrip(b'\0') or b'\0'
    if value[0] >= 128:
        value = b'\0'+value
    return bytes([2,len(value)]) + value


def validates(key, sig, message, directory):
    # The public key is available directly in the on-chain pay-to-public-key script.
    # ECDSA verification against it does not require guessing or recovering any key.
    check(len(sig)==65 and 27 <= sig[0] <= 30, "invalid compact uncompressed-signature shape")
    data = der_integer(sig[1:33])+der_integer(sig[33:])
    (directory/"signature").write_bytes(bytes([48,len(data)])+data)
    spki = bytes.fromhex("3056301006072a8648ce3d020106052b8104000a034200")
    (directory/"key").write_bytes(spki+key)
    magic = b"Bitcoin Signed Message:\n"
    check(len(message)<253, "expected this historical short message")
    (directory/"digest").write_bytes(hash256(bytes([len(magic)])+magic+bytes([len(message)])+message))
    p = subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",str(directory/"key"),"-keyform","DER",
                        "-in",str(directory/"digest"),"-sigfile",str(directory/"signature")],
                       capture_output=True, timeout=10)
    check(p.returncode in (0,1), "OpenSSL verification error")
    return p.returncode==0


def observe(paths):
    anchors = {
        "timeline-e4m": ["19 June 99 Version 2.00 released", "19 Sep 99 Version 2.01 released", "18 Nov 00 Version 2.02a released"],
        "timeline-whitepaper": ["Fri Oct 31 14:10:00 EDT 2008","no trusted third party"],
        "timeline-release": ["Thu Jan 8 14:27:40 EST 2009","Announcing the first release of Bitcoin"],
        "timeline-forum": ["Added some DoS limits, removed safe mode (0.3.19)", "December 12, 2010"],
        "timeline-hearn": ["Sat, Apr 23, 2011", "I've moved on to other things.", "Satoshi Nakamoto"],
        "timeline-finney": ["March 19, 2013", "Satoshi sent ten coins to me as a test"],
        "timeline-tribune": ["in September 2012", "agents were able to take Le Roux into custody"],
        "timeline-hearing": ["In September 2012", "testified that he was present in Liberia"],
        "timeline-retrospective": ["disappeared from the bitcoin forums in December 2010", "2012 arrest"],
    }
    for key, terms in anchors.items():
        source = plain(paths[key]).casefold()
        for term in terms:
            check(term.casefold() in source, key + " missing " + term)
    report = subprocess.check_output(["pdftotext","-f","267","-l","268","-layout",str(paths["timeline-un"]),"-"]).decode()
    # Contents and actual PDF page numbers can differ. Use the annex heading as the anchor.
    if "Southern Ace Ltd. was officially established" not in report:
        report = subprocess.check_output(["pdftotext","-layout",str(paths["timeline-un"]),"-"]).decode()
    for anchor in ("Paul Calder Le Roux","silent partner","In January 2009","on 22 April 2009","Erwin Bockstaele"):
        check(anchor in report,"missing UN annex anchor "+anchor)
    text = plain(paths["timeline-claim"])
    message = re.search(r"-----BEGIN BITCOIN SIGNED MESSAGE-----\s*(.+?)\s*-----END BITCOIN SIGNED MESSAGE-----", text).group(1)
    sig = base64.b64decode(re.search(r"The following signature\s+([A-Za-z0-9+/=]{88})",text).group(1),validate=True)
    old_id = "000000008d9dc510f23c2657fc4f67bea30078cc05a90eb89e84cc475c080805"
    tx_id = "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee"
    old,old_time = block(paths["timeline-block9"],old_id)
    new,new_time = block(paths["timeline-block170"],tx_id)
    check(len(old)==1 and len(new)==2, "transaction counts")
    digest,ins,outs = new[1]
    check(ins==[(old[0][0][::-1].hex(),0)], "input prevout")
    check([v for v,_ in outs]==[1000000000,4000000000],"output values")
    def pub(script):
        check(len(script)==67 and script[0]==65 and script[-1]==172,"expected P2PK script")
        return script[1:-1]
    recipient = pub(outs[0][1])
    sender = pub(old[0][2][0][1])
    address = written_address(recipient)
    check(address in text and sender != recipient,"published address does not match recipient")
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        results = {"recipient_key":validates(recipient,sig,message.encode('ascii'),directory),
                   "spent_input_key":validates(sender,sig,message.encode('ascii'),directory),
                   "one_byte_changed_message":validates(recipient,sig,message.encode('ascii')+b".",directory)}
    check(results=={"recipient_key":True,"spent_input_key":False,"one_byte_changed_message":False}, "signature outcome")
    earliest = date(2012,9,1)
    latest = date(2012,9,30)
    handoff = date(2011,4,23)
    return {"verified_text_anchor_counts":{key:len(values) for key,values in anchors.items()},
            "un_annex":"6.2 paragraphs 1–2", "release_announcement_utc":"2009-01-08T19:27:40+00:00",
            "handoff_to_reported_arrest_min_max_days":[(earliest-handoff).days,(latest-handoff).days],
            "message_claim_first_observed_capture_utc":"2022-12-13T21:16:40+00:00",
            "transaction":{"input_block":9,"input_block_header_utc":old_time,"payment_block":170,
                           "payment_block_header_utc":new_time,"transaction_id":digest[::-1].hex(),
                           "output_satoshis":[v for v,_ in outs],"published_address_matches":"10 BTC output recipient",
                           "encoded_signature_message_sha256":hashlib.sha256(message.encode("ascii")).hexdigest(),
                           "ecdsa_verification":results},
            "identity_or_location_authenticated_by_transaction":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--offline",action="store_true")
    p.add_argument("--write",action="store_true",help="write observed results")
    args=p.parse_args()
    result=observe(acquire_channel("timeline",args.offline))
    output = HERE / 'results.json'
    if args.write:
        output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    else:
        check(result==json.loads(output.read_text()),"timeline results changed")
    print("Verified timeline anchors, historical block linkage, signed-message key and dating limits.")


if __name__=="__main__":
    main()
