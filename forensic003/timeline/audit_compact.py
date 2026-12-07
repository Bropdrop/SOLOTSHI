"""Independently recover the public key in the specific December 2022 message."""
import argparse
import base64
import gzip
from html.parser import HTMLParser
from importlib.metadata import version
import json
from pathlib import Path
import sys

from bitcoin.core import CBlock, b2lx
from bitcoin.core.script import OP_CHECKSIG
from bitcoin.core.scripteval import VerifyScript
from bitcoin.signmessage import BitcoinMessage
from bitcoin.wallet import P2PKHBitcoinAddress
from coincurve import PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from forensic003.common import CACHE, records
from scripts.acquire_sources import acquire


class PostedText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.segments = []

    def handle_data(self, data):
        if data.strip():
            self.segments.append(data.strip())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def published_claim(path):
    raw = path.read_bytes()
    if raw.startswith(b"\x1f\x8b"):
        raw = gzip.decompress(raw)
    parser = PostedText()
    parser.feed(raw.decode("utf-8"))
    lines = parser.segments
    start = lines.index("The following signature")
    require(lines[start + 3] == "-----BEGIN BITCOIN SIGNED MESSAGE-----" and
            lines[start + 5] == "-----END BITCOIN SIGNED MESSAGE-----", "unexpected post format")
    return lines[start - 1], base64.b64decode(lines[start + 1], validate=True), lines[start + 4]


def recover(signature, message):
    # Historical P2PKH compact signatures use 27 + recovery id + 4 if compressed.
    require(len(signature) == 65, "invalid legacy compact signature length")
    header = signature[0]
    require(27 <= header <= 34, "invalid legacy compact signature header")
    recovery_id = (header - 27) & 3
    compressed = bool((header - 27) & 4)
    recoverable = signature[1:] + bytes([recovery_id])
    digest = BitcoinMessage(message).GetHash()
    public = PublicKey.from_signature_and_message(recoverable, digest, hasher=None)
    return public.format(compressed=compressed)


def pubkey(script):
    fields = list(script)
    require(len(fields) == 2 and isinstance(fields[0], bytes) and fields[1] == OP_CHECKSIG,
            "expected a pay-to-public-key output")
    return fields[0]


def audit(offline=False, cache=CACHE / "timeline"):
    selected = {"timeline-claim", "timeline-block9", "timeline-block170"}
    paths = {r["id"]: acquire(r, cache, offline) for r in records("timeline", "sources.json")
             if r["id"] in selected}
    address, sig, message = published_claim(paths["timeline-claim"])
    recovered = recover(sig, message)
    derived = str(P2PKHBitcoinAddress.from_pubkey(recovered))
    require(derived == address, "compact signature does not recover the posted address")

    old, new = [CBlock.deserialize(paths[key].read_bytes()) for key in ("timeline-block9", "timeline-block170")]
    require(old.calc_merkle_root() == old.hashMerkleRoot and new.calc_merkle_root() == new.hashMerkleRoot,
            "block transaction commitment mismatch")
    coinbase, payment = old.vtx[0], new.vtx[1]
    require(len(payment.vin) == 1 and payment.vin[0].prevout.hash == coinbase.GetTxid(),
            "payment input does not spend the nominated historical transaction")
    previous = coinbase.vout[payment.vin[0].prevout.n]
    require(previous.nValue == 50 * 100_000_000, "unexpected funding prevout value")
    VerifyScript(payment.vin[0].scriptSig, previous.scriptPubKey, payment, 0)
    matches = [i for i, out in enumerate(payment.vout) if pubkey(out.scriptPubKey) == recovered]
    require(matches == [0] and payment.vout[0].nValue == 10 * 100_000_000, "expected the 10 BTC recipient")
    require(recovered != pubkey(previous.scriptPubKey), "unexpected match to spending key")

    flipped_id = bytes([27 + ((sig[0] - 27) ^ 1)]) + sig[1:]
    flipped_flag = bytes([27 + ((sig[0] - 27) ^ 4)]) + sig[1:]
    for signature, body in [(flipped_id, message), (flipped_flag, message), (sig, message + ".")]:
        alternate = recover(signature, body)
        require(str(P2PKHBitcoinAddress.from_pubkey(alternate)) != address, "altered input matched the posted address")
    return {"coincurve": version("coincurve"), "python_bitcoinlib": version("python-bitcoinlib"),
            "compact_header": sig[0], "recovery_id": (sig[0] - 27) & 3, "compressed": bool((sig[0] - 27) & 4),
            "recovered_address": derived, "payment_txid": b2lx(payment.GetTxid()),
            "payment_matching_output": matches[0], "funding_prevout_index": payment.vin[0].prevout.n,
            "funding_prevout_satoshis": previous.nValue, "recipient_output_satoshis": payment.vout[0].nValue,
            "recovered_key_matches_prevout": False, "original_payment_input_script_verified": True,
            "altered_recovery_id_compression_or_message_matches_address": False}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--offline", action="store_true")
    cli.add_argument("--cache", type=Path, default=CACHE / "timeline")
    args = cli.parse_args()
    print(json.dumps(audit(args.offline, args.cache), indent=2))
