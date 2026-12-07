# Independent compact-signature audit

The signature in the December 13, 2022 archived post recovers the address shown beside it, `1Q2TWHE3GMdB6BZKafqwxXtWAWgFt5Jvm3`. Its public key matches **output 0, the 10 BTC recipient**, in transaction `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16`. The transaction spends a 50 BTC output from block 9, controlled by a different public key. The 2009 output scripts store public keys directly. The displayed address is the mainnet P2PKH address derived from the receiving key. [Archived post](https://web.archive.org/web/20221213211640id_/https://martinshkreli.substack.com/p/paul-le-roux-is-satoshi) · [Pinned raw block and post sources](sources.json)

The audit uses python-bitcoinlib to serialize the posted message in Bitcoin’s legacy signed-message format. Its double-SHA-256 digest and 65-byte compact signature are passed to coincurve’s libsecp256k1 recovery implementation. The first signature byte is 28, specifying recovery ID 1 and uncompressed public-key serialization. Flipping the recovery-ID parity, switching the compression flag, or appending one byte to the signed message each produced a different address. The independently decoded blocks have matching transaction Merkle roots. Script verification of the historical spending input also succeeds against the specific public key in the block 9 output. [Audit implementation](audit_compact.py) · [Primary timeline check](verify.py)

The compact bytes encode a recovery header and two ECDSA scalars. The signed payload includes a human-written transaction date. It supplies no independently attested signing time. The archival capture is evidence that the statement and signature were public by December 13, 2022. The blocks attest to the transaction in 2009. These facts establish neither the signer’s civil identity nor the truth of the sentence about the sender. [Timeline evidence ledger](findings.json)

## Reproduction

The optional audit uses Python 3.12, coincurve 21.0.0 and python-bitcoinlib 0.12.2. It requires only the three named public artifacts. The primary verifier remains a separate OpenSSL check.

```sh
python3 -m venv .cache/forensic003/timeline-audit-venv
.cache/forensic003/timeline-audit-venv/bin/python -m pip install --only-binary=:all: coincurve==21.0.0 python-bitcoinlib==0.12.2
.cache/forensic003/timeline-audit-venv/bin/python forensic003/timeline/audit_compact.py
```

Pass `--offline` to use a populated timeline cache. The x86-64 Linux CPython 3.12 coincurve wheel used here had SHA-256 `1b04778b75339c6e46deb9ae3bcfc2250fbe48d1324153e4310fc4996e135715`. The platform-independent python-bitcoinlib wheel had SHA-256 `2f29a9f475f21c12169b3a6cc8820f34f11362d7ff1200a5703dce3e4e903a44`. [coincurve 21.0.0 distribution files](https://pypi.org/project/coincurve/21.0.0/#files) · [python-bitcoinlib 0.12.2 distribution files](https://pypi.org/project/python-bitcoinlib/0.12.2/#files)
