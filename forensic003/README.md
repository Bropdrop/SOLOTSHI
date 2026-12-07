# FORENSIC-003 · Historical corroboration

[Investigation report](../reports/FORENSIC-003.md) · [Combined evidence ledger](ledger.json) · [Source dependencies](dependencies.json) · [Historical protocol](METHODOLOGY.md) · [Frozen linguistic protocol](linguistics/PROTOCOL.md)

The repository contains derived measurements, verification code, chronological anchors and source registers. Each historical finding points to source IDs, original event dates or their limitations, and a specific document, message, file, byte offset or date range. The combined ledger indexes the source URLs and recorded SHA-256 hashes. Its dependency notes identify repeated messages, copies of a recovery, recycled reporting and distinct facts learned from one artifact. Findings do not carry additive numerical authorship weights.

| Evidence | Reviewed records |
|---|---|
| Language instrument | [Control validation](linguistics/report.md) · [Per-fold results](linguistics/folds.jsonl) · [Control archive hashes](linguistics/sources.json) |
| Correspondence attribution and comparability | [Target custody](correspondence/report.md) · [Sources](correspondence/sources.json) |
| Pre-October 2008 technical knowledge | [Chronology and skill matrix](knowledge/report.md) · [Source hashes](knowledge/sources.json) |
| Poker software and protocols | [Historical comparisons](poker/report.md) · [Measured token and program evidence](poker/measurements.json) |
| The name Solotshi | [Name-use and selection evidence](alias/report.md) · [Source hashes](alias/sources.json) |
| Public timeline | [Events and contradictory claims](timeline/report.md) · [Signed-message audit](timeline/compact-recovery.md) |
| Bitcoin release custody | [Recovered binary, code and signed mail](release/report.md) · [Source hashes](release/sources.json) |

## Reproduce

Run from the root of a Git checkout containing the historical commits. The primary investigation uses Python 3.12, curl, Git, GnuPG, OpenSSL with secp256k1 verification, Poppler's pdfinfo and pdftotext, and RARLAB unrar. The Ubuntu package for the latter is unrar. No historical program is loaded or executed. Restricted works, full mailing lists and full court documents stay in the ignored .cache directory.

```sh
./forensic003/reproduce.sh
./forensic003/reproduce.sh --offline
```

A quick replay from published control counts needs Python and Git. It recomputes the predictions, author-level intervals, evidence ledger, checksums and baseline preservation. Source-acquisition routines check the recorded bytes or the explicitly documented stable representation of an archive export. Where an index or search is mutable, its channel records what was observed and describes what a fresh query can verify. A lack of matches applies only to that search.

```sh
python3 -m unittest discover -s tests -p 'test_f003*.py' -q
python3 forensic003/linguistics/validate.py
python3 forensic003/linguistics/audit.py
python3 forensic003/build_ledger.py
python3 forensic003/verify.py
```

The optional second cryptographic implementation uses pinned versions of coincurve and python-bitcoinlib. The primary timeline verifier uses OpenSSL. [Independent verification commands](timeline/compact-recovery.md) · [CI workflow](../.github/workflows/historical.yml)
