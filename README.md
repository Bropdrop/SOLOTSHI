# SOLOTSHI · FORENSIC-001

**Evidence is insufficient to distinguish common authorship from unrelated authorship.** This forensic software-authorship study compares Paul Calder Le Roux's E4M with the earliest surviving Bitcoin source attributed to Satoshi Nakamoto. The normalized score for E4M 2.01 and the recovered Bitcoin archive labeled 0.1.0 ranks 28th among 87 comparisons. The control classifier produced 33 false positives in 86 different-author comparisons. No control pair met all historical matching criteria. [Full report](reports/FORENSIC-001.md) · [Ranked evidence ledger](evidence/findings.json)

![Distribution of project similarities among same-author and different-author controls, including the primary target score](reports/control-scores.svg)

## Reproduce the study

The reference run used CPython 3.12.14 on Linux. For byte-for-byte reproduction use Python 3.12, curl, Poppler pdftotext and RARLAB unrar (for example, Ubuntu's `poppler-utils` and `unrar` packages). Run the following from the repository root.

```sh
./reproduce.sh
```

The first run fetches the pinned corpus, checks its custody, creates a local Python environment if needed, runs the tests and recomputes the measurements. Run `./reproduce.sh --offline` to repeat with cached archives and installed parser packages. Set `SOLOTSHI_PYTHON` to select an existing Python and `SOLOTSHI_UNRAR` to select a RARLAB unrar binary. Archive contents go in the ignored `.cache/` directory. The pipeline performs static analysis. Historical executables are never launched.

To verify the committed records without historical downloads, run the following commands.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/verify_results.py
```

GitHub Actions runs these checks on pushes and pull requests. The manual workflow can independently retrieve the sources and compare the regenerated results. The SVG figure can be regenerated with Matplotlib 3.10.8 using `python scripts/plot_scores.py`. [CI workflow](.github/workflows/forensic.yml)

## Evidence and method

| Question | Record |
| --- | --- |
| Which hypotheses and rules were frozen? | [Hypotheses](HYPOTHESES.md) · [Primary protocol](METHODOLOGY.md) · [Statistical specification](docs/statistics.md) |
| Which releases and individual files can be attributed? | [Provenance](PROVENANCE.md) · [Acquisition manifest](evidence/manifest.json) · [File decisions and parsing coverage](evidence/source-inventory.json) |
| How did the controls perform? | [Control provenance](docs/control-provenance.md) · [Held-out errors and ablations](docs/validation-results.md) · [Fold-level measurements](reports/control_validation.json) |
| What survived normalization? | [Feature definitions](docs/fingerprints.md) · [All comparisons](reports/comparisons.json) · [Review of every rare-pattern lead](docs/rare-review.md) |
| What did the poker components implement? | [Authorship boundaries and poker trace](docs/boundaries-poker.md) |
| Which published results reproduced? | [Ratliff/Maxwell, Mato and Bitcoin Takeover](docs/prior-research.md) · [Recounts](reports/replication.json) |
| What remains unresolved? | [Limitations](LIMITATIONS.md) · [Final determination](reports/FORENSIC-001.md) |

The freeze is preserved in Git history at `ebe2006` and `428b7dd`. The statistical code and extractor were committed at `b8c363e` before target scoring. The repository contains the analysis, metadata and derived results. Historical software and articles remain available through their registered sources under their original rights and restrictions.

## FORENSIC-002 · Longitudinal validation

Across 24 independent C-to-C++ author pairs separated by a median of ten publication years, the frozen instrument detected 1 of 24 same-author pairs and incorrectly matched 19 of 495 different-author pairs. Sensitivity was 4.17%, below the required 80%. The stopping rule barred a new E4M–Bitcoin score or rank. [FORENSIC-002 report](reports/FORENSIC-002.md) · [Source registers, published measurements and reproduction](forensic002/README.md) · [Independent historical corroboration](forensic002/corroboration/REPORT.md)

## FORENSIC-003 · Historical corroboration

The linguistic control test identified 4 of 24 known authors and incorrectly matched 12 of 314 unrelated pairs. The target pair remained unscored. The investigation established the recovered Bitcoin build's internal version, traced the earliest located public Solotshi/Satoshi comparison, and independently checked which transaction key authenticates a later signed claim. Evidence remains insufficient to distinguish the authorship hypotheses. [Historical report](reports/FORENSIC-003.md) · [Classified evidence ledger](forensic003/ledger.json) · [Reproduction and source custody](forensic003/README.md)
