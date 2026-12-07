# FORENSIC-002

The study tests whether independently attributed programming behavior identifies known authors across a change of language, application and era. The gate and corpus restrictions were frozen in commit b778baf, before control scoring. The preceding study and its failed operating gate remain available at bb44476. [Results and determination](../reports/FORENSIC-002.md) · [Evidence ledger](results/findings.json) · [Preregistered methodology](METHODOLOGY.md)

## Reproduce

From the repository root, run the following command. It verifies and downloads the exact registered distributions, materializes only named control files, reruns static extraction and cross-validation, and verifies the independent historical custody checks. Historical programs are never executed. The source and archive bytes remain in the ignored local cache. An installation of Python 3.10 or later with venv, Git, curl, GnuPG, Poppler's pdftotext and RARLAB unrar is required. The Python syntax grammars are pinned in requirements.txt. Ubuntu packages the RARLAB tool as unrar. A preinstalled interpreter can be selected with SOLOTSHI_PYTHON.

```sh
./forensic002/reproduce.sh
./forensic002/reproduce.sh --offline
```

For a quicker validation from the published neutral event counts, run the following from an environment with the pinned packages. This path uses the same folds and resampling and requires no historical downloads.

```sh
python -m unittest discover -s tests -q
python forensic002/validate.py --replay-recorded
python forensic002/verify.py
```

[Reading the data](docs/reading-the-data.md) · [Acquisition and selection](study.py) · [Endpoint custody and individual source boundaries](corpus) · [Independent contamination audit](results/source_audit.json) · [Anonymous fold outcomes](results/validation.json) · [Descriptive confounding measurements](results/confounds.json) · [Historical corroboration](corroboration/REPORT.md) · [Discovery survey and limitations](discovery/README.md) · [CI workflow](../.github/workflows/longitudinal.yml)

Each corpus register supplies original acquisition URLs, original publication and authorship evidence, upstream license notices, member digests and line boundaries. The panel records the audit date, per-file exclusions and retained opportunities. The compressed control event data includes counts and source-line references. File names, author labels and literal source strings do not enter the numerical scorer. This repository publishes derived measurements and references. Copyright in the historical programs remains with the original rights holders.

The optional drift figure can be regenerated offline with `python forensic002/plot_drift.py` using Matplotlib 3.10.8. The core extraction and statistical replay require only the packages in the root requirements file. [Drift figure](results/drift.svg) · [Numerical audit details](docs/validation-results.md)
