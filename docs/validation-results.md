# Validation, error rates and matching

Fourteen programs supplied nine independently identified control authors. Five authors each contributed two distinct programs published three to five years apart. All five positive pairs used C on both sides. The panel contained twelve predominantly C programs and two predominantly C++ programs. The primary historical target spans C and C++ across ten publication years. The panel has no same-author observation spanning either that language change or that length of time. The 86 different-author pair scores share projects and authors. They do not represent 86 independent experiments.

![Scores of five same-author and 86 different-author program pairs, with the E4M–Bitcoin score marked at 0.534](../reports/control-scores.svg)

## Control discrimination

The mean four-family cosine had a pairwise AUC of 0.770. The whole-author bootstrap interval was 0.613–0.923. Holding out both endpoints' author groups for each threshold produced 33 false positives among 86 different-author pairs (38.4%) and one false negative among five same-author pairs (20%). The corresponding bootstrap intervals were 14.3–63.0% and 0–66.7%. One of 999 bootstrap samples had no usable positive comparison for AUC or the false-negative rate. All draws supported the false-positive rate. These intervals describe this panel with its fitted fold thresholds held fixed.

| Independent programs | Control author | Gap in publication years | Pair score | Held-out threshold | Prediction |
| --- | --- | ---: | ---: | ---: | --- |
| bsdiff and scrypt | Colin Percival | 5 | 0.482 | 0.518 | Different |
| bzip2 and Valgrind | Julian Seward | 4 | 0.573 | 0.482 | Same |
| djbdns and qmail | Daniel J. Bernstein | 3 | 0.682 | 0.482 | Same |
| PuTTY and Portable Puzzles | Simon Tatham | 3 | 0.518 | 0.482 | Same |
| QEMU and TinyCC | Fabrice Bellard | 5 | 0.746 | 0.482 | Same |

The one-sided author-label permutation test gave unadjusted p = 0.015 (14 of 999 shuffled values at least as large as observed, with the plus-one adjustment). The Holm-adjusted p was 0.070. The prespecified gate required a false-positive rate of at most 25% and adjusted p of at most 0.05. Both criteria failed. This leaves target comparisons descriptive. The observed ranking signal across known control authors warrants reporting alongside the failure.

| Included families | Control AUC | Author bootstrap 95% interval | False positives / 86 | False negatives / 5 | Unadjusted p | Holm p | Historical score | Historical rank / 87 |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| All four | .770 | .613–.923 | 33 | 1 | .015 | .070 | .534 | 28 |
| Omit AST | .777 | .595–.934 | 30 | 2 | .014 | .070 | .528 | 23 |
| Omit expressions | .737 | .545–.937 | 35 | 1 | .030 | .070 | .540 | 25 |
| Omit control flow | .744 | .571–.917 | 36 | 2 | .020 | .070 | .489 | 31 |
| Omit token 5-grams | .767 | .587–.923 | 21 | 2 | .017 | .070 | .580 | 32 |

## Matching and interpretation

E4M 2.01 and Bitcoin 0.1.0 had a normalized similarity of 0.53397. Among all 86 different-author scores, 27 equaled or exceeded that score. The control median was 0.46562, with a range of 0.12041 to 0.82167. The primary target ranked third among six scores when compared with the five closest available negative pairs by the fixed metadata distance. These five comparators include repeated endpoints. The constituent cosines were 0.55313 for AST contexts, 0.66817 for flow, 0.39736 for normalized token windows and 0.51720 for expressions.

| Cumulative strict criterion in one orientation | Different-author pairs remaining |
| --- | ---: |
| C and C++ at corresponding endpoints | 24 |
| Also within three years of the target's ten-year gap | 3 |
| Also within a factor of four at both endpoints' eligible byte sizes | 0 |
| Also matching OS, compiler and domain | 0 |

On their own, the age-gap and size conditions each identified 16 potential pairs, the OS condition 27, and the compiler condition 44. No unrelated pair combined disk encryption with peer-to-peer payment in its domain labels. E4M supplied 149,196 eligible file bytes from 13 files with 114 usable bodies among 135 candidate functions. Bitcoin supplied 435,391 eligible bytes from 17 files with 717 usable bodies among 892 candidates, including 689 suitable for the flow analysis. The byte counts include eligible declarations and comments outside function bodies. The E4M and Bitcoin releases document different build environments. Metadata matching uses supported OS and compiler families, which can differ from an individual developer's historical setup.

An exploratory restriction to the 24 C/C++ negative pairs moves the target to **third of 25** (median 0.43218, range 0.18005–0.54427). Among the three that also satisfy the historical gap condition the target is **first of four** (median 0.43562, range 0.32653–0.51691). These apparent similarities deserve attention. None of the three pairs satisfies the endpoint size constraint, and the validation panel offers no cross-language same-author pairs to estimate sensitivity in this subgroup. These subset ranks were calculated after the primary scoring pass.

Raw style counts placed the target at 53/87 and named behavioral markers placed it at 42/87. Across the six E4M–Bitcoin release pairings, normalized similarity ranged from 0.48897 to 0.54297. The within-lineage comparisons ranged from 0.87076 to 0.98347 and reuse significant amounts of the same implementation. They carry no independent weight in model validation. The exact SHA-256 duplicate scan found zero admitted full source files shared by distinct scored programs. File-level digest comparison cannot detect smaller shared fragments.

## Reproduction

Run the following commands from the repository root after acquisition, boundary classification and feature extraction.

```sh
python scripts/validate_controls.py
python scripts/compare_authors.py
python scripts/audit_statistics.py
```

The audit uses an independent sparse cosine implementation, enumerates training cut points directly, recomputes AUC by comparing every positive score to every negative score, and checks the published counts and ranks. It independently expands the author bootstrap, recomputes the primary permutation test and checks its multiplicity correction. The optional figure can be rebuilt with Matplotlib 3.10.8 using `python scripts/plot_scores.py`.

During integration a test-code mask in PuTTY temporarily covered almost the entire file. Source review identified the two distinct preprocessor guards and confined the exclusion to the test block beginning at line 984. The corpus and controls were regenerated before the first target score was calculated. All numbers here use the corrected mask.

After the first target scoring run, a byte-for-byte match for all five admitted RPOW members identified the source snapshot as the February 2005 release. The initial panel had used the project's 2004 announcement year. The corrected metadata yielded 16 primary gap-only comparators, up from 15, and changed the primary permutation p from 0.014 to 0.015 (Holm 0.065 to 0.070). The target still ranked 28/87 overall and 3/6 among the nearest comparators. Both runs failed the prespecified gate. [Superseded 2004-date diagnostic](../evidence/rpow-date-correction.json)

[Control validation](../reports/control_validation.json) · [Comparison scores, matches and ranks](../reports/comparisons.json) · [Secondary scores and duplicate-file screen](../reports/exploratory_scores.json) · [Prespecified analysis](statistics.md)
