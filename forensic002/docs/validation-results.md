# Control validation and independent audit

The prespecified method recognized **1 of 24 known same-author pairs**. It incorrectly classified **19 of 495 different-author pairs** as having a common author. Sensitivity was 4.17% and the false-positive rate was 3.84%. The preregistered requirements were at least 80% sensitivity and at most 5% false positives. The study met the corpus-size and false-positive criteria and failed the sensitivity criterion. The historical targets were excluded from this analysis.

The 24 same-author comparisons have distinct authors, programs and lineages. The 495 negative comparisons reuse endpoints. All 519 comparisons received predictions from thresholds learned after excluding both endpoint authors from the training data. Confidence intervals below use all 1,999 seeded author-cluster resamples. They are conditional on these fitted thresholds. The separate Wilson interval guards against overstating the precision of the small positive denominator. [Prespecified rules](statistics.md) · [Measurements](../results/validation.json)

| Measure | Held-out observations | Rate | Author bootstrap 95% interval | Wilson 95% interval |
| --- | --- | ---: | ---: | ---: |
| Sensitivity | 1 of 24 | 4.17% | 0–12.50% | 0.74–20.24% |
| False-positive rate | 19 of 495 | 3.84% | 0.60–9.13% | 2.47–5.92% |
| False-negative rate | 23 of 24 | 95.83% | 87.50–100% | 79.76–99.26% |

## Drift across a decade

A higher drift means greater distance between normalized behavior counts. The contrast subtracts median same-author drift from median different-author drift. A positive value would favor within-author persistence. All five family intervals include zero. The frozen score assigns zero similarity to a missing family, so the empty-exposure counts matter.

| Family | Median same-author drift | Median different-author drift | Difference with 95% author interval | At least one endpoint with no exposure, same / different |
| --- | ---: | ---: | --- | --- |
| Exits | .905 | .929 | +.024 [−.040, .084] | 7/24 and 156/495 |
| Resources | 1.000 | 1.000 | .000 [.000, .000] | 23/24 and 471/495 |
| Guards | .848 | .842 | −.006 [−.054, .095] | 7/24 and 154/495 |
| Decomposition | .897 | .871 | −.026 [−.068, .028] | 0/24 and 0/495 |
| Conversions and buffers | .911 | .960 | +.049 [−.035, .164] | 8/24 and 172/495 |

The primary score's median drift was .921 within authors and .915 between authors. The difference was −.006, with a 95% interval from −.024 to .027. Resource handling is particularly difficult to assess because almost all dyads lacked an observed qualifying event on at least one side.

## Conjunctions and isolated features

Replacing the rare conjunction term with its isolated-component counterpart produced 0 true positives and 6 false positives. The conjunction model recovered one additional true positive at the cost of thirteen additional false positives. Its paired sensitivity difference was +4.17 percentage points (95% interval 0 to +12.50). Its paired difference in false-positive rate was +2.63 points (0 to +6.29). Only 9 of 24 positive pairs had training-approved conjunctions represented on both sides, and 4 of 24 actually shared a conjunction. Among negatives, 180 of 495 had exposure on both sides and 26 of 495 shared one. These results provide no reliable operating advantage for the conjunction model at the required sensitivity.

The post-hoc source review located all four shared conjunctions. In the sole correctly recognized pair, Thomas Sailer used an early return guarded by a negated flag while displaying a packet in net2kiss and while reading an XML element in vfrnav. The exit feature and guard feature both describe the same two-line statement at each endpoint. Two of 23 training authors showed this conjunction. Two of 495 unrelated pairs also shared it before their own rarity filter was applied. It passed the filter for 491 unrelated pairs, including zero of those two matches. Each of the other three positive pairs with a shared conjunction fell below the primary decision threshold. The witness registry records the inclusive lines, member digests, occurrence counts and unrelated-pair support for all four events. [Source witnesses](../results/rare_witnesses.json) · [Reconstruction script](../rare_witnesses.py)

## Independent calculation

The reference implementation derived all eligible dyads, recomputed similarities by an algebraically separate L1-distance expression, rebuilt each outer and inner training vocabulary, and enumerated all admissible threshold cutoffs for the primary and isolated models. It independently reproduced both models' predictions for every held-out dyad, expanded the clustered bootstrap draws to check operating and per-family drift intervals, recomputed the finite-count Wilson intervals, and confirmed the gate decision. Run `python forensic002/audit_statistics.py` after the standard control run. [Reference auditor](../audit_statistics.py)
