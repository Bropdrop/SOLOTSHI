# FORENSIC-001 · Software-authorship determination

**Evidence is insufficient to distinguish common authorship from unrelated authorship.** E4M and early Bitcoin share small normalized code structures. The strongest apparent matches reduce to ordinary operations, repeated source or library and platform history. The method also misclassified 33 of 86 different-author control pairs. The comparison cannot establish whether Le Roux wrote Bitcoin. [Ranked evidence ledger](../evidence/findings.json)

## 1. Can the method distinguish known authors?

It showed a ranking signal on this panel and failed its prespecified validation gate. Five pairs of independent programs have the same verified principal author. Four were classified correctly under thresholds learned with the test authors held out. Of 86 different-author pairs, 33 were classified as same-author. Positive pairs were all C-to-C comparisons, three to five calendar years apart. The target is C-to-C++ across ten publication years. The error rates for a same-author transition of that kind are unknown. [Control provenance](../docs/control-provenance.md) · [Held-out fold results](control_validation.json)

| Validation measure | Result | 95% author-cluster bootstrap interval |
| --- | ---: | ---: |
| AUC | 0.770 | 0.613–0.923 |
| False-positive rate | 33/86, 38.4% | 14.3–63.0% |
| False-negative rate | 1/5, 20.0% | 0–66.7% |

The AUC permutation test gave a one-sided p of 0.015 and a Holm-adjusted p of 0.070 across the primary score and four leave-one-family-out tests. The frozen limits were a false-positive rate of at most 25% and adjusted p of at most 0.05. Bootstrap draws sampled authors. Threshold learning held out complete authors and programs. Pair scores share programs and cannot be treated as 91 independent observations. [Frozen decision rules](../docs/statistics.md) · [Validation audit](../docs/validation-results.md)

![Observed similarities in independent control programs and the E4M–Bitcoin target](control-scores.svg)

## 2. How similar are the targets relative to controls?

The mean normalized cosine for E4M 2.01 and the recovered Bitcoin archive labeled 0.1.0 is **0.533968**. It ranks **28th of 87** when compared with all 86 different-author scores. Their median is 0.465621 and their range is 0.120411–0.821674. It ranks **third of six** against the five nearest historical comparisons. **Zero** comparison pairs simultaneously matched language, year gap, source size, compiler, OS and domain. The nearest neighbors therefore provide an approximate reference only. [Pair scores and matching costs](comparisons.json)

The target ranks higher relative to cross-language negatives. Only two of 24 C-to-C++ negative pairs scored higher, giving rank 3/25. Restricting these to a comparable year gap leaves three negatives, all lower. None of the three also matched the size criterion. Removing header implementations lowered the target score to 0.517671, rank 32/87 pooled. These comparisons show how strongly reference selection can change the apparent result. [Language and header sensitivity](confounding.json) · [Independent recalculation](../docs/validation-results.md)

| E4M release | November preview | Bitcoin nominal 0.1.0 | Bitcoin 0.1.3 |
| --- | ---: | ---: | ---: |
| 2.00 | 0.528743 | 0.542971 | 0.501085 |
| 2.01 | 0.529715 | **0.533968** | 0.488969 |

The six pairings reuse the same two project lineages. Within-lineage scores were 0.871–0.983. The 0.1.3 analysis includes only eligible files whose contents match the earlier release after newline handling, so the 0.1.3 score also reflects its changed file selection. No held-out test uses a revision of its training project. [Release comparisons](comparisons.json) · [File selection](../docs/boundaries-poker.md)

## 3. Which similarities are genuinely rare?

None was established as a rare author decision. The two primary releases shared 2,178 distinct normalized features. Of these, 978 appeared in two or more files on each side. Fifteen also appeared in none of the nine control authors. Review covered all fifteen, with two file witnesses from each target per feature. Three AST/expression pairs counted the same operations twice. Two E4M files repeated the same driver setup. Other examples included a cast followed by indexed access, a Boolean passed to a call, and a field assigned from another field. The surviving details do not identify a distinctive shared solution to the same problem. [Complete rare-pattern review](../docs/rare-review.md) · [Line-level witnesses](../evidence/rare-findings.json)

## 4. Which differences materially contradict common authorship?

There are reproducible differences in naming and control flow. On the strictly reviewed file sets, the published Boolean-declaration heuristic counted 66 b-prefixed and 2 f-prefixed occurrences in E4M, versus 0 and 133 respectively in Bitcoin. The parsed function bodies have 55 E4M goto statements and zero in Bitcoin, alongside zero versus 13 catch clauses. E4M 2.01 documents GNU Indent and generated prototypes. C++ permits exceptions and different ownership conventions. The differences weaken a hypothesis of stable habits across projects; the controls do not establish a material contradiction of common authorship under this change of language, application and time. [Recounts](replication.json) · [Raw and behavior measurements](descriptive.json)

Comment and spelling evidence is particularly fragile. On one published roster E4M has 686 comment words per thousand code lines and Bitcoin 498. Applying our attribution boundaries reverses the ordering to 241 versus 486. The curated word list finds both “optimise” and “optimize” in Bitcoin comments. The shared-comment-window and narrow redundancy screens found no repeatable shared mistake. The named Win32, allocation, RNG and serialization counters measure visible uses within admitted scope. In particular, the third-party E4M RNG module was excluded. [Descriptive counts](descriptive.json) · [Idiom screen](idioms.json) · [Source boundary credits](../evidence/poker.json)

## 5. Does similarity survive normalization?

Yes at the local structural level. Family cosines were 0.553131 for AST subtrees, 0.668172 for CFG neighborhoods, 0.397364 for token five-grams and 0.517202 for expressions. Dropping any one family placed the target between ranks 23 and 32 of 87. Of 105 distinct E4M and 472 distinct Bitcoin normalized whole-body shapes, zero matched across these releases. The one shared straight-line def-use motif also appeared in four of nine control authors. The parser admitted 114 of 135 E4M function candidates and 717 of 892 Bitcoin candidates. An alternate parse of unmasked original files recovered four control functions and left the decision and target ranks unchanged. [Primary comparisons](comparisons.json) · [Structural coverage](descriptive.json) · [Masking sensitivity](masking_sensitivity.json)

The exact whole-function semantic test had no eligible pure predicates among 2,726 candidate definitions across the 19 snapshots. A separate, explicitly post hoc experiment tested pure guards and simple leaves. Seven candidate functions per primary project contributed. The shared conditions were zero and nonzero tests, seen in two and six of nine control authors respectively. E4M's explicit equality to zero and Bitcoin's logical negation give the same predicate truth table while guarding different actions. This establishes a narrow semantic agreement with measurable control prevalence. [Predicate coverage](semantic.json) · [Semantic fragments](semantic_fragments.json)

## 6. Does the poker code add independent evidence?

No. The partial November source includes handwritten table discovery and peer cleanup. The January form project contains a poker lobby and window. Their generated classes register 32 events and have 20 default handlers, each of which merely passes the event on. Handwritten code retains a table inventory tag and event declarations. Tracing wallet and network entry points found no bet settlement, deal, hand evaluator or playable game in the recovered files. No authenticated Le Roux gambling source emerged from the documented searches, so the surviving manual fragments cannot be compared with such a program. [Poker trace and anchors](../docs/boundaries-poker.md) · [Search scope](../docs/prior-research.md)

## 7. Can the evidence discriminate the hypotheses?

**Evidence is insufficient to distinguish the hypotheses.** The experiment preserved observations favorable to each hypothesis. The cross-language rank is relatively high. The directional differences in naming and error handling are substantial. Neither observation has a validated likelihood under a decade-separated, same-author C-to-C++ transition. Source custody, selection and local matches are independently verifiable. The identity inference lacks a validated comparison population. [Hypotheses](../HYPOTHESES.md) · [Limitations](../LIMITATIONS.md)

## Historical and replication checks

E4M's two source ZIPs match archived publisher copies and verify under the archived project key. The November source is a partial private preview reconstructed from later archives and a recipient's public posting. A three-file repack truncates 954 lines of main.cpp and omits node.h. All 48 original members of the trottier snapshot match the 0.1.3 RAR. The nominal 0.1.0 TAR and RAR also match one another. Contemporaneous correspondence gives the same byte count for an attachment named 0.1.1 as for the recovered 0.1.0 RAR. The recovered code also lacks a call described as removed in that update. Without a digest or the original attachment, the correspondence leaves the exact patch level unresolved. The study found no independently authenticated, distinct pre-fix package. [Dates, hashes and custody](../PROVENANCE.md) · [Archive comparisons](../evidence/target-verification.json)

Both published stylometry studies yielded reproducible measurements. The independent counter reproduced all seven tested raw fields on four Mato project snapshots. It reproduced both 29-feature target rows from Bitcoin Takeover and the published distance of 1.328, using six published calibration rows. Recounting the two target rows did not independently validate the entire suspect ranking. Maxwell's comments in Ratliff's account lacked a file list or numerical rule. Layout and RNG details could be checked directly. The interpretation of explanatory comment density changed with source selection. The Windows entropy-source similarity has documented cryptlib ancestry on the E4M side and an independently published analogue. [Prior work and methodological audit](../docs/prior-research.md) · [Replication results](replication.json)
