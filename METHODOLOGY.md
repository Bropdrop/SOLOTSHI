# FORENSIC-001 protocol

This protocol was written before inspecting comparative target measurements. The initial Git revision records the freeze. The statistical specification in docs/statistics.md is also frozen before scoring. Git times describe this investigation only. Subsequent interpretation or additional implementation work is dated by its place in the history.

## Eligible evidence

Use the archived E4M 2.01 and Bitcoin 0.1.0 releases for the primary comparison. Treat E4M 2.00, the four November source files and Bitcoin 0.1.3 as sensitivity checks within their respective lineages. Never pool releases as independent observations. Preserve original archive bytes locally under SHA-256. Authenticate by matching new hashes to historical digests where available, same-byte mirrors, uncompressed file comparisons, release mail, signed material and attribution notices, recording which check each source actually passes. A digest computed today authenticates subsequent retrievals relative to this run. It cannot authenticate a historical author.

Review file provenance before scoring. Include first-party, plausibly attributable handwritten C/C++ only. Preserve known, probable, ambiguous and excluded classifications. Exclude generated code, adapters containing inseparable copied implementations, copyrighted third-party modules, unidentified collaborators and obvious algorithm templates. Prefer dropping a mixed file to crediting unverified fragments. Document remaining uncertainty. Historical archives, binaries and build steps are data only. Do not run them.

## Features and comparisons

Primary unit is a whole independent program. Compute family distributions from retained source text and compare with an equally weighted mean of four family cosines: normalized local syntax subtrees, syntactic control-flow graphs, normalized token five-grams, and normalized expression trees. Normalize identifiers and literal values, remove formatting and comments, retain operator identities and structure. File extensions and technical dialect determine C versus C++ parsing. Record parse diagnostics and extraction coverage. Score blind project IDs before joining the author labels. Train or select thresholds exclusively on control projects. No fit or tuning on target scores.

Preserve lexical and raw stylistic counts separately. Explore naming, comments, error behavior, memory, Win32, RNG, byte order, serialization, repeated idioms and deviations using explicit computational proxies or source-anchored review. Never equate an API name with a behavioral finding. Abstract clone candidates and local dependence features are exploratory unless formally verified. Report primary feature ablations and whole-unit uncertainty. Multiple comparisons, ties, support and absence must be reported explicitly.

A rare-pattern lead must occur in both primary releases and have its frequency counted once per independent control author. Exclude generated, copied and trivial features on review. As an exploratory screen require occurrence in two eligible files per target and absence from all eligible controls; record the number tested. Without replication, adequate denominator and plausible task alternatives, even a surviving candidate stays inconclusive. Report an explicit zero if none survive any step. No Bayesian identity percentage will be computed.

## Confounding and failure conditions

Measure project language/dialect, date, source size, time gap, OS, compiler/platform and purpose. Match control comparisons on endpoint metadata when feasible. Publish relaxed comparisons separately and make empty matches explicit. No target-derived choice of cohort, weighting or cutoff. Same-project revision similarities are extraction sanity checks only. A failure to discriminate independent same-author controls, unavailable matched controls, inadequate held-out controls, uncertain attribution or a failed primary archive makes identity discrimination inconclusive. Preserve unfavorable findings, failed replications and nulls. Post-freeze literature replications are exploratory. The primary conclusion must agree with these constraints.

## Extraction specification at freeze

Use function bodies that parse without syntax recovery after region exclusions. Normalize ordered depth-two AST contexts, identifiers and literals, redundant parentheses and singleton statement braces. Count complete normalized expression digests, normalized contiguous token five-grams, and directed labeled edges and two-edge walks in a per-function approximate CFG. Omit unsupported graphs and report coverage. Retain descriptive straight-line def-use and whole-body clone digests where feasible. Tree-sitter runtime 0.25.2 with C 0.24.1 and C++ 0.23.4 grammars. Raw style features do not enter the primary score. Primary inference is conditional on validation and the availability of matched controls.

## Recorded execution and deviations

The hypothesis/feature freeze is commit `ebe2006`; the statistical freeze is `428b7dd`. Commit `b8c363e` records the extractor and initial scorer before target scoring. After that commit, the supplementary duplicate-member audit was added to the exploratory report. All study blinding is computational. Source reviewers necessarily saw names, and researchers knew the historical question.

The first control-only run identified no eligible PuTTY functions; an independent source inspection found that a similarly named preprocessor directive had caused the selection rule to mask the implementation as well as the test harness. Corrected boundaries were applied and the control test rerun before the first target score. Later corroboration dated the retained RPOW version to 2005. The resulting repeat used identical source members and features. The previous control diagnostics are preserved in [the mask audit](evidence/control-mask-correction.json) and [the year audit](evidence/rpow-date-correction.json).

Language-only and implementation-file strata, raw/behavior-only similarity, the source-mask sensitivity and the expanded semantic-fragment check are descriptive supplements. The expanded semantic test was added after the initial predicate-only pass found no eligible bodies. None set the primary decision threshold. References in the frozen protocol to independent negative scores mean distinct-author, independent-project pairings: many pairs share an endpoint, and author-cluster uncertainty reflects that dependence.
