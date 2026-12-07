# Linguistic controls for historical developer correspondence

The prespecified classifier recognized **4 of 24 authors** across a median interval of 8.52 years. It incorrectly matched **12 of 314 unrelated pairs**. Even the upper 95% sensitivity limits were under 36%, well below the required 80% point estimate. The linguistic channel therefore supplies no validated comparison between Le Roux and Nakamoto. Neither person's correspondence was feature-extracted or scored. [Protocol](PROTOCOL.md) · [Measurements](validation.json)

| Held-out measure | Count | Rate | Author-cluster bootstrap 95% interval | Wilson 95% interval |
| --- | ---: | ---: | ---: | ---: |
| Sensitivity | 4/24 | 16.67% | 4.17–33.33% | 6.68–35.85% |
| False-positive rate | 12/314 | 3.82% | 1.02–8.39% | 2.20–6.56% |
| False-negative rate | 20/24 | 83.33% | 66.67–95.83% | 64.15–93.32% |

All 338 dyads received author-disjoint predictions. In GCC, the classifier recognized 3 of 17 same-author pairs and matched 12 of 272 unrelated pairs. In python-dev it recognized 1 of 7 and matched 0 of 42. The unrelated dyads share authors and text bundles. Bootstrap resampling kept each author's contributions together and operated separately within each list. All 1,999 draws supported all three rates. The fitted-fold-conditional interval and the separate finite-count Wilson check both passed the false-positive limit and both failed the sensitivity limit. [Fold decisions](folds.jsonl)

| Feature family removed | True positives out of 24 | False positives out of 314 |
| --- | ---: | ---: |
| Function words | 3 | 14 |
| Punctuation | 4 | 15 |
| Word lengths | 4 | 11 |

## Corpus and custody

All 48 calendar months of 1999, 2000, 2008 and 2009 were requested from each publisher. The first three 1999 python-dev months returned empty mboxes. The full July 2000 Python export repeatedly terminated midstream. Four adjacent queries cover that month at the same archive. The 99 mbox transfers contain 79,944 records and 68,595 unique dated Message-IDs inside the two windows. The four releases, two PEP snapshots, historical rosters and contributor-credit documents are separate authorship sources. In total 113 archived or corroborating source objects were preserved and re-fetched into a second empty cache. [Custody register](sources.json) · [Acquisition](acquire.py)

Both full names and historical mailboxes were checked. For 225 selected messages the same normalized mailbox and full name occurred in both eras. For 159 others, contemporaneous project credits supplied the name and historical address. The register contains project-source/file/line or contributor-roster references. For example, Fred Drake's April 1999 CPython patch credits Barry Scott at line 5, and the 2008 Debian-archived PySVN distribution contains the PyCXX maintainer's name and later address together. These checks support publicly attributable authorship. Headers, repository imports and contributor rosters cannot establish who physically typed a message. [CPython patch](https://github.com/python/cpython/commit/e331356ff7ecc6ec560321d93a9c13ca0ccd7eff.patch) · [PySVN upstream source archive](https://archive.debian.org/debian/pool/main/p/pysvn/pysvn_1.6.0.orig.tar.gz)

Among roster-authenticated English samples, 478 of 18,923 shared at least one 12-word passage and were excluded. Before globally reserving threads, 18 GCC authors and seven python-dev authors met the message quota. One GCC author lost access to sufficient unassigned threads in the deterministic allocation. The final 24 authors contributed exactly 384 distinct messages from 384 reconstructed threads, each supplying 50 words. The 48 author-and-era bundles contain 19,200 analyzed words in total. The shortest and longest within-author median-date gaps were 7.57 and 10.13 years. No qualifying author appeared on both lists, so the archive offers no direct within-author cross-list calibration. [Endpoint inventory and full message locators](corpus.json) · [Corpus builder](prepare.py)

The publisher's gzip bytes and original uncompressed mbox digest are separately recorded. HyperKitty regenerates random multipart boundary names. The replay digest renames only declared syntactic boundary tokens matching its generator format, using their declaration order in the exported mbox. Forty-eight transport hashes changed on a second network acquisition. All 113 replay hashes matched. For source tarballs and plain documents, the payload is the archived object itself. The original message locator is the archive ID and its one-based mbox record number. Its record digest excludes the mbox envelope line and uses the canonicalized transport representation. The 50-word sample digest is over UTF-8 after quote, signature and technical-text filtering. New exports can be inspected with the acquisition script without publishing messages or mailboxes. The public archives confer no single redistribution license for the original letters. Source code and correspondence remain with their original publishers and rights holders. [Source register](sources.json) · [Second acquisition receipt](replay-receipt.json)

A manual inspection selected the two lowest Message-ID hashes in each list/era cell. These eight samples contained developer discussion with no visible quoted message block or appended signature. Inline technical terms survived. In one early GCC message the filter dropped a prose line beginning with an emphasis asterisk, leaving punctuation and sentence continuity imperfect. Quotation without prefixes, shared authorship, undetected signatures, ASCII tokenization of non-English names, and list-client formatting remain possible influences. The 24 authors are long-term contributors who wrote enough substantial messages. Their prevalence in this panel does not identify a population of potential historical authors.

## Reproduction and transfer

The research plan and features were committed in `2192193`, and the minimum of 20 calibration negatives per fold was committed in `e10ac43`. Before comparative scoring, the input panel, features, message identifiers and archive checksums were committed in `422da0a`. Counts, cutoffs and decisions from an independent implementation matched all 338 dyads, including both uncertainty calculations. The archival audit reapplied the frozen cleaner, independently recounted the features and reconstructed thread connectivity for all 384 messages. [Independent verifier](audit.py) · [Primary scorer](validate.py)

```sh
python forensic003/linguistics/acquire.py
python forensic003/linguistics/prepare.py
python forensic003/linguistics/validate.py
python forensic003/linguistics/audit.py --archives
python -m unittest discover -s tests -p 'test_f003_language*.py'
```

Use `acquire.py --offline` to verify a populated cache. The checked-in counts in `corpus.json` support scoring without downloading any source messages. Separate working artifacts preserve source-specific and sample-specific digests, aggregate counts, blind decisions and gate conditions. The same-list hold-outs assess two communities of public developer correspondence. They provide no operating point across a cryptography mailing list, private support correspondence, technical essays or protocol announcements. Even a passing result in these controls would have required independent cross-list or cross-genre validation before such a comparison.
