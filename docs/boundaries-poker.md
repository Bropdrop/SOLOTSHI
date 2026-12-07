# Authorship boundaries and the poker remnants

The analysis unit is probable first-party application code. A copyright or licence documents a release-level attribution. A named notice on a source file improves the case for including it, but several apparently first-party E4M files also have documented contributors. The authorship of individual keystrokes is unknown. A generator banner or a specific third-party credit can establish an exclusion with considerably more confidence. The checked-in ledger identifies exact archive and member SHA-256 hashes and inclusive original line numbers for the documentary observations.

## Which code entered the comparison

|Snapshot|C/C++ files inspected|Eligible files before parsing|Reason for major exclusions|
|---|---:|---:|---|
|E4M 2.00|91|5|The reviewed, individually credited application modules are volume formatting and mounting, command-line handling, volume testing and dialog code. Several application files lack an individual notice in this release.|
|E4M 2.01|98|13|Individually credited user-space application files, including setup and dialog code, have a clearer provenance boundary than drivers and the cryptographic core.|
|November Bitcoin|4|4|The distribution contains a preview of only four main and network files. Include implementations in headers. Mask the release licence and SHA-256 helper region.|
|Bitcoin 0.1.0|26|17|Include reviewed application/network/serialization files. Exclude generated forms, Crypto++ SHA, integer/key/OpenSSL wrappers and headers limited to external includes or declarations.|
|Bitcoin 0.1.3|26|9|Retain only eligible 0.1.0 files identical after splitting lines. A single changed line excludes the later file. This conservative snapshot comparison has a different module mix from 0.1.0.|

The original archive member hash in each boundary row covers the full file including excluded regions. Region masks preserve line numbers. The exact file lists, rules and the full inventory can be reconstructed with `python scripts/build_boundaries.py`. The inventory includes rejected source files, their attribution status and reasons. Supplying `--catalog evidence/targets.json` restricts it to the target releases. Control files follow separately reviewed allowlists with contributor range exclusions where available. Project notices, prior revision identity and independent release records have different evidentiary meanings.

- **Imported code.** E4M manuals identify cryptlib as a source for part of its RNG implementation and Gutmann's SFS as a source for its sector scrambler. They credit Andy Neville for file-hosted volume code and Eric Young for crypto. The 2.01 manual credits Aman for Win9x and the driver also credits Walter Oney. Omit the driver families, RNG, volume/compatibility code, crypto primitives and standard format/algorithm implementations. This also removes some probable first-party code. The overlap between the SHA source lineages of Steve Reid, Wei Dai and the two target distributions would contaminate a whole-tree comparison. See BOUND-001 and BOUND-002 in [the ledger](../evidence/poker.json).
- **Generated code and formatting.** Version 2.01 documents mkproto-generated prototypes outside `crypto/` and distribution through GNU Indent 1.2. Omit all E4M headers in both releases and all generated resource headers. Version 2.00 includes mkproto; its build guide does not document all 2.01 formatter settings. Source layout is a property of the distributed files. See BOUND-003 in [the ledger](../evidence/poker.json).
- **Bitcoin implementation conventions.** Mask the SHA block-processing helper region around the Crypto++ adapter, a Boost-credited overload fallback and OpenSSL process initialization. Other application calls into external libraries remain. Their API-imposed syntax, types and error conventions are confounders. Fully identifying uncredited snippets without exhaustively searching the historical software ecosystem remains infeasible.
- **Historical scope.** No TrueCrypt release or post-0.1.3 Bitcoin code enters the scored roster. The November release is partial. The later snapshots cannot supply additional independent witnesses. Treat fixes contributed between Bitcoin releases as unassigned unless they can be localized and attributed. The strict 0.1.3 rule measures continuity among unchanged files and cannot validate a classifier on a genuinely new program.

## Pre-target correction to one control boundary

The first inventory selected the first `#ifdef TEST` in PuTTY 0.58 `tree234.c` as the test harness start (line 35) and masked through line 1478. Inspection of the source showed a logging macro at line 35 and the test harness at line 984. The control curator corrected the exclusion to lines 984–1478. The initial control-only run was superseded before any target comparison. Extraction and control validation were repeated with the corrected interval; neither the estimator nor the admission policy changed. The final inventory SHA-256 is `ce61ce2aabf70208a14da773b2641dbb11e5b00be0ae7fcefd547236328877da`. Reconstructing the initial inventory by changing that one interval back yields `15aec04c3e1ff3e5c549d0b966015fa7cf04c20c23e06a76c3869b88e0d8538e`. The earlier bytes were overwritten before a digest was recorded.

## What the poker code does

November's network code contains more than a placeholder name. The inventory lookup tests whether a table hash is present, and peer disconnection removes that peer as an advertising source for each table. The immediately adjacent product cleanup uses the same pattern. The preview lacks the referenced table object definition and other modules. These fragments demonstrate intended table discovery and cleanup. They leave the game rules and stakes undetermined. See PK-002 in [the ledger](../evidence/poker.json).

In 0.1.0 and 0.1.3 the form definition contains a lobby and a poker window with actions for dealing, folding, calling and raising. Both generated window classes together contain 32 event registrations, 32 matching deregistrations and 20 default handlers. Every default handler calls only `event.Skip()`. Search of the remaining 24 C/C++ files in each January snapshot located no derived poker window or implementation of those actions. The form-designer choices survive. Their author remains unverified. See PK-001 and PK-004 in [the ledger](../evidence/poker.json).

The January handwritten code retains three table-event types with corresponding definitions and a table inventory tag. A comment claims that the generic publish/subscribe template supports a table type, but the archive contains no definition of that type. The January inventory lookup lacks the November table case. The send dialog issues wallet order requests and the receiver processes them. Following the table names and handler entry points located no sender/receiver for poker bets, payment settlement, deck, dealing routine or hand evaluator. The code demonstrates general wallet and networking functions. A working poker game or a poker payment path could not be established in any inspected distribution. See PK-003 and PK-004 in [the ledger](../evidence/poker.json).

None of nine control authors had a retained file containing the named poker classes, specified table-event names, table protocol identifiers, or selected poker-specific vocabulary. These are measurements of names in this panel. None of the controls supplies an independently authenticated Le Roux gambling program.

The searches for a Le Roux gambling comparison corpus did not yield source authenticated to him. The literature review records the actual catalog searches. Missing published code leaves the alleged software connection untestable. There is no source-level independent poker evidence of common authorship in this study.

## Reproduce the inspection

After acquisition, run the commands from the repository root.

```sh
python scripts/build_boundaries.py
python scripts/inspect_poker.py --verify
python scripts/inspect_poker.py --control-frequency
```

The second command validates the checksums and line ranges for all anchored observations and prints per-release hit locations, including negative searches and generated handler counts. It examines every preserved C/C++ member, including files ineligible for stylometry. The named query families and measured source traversal do not detect arbitrary synonyms or private software. No original executable was launched.
