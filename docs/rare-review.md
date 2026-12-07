# Review of the normalized rarity screen

The four primary feature families shared 2,178 distinct fingerprints between E4M 2.01 and Bitcoin 0.1.0. Of those, 1,284 occurred at least twice in each project and 978 appeared in at least two files on each side. Fifteen also had zero occurrences among the eligible controls from nine authors. The breakdown was eight token windows, four local AST shapes and three complete expression shapes. No control-flow fingerprint passed the screen.

The reviewer ran the extractor on the admitted source, inspected the normalized descriptors and read two distinct source-file anchors per target for each of the fifteen results. This covers all screen survivors and all 60 supplied feature-location pairs, including repeated locations across families. Each record gives both archive and member hashes, line numbers, occurrence counts and a command to locate every instance. The panel measured absence of the specific *normalized representations*; it did not measure population prevalence. The fifteen records are in [the rarity ledger](../evidence/rare-findings.json).

|Evidence ID|What normalization preserved|Interpretation after source review|
|---|---|---|
|RARE-001|Assignment and opening C-style cast|Script or GUI conversions matched a memory allocation or I/O function conversion.|
|RARE-002|Two calls as arguments to another call|Windows resource and text lookups matched stack or hash-range operations.|
|RARE-003|Address of indexed storage following a cast|Passing a filename or extracting a disk-key check matched buffer access for serialization or hashing.|
|RARE-004, RARE-005|Call with a name and a Boolean literal|The callees and purposes differ. AST and expression signatures describe the same occurrences.|
|RARE-006|Two string arguments followed by a closing call|File-open/configuration arguments matched GUI message/caption arguments.|
|RARE-007, RARE-008|Copy from one object field to another|Disk-driver assignment matched network and wallet assignments. Both encoded features reuse the same examples.|
|RARE-009|Boolean return before two closing scopes|Nested disk-error handling matched Boolean ownership or address checks.|
|RARE-010|Statement ending in a Boolean, followed by a declaration|An initializer in E4M matched a return in Bitcoin across the statement boundary.|
|RARE-011|Declaration opening an else block|Erased type names equated unrelated variables.|
|RARE-012, RARE-013|Assignment from the address of an object|The paired features encode the same E4M driver pointer and Bitcoin block/locking pointer examples.|
|RARE-014|End of pointer cast before access to a member|Volume-buffer casts matched database and GUI casts.|
|RARE-015|Boolean return at block end before another conditional|Success and failure returns normalize to the same token. Source context shows successive independent checks.|

Three AST/expression pairs duplicate the same local operations. Two E4M files repeat the driver field copy and the pointer setup. Distinct filenames can therefore meet the frequency criterion even when the original programmer made the implementation decision once. Most of the remaining features preserve only grammar, operator choice or an API-shaped boundary. The inspected hits provide no distinctive shared algorithm or arbitrary implementation choice with independently established rarity. No additional exclusions or score changes followed this review.
