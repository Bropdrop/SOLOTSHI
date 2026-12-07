# Historical correspondence and publication custody

The archives preserve technical writing under both public names. They expose different kinds of records. The strongest period evidence for Le Roux consists of Usenet articles, including two 1999 E4M announcements redistributed in a mailing-list digest. The strongest records for Nakamoto are individually bylined submissions to the Cryptography and P2P Research mailing lists in 2008–09. No matched pair of target endpoints met the frozen same-list and time-window requirements. No target linguistic scores, word frequencies or cross-author style comparisons were computed. [Control protocol](../linguistics/PROTOCOL.md) · [Message inventory](findings.json)

| Publishing record | Distinct records found | Attribution and eligibility |
|---|---:|---|
| Cryptography at Metzdowd, Oct/Nov 2008 and Jan 2009 | 18 | List-operator mboxes identify the Satoshi pseudonym. The archived paper announcement has a second rendering. |
| P2P Research, Feb 2009 | 5 | A preserved copy of the historical list spool identifies the pseudonym. The modern catalog links to the same archival lineage. |
| Bitcoin-list, Dec 2008–Dec 2010 | 16 additional catalog entries | Eleven fall in 2008–09. Historical catalog records only for this acquisition. |
| Scramdisk Usenet | 107 name-and-project-contact messages, plus two lower-tier candidates | All 107 name-and-contact records fall between October 2001 and June 2004. Five of all 109 candidate records list both Scramdisk and another newsgroup. |
| Cryptography-Digest | Two E4M announcements, one later quotation | Automation delivered Usenet material to mailing-list subscribers. Only the September announcement has an explicit inner sender name. One Scramdisk candidate matches its day and subject. |
| Recovered individually dispatched Le Roux mail in the applicable list stratum | 0 | No eligible endpoint. This is the result of the bounded search below. |

## Nakamoto

The Satoshi Nakamoto Institute catalog contains 72 rows including other senders. Thirty-nine carry both its Satoshi-specific identifier and the Satoshi Nakamoto sender. The 23 available mbox records link one-to-one by historical list and original date to the second. The five catalog ISO timestamps for P2P are each seven minutes later than the message's original Date, although the catalog's separate original local-time strings give the correct instant. The inventory retains the original UTC by message and the observed discrepancy. Originator dates can differ from mirror receipt or indexing dates. The URL for the first Bitcoin-list catalog record currently returns a generic SourceForge Bitcoin download page. [Catalog and primary records](sources.json) · [C003-01 and C003-02](findings.json)

Nineteen of the 23 mbox records have explicit quoted lines. The absence of a line beginning with a quotation marker cannot establish authorship of all remaining text. Replies in the catalog from other senders were excluded. No PGP signature armor was identified in the inspected Satoshi messages. The bylines establish publication under a pseudonym. [Per-record custody](findings.json)

## Le Roux

The Google-format Scramdisk export contains 18,449 recognized NNTP records and the alternate spool 6,371. Three candidate Message-IDs occur in both. The 105 name-and-E4M-contact records and two name-and-vendor-contact records have addresses corroborated by archived publisher pages. Of 109 distinct broad candidates, 103 contain apparent quoted lines. The 1999-08-05 record uses an unconfirmed similar handle. The 1999-09-19 record has the publisher contact and a matching digest announcement. Both NNTP headers supply only a calendar day. A dated archive and consistent public sender details support attribution to the project author. They provide no proof of control of a civil identity or sole authorship of quoted prose. [C003-03](findings.json)

On 27 June 1999 the Cryptography-Digest distributed a first-person E4M announcement bearing the name Paul Le Roux at the end. The inner sender address is redacted. A second issue that day quotes the announcement, including the name sign-off, under another poster’s reply. On 19 September it distributed a separate E4M 2.0.1 announcement with Paul Le Roux explicitly named in the embedded From header. The display name of the outer digest sender is Digestifier. The September NNTP item and digest share subject, event and date, so the ledger does not treat them as independent scientific observations. The Internet Archive sci.crypt export examined has 275,849 recognized records and visible header years beginning in 2007. It cannot test an absence claim for 1999. [C003-05](findings.json)

One Le Roux-bylined Scramdisk reply quotes PGP signature armor from the preceding post. No unquoted PGP signature candidate was found. The archived E4M key with fingerprint `B37D C864 9437 CD4D C313 9DC9 60E9 73E4` verifies the historical E4M distributions. The distinction matters because signature verification covers specific bytes and the quoted signature belongs to a different message. [C003-06](findings.json) · [Earlier distribution verification](../../evidence/provenance-findings.json)

## Limits of the mailing-list search

The C2.net Cryptography scan covered 4,680 distinct sender-index IDs from 3 November 1998 through 2 April 2001. No indexed sender matched the predefined name and historical project-handle strings. The 1995–98 Cryptome Cypherpunks export contained 77,929 literal From fields, including possible embedded or forwarded fields, with zero matches. The mail.cypherpunks gateway had zero candidates among 10,534 messages, with particularly sparse coverage after 1997. These copies overlap in project or list lineage and cannot support an inference about the Internet as a whole. The exact patterns, row counts and header-year distributions are available alongside the verifier. [C003-04](findings.json) · [Verifier](verify.py)

A separate technical-list search examined 15 surviving Coderpunks monthly sender indexes (3,702 links), six sampled Linux kernel list weeks (8,657 links), and indexed Windows driver and Linux cryptography material. Two 2001–02 OSR articles discuss E4M under a generic migrated community byline. Neither supplies an affirmative Le Roux attribution. Modern Mail-Archive discovery queries for the full sender name found 23 results, while quoted project- and vendor-contact searches each found zero. The name search surfaced later bug-list records with inadequate attribution. None of these modern queries is required to reproduce the historical findings. [Independent search and access bounds](supplement.md) · [Search snapshots](sources.json)

## Reproduction

Run from the repository root. Full acquisition originally transferred approximately 587 MB. Exact first-retrieval SHA-256, byte length, URL, temporal basis and rights notes are in the source register. The message ledger records hashes of individual mbox records after removing only the format's envelope separator. A source-level hash identifies the whole independently retrievable archive. Public record identifiers and evidence metadata are included here. Downloaded messages remain in the ignored cache. [Source register](sources.json) · [Machine-readable evidence](findings.json)

```sh
python forensic003/correspondence/verify.py
python forensic003/correspondence/verify.py --offline
python forensic003/correspondence/verify.py --check-discovery
```

For dated C2.net pages, fresh HTML varied with randomized email obfuscation. The verifier pins ordered tuples of every displayed date, index ID, href, subject and sender and reconstructs the displayed address in memory. For archived digest and paper messages it pins the complete historical header-and-body HTML section including embedded links. For the live SourceForge page it pins only the title used in the observation. Period mboxes, JSON, signed-project-site records and annual archives use raw file hashes. Optional modern discovery snapshots pin their match count and ordered list of result URLs and dates. Independently fetched projections must exactly match their recorded SHA-256. Each source also retains its original raw-response SHA-256. These projections do not imply byte-identical HTML wrappers. [Projection implementation](representation.py)
