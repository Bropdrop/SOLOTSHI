# Supplementary technical mailing-list search

This search tested the possibility that Paul Le Roux independently published technical mailing-list messages under the name or public project handles found in E4M material. It identified two Windows driver-list posts mentioning E4M from 2001 and 2002. Neither preserved an affirmative attribution to Le Roux. No new attributable list message qualified for language measurements. The parent investigation separately covers his public Usenet articles and redistribution through a mailing-list digest. [Correspondence source register](sources.json)

## Windows driver lists

The OSR archive search was restricted to posts dated before 1 January 2013. The full-name, spaced surname, two project handles and DriveCrypt searches returned zero posts. Searching E4M returned three. Two discuss the project and both migrated posts have the generic OSR_Community_User author label. Their text recommends or compares the software and supplies no link to the putative author. The third match comes from encoded material. Five Scramdisk and ten “Software Professionals” search results show why searching for a project or an ordinary English phrase cannot assign authorship. A Tony Mason control returned 50 posts on the first page, including material from 2000–2006. Shared importer labels can conceal old sender information. Several initial queries encountered rate limiting and were repeated successfully. [Name search](https://community.osr.com/search.json?q=%22Paul%20Le%20Roux%22%20before%3A2013-01-01) · [E4M search](https://community.osr.com/search.json?q=%22E4M%22%20before%3A2013-01-01) · [May 2001 post](https://community.osr.com/posts/65522.json) · [July 2002 post](https://community.osr.com/posts/78834.json)

## Linux-NTFS and Linux crypto

SourceForge's Linux-NTFS search with the linux-ntfs-dev list parameter returned zero results for the quoted full name, either historical handle, E4M and the historical vendor domain. The Anton Altaparmakov control returned 2,603 results and its first page contained development-list messages from 2003–2006. Mail-Archive's linux-crypto search similarly reported zero matches for the full sender name, two handles, E4M and vendor domain. Its Herbert Xu sender control reported 8,123 matches. Mail-Archive's first numbered linux-crypto entry is dated 6 July 2005, so it cannot document the late-1990s rollout of E4M. A separate lore.kernel.org attempt returned a browser challenge for both the candidate and control. That response supplied no exclusion evidence. [Linux-NTFS search](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22Paul+Le+Roux%22&mail_list=linux-ntfs-dev) · [Linux crypto sender search](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=from%3A%22Paul+Le+Roux%22) · [First numbered Linux crypto message](https://www.mail-archive.com/linux-crypto%40vger.kernel.org/msg00000.html)

## Coderpunks and Linux kernel indexes

Wayback's CDX inventory identified 15 consecutive monthly Coderpunks author pages, February 1998 through April 1999, containing **3,702 distinct numbered message links counted within each month**. This is the full month sequence in that mirror's “new” directory. It stops before E4M's June 1999 release. Hal Finney appears as a positive sender control. The six kernel list week-index pages examined were the two June 1999 weeks covering and following the release, plus four samples around other project-era dates. They contain **8,657 distinct numbered links counted within each week**. Linus Torvalds appears as a positive sender control. The two columns of counts must not be added into a census of distinct people, messages across lists, or other periods. [Coderpunks root](https://web.archive.org/web/19991004232453id_/http://www.privacy.nb.ca/cryptography/archives/coderpunks/) · [Linux kernel archive](https://lkml.iu.edu/hypermail/linux/kernel/)

A case-insensitive scan of the full index text, including sender labels and subjects, found zero candidate matches for the Le Roux surname with spacing or hyphen variants, paulca, paulscorpio, the known project domain, or the historic SDF handle followed by its domain. We read author indexes only. Alternate names, omitted messages, header encoding and later republication remain possible. Missing an indexed sender supplies no evidence that an author did or did not use another identity.

### Reproduction

The [source register](supplement-sources.json) records the original and retrieval URLs, archive dates, raw SHA-256, byte lengths and link counts for each index. The [supplementary findings](supplement-findings.json) identify the exact pages supporting each result.

Run `python forensic003/correspondence/verify_supplement.py` to fetch and verify the 21 index pages. Add `--offline` after acquisition. The script verifies the response bytes before decompressing any HTML, then reproduces each link count, checks the sender controls, and applies the documented candidate search to the displayed index text. It never follows a message link.

### Search-engine checks

The following search responses are time-specific. A changing HTTP envelope or updated search result may change a digest. Only successful HTTP responses were counted. Table entries for OSR report returned posts on the first page. The other services report total matches.

| Query | Observed | Search response | SHA-256 |
| --- | ---: | --- | --- |
| osr | 0 | [Query](https://community.osr.com/search.json?q=%22Paul+Le+Roux%22+before%3A2013-01-01) | `c6ffee0d3716687e82e136c825ba6d36f08d57b634d848e1165a6c28626668dd` |
| osr-surname | 0 | [Query](https://community.osr.com/search.json?q=%22Le+Roux%22+before%3A2013-01-01) | `1e67142b0cbc301d24a4b2d068a413eb76d84f5cf7f1b79aa181ef7e43a0e7f1` |
| osralias-remaining | 0 | [Query](https://community.osr.com/search.json?q=%22paulca%22+before%3A2013-01-01) | `2295d3374b554d1e06f0f883a7f2579f40d3b481554eab63d83e34345013d1b1` |
| osr-teamhack | 0 | [Query](https://community.osr.com/search.json?q=%22paulscorpio%22+before%3A2013-01-01) | `8ae9b8a0489b37cfca03e931dead3c618512640b12b77c9660309a0865d5b6a3` |
| osr-drive | 0 | [Query](https://community.osr.com/search.json?q=%22DriveCrypt%22+before%3A2013-01-01) | `211229d9b57487d5567c56de35c61c9119730709b7b90753db2062dc5e102399` |
| osr-e4m-final | 3 | [Query](https://community.osr.com/search.json?q=%22E4M%22+before%3A2013-01-01) | `6298c21c22427d023545283995c8a74daeae1966bf7ab1ea77afdfd7f7dfa697` |
| osr-scram | 5 | [Query](https://community.osr.com/search.json?q=%22Scramdisk%22+before%3A2013-01-01) | `7293f007d8849900d882c667ec44210d2a0ec05e5a4eceb61cb11d37e960a44c` |
| osr-vendor | 10 | [Query](https://community.osr.com/search.json?q=%22Software+Professionals%22+before%3A2013-01-01) | `af0f16a0881c369e86d8ccaddf00ef30c4ad5effffb188851e4b04ef2e576af9` |
| osr-positive | 50 | [Query](https://community.osr.com/search.json?q=%22Tony+Mason%22+before%3A2013-01-01) | `2bf13f9aac1f851dcf6cbfb34069a8b89b8c2dfe5cee4ef5988548537333f9ac` |
| ntfs-name | 0 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22Paul+Le+Roux%22&mail_list=linux-ntfs-dev) | `667a41d3d782786008594776827bb3d9f54b7062eb556a36e2c477113926c17d` |
| ntfs-alias1 | 0 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22paulca%22&mail_list=linux-ntfs-dev) | `f0aeaa6b00ba45cd6e4cec5c5aca5c96459049848e90c8f0388c10a65e6446b0` |
| ntfs-dev-label | 0 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22paulscorpio%22&mail_list=linux-ntfs-dev) | `c2692ffc59aeec1108e50c242572c3b9bdba98e7cc9767ec0400e5e1fbaa1bcb` |
| ntfs-e4m | 0 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22E4M%22&mail_list=linux-ntfs-dev) | `f81ca1679b17506874572751615876eaaa9947db4a6773540a3d1773a0bb9e73` |
| ntfs-vendor | 0 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22swprofessionals.com%22&mail_list=linux-ntfs-dev) | `a0456972ccac12ceb35eab47609888f17c9a1d4feea1588835848c510881dcd9` |
| ntfs-positive | 2603 | [Query](https://sourceforge.net/p/linux-ntfs/mailman/search/?q=%22Anton+Altaparmakov%22&mail_list=linux-ntfs-dev) | `a3c3235b3cf736cfdfbc5c8f6400672d85cb99ba633634fe60f0a3a722f71c54` |
| crypto-name | 0 | [Query](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=from%3A%22Paul+Le+Roux%22) | `bfdacff1bcb7aac074f3254489db8927b69dc182e640a8c374c8fcf3623b1262` |
| crypto-alias1 | 0 | [Query](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=%22paulca%22) | `485683b972dddf520e2572445d44e7e57bd4d6e31e931d4ab1792cfdb1992ea9` |
| crypto-handle2 | 0 | [Query](https://www.mail-archive.com/search?q=%22paulscorpio%22&l=linux-crypto%40vger.kernel.org) | `0d0950d0646957cfeca5e598cb47c15eda7c4ec6aeba07d8c7a9ded54aa6fb5b` |
| crypto-e4m | 0 | [Query](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=%22E4M%22) | `a63114aad9080bfcce69372dec7679114d015db935cdc97e9c25e8a50575c6b5` |
| crypto-vendor | 0 | [Query](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=%22swprofessionals.com%22) | `0be8ee9354fd2500a0f4bf117ef26bf2d5f316f3f92060d1c170f8b747de174e` |
| crypto-positive | 8123 | [Query](https://www.mail-archive.com/search?l=linux-crypto%40vger.kernel.org&q=from%3A%22Herbert+Xu%22) | `d90f72445eec9776596cc862d7219e45403d96e1079bdc4cda07e9f1e17a9f9b` |
