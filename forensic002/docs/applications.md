# Application and systems control search

This search admitted three independently identified programmers, six program endpoints and either nine or ten years between endpoints. Source attribution, including ambiguous cases, was reviewed before inspecting aggregate control-to-control scores. All cited line ranges are inclusive. Byte hashes of the retrieved artifact and every selected member appear in the registry. [Application registry](../corpus/applications.json)

| Author | Early endpoint | Late endpoint | Gap | Complete eligible functions |
| --- | --- | --- | ---: | --- |
| Eric S. Raymond | Fetchmail 4.5.0, 1998, C | Battle for Wesnoth development source, 2007, C++ | 9 | 5 and 1 |
| Eddie Kohler | Gifdiff in Gifsicle 1.19, 2000, C | Click modular router 1.8.0, 2010, C++ | 10 | 9 and 3 |
| Roland McGrath | GNU Make 3.75, 1996, C | SystemTap development source, 2006, C++ | 10 | 2 and 3 |

### Raymond

The 4.5.0 NEWS file dates Fetchmail's gold release to June 16, 1998 and announces Fetchmailconf 1.0. Blame on the five configuration-formatting functions in conf.c attributes every retained line to two May 1998 commits by Raymond. Much of the wider distribution incorporates earlier POP client's work and subsequent patches submitted by others. In Wesnoth the July 31, 2007 change introduced the entire single-player linger method. The project credits for its next major release independently identify Raymond as the developer of linger mode. A single short C++ method offers limited exposure to infrequent choices. [Fetchmail release history](https://gitlab.com/fetchmail/fetchmail/-/blob/5ad40a26e24ce408c56db32b536545560a1e9e4f/NEWS) · [Wesnoth change](https://github.com/wesnoth/wesnoth/commit/31ccad07524fa261fb565f1a84631642a921f759) · [Project credits](https://raw.githubusercontent.com/wesnoth/wesnoth/1.4.4/data/core/about.cfg)

### Kohler

The project changelog dates Gifsicle 1.19 to April 25, 2000. The Gifdiff C source bears Kohler's byline and all changes in the relevant history name him. The boundary retains the comparison logic and its helpers and excludes the GIF decoding library, argument parser and command-line scaffolding. In Click, the two new router elements carry individual author bylines and contributor histories from 2008–09. The 1.8.0 release appeared on February 28, 2010. The three substantive methods implement packet-annotation configuration and flow-code overrides. The author's university page and the Click paper connect him to these programs. [Gifsicle changelog](https://www.lcdf.org/gifsicle/changes.html) · [Click addition](https://github.com/kohler/click/commit/e154e7aa08763fc4173db441a4ff188e7efa9b46) · [Click paper](https://doi.org/10.1145/354871.354874) · [Harvard faculty page](https://www.read.seas.harvard.edu/~kohler/)

### McGrath

The GNU archive dates Make 3.75 to August 1996. The ChangeLog and per-line history tie the two selected functions to McGrath, including substantial 1995 changes to directory lookup integration and a new debug-control function. A GNU libc alternative was screened out when the file byline credited Miles Bader despite McGrath's role recording the addition. In SystemTap, the historic contributor alias `roland` matches ChangeLog entries naming Roland McGrath and the release .mailmap. All four nominated C++ method spans in the June 2006 source match the October 2006 Debian-preserved original snapshot byte for byte. Three parse as complete supported functions. [GNU archive](https://ftp.gnu.org/gnu/make/) · [GNU Make change](https://github.com/mirror/make/commit/3fb9ebf83fab981420d24865a4076496c2e20d7d) · [SystemTap change](https://sourceware.org/git/?p=systemtap.git;a=commit;h=e38d6504b909da172c5c4a5f8730bcee4bf62389) · [Archived SystemTap source](https://archive.debian.org/debian/pool/main/s/systemtap/systemtap_0.0.20061028.orig.tar.gz)

### Other leads

- Julian Seward's late SpiderMonkey work has dateable, named review, including code-map compression in December 2010. A separate nomination for SpiderMonkey already occupies that program lineage. Its compression change would also confound a comparison to the author's Bzip2 compression utility. [JIT change](https://github.com/mozilla/gecko-dev/commit/c80aa1df6b25da9c5508f9501982582a2a629de6)
- Russ Cox's 1999 Plan 9 graphics presentation establishes period involvement. The review did not localize a qualifying original C project with the required platform/toolchain overlap against his later RE2 work. Search hits for Cox in a reconstructed Linux history included later patches with misleading early metadata. [Cox's presentation index](https://swtch.com/~rsc/)
- Additional source leads included Lucent/Bell Labs contributors, early Unix utilities, GNU tooling, Wesnoth campaign maintenance and late SystemTap contributions. Named commits applying another person's patch, translated material, mechanical moves, parser output and multi-author changes to existing functions were excluded. Some applications have only a few retained functions. That limits interpretation of an absent or apparently persistent feature.
