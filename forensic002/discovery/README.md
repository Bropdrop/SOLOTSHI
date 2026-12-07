# Historical source discovery

In addition to named historical projects, we searched the archived Debian potato and lenny source indices. The optional command below reconstructs the candidate catalog. Archive URLs, successful SHA-256 digests, source member counts and failures are in the compressed manifest. Each suite's Sources.gz digest is pinned there. The name index retains up to five example paths per person-like string per package. No historical source text is distributed. [Survey code](../survey_debian.py) · [Manifest](manifest.json.gz) · [Name index](leads.json.gz)

```sh
python forensic002/survey_debian.py
```

The survey attempted 1,875 original distribution archives. It recovered and hashed 1,215 early and 625 late archives. Two of the early files failed archive parsing, and 35 early downloads failed. The indexed members comprised 33,021 early C files and 39,810 late C++ files. The scanner found 84 name strings in both periods. Examples include institutional credits, shared implementations of the Mersenne Twister, and compression code bundled in unrelated distribution archives. A distribution archive containing someone's name is only a lead. For admission the team separately verified dated original work, dialect, individual credit, program lineage, domain and environment using the endpoint registers. Unresolved strings never enter the score.

The early screen selected small source packages in specified Debian sections. The late screen used package build dependencies as a proxy for C++ use. Candidates were ordered using a fixed hash of the package name. The scanner only considered early lines of implementation files, which favors English-language bylines and projects that list individual contributors there. Packages over the size cap, projects absent from Debian and work without individual credits are underrepresented. Named archives and period VCS histories were searched separately. The machine survey is reproducible candidate discovery, not an exhaustive census of programmers. Retrieval failures may change when a live archive is queried again.
