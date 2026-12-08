# Archived source that names a DDE field

Date: 2026-12-08. Base: `main` at `de8a264`. YARA-X 1.24.0, 89 bundled rules, Linux, Python
3.12, no vendor packs. Direct runs through `scan_bytes` and the CLI with a disposable copy of
`rules/local`; nothing was executed or fetched.

## On the base revision

`heuristic_ooxml_dde` has a byte test beside its field reader: the Office schema address,
`DDE` as a word, and `instrText` or `fldChar`. Since November 26 the test skips text that
does not open with a tag, which cleared `oletools/msodde.py` as a loose file. Bytes that are
not text were still read whole, so the same source inside an archive blocked. The
[backlog](../research/detection-backlog.md) recorded that as a residual. A wrapping check
found it again: each catalog case was scanned alone and inside 21 containers, and one benign
twin changed verdict, `dde_scanner_source` in a tar and in a stored zip.

Scanned on `de8a264` and on this change, default policy:

| Input | `de8a264` | Change |
| --- | --- | --- |
| `oletools/msodde.py` alone (control) | clean | clean |
| `msodde.py` in a tar | block | clean |
| every `oletools/*.py` in a `.tar.gz`, the shape of a source distribution | block (`gzip:0`) | clean |
| the same files in a stored zip | block | clean |
| the same files in a deflated zip, the shape of a wheel (control) | clean | clean |
| the catalog twin `fields.py` in a tar, and in a `.tar.gz` | block | clean |
| `/usr/lib/libreoffice/program/libooxlo.so` | block | advisory (`heuristic_ooxml_altchunk`) |
| `/usr/lib/x86_64-linux-gnu/liborcus-0.18.so.0.0.0` | block | advisory (`heuristic_ooxml_altchunk`) |

The two libraries read and write Word files and hold the element names as tokens.

A Word part with a DDEAUTO field was scanned in 30 arrangements on both revisions: a
transitional and a Strict part, each as written, not well-formed, and with a DOCTYPE; each
loose, in a stored package, in a deflated package, in a tar, and as raw bytes inside a file no
reader opens. All 30 gave the same verdict, incomplete reason, and findings on both: 22
block, and the eight DOCTYPE parts a reader reached stay incomplete (`word field part unread`).

## The change

In `ooxml_structure_findings`, bytes that are not text and do not open with a tag now need a
field element written as a start tag, `_FIELD_TAG`: `<`, an optional prefix and colon, then
`instrText` or `fldChar`, then white space, `/`, or `>`. A part holds such a tag; source that
names the element in a string does not. The rest of the byte test, the field reader, and text
units are as they were.

What it does not clear: an archive of source that writes a field's tags out. A tar of this
repository still blocks, because `samples.py` holds DDE fixtures as written.
`heuristic_ooxml_altchunk` reads the same bytes for `altChunk` and is unchanged, so the two
libraries above keep an advisory.

## Checks

| Check | Result |
| --- | --- |
| `tests/test_office_field_unread.py`, 13 cases added | 47 passed; 8 of the 13 fail on `de8a264`'s `heuristics.py` |
| `docs/verification/check_rule_pairs.py`, one pair added (a tar of a part, a tar of the source) | `rule pairs passed (121 rules)`; on `de8a264`'s `heuristics.py`, `heuristic_ooxml_dde near-miss fired` |
| `docs/research/probe_rule_coverage.py --verify` | `"passed": true`, no failures |
| `docs/research/probe_ooxml_reader_agreement.py` | `MISS 0, wide 3, ok 102`, as on the base |
| Installed files, both revisions | 2,283 archives and packages under `/usr`, `/opt`, `/etc`, `/root`, and the environment (jar, zip, whl, tar, gz, xz, deb, Office and OpenDocument files, under 8 MiB) and the 11 other installed files that hold `instrText` or `fldChar`: 2,294 scanned, 2 changed, the two libraries above. The other 2,292 are the same on both: 2,081 clean, 113 block, 70 incomplete, 28 advisory |
| `_FIELD_TAG` on 4 MiB that holds the three byte strings | random bytes 6 ms; `<` repeated 220 ms (135 ms on an earlier run); `<` and 4,095 name bytes repeated 33 ms; `<a:` repeated 87 ms; `<w:instrTex` repeated 26 ms. One pass, no match |
| Mutation fuzz, 15,000 scans of catalog payloads (bytes changed, cut, repeated; zip members rewritten), base revision | no uncaught exception, no scan past its deadline |
| `scripts/build_conformance.py` | two fixtures added, none moved (84 lines added to the manifest, none changed) |

## The demo pair

`tar_word_dde_part` is a tar of a repository whose unpacked Word template holds a DDEAUTO
field that only echoes a word: `heuristic_ooxml_dde` on the member (`tar:1`) and on the
archive's bytes, a block under every policy on both revisions. Its twin
`tar_dde_scanner_source` is a tar of the catalog's DDE scanner script and a note. It blocks on
`de8a264` and is clean under every policy with the change. The catalog holds 77 pairs and
four unfinished scans, 158 examples.

## Not run

Microsoft Word was not run. No browser is involved. The wrapping check and the fuzz are
synthetic and say nothing about a production error rate. The hosted macOS and Windows suites
run on the pull request.
