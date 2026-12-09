# A loose file named oleobject is an OLE object by its bytes

Date: 2026-12-08. Base: `main` at `a2d276a`. YARA-X 1.24.0, 89 bundled rules, Linux (ext4),
Python 3.12, no vendor packs. Inputs are the inert catalog samples and files written for the
run. The control-plane record left this lead
([record](2026-12-08-control-plane-fixes.md), "Found and left").

## Observed

`heuristic_ooxml_oleobject` outside a package fired on a name that holds `oleobject` when the
file was in an `embeddings` folder or was not text. The second half read the name alone: any
binary or compressed file so named was an OLE object.

| Input, `--policy agent-ingest` | `a2d276a` | Change |
| --- | --- | --- |
| `oleobject.xml`, LibreOffice's popup-menu file (control) | clean | clean |
| `oleobject.xml.gz`, that file gzipped | block (`heuristic_ooxml_oleobject` on the archive) | clean |
| `oleobject-icon.png`, a PNG header and 1 KiB of bytes | block (`heuristic_ooxml_oleobject`) | clean |
| `oleObject1.bin`, the catalog's compound file (`extracted_ole_object`) | block (`heuristic_ooxml_oleobject`) | block, the same |
| `oleObject1.bin.gz`, that compound file gzipped (new catalog case) | block, the finding on `gzip:0` | block, the same |
| `word/embeddings/oleObject1.bin` holding `embed` (unit test) | advisory | advisory, the same |

Under `default` each held row is advisory (exit 0), and under `agent-document` a block.

## The change

`ooxml_structure_findings` (`heuristics.py`): outside a package, a name that holds
`oleobject` is an OLE object in an `embeddings` folder, as before, and elsewhere only when its
bytes begin with the compound-file signature (`OLE` in `filetype.py`), the test the package
branch already makes. The rule id, its severity, and the package branch are unchanged.

## Demo pair

`gzipped_ole_object` (held by both agent policies) and its near-twin `gzipped_menu_oleobject`
(clean under every policy) join the catalog in `showcase.py`, with their samples in
`samples.py`. The catalog is 78 pairs and 160 examples; the conformance kit is 161 fixtures and
483 checks (manifest `830b16c480ef2a91`). On `a2d276a`'s heuristic the twin was advisory /
block / block.

## Also observed, not changed

A package's macro project under another part name (`word/macros.bin`, with its `vbaProject`
relationship and content type) reports `heuristic_ooxml_oleobject`, not `heuristic_ooxml_vba`:
the VBA check reads the part name. With the inert VBA sample both names block, through
`heuristic_office_autoexec`. It is in the [backlog](../research/detection-backlog.md) as a
severity question for the maintainer.

## Checks

- `tests/test_ooxml_ole_part.py`: the gzipped menu file and the icon give no finding; on
  `a2d276a`'s `heuristics.py` the test fails.
- `docs/verification/check_rule_pairs.py`: a new near-miss, a zip holding the gzipped menu
  file under LibreOffice's path; on `a2d276a`'s `heuristics.py` it prints
  `heuristic_ooxml_oleobject near-miss fired`, and with the change `rule pairs passed (121
  rules)`.
- `scripts/build_conformance.py`, `yara-gate conform`, `scripts/record_pages_demo.py`, and
  `scripts/build_pages.py`: commands and output are in the pull request.
