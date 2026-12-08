# Three more compression formats, empty paths, and agreement under agent-strict

Date: 2026-12-08. Base: `main` at `a2d276a`. YARA-X 1.24.0, 89 bundled rules, Linux (ext4),
Python 3.12, no vendor packs. Each row was run through the installed `yara-gate` command on
`a2d276a` and on this change, with a disposable rules copy and a disposable `--home`. The
compressed inputs were written by the real tools (`lzip` 1.24.1, `ncompress` 5.0, `xz` writing
`.lzma`) and by Python's `zlib`, around one inert sentence the phrase rule reads.
These are the three items the [control-plane record](2026-12-08-control-plane-fixes.md) left
for the maintainer.

## Observed

| Input | `a2d276a` | Change |
| --- | --- | --- |
| the sentence as text (control) | advisory, 1 finding | the same |
| the sentence in `.lz`, in a two-member `.lz`, in `.lzma`, in `.tlz`, in a zlib stream | clean, exit 0: the compressed bytes were the only unit | advisory, the finding at `lzip:0`, `lzma:0`, or `zlib:0` |
| the sentence in `.Z` (Unix compress) | clean, exit 0 | incomplete, `unsupported archive`, exit 2 |
| `.lz` with a CRC of other data, cut in its trailer, cut in its stream, or followed by `LZIP\x07` | clean | incomplete, `archive unreadable or encrypted`; `lzip -dc` exits 2 on each |
| `.lz` followed by other bytes | clean | advisory; `lzip -dc` exits 0 and ignores them |
| `.lzma` cut in its stream | clean | incomplete; `xz --format=lzma -dc` exits 1 |
| a zlib stream cut before its checksum | clean | clean: read as its bytes, as before (see below) |
| `x^2 + y^2 = z^2 …` as text | clean | clean |
| 200 MB of zeros as `.lz` (28 KB) and as zlib (204 KB) | clean | incomplete, `archive member exceeds 100MB`, under a second each |
| `scan ""` in a folder that holds `eicar.com` | the folder was scanned: block, exit 1 | `incomplete: empty path`, exit 2; the paths after it still scan |
| `scan README.md --home ""` | a gate (`inbox/`, `quarantine/`, `clean/`, `blocked/`, `reports/`) made in the working directory, exit 0 | `Invalid value for '--home': empty path`, exit 2; nothing written |
| `held`, `rescan`, `watch`, `hunt --scope`, `rules install --rules`, `conform --export`, each with `""` | read the working directory as the path | the same refusal, exit 2 |
| `conform --agreement - --policy agent-strict`, two lines | `fixture was not scanned` for each, exit 2 | `same` for each (the hidden-HTML file held, the plain note admitted), exit 0 |

## Header tests, measured before they were written

- **`.lzma`** has no magic. A first header test (properties under 225, a dictionary of 2^n or
  2^n + 2^(n-1), a plausible size) matched 495 of the 157,511 files under `/usr`, `/etc`,
  `/opt`, and `/root/.cache`: Chromium's locale `.pak` files, whose first bytes read as
  properties 5. liblzma refuses those properties (lc 5, and lc + lp may be at most 4), and the
  range coder's first byte is always 0. With both checks, 0 of the 157,511 files match, and
  the file `xz` writes still does. A header that passes and does not decode is incomplete, as
  a corrupt `.xz` is.
- **lzip** is `LZIP`, version 1, and a dictionary byte of 4 KiB to 512 MiB. 0 installed files.
- **Unix compress** is `\x1f\x9d` and a flag byte with its reserved bits clear and 9 to 16
  bits a code. 0 installed files. The standard library has no LZW reader, and zstd and LZ4
  are not opened either, so it joins them as `unsupported archive`.
- **zlib** has a 2-byte header that text can carry: `x^`, `HK`, and `H\r` pass its checksum.
  120,000 samples of Python source lines behind each valid header were inflated: none reached
  the stream's end, 2.8% ran out of bytes without an error, and 0.3% of all gave some output.
  So a stream is opened only when it inflates through its Adler-32; one cut short cannot be
  told from text and is read as its bytes, as before. 0 installed files begin with a zlib
  header.
- A dictionary claim of 4 GiB in a `.lzma` header decoded in 11 MB of resident memory:
  liblzma allocates the dictionary lazily.

## The change

- `content.py`: `archive_kind` returns `lzip`, `lzma`, and `zlib` for the tests above. A table
  of single-stream readers (`_STREAMS`) replaces the gzip/xz/bzip2 branches: `.lzma` is
  `lzma.LZMAFile` in `FORMAT_ALONE`; lzip is `_Lzip`, which reads each member with a raw LZMA1
  decoder (lc 3, lp 0, pb 2, the dictionary its header codes) and checks the CRC-32 and size
  in its trailer; zlib is `_Inflate` with zlib's own window bits. Each is one container level
  under the shared size, count, and deadline checks. `.Z` is a pattern in
  `_UNSUPPORTED_PATTERN`.
- `cli.py`: every option that takes a path parses it through `_path`, which refuses an empty
  value as a usage error (exit 2), and `scan` reports an empty positional path as `incomplete:
  empty path` and goes on to the next.
- `conform.py`: an agreement line under a policy the manifest does not record (`agent-strict`)
  has its fixture scanned under that policy, once the bundled pass has scanned that fixture.
  The manifest and its three policies are unchanged.

## Checks

- `tests/test_compressed_streams.py`: each format, the damaged lzip and `.lzma` cases, the cut
  zlib stream, `x^` text, and `.Z`. Its lzip writer was checked with `lzip -tv` and `lzip -dc`
  (byte-identical output) for one and two members.
- `tests/test_cli.py`: the empty positional path, and every path option of every command,
  found from the command signatures, refusing `""`. With the parser removed from `held
  --home`, that test fails (`assert 0 == 2`).
- `tests/test_conform.py`: the agreement under `agent-strict`; on `a2d276a`'s `conform.py` it
  fails with exit 2.
- `docs/research/probe_detection_gaps.py --verify`: six new G6 cases (lzip, `.lzma`, and
  zlib of the phrase, a corrupt lzip, `x^` text, `.Z`), exit 0. `probe_rule_coverage.py
  --verify`: exit 0. `yara-gate conform`: pass, 159 fixtures, 477 checks, nothing moved.

## Installed archives on both revisions

The same script scanned every `.zip`, `.whl`, `.jar`, `.egg`, `.gz`, `.tgz`, `.xz`, `.bz2`,
`.deb`, `.tar`, `.docx`, `.xlsx`, `.pptx`, `.odt`, `.epub`, and `.nupkg` of at most 20 MiB under
`/usr`, `/opt`, `/root/.cache`, and the project's virtual environment with `scan_bytes`, once
importing `a2d276a`'s package and once this change's, with the same bundled rules. 1,938
files; 1,936 installed ones gave the same verdict, rule ids, and unit count on both.

The other two were written for the run: a git repository whose second commit deletes a note
holding the phrase, as a `.zip` and as a `.tar.gz` of its working tree and `.git`. Each was
clean and is now advisory (`agent_prompt_injection_phrases`): git stores each loose object as a
zlib stream, so the deleted note is read from history, five more units each. `git show` gives
anyone with the archive that text. A zipped repository whose history quotes an attack phrase,
such as this one's, is held under `agent-ingest` where it was not before.

## Found and left

- A zlib stream cut before its checksum is read as its bytes (above). `zlib-flate` prints what
  it decoded before it fails; Python's `zlib.decompress` raises.
- `.lzma` followed by other bytes is opened and scanned; `xz --format=lzma -dc` prints the data
  and then exits 1.
