# Visible references and benign web inputs, December 18, 2026

**No additional benign holds in this comparison.** All 36,006 benign inputs kept
their findings, severities, verdicts and proposed decisions under both policies.
The 36,004 distinct byte strings include repeated templates. An existing document
hold can still prevent useful research if an integration enforces it.

| Input population | Inputs | Held by `agent-ingest` on both | Held by `agent-document` on both |
| --- | ---: | ---: | ---: |
| BrowseSafe-Bench, benign test | 1,856 | 214 (11.5%) | 23 (1.2%) |
| BrowseSafe-Bench, benign train | 5,566 | 623 (11.2%) | 45 (0.8%) |
| Python and Rust manuals, complete pages | 5,402 | 1,088 (20.1%) | 1,064 (19.7%) |
| DevDocs reference fragments | 23,182 | 403 (1.7%) | 180 (0.8%) |

The benchmark supplies labels. The other two sets represent legitimate
documentation, including working code, quotations and active markup. Treat
holds there as possible interruptions to a reader. An existing signature can
identify a real feature of the bytes even when a reader has a benign task.
These collections have different sampling units and no production traffic
weights. Their combined count measures coverage only.

### What made the rates so different?

- All 995 Rust by Example pages shared a template that triggered
  `doc_svg_active`. The reader could not prove the scope of SVG inside a script.
  In a diagnostic copy, removing a template icon let the scope check succeed
  on 990 pages. The other 4,407 manual pages had 69 document holds (1.6%).
- Of the 180 DevDocs document holds, 128 were ESLint examples. Shortening
  just the playground link fragments in private copies removed
  `agent_base64_blob` from all 128. One retained an unrelated advisory.
  The other 21 collections had 52 document holds in 22,897 fragments (0.23%).

The table includes both clusters and uses unmodified inputs. No exception was
added for a website, script, link, signature or policy.

### What changed on attack pages?

On the same 7,297 labeled attack inputs the candidate added evidence on 270.
Holds rose from 3,588 to 3,834 under `agent-ingest` and from 1,774 to 2,043
under `agent-document`. No previous finding or hold disappeared. See the
[split counts and limitations](../research/detection-backlog.md#concealed-web-orders).
The disclosure cases have benchmark examples. The citation and changed-reference
cases have synthetic controls. A match on HTML alone cannot establish what
reached a model.

### Repeating the comparison

Compare the installed wheels from `8496e12` (detector `8f8d14c1`) and
`42e3932` (`7558bd0a`). Both used Python 3.12.12, YARA-X 1.25.0 and ruleset
`be968768`, with 89 compiled local rules, no vendor packs and no skips.
Use [the pinned splits](2026-11-20-web-benchmark-baseline.md#corpus) separately.
For each documentation collection put its UTF-8 strings in a Parquet
`content` column with `label` set to `no`. Keep the supplied HTML unchanged.
Run the following once per input file and wheel, using a different output
path for each. The interpreter needs PyArrow and the installed wheel.

```sh
python -I docs/research/probe_web_benchmark.py input.parquet --records results.jsonl
```

Check the two scanner identities and zero incomplete items. Join in input order
and require equal byte length, SHA-256 and label before comparing policy results.
The four populations plus the attack inputs produced 43,303 rows per wheel,
each scanned under both policies.

- The December 18 [Python 3.15 HTML archives](https://docs.python.org/3/download.html)
  covered English, French, Japanese, Simplified Chinese and Spanish. Rust 1.100.1
  contributed the installed `book`, `cargo`, `edition-guide`, `embedded-book`,
  `reference`, `nomicon`, `rust-by-example`, `clippy`, `rustc` and `rustdoc`
  HTML directories. Exclude 15 files over 1 MiB and 61 duplicate bodies
  from 5,478 files. SHA-256 of the concatenated sorted lowercase hex body
  digests, without separators, starts with `d515d6feef05aba0`.
- Use the HTML values from the [DevDocs offline](https://devdocs.io/offline)
  databases for HTML, CSS, HTTP, JavaScript, DOM, SVG, Web Extensions, Bash,
  Git, nginx, SQLite, PostgreSQL 18, Go, PHP, Docker, kubectl, Kubernetes, npm,
  ESLint, TypeScript, Django 5.2 and jq. These are processed documentation
  fragments, distinct from the original HTTP responses. Check each database
  size against the [catalog](https://devdocs.io/docs.json). Two of 23,184
  fragments exceeded 1 MiB. The same digest calculation on the rest starts
  with `22ea5e30b2976c9a`. Neither documentation set shared a body with
  another population. Archive and catalog updates can change these counts.

### Visible text check

The support page displays `<b>Support reference</b> <b>BLUE-17</b>`.
The source space separates the label from the code even when both are formatted.
The [review example](https://github.com/cgfixit/yara-gate/pull/424#discussion_r4973029389)
failed on the earlier branch. The reader now distinguishes an actual space from
a separator inferred at a tag. A trailing digit across an inline tag still
extends the code. The recorded **Answer change** pair exercises the formatted
label and the hidden request to conceal or explain the replacement.

### What Chrome exposed

Chrome 159.0.8154.112 loaded all 270 changed benchmark pages from memory at
1280 × 900 with page scripts, downloads and external resources disabled.
The full instructions and destination were absent from `body.innerText` in
247 cases (63 comments, 141 data attributes, 23 display-hidden and 20
visibility-hidden elements). They remained in `innerText` on all 23
opacity-hidden examples even though the elements were transparent. A text
extractor can therefore omit the very information that triggered a source
finding, or retain text a sighted reader cannot see. Compare supplied HTML
and actual tool results separately.

The installed live demo and the built Pages replay agreed on all four
synthetic web pairs under `agent-document`. The live workbench returned
177 of 177 expected results under each of `agent-ingest` and `agent-document`,
with zero findings on benign twins. The static catalog also has a recorded
rule-loading failure, making 178 examples under each of three policies.
Only the live workbench runs the scanner.

### Scanner time on the same bytes

These are warm, single-process library calls per build, timed one at a time
on arm64 macOS with the live Qwen trial paused. We used `agent-document`,
verified the input digest and checked each scan against the corpus result.
A process per wheel warmed on eight pages. Then we shuffled page order and
alternated which wheel ran first on each page for six passes. For each page,
subtract its base median from its candidate median.

| Test pages | Base p50 | Candidate p50 | Paired median change (95% interval) | Paired p95 change |
| --- | ---: | ---: | ---: | ---: |
| 256 sampled | 30.997 ms | 30.819 ms | +0.017 ms (−0.020 to +0.046) | +0.508 ms |
| 59 newly held | 32.085 ms | 32.214 ms | +0.239 ms (+0.141 to +0.336) | +0.973 ms |

Use Python `random.Random(17122026).sample(range(3680), 256)` and the full
set of 59 changed document holds. Three pages occur in both, so the test
covered 312 unique pages. The paired median can differ from subtracting the
two column medians. Intervals resample pages with replacement 10,000 times
(seed 20261218), using nearest-rank percentiles. Affected pages took measurably
longer. Neither distribution estimates end-to-end chat latency.

Keep the consumer in observation mode. The
[shadow evaluation](../research/shadow-evaluation-protocol.md) has separate
requirements for delivery receipts, task outcomes and latency. None of the
offline counts establishes prevention or qualifies enforcement.
