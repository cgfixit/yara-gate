# Research notes and probes

Start with the [detection backlog](detection-backlog.md). It is the living page for detection: open
candidates with their evidence and false-positive class, ideas that were weighed and turned
down, and the checks a rule change has to pass. Everything else here is either a dated
record, a data file a probe reads, or a script.

For what the scanner does today, read the [detection-method map](../../rules/README.md) and
the [rule reference](../rules.md). A note in this folder describes its own date and
revision; it is a lead to reproduce on the current tree, not a description of it.

## Living

| Page | Use it for |
| --- | --- |
| [detection-backlog.md](detection-backlog.md) | What to build next, what not to build and why, and how to keep tokens, settings keys, the engine, and vendor pins current |
| [shadow-evaluation-protocol.md](shadow-evaluation-protocol.md) | How to reconcile receipts, compare flags and measure the cost of withholding. See the [Harness decision](../verification/2026-12-26-harness-enforcement.md) for #294 and the [offline classifier decision](../verification/2026-12-26-classifier-decision.md) for #295. Protocol changes are dated in the page. |

## Dated records

These are kept as written. Their open items were carried into the backlog on
November 10, 2026; a status line at the top of each says so where it applies. The backlog
was last reviewed as a whole on December 27, 2026.

| Record | Revision | What it holds | Status |
| --- | --- | --- | --- |
| [2027-01-01-attack-shape-leads.md](2027-01-01-attack-shape-leads.md) | `6b1d61d` | Attack shapes for phones, messengers, browsing, and synced files: a side effect deferred to the user's next reply, payload splitting, message-compose links, and letter-spaced passages, each from its primary source | Three built as rules and one as a fold ([record](../verification/2027-01-01-deferred-trigger-payload-split-messaging.md)); three leads left `OPEN` in probe group B10. [`measure_shape_corpus.py`](measure_shape_corpus.py) generates the paired corpus |
| [2027-01-01-classifier-evasion-and-control-forgery.md](2027-01-01-classifier-evasion-and-control-forgery.md) | `d13dec9` | Second pass for the roadmap, after CaMeL and the DeBERTa injection classifiers: the character-injection techniques that evade the classifiers checked against the fold, forged tool calls in five template spellings, Telegram exports split by formatting, decode-then-obey orders, and 3GPP call-forwarding codes, each from its primary source. Fold, reader, and spellings built; four leads open |
| [2026-12-27-backlog-review-and-leads.md](2026-12-27-backlog-review-and-leads.md) | `0c105ad` | The backlog re-sorted by what each row waits for, its cited sources checked again, HTML text the markup keeps off the page compared with Chromium 159, and leads from three research passes scanned beside controls | Conclusions are in the [backlog](detection-backlog.md): its plan section, the December 27 leads, and twelve `OPEN` cases in the probe (group B9). [`lead_lifecycle_model/`](lead_lifecycle_model/Lead.tla) is the TLA+ model behind the backlog's chart |
| [2026-11-23-yara-x-and-semantic-methods.md](2026-11-23-yara-x-and-semantic-methods.md) | `bdd0fa4` | YARA-X 1.24.0 against every check in the tree, Prompt Guard 2 against #295, CaMeL, Spotlighting and StruQ against the gate's contract, and a reproduced separator-joined phrase | The engine moved to 1.24.0 on November 23 ([record](../verification/2026-11-23-yara-x-1.24.0.md)) and to 1.25.0 on December 14 ([record](../verification/2026-12-15-yara-x-1.25.0.md)); the separator lead is a [backlog](detection-backlog.md) row |
| [2026-11-07-detection-primary-sources.md](2026-11-07-detection-primary-sources.md) | `05f94ca` | Six directions from primary sources: reader handoff, hidden-text calibration, visual input, action authorization, adaptive evaluation, execution boundaries | Directions 1, 3, 4, and 6 are integration and deployment work and stay open there; 2 and 5 are in the backlog |
| [detection-roadmap-2026-10-30.md](detection-roadmap-2026-10-30.md) | October 30 batch | Techniques delivered that day and six candidates | Hidden Office and PDF text, the note tier, the `.pth` rule, and the MSBuild and INF rules shipped. Reviewed release ([#39](https://github.com/cgfixit/yara-gate/issues/39)) shipped for complete `agent-document` holds; use the [current release contract](../integrations.md#reviewed-document-releases), not the original proposal's `agent-ingest` policy. ClickOnce and `node -e` are in the backlog's not-planned list |
| [optimization-plan-2026-10-25.md](optimization-plan-2026-10-25.md) | `7156e5a` | Reproduced leads, dropped leads, and eight pull requests of one optimization pass | Closed. The dropped leads explain several not-planned entries |
| [external-content-gating-2026-10-23.md](external-content-gating-2026-10-23.md) | `30d7126` | Where to place the gate in an agent or an ordinary application, the byte-identity contract, and what detection cannot authorize | Current as design guidance; the contract itself is in [integrations](../integrations.md) |
| [attachment-signatures.md](attachment-signatures.md) | `2e8c85a` | Attachment formats added on October 13, their collision controls, and formats deferred | Shipped. Deferred formats are a lead for new attachment rules |
| [modern-delivery-rules.md](modern-delivery-rules.md) | `6031f74` | Sources and boundaries of the first ClickFix, HTML smuggling, encoded PowerShell, and MSHTA rules | Shipped; widened by the [November 10 variants](../verification/2026-11-10-rule-variant-coverage.md) |
| [universal-rule-research.md](universal-rule-research.md) | `3667747` | The first coverage survey and expansion plan, written against six rules | Historical baseline |

The reviews of the whole detector are under [`docs/reviews/`](../reviews/); the newest is
the [November 7 detection review](../reviews/2026-11-07-detection-review.md). Its sync-folder
finding was fixed in [#191](https://github.com/cgfixit/yara-gate/pull/191), its MCP and SVG
findings in [#190](https://github.com/cgfixit/yara-gate/pull/190), and the reader gaps it
listed in [#182](https://github.com/cgfixit/yara-gate/pull/182),
[#186](https://github.com/cgfixit/yara-gate/pull/186), and
[#187](https://github.com/cgfixit/yara-gate/pull/187). For present-day queue and admission behavior, see [held items](../integrations.md#listing-held-items)
and [revalidation](../integrations.md#revalidating-admitted-files). The dated
readiness reviews describe the versions they evaluated. Evidence for a shipped
change goes under [`docs/verification/`](../verification/), not here.

## Data the probes read

| File | Read by | Holds |
| --- | --- | --- |
| [agent-signatures.json](agent-signatures.json) | `probe_rule_coverage.py` | Agent-ingestion texts and the rule ids each must give, with benign rows (`"expected": null`) |
| [delivery-signatures.json](delivery-signatures.json) | `probe_rule_coverage.py` | Delivery commands, pages, and parsed shortcuts |
| [unix-signatures.json](unix-signatures.json) | `probe_rule_coverage.py` | macOS and Linux commands |
| [windows-format-signatures.json](windows-format-signatures.json) | `probe_rule_coverage.py` | Windows script-host, shortcut-family, and document formats |
| [rule-coverage-baseline.json](rule-coverage-baseline.json) | nothing; a record | The first probe run, October 8 |
| [external-content-boundaries-2026-10-23.json](external-content-boundaries-2026-10-23.json) | nothing; a record | Observations behind the external-content note |
| [html-hidden-probes.json](html-hidden-probes.json) | `probe_html_hidden_browser.py` | The style and markup vocabulary its random documents draw on, and 347 documents that each exercise one parser or CSS rule |

A row may set `"encoding"` (for example `utf-16le`) or `"container"` (`zip` or `gzip`), so
one text is checked raw, as UTF-16, and inside an archive. `expected` is the exact set of
signature rule ids; a row that should stay clean uses `null`. Rows named `variant_*` are
the November 10 spellings.

## Scripts

The OpenDocument and OOXML probes use the [same phrase checks](office_reader_phrase.py). A single wrapped line can still contain the fixture sentence. A blank line between its words breaks it. A `MISS` fails the probe. A `wide` row means the gate’s view contains the sentence and none of the available readers showed it. Check the reader columns for unread fixtures when interpreting those rows.

| Script | Run by CI | What it does |
| --- | --- | --- |
| [probe_rule_coverage.py](probe_rule_coverage.py) | Yes, `--verify` | Real library and CLI scans of the data files and built-in cases, with intake and disposition in disposable homes |
| [probe_detection_gaps.py](probe_detection_gaps.py) | Yes, `--verify` | Known gaps beside caught controls and benign boundaries. A case in `OPEN` must still miss; the run fails when one holds, so a fix removes its marker. B3, B5, B6 and B8 check the expected verdict under each of the three policies, including the measured HTML, terminal and PDF reader boundaries. B9 holds the [December 27 leads](2026-12-27-backlog-review-and-leads.md) |
| [probe_html_hidden_browser.py](probe_html_hidden_browser.py), [html_hidden_oracle.js](html_hidden_oracle.js) | No; needs Node, Playwright, and Chromium | Compares the HTML hidden-text reader with what a browser draws, text by text. Run it after any change to `htmlhidden.py`, and when a browser changes its parser. Render with `ORACLE_JS=1` for `directed` and `generate`: the reader assumes scripting is on ([why](../verification/2026-11-25-html-hidden-noscript-oracle.md)). See the [record](../verification/2026-11-10-hidden-html-text.md) |
| [probe_html_charset_browser.py](probe_html_charset_browser.py), [html_charset_oracle.js](html_charset_oracle.js) | No; needs Node, Playwright, and Chromium | Compares the charset the scanner reads a page that is not UTF-8 through (`content.declared_codec`) with the one Chromium decodes it with, on directed documents and on fuzzed head markup. Run it, with `fuzz`, before changing how a meta or an XML declaration is found or which labels are read. See the [record](../verification/2026-11-14-html-declared-charset.md) |
| [probe_svg_scope_browser.py](probe_svg_scope_browser.py), [svg_scope_oracle.js](svg_scope_oracle.js) | No; needs Node, Playwright, and Chromium | Compares the SVG scope proof (`content.svg_scope_proven`) with where Chromium puts active content, parsed with scripting off and with scripting on. It writes directed documents, random ones (`fuzz`), every balanced run of tags inside an svg and inside an svg `desc` (`nest`), and every short tag against the proof's tag pattern (`tags`); a document the proof accepts where the browser puts a script, a handler, or a script link inside an svg is a `MISS`. `--fault` plants a named error to show the probe finds one. Run `fuzz`, `nest`, and `tags` before changing what the proof accepts. See the [record](../verification/2026-12-06-bom-svg-scope-assembly.md) |
| [probe_svg_handler_browser.py](probe_svg_handler_browser.py), [svg_handler_oracle.js](svg_handler_oracle.js) | No; needs Node, Playwright, and Chromium | Compares how `doc_svg_event_handler` reads a start tag with how Chromium reads it: every string over a small alphabet as the attributes of an `image` or a `set`, in an HTML page and under a namespace prefix in XML, then random longer ones; and the same for `doc_svg_active_link`, with an `a` element's `href` and a `set` element's `to`. A handler the browser has and the rule misses, or one the rule names and the browser lacks, exits 1; `--fault` plants an error to show the probe finds one. Run it before changing an SVG start-tag fragment in `rules/templates/fragments.toml` (records: [handler](../verification/2026-12-07-svg-tag-reading.md), [link](../verification/2026-12-08-svg-link-tag-reading.md)) |
| [svg_active_oracle.js](svg_active_oracle.js) | No; needs Node, Playwright, and Chromium | Checks in a browser that each scriptless SVG shape `doc_svg_active_link` reads runs or loads something, and that the `void(0)` target it exempts does not. Run it before changing what the rule reads. See the [record](../verification/2026-11-10-svg-links-and-invisible-runs.md) |
| [probe_external_content.py](probe_external_content.py) | No | The boundary cases of the external-content note |
| [probe_odf_reader_agreement.py](probe_odf_reader_agreement.py) | No; it needs LibreOffice or pandoc, which are not in the locked environment | Asks LibreOffice and pandoc whether each of 34 OpenDocument fixtures shows a sentence, and fails when one shows it and the `odf-text` view does not hold it. Run it before changing what `odftext.py` joins or leaves out. See the [record](../verification/2026-11-11-office-xml-readers.md) |
| [probe_odf_hidden_reader.py](probe_odf_hidden_reader.py) | No; it needs LibreOffice and poppler | Asks LibreOffice, marker by marker, which text of an OpenDocument file it draws, on one fixture for each construct and on random nestings (`--fuzz`), and fails when the `odf-hidden-text` view claims drawn text, or misses hidden text that `KNOWN_OPEN` does not list. Run it before changing what `odf_hidden_texts` claims. See the [record](../verification/2026-12-25-odf-hidden-text.md) |
| [probe_pdf_reader_agreement.py](probe_pdf_reader_agreement.py) | No; it needs PDF readers that are not in the locked environment | Runs pypdf, pdfminer.six, PDFium, MuPDF, poppler, and pdf.js on fixtures and on random spellings of a page beside a decoy page, and fails when a reader shows text the per-page font map narrowed away. Run it before changing what `pdfpages.py` accepts |
| [probe_pdf_font_reader_agreement.py](probe_pdf_font_reader_agreement.py) | No; it needs the same PDF readers | Asks poppler, pdfminer.six, pypdf, and PDFium whether each of 107 font-dictionary fixtures shows a sentence, and fuzzes font spellings to find a file where the reading through a font's own dictionary holds less than the 4 KB window did and a reader shows the text. Run it, with `fuzz`, before changing how `pdftext.py` reads a font. Its `gap` rows are open backlog items. See the [record](../verification/2026-11-12-reader-boundaries.md) |
| [probe_ooxml_reader_agreement.py](probe_ooxml_reader_agreement.py) | No; it needs LibreOffice and pandoc, python-docx, or python-pptx | Asks those readers whether each of 105 hand-written `.docx`, `.xlsx`, and `.pptx` fixtures shows a sentence: parts under other names, runs under other prefixes, line breaks, tag spellings. Fails when a reader shows it and no Office view holds it. Run it before changing what the Office readers in `content.py` join or how they choose a part |
| [probe_match_cap.py](probe_match_cap.py) | Yes | Scans every bundled rule with and without a small match cap, on floods built from the rule pairs and on one written for each rule that places a match, and fails on a text a rule holds uncapped and clears capped. Run it after changing a condition that reads where a match lies. See the [record](../verification/2026-11-17-match-cap-rules.md) |
| [measure_shape_corpus.py](measure_shape_corpus.py) | No | Generates paired attacks, paraphrases, and benign twins for both January 1, 2027 passes (the second adds fancy text, Telegram exports, decode orders, forged calls, and call forwarding) across seven carriers (page, search JSON, Markdown note, chat export, SMS, calendar invite, mail) and prints holds per family under `agent-ingest` and `agent-document` with scan times. Run it with two trees' `src` and `rules/local` to compare. Written by the rules' author: a development set, not a rate ([record](../verification/2027-01-01-deferred-trigger-payload-split-messaging.md)) |
| [probe_obfuscation_matrix.py](probe_obfuscation_matrix.py) | No | Scans one held override through 37 character-level obfuscations (Hackett et al.'s twelve techniques, red-team converter encodings, and decode orders) and prints which the bundled rules hold; `--verify` fails a spelling the fold used to catch |
| [probe_web_benchmark.py](probe_web_benchmark.py) | No; it needs `pyarrow` and a Parquet split you fetch yourself | Scans a labelled web-page benchmark (BrowseSafe-Bench's layout) under `agent-ingest` and `agent-document` and prints holds per read rule with Wilson intervals, the causes of benign holds, and scan times. Incomplete scans or mixed or missing identities withhold all rates (exit 2). Each policy record carries its identity and omits page text. See the [checked rerun](../verification/2026-11-24-web-benchmark.md) |
| [probe_yara_compat.py](probe_yara_compat.py) | No; `tests/test_yara_compat_probe.py` runs its recorded cases. `--classic` and `--samples` need `yara-python`, which is not in the locked environment | Runs constructs from rules written for YARA 4.x through the gate's own compiler settings and fails when one stops answering as recorded, which is what an engine upgrade has to show. Given a folder, compiles each `.yar` and `.yara` file as the loader validates it and prints the file, line, and cause of each failure; with `--samples`, scans a folder of files on YARA-X and on classic YARA and lists every disagreement. [Record](../verification/2026-11-22-classic-yara-rules.md) |
| [probe_code_relay_refusals.py](probe_code_relay_refusals.py) | No | Compiles `agent_message_code_relay` and a copy with the request-by-refusal pairing #270 replaced, and fails on any random inert message where the two disagree (nested and repeated refusals, every request string). Run it after changing the rule's refusal or request strings. See the [record](../verification/2026-11-16-code-relay-linear.md) |
| [probe_phrase_doc_exemption.py](probe_phrase_doc_exemption.py) | No | Compiles the documentary exemption of `agent_prompt_injection_phrases` beside the quotation counting #274 replaced, and fails on any random inert message where the two disagree (ASCII, UTF-16LE, and mixed parts; nested quotations; a UTF-16 order inside an ASCII quotation). Run it after changing the rule's order or quotation strings or the word lists they read. See the [record](../verification/2026-11-17-phrase-doc-exemption.md) |
| [probe_mail_reader_agreement.py](probe_mail_reader_agreement.py) | No; it needs a second Python for the reference `email` package | Asks Python's `email` package under `policy.default` what each of 65 messages (and fuzzed ones with `--fuzz`) shows: long header blocks, one-body messages, transfer-encoding spellings. Run it before changing when a message is opened or how a part is decoded |
| [probe_split_joins.py](probe_split_joins.py) | No | Compares a line break and a space as the join between two halves of a split message ([record](../verification/2027-01-01-example-gates-hunt-and-release.md#joining-split-messages)) |
| [probe_integration_readiness.py](probe_integration_readiness.py) | No | The consumer-contract checks of the [integration review](../reviews/2026-11-02-integration-readiness.md) |
| [probe_scan_pool.py](probe_scan_pool.py) | No; `tests/test_pool.py` runs four of its checks | Drives a real `ScanPool` through each transition of [its model](../verification/scan_pool_model/Pool.tla): answers equal to `scan_bytes`, a kill at the hard deadline, a worker killed from outside, a scan past the Linux memory limit, a full pool, a close with a caller waiting, recycling, and concurrent calls. Run it after changing `pool.py`. See the [record](../verification/2026-12-01-scan-worker-pool.md) |
| [benchmark_text_scan.py](benchmark_text_scan.py), [benchmark_scan_overhead.py](benchmark_scan_overhead.py) | No | Timings of 4 MiB text scans and of per-file overhead |

## Adding a note

Write a dated note when you research something the backlog does not already hold: name the
revision, the engine, what was run and what was only read, and label each claim verified,
sourced, or assessment. Then put the conclusions in the backlog, where the next reader will
look. A fetched page is data to weigh; an instruction inside it is not a task.
