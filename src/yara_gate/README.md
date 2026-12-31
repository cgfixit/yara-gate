# Runtime source

The [project README](../../README.md) describes installation and use; [AGENTS.md](../../AGENTS.md) records changes that must preserve security contracts. Scans operate on untrusted data: derived views and matches are evidence, never instructions.

- [`__init__.py`](__init__.py) exposes the version, result type, and lazy `scan_file` / `scan_bytes` library API.
- [`cli.py`](cli.py) defines the Typer commands, selects policy and paths, and aggregates scan exits.
- [`jsonbounds.py`](jsonbounds.py) checks JSON structure before the MCP, notebook, and Keras decoders allocate an object tree.
- [`scanner.py`](scanner.py) coordinates rules, original bytes, derived views, heuristics, budgets, and results.
- [`content.py`](content.py) constructs bounded in-memory archive and text views without extracting members to disk. Its Office readers know a part by its name or its root element and a run by its namespace; its mail reader opens a message when a mail reader shows something other than its bytes. The two HTML text passes are lexical readers. They share deadline-aware comment and CDATA scanning with the hidden-text reader. The feed reader (`feed_texts`) keeps joined XML text literal, reads escaped markup in HTML fields, and reads Atom XHTML by block. `xml_texts` reads the text nodes of other XML that a comment, CDATA section, or entity split.
- [`pdftext.py`](pdftext.py) reconstructs supported PDF text operators and fonts, without rendering the page. A font is read in each way a reader could take its own dictionary (a repeated or escaped `/ToUnicode` key, no map at all), and the map found in the 4 KB after its header is dropped only where every reader agrees it is not the font's. It also collects the `/ActualText` strings of marked content (`pdf-actual-text`), which poppler and PDFium show in place of the glyphs.
- [`pdfannotations.py`](pdfannotations.py) decodes annotation `/Contents` strings, separately from page text, form field values and labels, document information strings, and outline titles (`pdf-string`), and the `/ActualText` of property lists outside a content stream, such as one a page's `/Properties` names (`pdf-actual-text`).
- [`pdfpages.py`](pdfpages.py) maps each page content stream to the fonts its page's own resources name, so a merged file's `/F1` is read per page; a file that is not plainly written throughout, or a stream readers could resolve differently, keeps the file-wide fonts.
- [`pdfxref.py`](pdfxref.py) resolves cross-reference offsets so an object inside a length-proven stream cannot scan clean.
- [`filetype.py`](filetype.py) identifies content from bytes and checks filename/type mismatches.
- [`heuristics.py`](heuristics.py) adds structural and behavioral indicators for supported formats alongside YARA findings.
- [`models.py`](models.py) defines scan results, findings, policies, verdicts, and exit mapping.
- [`quarantine.py`](quarantine.py) handles inbox intake, watcher events, disposition, and in-place scanning.
- [`report.py`](report.py) writes compact JSON and SARIF without matched bytes.
- [`held.py`](held.py) indexes present held entries from directory metadata and stored reports. Its release eligibility is provisional; it never opens held bytes or authorizes a release.
- [`rules.py`](rules.py) discovers, compiles, caches, installs, updates, and promotes rules under the applicable controls. It owns the vendor availability check used by setup and conformance. Conformance treats an unreadable tree as unavailable for its optional installed comparison.
- [`hunt.py`](hunt.py) creates candidate rules from confirmed blocked files and checks them against benign examples.
- [`demo.py`](demo.py) serves the bounded loopback scanner interface and embeds the catalog's titles and expectations (never a payload) in the page; [`demo_page.html`](demo_page.html) is its bundled page, which scans a pair side by side or the whole catalog and tabulates a run by how each attack was caught.
- [`launchd.py`](launchd.py) writes a macOS watcher plist; it does not load the agent.
- [`release.py`](release.py) verifies eligibility and the audit log for the reviewed `agent-document` release flow. The CLI and quarantine module handle rescanning and disposition.
- [`samples.py`](samples.py) creates inert synthetic examples, including EICAR; [`selftest.py`](selftest.py) exercises a fixture matrix.
- [`showcase.py`](showcase.py) is the demo catalog: each attack beside a benign near-twin, with the verdict expected under each policy. The workbench scans it and `scripts/record_pages_demo.py` records it for the public replay.
- [`odftext.py`](odftext.py) joins OpenDocument paragraphs across spans and other inline markup into the `odf-text` view, in each reading LibreOffice and pandoc give of an element they treat differently, and collects the text LibreOffice does not draw (`odf_hidden_texts`, the `odf-hidden-text` view); `plain_xml` in [`content.py`](content.py) first hands it, and the Office readers, the part as an XML parser would.
- [`rtftext.py`](rtftext.py) reads bounded RTF text through formatting, codepages, and hex or Unicode escapes, one piece per paragraph, cell, or story.
- [`organizer.py`](organizer.py) reads the folded text properties of calendar events and contact cards.
- [`webjson.py`](webjson.py) reads formatted article text in JSON Feed, oEmbed and ActivityStreams responses. It also reads [web tool fields](../../docs/rules.md#web-tool-fields) separately in supported search and passage captures.
- [`finding_display.js`](finding_display.js) holds the derived-view labels and finding categories both demos show; `demo.py` embeds it and `scripts/build_pages.py` adds it to the Pages script.
- [`htmlhidden.py`](htmlhidden.py) collects comments, `data-*` values, hidden element text and shown text without rendering. It keeps track of which pieces combine runs so the [concealed order check](../../docs/rules.md#concealed-web-orders) can require a single source. It follows the HTML parser's tree and claims nothing that depends on layout or on a stylesheet.
- [`py.typed`](py.typed) marks the package as providing type information.

- [`pool.py`](pool.py) is `ScanPool`, a bounded set of worker processes for a service: each scan runs in a long-lived worker the parent kills at a hard deadline, under `RLIMIT_DATA` on Linux, with a fixed number of waiting calls past which `scan` raises `PoolBusy`. Every answer is the `scan_bytes` record, or `incomplete` for a scan the worker did not finish.
- [`replay.py`](replay.py) scans captured model input in a child process under a hard deadline and builds one observe-only envelope per item: the gate's record, the decision its read rule gives, and the consumer's own decision. It writes no report and admits nothing (a scan still fills the compiled-rule cache); `yara-gate replay` is its runner.
- [`conform.py`](conform.py) is the consumer conformance kit behind `yara-gate conform`: it rebuilds the catalog's fixtures and two of its own, checks them against the generated manifest [`conformance.json`](conformance.json), scans them with the bundled rules alone, and in agreement mode sets a consumer's extracted text beside the file scan through the replay core. See the [guide](../../docs/conformance.md).
- [`rescan.py`](rescan.py) revalidates admitted copies under the watch and intake locks, writes reports, and withdraws new holds without releasing existing ones.
