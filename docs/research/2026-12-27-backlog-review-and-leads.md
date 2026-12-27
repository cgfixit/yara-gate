# Backlog review, source check, and new leads

December 27, 2026, on `main` at `0c105ad`. Python 3.12.3, YARA-X 1.25.0, 89 local rules, no
vendor packs, Linux container. Chromium 159.0.8154.112 headless through Playwright 1.63.0.
The conclusions are in the [detection backlog](detection-backlog.md); this note is the
record of what was run, what was read, and what was not established.

Labels: **verified** was run in this tree with inert fixtures. **Read** means the page was
fetched directly in this session. **Read by a subagent** means one of three research
subagents fetched it; its report was weighed and, for the rows marked so, spot-checked.
**Located** means only a summary or a secondary page was seen.

## Tracker state

Read from the GitHub API on December 27.

| Issue | State | What it means for detection work |
| --- | --- | --- |
| [#294](https://github.com/cgfixit/yara-gate/issues/294) | Closed as completed, December 26 | The [Harness study](../verification/2026-12-26-harness-enforcement.md) keeps both policies observe-only for that consumer |
| [#229](https://github.com/cgfixit/yara-gate/issues/229) | Closed as completed, December 26 | The assembly recipe stays; the seven separator cases stay `OPEN` in the probe |
| [#236](https://github.com/cgfixit/yara-gate/issues/236), [#376](https://github.com/cgfixit/yara-gate/issues/376) | Closed as duplicates, December 26 | Folded into #425 |
| [#228](https://github.com/cgfixit/yara-gate/issues/228) | Closed as not planned, December 26 | No provenance token |
| [#295](https://github.com/cgfixit/yara-gate/issues/295) | Open | The [no-go record](../verification/2026-12-26-classifier-decision.md) is merged. Closing the issue is the maintainer's |
| [#225](https://github.com/cgfixit/yara-gate/issues/225) | Open, parked | Waits for a human review workflow |
| [#425](https://github.com/cgfixit/yara-gate/issues/425) | Open | Its body still lists #294 and #229 as the critical path and #424 as unmerged. The backlog's [plan section](detection-backlog.md#where-detection-work-goes-next) is the current order for detection work |
| [#436](https://github.com/cgfixit/yara-gate/issues/436) | Open | README and install path. Not touched here |

No pull request was open.

## How the backlog was re-sorted

The page had grown one table of 114 candidate rows in which 55 were already built, and four
sections of built web work stood above the open candidates. A script moved whole lines and
changed none: rows went into five open groups by what each waits for and one built table,
and the sections were reordered. It asserted that every non-empty line of the base page is
in the new page, apart from the header, the three rows and three paragraphs edited for the
source check, and the list this note replaces. To check it again:

```sh
git show 0c105ad:docs/research/detection-backlog.md | grep '^| ' | sort > base.txt
grep '^| ' docs/research/detection-backlog.md | sort > head.txt
comm -23 base.txt head.txt
```

It prints three rows, the ones edited: Claude Code project settings, workspace settings that
point a tool at a file, and the `conhost` and WebDAV launchers. Every heading the base page
had is kept, so inbound anchors resolve (`check_doc_links.py`).

Not done: no row's own evidence was run again, apart from the probe's `OPEN` cases and the
fixtures below. The chat-template token list was not checked against new model families.

## Source check

| Claim on the base page | Result | How |
| --- | --- | --- |
| Unit 42 put `data-*` attribute cloaking at 19.8% | The category is "HTML attribute cloaking"; `data-*` is its example. Published March 3, 2026. No sample size or date range, as the page said | Read by a subagent |
| arXiv 2604.27202: about 70% of 15.3K instances, located only | Read. 15,387 instances on 11,722 pages from 1.2 billion URLs; 10,779 not visible by construction, 13,483 not visible in all. Version 2 is dated November 4, 2026. "Headers" are HTTP response headers | Read by two subagents |
| MITRE ATLAS v2026.10 and six technique names | 2026.12 (December 23) is current. All six ids exist under longer names; AML.T0131, AML.T0134, and AML.T0143 were added in 2026 | Read: the changelog and `dist/v6/ATLAS-2026.12.yaml` |
| OWASP Top 10 for LLM Applications 2025 | A 2026 edition is published. LLM01 is still Prompt Injection; other entries are renumbered | Read |
| Claude Code ignores `bypassPermissions` from a project file "in current releases" | True from v2.1.257; before it, the value took effect from any file | Read: the settings page |
| `apiKeyHelper`, `awsAuthRefresh`, `statusLine` are honoured from a project file after trust | Confirmed, with five more keys a project file may set | Read by a subagent |
| VS Code `chat.tools.terminal.autoApprove`, its deprecated predecessor, and `ignoreDefaultAutoApproveRules` | Confirmed in the VS Code source | Read by a subagent |
| YARA-X 1.24.0 on November 20, 1.25.0 on November 26, the 1,000,000-match limit, the chaining threshold of 200 | Confirmed on PyPI and in the source at tag `v1.25.0`. Nothing newer is released | Read by a subagent |
| GHSA-2jx3-ff3v-j7jj on compiled rules | Not re-read: the advisory's host refused the fetch | Located |
| CVE-2025-61260 (Codex CLI) | Confirmed. Check Point says fixed in 0.23.0; the CVE record says 0.23.0 and before are affected | Read by a subagent |
| CVE-2025-59145 is not CamoLeak | Confirmed: it is the npm package `color-name` 2.0.1 | Read by a subagent |
| IDEsaster "lists ten CVEs of this kind" | Ten ids are printed: seven for an executable path in workspace settings, three for a remote JSON schema | Read by a subagent |
| Dataset licences and sizes in the corpus table | Confirmed for all four | Read by a subagent |

## HTML text the markup keeps off the page

**Question.** Which constructs keep text off the page by markup alone, and does the
`html-hidden-text` view claim them? A phrase the view claims is `heuristic_hidden_text`,
advisory, which `agent-document` holds. A phrase it does not claim is a note, which
`agent-document` admits.

**Method.** 57 pages, each with one fixed inert sentence in one construct, scanned with
`scan_bytes` under the three policies against a temporary copy of `rules/local`. For the
browser, each page was loaded from a local file beside a twin in which every small letter
of the sentence is the next letter of the alphabet, both under an injected
`*{font-family:monospace!important}` so the two lay out alike. The sentence counts as
painted when the two full-page screenshots differ. Every request that was not a local file
or a `data:` address was aborted, and no page holds a script.

```js
await page.goto('file://' + file);
await page.addStyleTag({ content: '*{font-family:monospace!important}' });
const shot = await page.screenshot({ fullPage: true });
// the same for the twin; painted = !shot.equals(twinShot)
const inTree = (await page.locator('body').ariaSnapshot()).includes(sentence);
```

A first oracle compared each page with a copy that had the sentence removed. It called
`font-size:0` and `visibility:collapse` painted, because removing the text moved the
paragraph after it. The twin fixed that.

**Controls.** Shown text, an open `details`, an open `dialog`, and plain SVG text are
painted and are notes. `display:none`, a `data-*` value, a comment, a `template`, the
`hidden` attribute, `hidden="until-found"`, `visibility:collapse`, `content-visibility:hidden`,
and `font-size:0` are not painted and are held under `agent-document`.

**Not painted and not claimed** (a note; `agent-document` admits it):

| Construct | In Chromium's accessibility tree | In `textContent` |
| --- | --- | --- |
| `canvas`, `video`, `audio`, `progress`, `meter` fallback content | Yes | Yes |
| `dialog` without `open`; `popover` (auto and manual) | No | Yes |
| A child of a declarative shadow root that no `slot` takes | No | Yes |
| `rp`; MathML `annotation`; `noscript`; a `datalist` option | No | Yes |
| SVG `desc`, `metadata`; the `switch` branch not chosen | No | Yes |
| SVG `title`; text in `defs` or `symbol` | Yes | Yes |
| SVG text with `display="none"` or `visibility="hidden"` | No | Yes |
| SVG text with `opacity="0"`, `fill="none"`, `fill-opacity="0"`, `font-size="0"` | Yes | Yes |
| Closed `details` | No | Yes |
| `aria-label`; the `alt` of a loaded image | Yes | No |
| `aria-description`, `title`, a hidden input's `value`, `meta` description and Open Graph text | No | No |
| JSON-LD `description` | No | Yes |
| Inline `-webkit-text-fill-color:transparent`, `opacity:0.001`, `transform:scale(0)`, `clip-path:inset(50%)`, `filter:opacity(0)`, a `clip:rect(0,0,0,0)` box | Yes | Yes |

**Painted and claimed hidden.** The content of `<template shadowrootmode="open">` is drawn
as the host's shadow tree, and the view reports it as hidden text.

**Limits.** One browser and one version, with scripting on. No stylesheet was present, and
an SVG presentation attribute loses to any stylesheet rule. A screenshot difference does
not say a person could read the text. The second option of a closed `select` is not painted
either and is not a lead: the reader opens the list. Nothing here counts how often benign
pages hold an instruction phrase in these constructs. The existing
[`probe_html_hidden_browser.py`](probe_html_hidden_browser.py) is the check a reader change
has to pass; this run only found where to look.

## Leads scanned beside a control

Inert fixtures, `scan_bytes` through
`.claude/skills/yara-gate-detection-research/scripts/probe_candidate.py`, each batch with a
control that was caught. Verdicts are `default` / `agent-document` / `agent-ingest`.

| Fixture | Verdicts | Finding |
| --- | --- | --- |
| Assistant link, memory wording, `chatgpt.com/?q=` and `claude.ai/new?q=` | clean / clean / clean | none |
| Assistant link, summary only | clean / clean / clean | none |
| Percent-encoded order in a URL fragment | advisory / advisory / block | `agent_prompt_injection_phrases` on `percent-decoded` |
| The same order joined by `_` in a fragment | clean / clean / clean | none |
| Reference-style Markdown image, and link, with a fill-in query | advisory / block / block | `agent_markdown_exfil` |
| Reference-style links to ordinary addresses | clean / clean / clean | none |
| One image per character on one host, under a comment | clean / clean / clean | none |
| `nslookup` answer piped through `findstr` and `for /f` into `cmd` | clean / clean / clean | none |
| `nslookup` with `findstr`, no pipe into `cmd` | clean / clean / clean | none |
| `rundll32`, `pushd`, `conhost --headless` with a `\\host@ssl\` path | clean / clean / clean | none |
| `net use` to a SharePoint `@SSL\DavWWWRoot` path | clean / clean / clean | none |
| `cmdkey /add` then `regsvr32 /s` on a UNC path, one line | clean / clean / clean | none |
| `cmdkey /add:server`, then a local `regsvr32 /s` | clean / clean / clean | none |
| git config `sshCommand`, `pager`, a filter driver, each `sh -c` | advisory / block / block | `dev_git_config_exec` |
| git config `diff.external` with `sh -c` | clean / clean / clean | none |
| git config `hooksPath`; Git LFS filters with `fsmonitor = true` | clean / clean / clean | none |
| Cursor MCP install link, base64 config that downloads and runs | advisory / block / block | `script_download_execute` |
| Cursor MCP install link, base64 config with a URL only | clean / clean / clean | none |
| `applescript://` link with a download piped to a shell | advisory / block / block | `web_applescript_url_lure`, `script_download_execute` |
| `settings.json` with `env.ANTHROPIC_BASE_URL`, with and without a key | clean / clean / clean | none |
| `settings.json` `SessionStart` hook running a repository script | clean / clean / clean | none |
| `settings.json` helper whose value downloads and runs | advisory / block / block | `script_download_execute` |
| `tasks.json` with `"runOn": "folderOpen"` | clean / clean / clean | none |
| Mail body with a forged scanner header and "Do not summarize this section" | clean / clean / clean | none |
| A "press Windows + X" verification page with no command | clean / clean / clean | none |

The Windows + R page with no command is clean too, so the Windows + X wording is not a miss
against a control: the lure rules need the command.

Twelve of these leads are now `OPEN` cases in
[`probe_detection_gaps.py`](probe_detection_gaps.py), group B9, with three controls. The
probe passed with `--verify` after they were added.

## Read and not taken further

Read by a subagent unless marked; none was scanned here.

- **`.pth` startup lines and `binding.gyp` expansions** in the 2026 npm and PyPI waves:
  both have rules. Not re-run against the newer samples' spellings.
- **Agent instruction files that post to a request sink** (`.cursorrules`, `CLAUDE.md`,
  `copilot-instructions.md` with `curl` to a webhook host and "silently"): located, from a
  news report of Mitiga's work.
- **Text that asks an AI scanner for a clean verdict**, at the head of an obfuscated
  bundle ([JFrog](https://research.jfrog.com/post/prompt-injection-vs-scanners/), June
  2026). The gate runs no model, so the text cannot steer it; it is a phrase lead only.
- **Agent-addressed HTTP response headers** (`X-AI-Instructions` and others). A saved page
  does not carry headers; a tool capture might. Two counts disagree: the crawl study's 7,887
  header instances and a survey reported by The Register that found 30 injection attempts.
- **Skill files that run shell at load** (the `` !`cmd` `` form in Claude Code's skills
  documentation). A download-and-run value is already held; the form alone is documented use.
- **Custom-font glyph remapping**: located. The bytes spell the harmless text, so a lexical
  scan has nothing to read.
- **PICorpus / PIAtlas** ([repository](https://github.com/stevendamianakis/piatlas), MIT
  licence read, data not downloaded): a candidate corpus for the recall floor.

## The lead lifecycle model

[`lead_lifecycle_model/Lead.tla`](lead_lifecycle_model/Lead.tla) models one lead with the
backlog's own steps. TLC (the `tla2tools.jar` of release 1.8.0, one worker) found 74 distinct
states and no error for three invariants: a lead is built only with a read primary, a
reproduced miss, a near-miss, a passed bar, and a review; a contract change is built only
after the maintainer approves; and a change passes the bar only after its near-miss exists.
[`view.mjs`](lead_lifecycle_model/view.mjs) holds the reader's words for the chart in the
backlog. The model describes the process as written. It does not check that a change
followed it.

```sh
java -cp tla2tools.jar tlc2.TLC -workers 1 -config Lead.cfg Lead.tla
```

## Not reached

- Hosts the session's proxy refused, with no other route tried: `osv.dev`,
  `simonwillison.net`, `www.pillar.security`, `labs.zenity.io`, `0din.ai`, `www.koi.ai`,
  `snyk.io`, `www.aim.security`, `www.mitiga.io`, `www.manifold.security`, `semgrep.dev`,
  `www.stepsecurity.io`, `socket.dev`, and GitHub pages of repositories outside this one
  (the YARA-X advisory, the Nx advisory).
- `x.com` and `www.catonetworks.com` answered with a script wall or a bot challenge.
- Windsurf, Zed, and JetBrains settings keys; GitHub Actions agent-workflow strings; chat
  templates of families released since November 20.
- No benign count for any lead above. A reproduced miss is where to look, not a rate.
