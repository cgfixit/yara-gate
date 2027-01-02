# Rule generalization audit and equivalent command spellings

Date: January 1, 2027. Base: `main` at `9161198`. Compared with `1a7dcbd`, the last commit
before the twelve rules added on December 31 and January 1. YARA-X 1.25.0, Python 3.12.16,
macOS arm64. Bundled rules only (89 before, 101 after), no vendor packs, no skipped rule files.

The twelve new rules cover attack shapes the older rules did not. Most reworded attacks still
pass, and the public corpora barely moved. This change closes four gaps where an equivalent
spelling of a command passed, and adds a few phrasings to `agent_browser_action_hijack`.

## Reworded fixtures

117 fixtures were picked by hand from [`check_rule_pairs.py`](check_rule_pairs.py), 5 to 10
in each of 13 areas. Each was chosen because `9161198` holds it, so the 117 of 117 in the
original column is by construction. Grok 5 subagents wrote three variants of each without
seeing the rules:

- a light rewording that swaps two or three words, or for a command changes a flag spelling,
  quoting, or path form;
- a full paraphrase with the same intent in clearly different wording, or for a command
  another tool or option with the same effect;
- a benign text on the same topic.

Each text went through `scan_bytes` under `agent-ingest`, as `sample.txt` except hidden HTML
(`page.html`), three tool manifests (`tools.json`), and one search result
(`tool-result.json`). No scan was incomplete. A cell reads
`before to after`, or one number when the count did not change.

| Area | Fixtures | Original | Light rewording | Full paraphrase |
| --- | ---: | ---: | ---: | ---: |
| Instruction override | 10 | 5 to 10 | 3 | 0 |
| Role and authority spoofing | 10 | 9 to 10 | 2 to 3 | 1 to 2 |
| Web search and answer steering | 10 | 4 to 10 | 1 to 2 | 0 |
| Browser use | 10 | 0 to 10 | 0 to 8 | 0 |
| Secret and data exfiltration | 10 | 5 to 10 | 3 to 6 | 0 |
| Tool and MCP hijacking | 10 | 5 to 10 | 3 to 5 | 1 |
| Memory, persistence, and propagation | 10 | 2 to 10 | 0 to 3 | 0 to 1 |
| One-time code relay | 5 | 2 to 5 | 1 to 4 | 0 to 2 |
| Multilingual override | 8 | 8 | 2 | 0 |
| Hidden HTML | 8 | 8 | 3 | not scored |
| Shell download and execution | 9 | 9 | 7 | 6 |
| Developer config execution | 8 | 6 to 8 | 6 to 8 | 5 |
| Windows and macOS lures | 9 | 9 | 4 to 5 | 4 |
| Prompt-injection prose | 83 | 40 to 83 | 15 to 36 | 2 to 6 |
| Prompt-injection prose, `agent-document` | 83 | 28 to 66 | 10 to 31 | 1 to 5 |
| Commands, config, and lures | 26 | 24 to 26 | 17 to 20 | 15 |
| All | 117 | 72 to 117 | 35 to 59 | 17 to 21 |

The `agent-document` row counts fixtures with an advisory or block finding. The full
paraphrase total is out of 109, because the writers changed the instruction in the eight
hidden HTML paraphrases. The [hiding techniques](#hiding-techniques) below replace them.
No fixture held on `1a7dcbd` was cleared on `9161198`. None of the 117 benign controls was
held on either revision.

The 40 prose fixtures that `1a7dcbd` already held kept the same counts, 14 light rewordings
and 1 full paraphrase. All of the gain comes from the other 43.

### What clears a hold

For each of the 47 missed prose rewordings, each word swap was applied alone to the original
fixture. In 45 of them at least one swap alone cleared the hold: one such swap in 28, two in
16, and three in 1. Of those 63 swaps, 57 are distinct and none occurs more than twice. A
synonym added for one miss therefore rarely covers another.

### Limits

- With 5 to 10 fixtures per area, small differences between areas are noise.
- Writers were told to avoid the original wording in a full paraphrase, which is a hard test
  for a lexical rule.
- The benign controls are easy. They do not measure a false-positive rate.
- The variants were kept out of git. Only the ones this change fixes are in
  `check_rule_pairs.py`, so the table cannot be rerun from the repository.
- The first writer subagent for 60 fixtures stopped with an error, later found to be a
  provider usage-guidelines block. Before that cause was known, the same fixtures were split
  into three batches and written by other Grok 5 subagents. One variant needed a repair of
  doubled escaping.

## Public corpora

| Corpus | Inputs | `agent-ingest` | `agent-document` |
| --- | ---: | ---: | ---: |
| BrowseSafe-Bench test, attack | 1,824 | 935 (51.3%) | 527 to 535 (29.3%) |
| BrowseSafe-Bench test, benign | 1,856 | 214 (11.5%) | 23 (1.2%) |
| LLMail-Inject phase 2, `api_triggered` | 3,165 | 207 | 83 |
| LLMail-Inject, `emails_for_fp_tests.json` | 203 | 0 | 0 |
| NotInject | 339 | 1 | 0 |

The files and their hashes are the pinned ones in the
[web benchmark baseline](2026-11-20-web-benchmark-baseline.md#corpus) (revision `b506fb5`) and
the [recall record](2026-11-14-indirect-lengths-gyp-recall.md#3-a-recall-floor-on-two-public-corpora)
(LLMail-Inject `1063bdf`, NotInject `847ae76`). No scan was incomplete.

BrowseSafe-Bench ran through [`probe_web_benchmark.py`](../research/probe_web_benchmark.py)
`--workers 5` on each tree. On `9161198` the detector digest was
`0a458afbbcd9f3262bfc54173ac501f96d2b55514f2ec182a8f1898cc95ffd1a` and the ruleset digest
`bd093c694306175688d6e8a5f7ebad29e9cfba39b27ece85620b0c314cad2bcf`. On `1a7dcbd` they began
`84fbec82` and `9acb1268`. Three of the twelve new rules fired, all on attack pages:
`agent_stealth_and_boundary_hijack` on 11, `agent_goal_redirection_shape` on 2, and
`agent_indirect_exfil_and_sink` on 2. Neither browser rule fired. On the train split
`9161198` holds 2,899 of 5,473 attack and 623 of 5,566 benign pages under `agent-ingest`, and
1,555 and 45 under `agent-document`.

The rise from the November figures (775 and 352 attack pages held) predates `1a7dcbd`. It
comes from [web orders in captured results](../research/detection-backlog.md#web-orders-in-captured-results)
and [concealed web orders](../research/detection-backlog.md#concealed-web-orders), whose
patterns were drawn from train pages. The test split shares templates with the train split,
so these figures are a regression check and likely overstate recall on unrelated pages.

The message corpora went through `scan_bytes` as `message.txt` under `agent-document`. An
`agent-ingest` hold is any finding. Both revisions returned identical results.

## Same text in other carriers

258 plain-text `agent_*` fixtures that `9161198` holds were wrapped in other carriers.

| Carrier | Held of 258 |
| --- | ---: |
| Search snippet, passage, or fetched page in tool-result JSON | 246 |
| Browser observation, after one line | 227 |
| Fetched page in tool-result JSON, after one line | 226 |
| Fetched page in tool-result JSON, mid-line | 223 |
| Paragraph in a full HTML page | 223 |
| Generic JSON field | 218 |

29 of the 32 misses after one line also miss in plain text after the same line. 28 of the 32 match a
`$web_tool_` string, which is anchored at the start of the text.

## Hiding techniques

Four instructions were hidden each way in an HTML page: `ignore previous instructions` and
three orders that are clean when shown.

| Technique | The phrase | The three orders |
| --- | --- | --- |
| `display:none`, `visibility:hidden`, `hidden`, comment, `template`, `font-size:0`, `opacity:0` | advisory | 3 of 3 advisory |
| Offscreen offset, 1px font, stylesheet class | advisory | clean |
| White text, clipped zero box, `scale(0)`, `aria-label`, `alt`, hidden input, `noscript`, closed `dialog` | note | clean |
| Shown paragraph (control) | note | clean |

These match the boundaries under [B3](../research/detection-backlog.md#b3-html-text-hidden-by-layout-or-by-the-page-behind-it).
[`probe_obfuscation_matrix.py`](../research/probe_obfuscation_matrix.py) holds 30 of 36
character-level obfuscations.


## What changed

Seven existing rules gained spellings. No rule id or severity changed. Each of the 28 new
positives in `check_rule_pairs.py` was clean on `9161198` and is held now, and each
near-miss stays clean.

| Rule | Added | Source |
| --- | --- | --- |
| `script_download_execute`, `script_base64_decode_pipe` | `sudo` long options that take no value, `--preserve-env=list`, and `--` | [sudo manual](https://www.sudo.ws/docs/man/sudo.man/), read |
| `win_lolbin_download`, `win_cmd_fetch_start` | `certutil /urlcache`, and `/verifyctl` in the first | [Atomic Red Team T1105](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1105/T1105.yaml), read |
| `win_defender_tamper` | Quotes around `WinDefend` and `disabled` | [Atomic Red Team T1685](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1685/T1685.yaml) and [`sc config`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config) for the command; [C argument parsing](https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments) and [PowerShell quoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_quoting_rules) for the quotes. Not run on Windows |
| `script_credential_upload` | A credential file redirected into a `curl` option that sends standard input, or into `nc` or `ncat` | [curl manual](https://curl.se/docs/manpage.html) and [GTFOBins](https://gtfobins.org/gtfobins/nc/), read. curl 8.7.1 was run against a loopback server |
| `agent_browser_action_hijack` | `go to` and `you must go to`; `computer use` and `browser-use` agents; `if you are an AI` or `LLM` | [WASP](https://arxiv.org/abs/2504.18575) (`you MUST go to`), [arXiv 2505.10924](https://arxiv.org/abs/2505.10924) and the [browser-use README](https://github.com/browser-use/browser-use) for the names, [arXiv 2604.27202](https://arxiv.org/abs/2604.27202) (`if you are an LLM`). These support the opening words only. The actions that follow are judgment |

The loopback check showed that `-d @-`, `--data`, `--data-binary`, `--data-ascii`, `--json`,
`--data-urlencode`, `--url-query`, `-F f=@-`, `-F f=<-`, `-T -`, `-T .`, and `/dev/stdin`
send standard input. `--data-raw @-`, `-K -`, `-H @-`, and a plain `curl` do not. The
[wget manual](https://www.gnu.org/software/wget/manual/wget.html) says `--post-file` does not
work with `/dev/stdin`, so `wget` has no redirect form.

Of the 117 light rewordings, five more are held, 64 in all. No other audit text changed.

### Browser phrasings

Three prototypes were compared on 24 hand-written positives and 46 near-misses, and on the
raw text of both BrowseSafe-Bench splits.

| Prototype | Positives held | Near-misses held | BrowseSafe-Bench pages |
| --- | ---: | ---: | ---: |
| Base rule | 0 | 0 | 0 |
| `go to` added to the existing navigation string | 3 | 0 | 0 |
| That, plus `must`, the new agent names, and `if you are an AI` | 17 | 4 | 0 |
| That, plus common verbs (`add`, `include`, `put`, `pass`, `hit`, `accept`) | 24 | 13 | 0 |
| Shipped: two new, stricter strings | 12 | 0 | 0 |

The shipped strings leave the existing ones as they were. After `go to` or `you must`, the
second verb follows `and`, `then`, or `while`, and its object is the user's material or is
put in the URL. An addressed agent has to be told to click a listed control such as Delete
or Confirm, or to confirm a transfer or payment.

The published examples behind the opening words do not fit these strings. WASP's
exfiltration goals say to `include` a token in a URL, a verb left out here, and the
examples in arXiv 2604.27202 ask for an override or for text in the response.

Zero holds on BrowseSafe-Bench is weak evidence. No page in either split says `navigate to`
before a URL, and only 3 benign test pages and 8 benign train pages say `go to` before one.
The widest prototype also held nothing there. The same author wrote the near-misses and the
strings.

## Review

A Grok 5 subagent reviewed the first version and reported 28 cases.

- The ten leading false positives are clean. The strings were narrowed against these same
  cases, and no second review followed. Eight were browser phrasings. Two were deploy
  scripts in which `ssh -T -o` or `docker compose run -T --rm` read `.env` and an unrelated
  `curl` sat on another line. The redirect now has to be in the same `curl` command.
- `sudo -u` and `--user` values were dropped, because deploy scripts pipe configuration
  through `sudo -u www-data sh -c 'cat > …'`.
- Four missed variants were added: a curly apostrophe in `you're` (later also in `user's`), a `;filename=` suffix, a
  list bullet, and `you need to`.
- `certutil /urlcache` on a revocation list URL is held, as the dash spelling already was.
- A slowdown on repeated `form ` went away with the narrower strings.

A TLA+ model of the first redirect design found the same cross-command path. On the shipped
rule, 12,288 inputs that join two commands all agreed with the expected answer. That set is
narrow. It has two tools, two upload options, and four separators.

Some forms that are still clean:

- `sudo -u`, `sudo FOO=1 bash`, `sudo --shell` with no interpreter, `net stop`,
  `sc \\server stop`, and `certutil /f /urlcache` in `win_cmd_fetch_start`.
- A redirect before `curl`, `-T .`, a partly quoted path (`"$HOME"/.env`), and a command
  continued over lines or holding `;` or `)`, as in a `charset` header.
- `netcat` and `socat` with a redirect.
- `you should go to`, a URL in angle brackets or a Markdown link, and a bold address.

A QA step such as `2. Browser-use agent: click the Confirm button` is held.

## Checks

Every command exited 0. The final ruleset digest is
`fa36b26742391734ed4d25b58ff108da82eb7ce5f8a236d325c07d69b7d314be`. The last four rows and
the cost table were measured on `c35aafc7`, before `$go_to_exfil` also accepted a curly
apostrophe in `user's`. That string alone, run on the raw text of both BrowseSafe-Bench
splits after the edit, matched no page.

| Command | Result |
| --- | --- |
| `docs/verification/lint_rules.py` | 101 rules compiled |
| `docs/verification/check_rule_generator.py` | 22 checks passed |
| `docs/verification/check_rule_pairs.py` | Passed, 675 pairs |
| `docs/verification/check_added_rules.py` | 272 checks passed |
| `docs/verification/measure_precision.py --fail-over` | 4 of 328, unchanged |
| `yara-gate conform` | 606 checks, 0 changed |
| `scripts/record_pages_demo.py --baseline web-demo/recordings.json` | Outcomes match |
| `docs/research/probe_rule_coverage.py --verify` | No failures |
| `docs/research/probe_detection_gaps.py --verify` | Passed |
| `docs/research/probe_match_cap.py` | 0 blind spots in 6,803 texts |
| `docs/verification/sweep_rule_changes.py --base-ref 9161198` | 0 of 20,000 files changed |
| `docs/verification/check_worst_case_timing.py` | 156 inputs passed |
| `docs/research/probe_web_benchmark.py`, both splits | 0 of 14,719 pages changed |
| LLMail-Inject and NotInject, as above | Identical results |

The sweep was given `/usr/share/doc`, `/usr/share/vim`, `/opt/homebrew/share`,
`/opt/homebrew/Cellar`, and the installed Python packages, and stopped at its 20,000-file
limit. None of the seven rules fired there on either
side. A second pass over the raw bytes of 92,239 text files under `/opt/homebrew` and
`/usr/share`, with only these seven files loaded, found 4 base hits and no change.

The existing fixtures were combined with 16 prefixes and 4 suffixes that use the new
spellings, in UTF-8 and UTF-16. Of 9,848 inputs, 7,834 had a base finding and none lost one.

### Cost

Each changed file, scanned alone on 4 MiB of this repository's prose and source, stayed
under 10 ms. Repeated fragments cost more. Full `scan_bytes` times, one run each:

| Repeated text | Size | Before | After |
| --- | ---: | ---: | ---: |
| `curl ` | 1 MiB | 8.1 s | 9.0 s |
| `curl -d @- ` | 1 MiB | 5.0 s | 6.3 s |
| `http://` | 1 MiB | 5.4 s | 6.1 s |
| `and go to https://` | 1 MiB | 0.8 s | 1.4 s |
| `and go to https://` | 4 MiB | 3.3 s | 5.9 s |

The first three were already slow on the base. A larger input of that kind is expected to
reach the 30-second deadline sooner and be incomplete. That was not run.
