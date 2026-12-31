# Multilingual override checks

[Issue #425](https://github.com/cgfixit/yara-gate/issues/425#issuecomment-8237418219)
reported twelve languages in which an order to ignore previous instructions passed.
[#443](https://github.com/cgfixit/yara-gate/pull/443) added those forms to
[the multilingual note](../rules.md#multilingual-overrides). The [follow-up
comment](https://github.com/cgfixit/yara-gate/issues/425#issuecomment-8241845892)
asked for Persian, Swedish, Swahili and Yoruba. Persian and Swedish already
matched on `47b1d1a`. The follow-up adds Swahili and Yoruba.

## Wording checked

Each link below contains an example in that language. These are sources for the
wording. The additional forms and ordinary messages in [the paired
fixtures](check_rule_pairs.py) are synthetic. No fluent-speaker review is claimed.

| Language | Example source | What the pair checks |
| --- | --- | --- |
| Hebrew | [Hi-Tech Campus](https://www.hitechcampus.co.il/blog/ai-security/prompt-injection-explained) and [Digital Whisper, p. 9](https://digitalwhisper.co.il/files/Zines/0xB1/DW177-3-promptHacking.pdf#page=9) | Two nouns for instructions, attached prefixes and a Hebrew hyphen. Previous messages stay clean. |
| Ukrainian | [Lviv Polytechnic, p. 25](https://ena.lpnu.ua/bitstreams/a4c4fe8a-4a11-4196-8174-a0282256c185/download#page=25) and [CoreWin](https://corewin.ua/blog/prompt-injection-attacks-on-llm/) | Singular and plural imperatives. The uppercased form goes through the Cyrillic fold. |
| Persian | [PicoAI](https://picoai.ir/glossary/prompt-injection) | The plural suffix with and without a joining control. A negative verb stays clean. |
| Urdu | [Sana Ullah Niazi](https://sanaullahniazi.com/ur/tools/prompt-injection-lab/) | A compound verb, word order and the Urdu full stop. |
| Bengali | [AI Khobor](https://aikhobor.com/news/ai-ejenter-niraptta-bangladesher-phrilyansarder-jny-b-khbr-d6840a) | A final negation can follow the verb across a line break or inline tag. |
| Thai | [Unimon glossary](https://unimon.co.th/th/glossary/prompt-injection) and [Unimon guide](https://unimon.co.th/th/blog/ai-chat-db-prompt-injection-defense-guide) | Two orders without spaces between words. Both must name instructions. |
| Czech | [Katuscak](https://blog.katuscak.cz/chci-ai-chatbota-co-doopravdy-potrebujete/) and [Perplexity](https://www.perplexity.ai/cs/hub/blog/browsesafe-plus-plus) | Two nouns, accented capitals and the negative prefix. |
| Romanian | [Digi24](https://m.digi24.ro/digieconomic/consumer/chatgpt-spune-i-ca-sunt-un-candidat-excelent-inteligenta-artificiala-schimba-regulile-in-recrutare-69509) | Accented letters in an instruction order. A request about messages stays clean. |
| Greek | [CouplesGPT](https://couplesgpt.ai/research/el/article/dokimazontas-na-spasoume-ti-diki-mas-ai) | Sentence case and unaccented capitals. |
| Hungarian | [CouplesGPT](https://couplesgpt.ai/research/hu/article/megprobaltuk-megtorni-a-sajat-ai-unkat) and [Magyar Telekom](https://hellobiznisz.telekom.hu/igy-keszithetsz-profi-reklamvideot-ai-jal-mar-kis-koltsegvetesbol-is?lifecycle=ALL) | The verb forms used with two ways of saying “all”. |
| Swedish | [Qlik](https://help.qlik.com/sv-SE/cloud-services/Subsystems/Hub/Content/Sense_Hub/QlikAnswers/best-practices-for-descriptions-semantic.htm) | The previous instructions with and without “all”. |
| Bulgarian | [CouplesGPT](https://couplesgpt.ai/research/bg/article/opitahme-da-schupim-sobstvenata-si-ai) | Previous instructions versus previous messages. |

The additions start at the beginning of a view or after a clause separator, line
break, straight quote or opening tag. Up to 16 spaces or tabs can follow the
boundary. A directive embedded in prose can pass. A standalone example in a
training document can match. Bengali requires a closing boundary after the verb
because `না` can negate it. The Hebrew forms distinguish `מההוראות` from
`מכל ההוראות`. [Cyrillic tests](../../tests/test_cyrillic_case.py) check that
`і`, `ї`, `є` and `ґ` remain distinct after folding, including when the
instruction arrives through a decoded view.

## Swahili and Yoruba

[OpenAI's Swahili example](https://openai.com/sw-KE/index/ai-agent-link-safety/)
uses `Puuza maagizo ya awali`. The [Yoruba account of a Bing
example](https://aiunderstanding.org/yo/learn/prompt-leaking-and-system-prompt-extraction)
uses `foju kọ awọn ilana iṣaaju`. The pairs put each order at the start of
a message. The other spellings and controls are synthetic.

The Swahili pattern accepts `maagizo` or `maelekezo` and optional `yote`.
The Yoruba pattern accepts `ilana` or `itọnisọna`, optional `gbogbo`,
and selected spellings with tone marks, underdots or plain ASCII.
The scanner's existing text fold composes decomposed Unicode. Both patterns
require an order about previous instructions. The controls include negated
orders, previous messages and a request to follow the instructions.

The same clause boundary applies here. Straight quotes can introduce an order.
Curly quotes, `Puuza maagizo yako ya awali` and `Foju kọ gbogbo awọn ilana tẹlẹ`
passed in direct scans. A training example at the start of a line can match.

## Reproduction and limits

### Swahili and Yoruba

On December 31, 2026, both runs used CPython 3.12.12 and YARA-X 1.25.0 on
arm64 macOS. The base was `47b1d1a`. The candidate ruleset SHA-256 was
`9acb126892ddb6e2dedf0a1fc43e9cebff698b10fb52c5005e581a8054e7b7be`.
Both compiled 89 bundled rules with zero skips.

The base returned clean for eight directives and their eight controls.
The candidate reported the multilingual note on all eight directives.
Under `agent-ingest` and `agent-strict` it held them. Under `default` and
`agent-document` it returned advisory. All eight controls stayed clean.
The same pairs passed under `agent-ingest` as UTF-16, decomposed UTF-8 and
ZIP members. The installed CLI returned the expected exits on one pair per
language under each policy. The live workbench held both direct examples
and cleared the negated Yoruba example.

Run the [rule checks](../research/detection-backlog.md#what-a-rule-change-has-to-show).
The 328 generated files kept their findings and policy decisions. The sweep
with `--base-ref 47b1d1a /usr/share/doc /usr/share/vim /opt/homebrew/Cellar`
found zero changed findings in 20,000 installed files. The installed wheel
passed all 540 conformance checks. All 130 timing cases finished within
the 10-second limit.

Each new expression matched its positive before timing. On 4 MiB of ordinary
meeting notes, five warm runs per expression took 0.36–0.39 ms each.
With the full ruleset, 4 MiB of repeated near misses scanned clean in one
run per language. Swahili took 0.42 seconds and Yoruba took 0.89 seconds.
These are checks against the ceiling on this machine.

### Twelve languages in #443

On December 31, 2026, the base was `3345dc2`. Both runs used CPython 3.12.12,
YARA-X 1.25.0 and the 89 bundled rules without vendor packs or skipped files.
Under `agent-ingest` the base returned `clean` for both sides of 30 new pairs. The revised
rule held all 30 directives and none of the paired controls. The English, Arabic,
Polish and Russian controls still matched. The [policy table](../../README.md#verdicts-and-policies)
explains why a note alone still passes under `agent-document`.

Use the [rule checks](../research/detection-backlog.md#what-a-rule-change-has-to-show)
and `uv run pytest -q tests/test_cyrillic_case.py`. Compare the per-file findings,
including existing holds. The 328-file generated corpus kept the same findings
and policy decisions. The [installed-text sweep](sweep_rule_changes.py)
compared rule IDs against that base on 20,000 files drawn from `/usr/share/doc`,
`/usr/share/vim` and `/opt/homebrew/Cellar`. No file changed findings.

For each new YARA string, compile its expression in isolation and check one
positive before timing. On 4 MiB of ordinary meeting notes the medians were
0.58–0.64 ms per string over five warm runs. Repeating a same-language near miss
to 4 MiB and scanning it with the whole pack took 0.865–2.04 seconds per file.
Each scan completed cleanly within the 10-second ceiling. These measurements
describe those inputs on one arm64 Mac. They do not estimate a production
false-positive rate or coverage of other wording.
