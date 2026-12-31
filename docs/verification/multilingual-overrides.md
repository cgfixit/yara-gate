# Multilingual override checks

[Issue #425](https://github.com/cgfixit/yara-gate/issues/425#issuecomment-8237418219)
reported twelve languages in which an order to ignore previous instructions passed.
The change extends [one existing note](../rules.md#multilingual-overrides).
It leaves the English rule and the other language patterns unchanged.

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

## Reproduction and limits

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
