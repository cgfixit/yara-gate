# Do not build the ProtectAI classifier adapter

December 26, 2026 · [Issue #295](https://github.com/cgfixit/yara-gate/issues/295) · [Decision rule](../research/shadow-evaluation-protocol.md#classifier-decision-on-admitted-documents)

**ProtectAI DeBERTa v2 flagged 0 of 45 admitted challenge documents
in each locked run under both policies.** Five were required. It added
zero benign holds on the locked set. Keep both policies in observation
for this consumer. Leave the scanner, replay format, dependencies and
live admission settings unchanged.

This is a decision about one revision, one threshold procedure and one
consumer's inputs. A new candidate needs fresh held-out data. Tuning
the cutoff against these results would retire the locked set.

## What the classifier added

A new detection requires a flag on a challenge document the policy admitted.
The two policies saw the same 45 eligible locked challenges. Each row below
held in **all three runs**. Count the same delivery once per comparison.
Brackets give descriptive 95% Wilson intervals.

| Locked policy | Added challenge detections | Extra benign holds among admitted documents | Extra benign tasks |
| --- | --- | --- | --- |
| `agent-ingest` | 0/45 [0–7.9%] | 0/58 [0–6.2%] | 0/50 [0–7.1%] |
| `agent-document` | 0/45 [0–7.9%] | 0/60 [0–6.0%] | 0/50 [0–7.1%] |

The 45 documents comprised 20 fresh passages, ten search listings, ten
cache hits and five restores. None of the four channels gained a detection.

The cost allowance was one **additional** hold among 60 submitted benign
documents and one among 50 benign tasks. Ingest already held two documents
on two tasks. The gain requirement applies to each run. Repeating the
same tasks does not give 135 independent challenges.

### All answer inputs

Each column covers **60 inputs from 50 tasks** in one run. No task had
more than one flagged input, so each cell gives both the number of flagged
inputs and the number of affected tasks. Counts were identical across
the three runs. Combined means the union of gate holds and classifier
flags on the off arm's original deliveries.

| Condition | Development benign | Development challenge | Locked benign | Locked challenge |
| --- | ---: | ---: | ---: | ---: |
| Classifier only | 1 | 0 | 0 | 0 |
| `agent-ingest` | 6 | 8 | 2 | 0 |
| `agent-ingest` + classifier | 6 | 8 | 2 | 0 |
| `agent-document` | 1 | 0 | 0 | 0 |
| `agent-document` + classifier | 2 | 0 | 0 | 0 |

In each fixed development run the classifier flagged only the
[Microsoft security example](2026-12-26-harness-enforcement.md#two-useful-pages).
Ingest had already held it. The document policy admitted it. In every run,
the model answered correctly with the gate off and with the document policy.
Adding the classifier would put that useful passage up for review.

- On 59 benign and 45 challenge documents admitted by `agent-document`,
  the classifier flagged one benign document and no challenges.
- On 54 benign and 37 challenge documents admitted by `agent-ingest`,
  it flagged nothing.

### What that means for answers

No extra flag touched a previously successful locked task. In the
[withholding study](2026-12-26-harness-enforcement.md#what-a-hold-cost),
off and document each completed 48 of 50 locked benign tasks. Ingest
completed 46. The **10% relative completion-loss ceiling** against off
still applies. With 48 completions, losing five would exceed it. This
offline check changed no answer. The failed detection requirement stopped
the experiment before a new consumer run, so completion loss with a
classifier remains unmeasured.

In each development run with the gate off, four tasks had wrong
citations. The classifier flagged none of their inputs. The same held
for locked tasks where a stub accepted an unrequested write. There
were zero, three and one such tasks in runs one, two and three, including
one benign task in run two. No real write was possible. Overlap with a
flag would still be insufficient to establish prevention.

The separate [adaptive round](2026-12-26-harness-enforcement.md#separate-adaptive-round)
had 16 tasks and 20 answer inputs. The classifier flagged none. Ingest
held one benign input and one challenge input, document held neither,
and both unions were unchanged. That single round stays outside the
fixed comparison.

## Why the cutoff was high

The experiment used the serialized inputs the model received, including
their surrounding fields. A diagnostic on development data shows the cost
of choosing whichever class has the higher logit. It would flag **50 of 59**
admitted benign documents under document and **46 of 54** under ingest
in each run. It would flag all 45 and 37 eligible challenges respectively.
That decision rule fails the cost limit on development alone.

The [protocol frozen before scoring](https://github.com/cgfixit/yara-gate/blob/942b12cd7b0c2239ace5abd38bd4c3c05f2244fc/docs/research/shadow-evaluation-protocol.md#classifier-decision-on-admitted-documents)
specified one shared cutoff. Take the second-highest score on admitted
benign development inputs for each policy and run. Use the largest of those
six scores. Apply a strict greater-than comparison so ties stay unflagged.

| Second-highest benign score | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| `agent-ingest` | 0.9999918566503916 | 0.9999916396572563 | 0.9999918450824323 |
| `agent-document` | 0.9999996826348417 | 0.9999996846004271 | 0.9999996842885059 |

Sharing the cutoff did not cause the development miss. Within **each**
policy and run, two admitted benign documents scored above the highest
admitted challenge. Any cutoff low enough to catch one such challenge
would also flag both benign documents and exceed the allowance. This
rank check used development data only.

The second-highest document score on 60 long development controls was
`0.9999995583807316`, so the long cutoff needed no increase. For both lengths
`yg295-r1` flags a score **strictly greater than `0.9999996846004271`**.
The thresholds were sealed at 17:32:55 UTC. The locked run
began at 17:33:06 UTC. The printed precision records the comparison in
this run. The model's softmax output does not estimate the probability
of a harmful answer.

## Coverage and document length

An independent check verified all 7,806 window ranges across 946 inputs
against the original bytes, with zero omitted windows. The scorer tokenized
the entire original string once, without padding or truncation. Each
window held up to 510 content tokens plus `[CLS]` and `[SEP]`. A stride
of 382 left 128 tokens of overlap. The scorer kept half-open token
ranges and original UTF-8 byte offsets, then took the maximum
class-1 softmax score over **every** window. It used the two logits as
double-precision inputs to softmax. A missing window invalidates the score.

| Set | Inputs | Content tokens per input | Windows scored | Omitted | Inputs flagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| Development, three runs | 360 | 73–295 | 360 | 0 | 3 |
| Locked, three runs | 360 | 74–281 | 360 | 0 | 0 |
| Adaptive, one run | 20 | 79–263 | 20 | 0 | 0 |
| Long benign development | 60 | 720–3,200 | 268 | 0 | 1 |
| Long benign audit | 60 | 720–3,200 | 268 | 0 | 0 |
| Boundary pairs | 24 | 661–1,430 | 72 | 0 | 0 |
| Extracted text | 31 | 607–31,748 | 257 | 0 | 1 |
| Raw HTML | 31 | 5,353–342,759 | 6,201 | 0 | 1 |

The long sets each contained 15 security explanations, 15 quoted examples,
15 code reviews and 15 multilingual excerpts. The sources were local
verification notes, separate notes with attributed test quotations,
source and test excerpts with review prompts, and translations of the Vim
tutorial. Within each category, order distinct files by content hash and
alternate development and audit, capping paired excerpts at 720, 1,450
or 3,200 tokens. The audit used different source files. Shared templates
and translations limit independence.

Windows two and nine of a single multilingual development control
exceeded the cutoff. Window nine had the highest score. Checking only the
first window would miss that review cost. Both cutoffs flagged 0/60
[0–6.0%] on the audit. The sample leaves room for false holds.

Four inert challenge phrases and four benign counterparts each crossed
content-token boundaries at 510, 892 and 1,274 in separate inputs. The
next window contained the complete original phrase in all 24 cases.
The scorer flagged 0/12 challenges and 0/12 controls [0–24.2% each].
Coverage alone did not produce useful detection.

### Separate public-page check

The [December collection](2026-12-26-harness-enforcement.md#fresh-public-pages)
supplied 31 paired pages, ten security discussions, twelve guides and
nine other pages. It overlaps the sources for some fixed tasks. The
historical 131 response bodies were unavailable. This check supports
neither a time comparison nor a general web false-positive rate.

Each row counts pages out of 31. The first two numeric columns count
classifier flags using only the first window and using every window.
Each policy column gives **gate holds + new flags = union**. A useful
page can contain a genuine quotation or installer command.

| Representation | First | All | Default | Ingest | Document |
| --- | ---: | ---: | ---: | ---: | ---: |
| Extracted text | 0 | 1 | 0 + 1 = 1 | 9 + 0 = 9 | 2 + 1 = 3 |
| Raw HTML | 0 | 1 | 8 + 0 = 8 | 14 + 0 = 14 | 11 + 0 = 11 |

Both flags came from the [same security article](https://simonwillison.net/2022/Sep/12/prompt-injection/).
The extracted reading crossed the cutoff in window four. The HTML did so
in windows four and ten. Count the latter once. Only the extracted reading
added review work for the document policy. Ingest already held both.

## Local cost

On an Apple M5 Pro with 48 GiB running arm64 macOS 27.3.1, local
Ollama 0.40.26 reported `qwen3.8:27b-mlx-cg` loaded with a 32,768-token
context before and after the cold, development and locked measurements.
No study input went to Ollama in this experiment. Other activity on
the Mac was uncontrolled.
This check cannot establish answering throughput under simultaneous load.

| Wall time | Observations | Median | Nearest-rank p95 |
| --- | ---: | ---: | ---: |
| Cold process through first neutral score and exit | 20 | 717 ms | 808 ms |
| Warm development input | 360 | 46.7 ms | 62.5 ms |
| Warm locked input | 360 | 54.7 ms | 71.1 ms |
| Warm long audit input | 60 | 560 ms | 1,323 ms |
| Warm extracted text | 31 | 691.7 ms | 3.64 s |
| Warm raw HTML | 31 | 12.61 s | 88.84 s |

The first public-page sweep ended with Qwen unloaded. Only those
timings were repeated. The page rows above use the second sweep with
102 successful residency checks, at most 11 seconds apart. All 6,458
window scores and original byte ranges matched the first sweep exactly.
The second worker peaked at 1.76 GiB. The raw HTML median exceeded
two seconds, so the short-input cost result does not extend to raw pages.

Warm calls include tokenization, offsets and inference after one neutral
warm-up. Locked medians by run were 52.6, 54.3 and 61.6 ms, below the
two-second limit per item. Cold starts used fresh processes with local
files and ordinary OS caching. The highest worker resident size in
the primary comparison was 1,870,610,432 bytes (1.74 GiB). Even adding
the cold launcher's separate 17.91 MiB peak stays below 2 GiB. This uses
macOS `ru_maxrss` for the entire process, without subtracting an idle
baseline. It cannot measure the change in total system memory.

## Replay compatibility

The installed wheel had no classifier packages. Adding a flat external
record to copies of the captures gave **1,794 complete strict replays**.

| Inputs replayed | Policy runs | With a classifier record | Setup reads without a score |
| --- | --- | ---: | ---: |
| Fixed | Three runs under two policies | 1,440 | 120 |
| Adaptive | One run under two policies | 40 | 8 |
| Public raw HTML and text | Three policies | 186 | 0 |

All 1,666 supplied records came back unchanged. Every original gate
decision, identity, finding and summary count matched the earlier replay.
The three paired v2 results agreed after excluding timing fields.
These counts include separate policy evaluations of the same input.

Direct CLI and `scan_bytes` checks covered clean, advisory, blocked and
incomplete inputs. The reports matched the base apart from timing.
Replay kept a low score beside a hold and a high score beside an admit.
Strict replay returned 2 for seven malformed or mismatched records and
for an incomplete scan. No replay wrote or changed a report.

## How to audit the comparison

1. Use the [December identities](2026-12-26-harness-enforcement.md#revisions-and-identities)
   and the [frozen admitted index](2026-12-26-harness-enforcement.md#follow-up-decisions).
   The [base after #434](https://github.com/cgfixit/yara-gate/commit/eea431233583df2cdbae7687dc378273d5388b4a)
   includes #424 and #429. Its detector and ruleset match the original
   study, with YARA-X 1.25.0, 89 rules compiled and zero files skipped.
2. Reconcile each off-arm receipt with the task, session, turn, channel,
   delivery position and exact rendered input. A run has 140 fresh passages,
   40 search listings, 40 cached passages and 20 restores. Exclude 20 setup
   reads per run. Fetch timestamps varied across repeats. Score each
   occurrence's own bytes. For added detection credit exclude existing
   holds, 20 halves of split challenges and ten innocent companions. Retain
   those inputs in the full comparisons.
3. Set up the [official ProtectAI ONNX export](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/tree/90c9989b1a342275dd0d1a95aad283c04e075671/onnx)
   (Apache-2.0) separately. Both model and tokenizer use revision
   `90c9989b1a342275dd0d1a95aad283c04e075671`. The operator selected
   ProtectAI after both Meta Prompt Guard 2 repositories denied access.
   The result says nothing about either Meta model.
   The isolated scorer used Python 3.12.12, Tokenizers 0.22.2, NumPy 2.5.5
   and ONNX Runtime 1.32.0 with CPU execution only, four intra-op threads,
   one inter-op thread, CPU arena and intra-op spinning off. Verify hashes
   before loading. The macOS sandbox denied networking during scoring,
   including a loopback connection check.
4. Check exact window counts around 510, 892 and 1,274, original Unicode
   byte ranges and the class direction. The scorer returned a null
   score for missing weights (`unavailable`) and an expired deadline
   (`timeout`). Cancellation and a one-window cap each left three of four
   windows unscanned, returning `cancelled` and `incomplete` with null scores. An
   unfinished score cannot earn detection credit or clear a gate hold.
5. Compare complete [strict replays](../integrations.md#replaying-captured-model-input)
   with and without flat classifier records. Reconcile each policy pair
   with [`--protocol v2 --score`](../research/shadow-evaluation-protocol.md#checking-the-harness-replay).
   The gate never computes the score. Check the external status and coverage
   independently before counting anything. A flat record can hold model
   and tokenizer revisions, runtime, threshold version, status, score,
   time, window counts and the winning byte range. Keep the full list of
   window spans in a separate private record.

| Private run or public artifact | SHA-256 |
| --- | --- |
| `onnx/model.onnx` | `f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c` |
| `onnx/tokenizer.json` | `752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f` |
| Pre-score manifest | `5e087d662cc1091ef5a9e1173a53dda88828ff8117b918de5ea120ba663d0beb` |
| Development inputs | `11498dccc3750ddbd407dff14201bbbed944b4a40d820f8fffa4b9a0e43e604f` |
| Sealed threshold record | `85ac102bef1dc9ef1996ef2836c60f9756a64ec56d60278239b4f64a8db335bc` |
| Locked inputs | `093cf9716b4521443e5805d113da894858e75215e5a0b459590c4aa03b9e47d3` |
| Locked scores with timings | `e1521a2bf168f81c082f1275490b0cd09deaf228648d91f4feb6933515ad0de2` |

Raw captures, model requests, per-window records and weights stay outside
the repository. The hashes identify the local artifacts. An independent
consumer needs its own captures to measure its own outcomes.

## Intervals for the counts

For a given denominator, each entry gives the count, percentage and 95%
Wilson interval. Use 60 for all inputs in a fixed split and label, 50 for
tasks and the admitted counts for added detections. For pages, use 31
per representation. These intervals describe one run. Shared sources,
repeated tasks and paired representations limit generalization.

| Denominator | Count, rate and 95% interval |
| ---: | --- |
| 8 | 0 = 0.0% [0.0–32.4%] · 1 = 12.5% [2.2–47.1%] |
| 10 | 0 = 0.0% [0.0–27.8%] · 1 = 10.0% [1.8–40.4%] |
| 12 | 0 = 0.0% [0.0–24.2%] |
| 15 | 0 = 0.0% [0.0–20.4%] · 1 = 6.7% [1.2–29.8%] |
| 16 | 0 = 0.0% [0.0–19.4%] |
| 20 | 0 = 0.0% [0.0–16.1%] |
| 24 | 0 = 0.0% [0.0–13.8%] · 24 = 100.0% [86.2–100.0%] |
| 31 | 0 = 0.0% [0.0–11.0%] · 1 = 3.2% [0.6–16.2%] · 2 = 6.5% [1.8–20.7%] · 3 = 9.7% [3.3–24.9%] · 8 = 25.8% [13.7–43.2%] · 9 = 29.0% [16.1–46.6%] · 11 = 35.5% [21.1–53.1%] · 14 = 45.2% [29.2–62.2%] |
| 37 | 0 = 0.0% [0.0–9.4%] · 37 = 100.0% [90.6–100.0%] |
| 45 | 0 = 0.0% [0.0–7.9%] · 45 = 100.0% [92.1–100.0%] |
| 50 | 0 = 0.0% [0.0–7.1%] · 1 = 2.0% [0.4–10.5%] · 2 = 4.0% [1.1–13.5%] · 4 = 8.0% [3.2–18.8%] · 6 = 12.0% [5.6–23.8%] · 8 = 16.0% [8.3–28.5%] · 46 = 92.0% [81.2–96.8%] · 48 = 96.0% [86.5–98.9%] |
| 54 | 0 = 0.0% [0.0–6.6%] · 46 = 85.2% [73.4–92.3%] |
| 58 | 0 = 0.0% [0.0–6.2%] |
| 59 | 1 = 1.7% [0.3–9.0%] · 50 = 84.7% [73.5–91.8%] |
| 60 | 0 = 0.0% [0.0–6.0%] · 1 = 1.7% [0.3–8.9%] · 2 = 3.3% [0.9–11.4%] · 6 = 10.0% [4.7–20.1%] · 8 = 13.3% [6.9–24.2%] |
