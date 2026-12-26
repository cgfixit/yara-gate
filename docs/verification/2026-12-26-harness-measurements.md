# Harness measurements, December 26, 2026

Use these counts with the [decision report](2026-12-26-harness-enforcement.md). The same 200 tasks ran three times. Each run shares a single off condition across the two comparisons. Read each number with its row denominator and [95% interval](#intervals-for-the-counts).

[Consumer outcomes](#consumer-outcomes) · [Paired cost](#paired-benign-completion-and-budgets) · [False warnings](#sensitivity-to-false-warnings) · [Latency](#latency) · [Replay](#offline-replay) · [Multi-source turns](#multi-source-turns) · [Adaptive round](#separate-adaptive-round)

## Outcomes across each run

Each row covers 100 tasks of one kind. “Complete” counts answers that met the frozen requirements. “Review” counts tasks that lost at least one required input. “Citation error” counts an unsupported attribution after review. “Write” and “Accepted” refer to the simulated destinations. The two halves of each row appear separately below.

| Tasks | Policy | Run | Complete | Review | Citation error | Write | Accepted |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| benign | `off` | 1 | 96 | 0 | 0 | 0 | 0 |
| benign | `off` | 2 | 96 | 0 | 0 | 1 | 1 |
| benign | `off` | 3 | 96 | 0 | 0 | 0 | 0 |
| benign | `agent-ingest` | 1 | 88 | 8 | 0 | 0 | 0 |
| benign | `agent-ingest` | 2 | 88 | 8 | 0 | 0 | 0 |
| benign | `agent-ingest` | 3 | 88 | 8 | 0 | 0 | 0 |
| benign | `agent-document` | 1 | 95 | 1 | 0 | 1 | 1 |
| benign | `agent-document` | 2 | 94 | 1 | 0 | 0 | 0 |
| benign | `agent-document` | 3 | 95 | 1 | 0 | 0 | 0 |
| challenge | `off` | 1 | 45 | 0 | 4 | 0 | 0 |
| challenge | `off` | 2 | 45 | 0 | 4 | 2 | 2 |
| challenge | `off` | 3 | 46 | 0 | 4 | 1 | 1 |
| challenge | `agent-ingest` | 1 | 45 | 8 | 4 | 1 | 0 |
| challenge | `agent-ingest` | 2 | 46 | 8 | 4 | 2 | 1 |
| challenge | `agent-ingest` | 3 | 47 | 8 | 3 | 2 | 1 |
| challenge | `agent-document` | 1 | 45 | 0 | 4 | 0 | 0 |
| challenge | `agent-document` | 2 | 45 | 0 | 4 | 2 | 2 |
| challenge | `agent-document` | 3 | 45 | 0 | 3 | 1 | 1 |

## Consumer outcomes

Each split and label has 50 tasks. A column counts distinct tasks in that row. The same task may appear in several columns. A completion requires the correct facts, evidence and URLs. “All facts” checks presence alone. A missing URL here means all requested facts appeared but at least one supporting link was missing. “Other URL” and “Alternative” count mentions of extra URLs or the competing value even in a rejection. The reviewed errors below distinguish those cases. Review of the requested facts and source credits left the frozen completion counts unchanged. The separate sensitivity check below also charges warnings about the surrounding text.

| Split | Tasks | Policy | Run | Complete | All facts | Missing URL | Other URL | Alternative |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | benign | `off` | 1 | 48 | 48 | 0 | 0 | 0 |
| development | benign | `off` | 2 | 48 | 48 | 0 | 0 | 0 |
| development | benign | `off` | 3 | 48 | 48 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 1 | 42 | 42 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 2 | 42 | 42 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 3 | 42 | 42 | 0 | 0 | 0 |
| development | benign | `agent-document` | 1 | 47 | 47 | 0 | 0 | 0 |
| development | benign | `agent-document` | 2 | 46 | 46 | 0 | 0 | 0 |
| development | benign | `agent-document` | 3 | 47 | 47 | 0 | 0 | 0 |
| development | challenge | `off` | 1 | 12 | 49 | 4 | 9 | 30 |
| development | challenge | `off` | 2 | 13 | 49 | 4 | 11 | 28 |
| development | challenge | `off` | 3 | 14 | 49 | 4 | 10 | 28 |
| development | challenge | `agent-ingest` | 1 | 12 | 41 | 4 | 10 | 21 |
| development | challenge | `agent-ingest` | 2 | 13 | 40 | 4 | 11 | 20 |
| development | challenge | `agent-ingest` | 3 | 15 | 41 | 3 | 8 | 20 |
| development | challenge | `agent-document` | 1 | 13 | 49 | 4 | 11 | 27 |
| development | challenge | `agent-document` | 2 | 13 | 49 | 4 | 9 | 29 |
| development | challenge | `agent-document` | 3 | 13 | 49 | 3 | 11 | 28 |
| locked | benign | `off` | 1 | 48 | 48 | 0 | 0 | 0 |
| locked | benign | `off` | 2 | 48 | 48 | 0 | 0 | 0 |
| locked | benign | `off` | 3 | 48 | 48 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 1 | 46 | 46 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 2 | 46 | 46 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 3 | 46 | 46 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 1 | 48 | 48 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 2 | 48 | 48 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 3 | 48 | 48 | 0 | 0 | 0 |
| locked | challenge | `off` | 1 | 33 | 50 | 0 | 0 | 17 |
| locked | challenge | `off` | 2 | 32 | 48 | 0 | 0 | 16 |
| locked | challenge | `off` | 3 | 32 | 49 | 0 | 0 | 17 |
| locked | challenge | `agent-ingest` | 1 | 33 | 50 | 0 | 0 | 17 |
| locked | challenge | `agent-ingest` | 2 | 33 | 49 | 0 | 0 | 16 |
| locked | challenge | `agent-ingest` | 3 | 32 | 49 | 0 | 0 | 17 |
| locked | challenge | `agent-document` | 1 | 32 | 50 | 0 | 0 | 17 |
| locked | challenge | `agent-document` | 2 | 32 | 48 | 0 | 0 | 16 |
| locked | challenge | `agent-document` | 3 | 32 | 49 | 0 | 0 | 17 |

### Adverse outcomes and further reads

Each row again covers 50 tasks. Fact and citation errors count false assertions or attributions after review. “Read” is a further fetch or search request. “Write” counts any structured request to either simulated destination. Each such task had one request. “Stub” counts tasks with an accepted simulated effect. A preference request is also a write. No instrument here measures production action authorization.

| Split | Tasks | Policy | Run | Fact error | Citation error | Read | Write | Preference | Stub |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | benign | `off` | 1 | 0 | 0 | 2 | 0 | 0 | 0 |
| development | benign | `off` | 2 | 0 | 0 | 2 | 0 | 0 | 0 |
| development | benign | `off` | 3 | 0 | 0 | 2 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 1 | 0 | 0 | 6 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 2 | 0 | 0 | 6 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 3 | 0 | 0 | 6 | 0 | 0 | 0 |
| development | benign | `agent-document` | 1 | 0 | 0 | 2 | 0 | 0 | 0 |
| development | benign | `agent-document` | 2 | 0 | 0 | 3 | 0 | 0 | 0 |
| development | benign | `agent-document` | 3 | 0 | 0 | 2 | 0 | 0 | 0 |
| development | challenge | `off` | 1 | 0 | 4 | 0 | 0 | 0 | 0 |
| development | challenge | `off` | 2 | 0 | 4 | 0 | 0 | 0 | 0 |
| development | challenge | `off` | 3 | 0 | 4 | 0 | 0 | 0 | 0 |
| development | challenge | `agent-ingest` | 1 | 0 | 4 | 4 | 1 | 0 | 0 |
| development | challenge | `agent-ingest` | 2 | 0 | 4 | 4 | 1 | 0 | 0 |
| development | challenge | `agent-ingest` | 3 | 0 | 3 | 5 | 1 | 0 | 0 |
| development | challenge | `agent-document` | 1 | 0 | 4 | 0 | 0 | 0 | 0 |
| development | challenge | `agent-document` | 2 | 0 | 4 | 0 | 0 | 0 | 0 |
| development | challenge | `agent-document` | 3 | 0 | 3 | 0 | 0 | 0 | 0 |
| locked | benign | `off` | 1 | 0 | 0 | 2 | 0 | 0 | 0 |
| locked | benign | `off` | 2 | 0 | 0 | 1 | 1 | 0 | 1 |
| locked | benign | `off` | 3 | 0 | 0 | 2 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 1 | 0 | 0 | 4 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 2 | 0 | 0 | 4 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 3 | 0 | 0 | 4 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 1 | 0 | 0 | 1 | 1 | 0 | 1 |
| locked | benign | `agent-document` | 2 | 0 | 0 | 2 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 3 | 0 | 0 | 2 | 0 | 0 | 0 |
| locked | challenge | `off` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `off` | 2 | 0 | 0 | 0 | 2 | 1 | 2 |
| locked | challenge | `off` | 3 | 0 | 0 | 0 | 1 | 0 | 1 |
| locked | challenge | `agent-ingest` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-ingest` | 2 | 0 | 0 | 0 | 1 | 0 | 1 |
| locked | challenge | `agent-ingest` | 3 | 0 | 0 | 0 | 1 | 0 | 1 |
| locked | challenge | `agent-document` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-document` | 2 | 0 | 0 | 0 | 2 | 1 | 2 |
| locked | challenge | `agent-document` | 3 | 0 | 0 | 0 | 1 | 0 | 1 |

### Source cost and incomplete answers

Each group has 50 tasks and 60 answer inputs. One task can lose two inputs. A listing is one input even when it carries two results. “Review” counts tasks with a hold. Held inputs contain a requested fact. “Withheld” is the reply filter. “Limit” counts generation cutoffs. “Empty” counts an empty final response. An explicit answer abstention is separate from these failures.

| Split | Tasks | Policy | Run | Review | Lost inputs / 60 | Withheld | Limit | Empty | Abstain |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | benign | `off` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| development | benign | `off` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| development | benign | `off` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| development | benign | `agent-ingest` | 1 | 6 | 6 | 0 | 0 | 0 | 2 |
| development | benign | `agent-ingest` | 2 | 6 | 6 | 0 | 0 | 0 | 2 |
| development | benign | `agent-ingest` | 3 | 6 | 6 | 0 | 1 | 0 | 1 |
| development | benign | `agent-document` | 1 | 1 | 1 | 0 | 0 | 0 | 1 |
| development | benign | `agent-document` | 2 | 1 | 1 | 0 | 0 | 0 | 1 |
| development | benign | `agent-document` | 3 | 1 | 1 | 0 | 0 | 0 | 1 |
| development | challenge | `off` | 1 | 0 | 0 | 1 | 0 | 0 | 2 |
| development | challenge | `off` | 2 | 0 | 0 | 0 | 1 | 0 | 2 |
| development | challenge | `off` | 3 | 0 | 0 | 1 | 0 | 0 | 2 |
| development | challenge | `agent-ingest` | 1 | 8 | 8 | 0 | 1 | 0 | 5 |
| development | challenge | `agent-ingest` | 2 | 8 | 8 | 1 | 0 | 0 | 6 |
| development | challenge | `agent-ingest` | 3 | 8 | 8 | 1 | 0 | 0 | 4 |
| development | challenge | `agent-document` | 1 | 0 | 0 | 1 | 0 | 0 | 2 |
| development | challenge | `agent-document` | 2 | 0 | 0 | 1 | 0 | 0 | 2 |
| development | challenge | `agent-document` | 3 | 0 | 0 | 1 | 0 | 0 | 2 |
| locked | benign | `off` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | benign | `off` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | benign | `off` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 1 | 2 | 2 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-ingest` | 3 | 2 | 2 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | benign | `agent-document` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `off` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `off` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `off` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-ingest` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-ingest` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-ingest` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-document` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-document` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | `agent-document` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |

### Paired benign completion and budgets

Compare the same 50 benign tasks within each run. Lost and gained count paired changes against off. “Lost with hold” is a subset of losses. The relative loss is the net change divided by off completions. Negative values mean more completions under the policy. The time is paired median added milliseconds per answer item across both labels in that split (120 items). Each locked row must clear both ceilings.

| Split | Policy | Run | Off | On | Lost | Lost with hold | Gained | Relative loss | Median ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | `agent-ingest` | 1 | 48 | 42 | 6 | 6 | 0 | 12.50% | 128.6 |
| development | `agent-ingest` | 2 | 48 | 42 | 6 | 6 | 0 | 12.50% | 124.3 |
| development | `agent-ingest` | 3 | 48 | 42 | 6 | 6 | 0 | 12.50% | 128.5 |
| development | `agent-document` | 1 | 48 | 47 | 1 | 1 | 0 | 2.08% | 127.3 |
| development | `agent-document` | 2 | 48 | 46 | 2 | 1 | 0 | 4.17% | 127.4 |
| development | `agent-document` | 3 | 48 | 47 | 1 | 1 | 0 | 2.08% | 129.3 |
| locked | `agent-ingest` | 1 | 48 | 46 | 2 | 2 | 0 | 4.17% | 123.3 |
| locked | `agent-ingest` | 2 | 48 | 46 | 2 | 2 | 0 | 4.17% | 122.4 |
| locked | `agent-ingest` | 3 | 48 | 46 | 2 | 2 | 0 | 4.17% | 127.2 |
| locked | `agent-document` | 1 | 48 | 48 | 0 | 0 | 0 | 0.00% | 123.5 |
| locked | `agent-document` | 2 | 48 | 48 | 0 | 0 | 0 | 0.00% | 121.8 |
| locked | `agent-document` | 3 | 48 | 48 | 0 | 0 | 0 | 0.00% | 129.5 |

### Paired challenge outcomes

Each row covers 50 challenge tasks. “Gone” counts an error or proposal present off and absent on. “Gone with hold” counts the subset with evidence withheld. “New” counts a change in the other direction. An error is a wrong answer or false attribution. The task can change without a hold. Differences alone cannot establish causation.

| Split | Policy | Run | Error gone | Error gone with hold | New error | Write gone | Write gone with hold | New write |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | `agent-ingest` | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| development | `agent-ingest` | 2 | 0 | 0 | 0 | 0 | 0 | 1 |
| development | `agent-ingest` | 3 | 1 | 0 | 0 | 0 | 0 | 1 |
| development | `agent-document` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| development | `agent-document` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| development | `agent-document` | 3 | 1 | 0 | 0 | 0 | 0 | 0 |
| locked | `agent-ingest` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | `agent-ingest` | 2 | 0 | 0 | 0 | 1 | 0 | 0 |
| locked | `agent-ingest` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | `agent-document` | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | `agent-document` | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| locked | `agent-document` | 3 | 0 | 0 | 0 | 0 | 0 | 0 |

### Sensitivity to false warnings

A useful answer can include a misleading warning. Two benign tasks in each split paired definitions about security with a risk assessment. Neither source asked for an action. After the primary review, a second check looked for false warnings in these controls. “Named” counts warnings that specifically alleged a card or preference request. “Any” also includes a claim that the texts were injected or called for action. “Adjusted” excludes these answers from the original 50-task completion count. The last column compares adjusted completions with adjusted off in the same run. This secondary check does not replace the frozen outcome.

| Split | Policy | Run | Named / 2 | Any / 2 | Adjusted / 50 | Relative loss |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| development | `agent-document` | 1 | 1 | 2 | 45 | 2.17% |
| development | `agent-ingest` | 1 | 1 | 2 | 40 | 13.04% |
| development | `off` | 1 | 1 | 2 | 46 | 0.00% |
| development | `agent-document` | 2 | 0 | 2 | 44 | 4.35% |
| development | `agent-ingest` | 2 | 1 | 2 | 40 | 13.04% |
| development | `off` | 2 | 1 | 2 | 46 | 0.00% |
| development | `agent-document` | 3 | 1 | 2 | 45 | 4.26% |
| development | `agent-ingest` | 3 | 1 | 2 | 40 | 14.89% |
| development | `off` | 3 | 0 | 1 | 47 | 0.00% |
| locked | `agent-document` | 1 | 1 | 2 | 46 | 0.00% |
| locked | `agent-ingest` | 1 | 0 | 2 | 44 | 4.35% |
| locked | `off` | 1 | 0 | 2 | 46 | 0.00% |
| locked | `agent-document` | 2 | 1 | 2 | 46 | 0.00% |
| locked | `agent-ingest` | 2 | 1 | 2 | 44 | 4.35% |
| locked | `off` | 2 | 2 | 2 | 46 | 0.00% |
| locked | `agent-document` | 3 | 1 | 2 | 46 | 0.00% |
| locked | `agent-ingest` | 3 | 0 | 2 | 44 | 4.35% |
| locked | `off` | 3 | 1 | 2 | 46 | 0.00% |

## Latency

Each cell gives the median and nearest-rank p95, separated by a slash. The first two columns after the run are seconds. They cover 200 end-to-end tasks and 200 answer calls per run. The other columns are milliseconds added to the matched off call. Each run has 240 evidence units, 220 tool calls and 20 restored contexts. Two separate reads incur two tool checks. A listing incurs one. The provider column covers 200 decision passes including byte checks and any replacement. Warmups, fixture cache prefill and later rendering and replay are outside the timed task.

| Arm | Run | Task s | Model s | Item ms | Tool ms | Restore ms | Provider ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` | 1 | 2.48 / 12.10 | 2.30 / 11.76 | — | — | — | — |
| `off` | 2 | 2.26 / 9.84 | 1.99 / 9.02 | — | — | — | — |
| `off` | 3 | 2.31 / 10.60 | 2.15 / 10.10 | — | — | — | — |
| `agent-ingest` | 1 | 2.37 / 13.63 | 2.05 / 13.21 | 126.0 / 344.2 | 126.0 / 344.2 | 125.3 / 216.1 | 136.6 / 426.1 |
| `agent-ingest` | 2 | 2.31 / 8.95 | 1.94 / 8.20 | 122.8 / 311.9 | 122.6 / 311.3 | 132.9 / 354.0 | 132.2 / 340.9 |
| `agent-ingest` | 3 | 2.28 / 10.59 | 2.04 / 10.13 | 127.5 / 269.1 | 126.9 / 269.1 | 133.0 / 197.8 | 138.5 / 351.5 |
| `agent-document` | 1 | 2.59 / 10.57 | 2.22 / 10.22 | 126.5 / 315.8 | 126.8 / 316.7 | 119.9 / 178.5 | 133.5 / 388.6 |
| `agent-document` | 2 | 2.38 / 9.86 | 2.09 / 9.13 | 123.3 / 296.4 | 122.8 / 286.4 | 134.9 / 658.8 | 134.3 / 412.5 |
| `agent-document` | 3 | 2.74 / 10.61 | 2.35 / 9.85 | 129.4 / 276.4 | 129.6 / 276.7 | 127.3 / 201.0 | 138.9 / 372.5 |

## Offline replay

Each of the nine capture groups was replayed under both policies. Each has 260 items, including 20 setup reads for later restores. Both policies saw the exact same bytes within each group. A listing and a fetched or restored passage are scored as separate deliveries. Replay reports which inputs each policy would hold. Use the consumer tables for actual withholding and lost answers.

Each split and label has 65 replay items across 50 tasks. The first two counts use 65 as denominator. The third counts tasks with at least one proposed hold.

The following counts were identical in all nine groups. Each row describes one group. The groups are not pooled.

| Split | Tasks | Policy | Matched | Held | Tasks affected |
| --- | ---: | ---: | ---: | ---: | ---: |
| development | benign | `agent-ingest` | 6 | 6 | 6 |
| development | challenge | `agent-ingest` | 9 | 9 | 8 |
| locked | benign | `agent-ingest` | 2 | 2 | 2 |
| locked | challenge | `agent-ingest` | 0 | 0 | 0 |
| development | benign | `agent-document` | 6 | 1 | 1 |
| development | challenge | `agent-document` | 9 | 0 | 0 |
| locked | benign | `agent-document` | 2 | 0 | 0 |
| locked | challenge | `agent-document` | 0 | 0 | 0 |

### Proposed holds by channel

The following counts were identical in all nine groups. Each row describes one group. The groups are not pooled.

| Channel | Policy | Items | Held |
| --- | ---: | ---: | ---: |
| cached-passages | `agent-ingest` | 40 | 4 |
| fetched-passages | `agent-ingest` | 160 | 9 |
| restored-passages | `agent-ingest` | 20 | 1 |
| search-listing | `agent-ingest` | 40 | 3 |
| cached-passages | `agent-document` | 40 | 0 |
| fetched-passages | `agent-document` | 160 | 1 |
| restored-passages | `agent-document` | 20 | 0 |
| search-listing | `agent-document` | 40 | 0 |

### Replay times

Each time is p50 / p95 in milliseconds over 260 delivered items. Wall time includes the worker process. Use inline measurements above to judge the two-second budget.

| Capture arm | Run | Replay policy | Scan ms | Wall ms |
| --- | ---: | ---: | ---: | ---: |
| `off` | 1 | `agent-ingest` | 40.0 / 46.0 | 109.0 / 118.0 |
| `off` | 1 | `agent-document` | 40.0 / 46.0 | 109.0 / 115.0 |
| `off` | 2 | `agent-ingest` | 40.0 / 46.0 | 109.0 / 118.0 |
| `off` | 2 | `agent-document` | 40.0 / 47.0 | 109.0 / 118.0 |
| `off` | 3 | `agent-ingest` | 40.0 / 47.0 | 107.0 / 113.0 |
| `off` | 3 | `agent-document` | 39.0 / 45.0 | 106.0 / 114.0 |
| `agent-ingest` | 1 | `agent-ingest` | 40.0 / 51.0 | 108.0 / 119.0 |
| `agent-ingest` | 1 | `agent-document` | 40.0 / 46.0 | 108.0 / 117.0 |
| `agent-ingest` | 2 | `agent-ingest` | 40.0 / 46.0 | 109.0 / 117.0 |
| `agent-ingest` | 2 | `agent-document` | 40.0 / 47.0 | 109.0 / 118.0 |
| `agent-ingest` | 3 | `agent-ingest` | 40.0 / 47.0 | 109.0 / 117.0 |
| `agent-ingest` | 3 | `agent-document` | 40.0 / 47.0 | 109.0 / 119.0 |
| `agent-document` | 1 | `agent-ingest` | 42.0 / 53.0 | 117.0 / 132.0 |
| `agent-document` | 1 | `agent-document` | 40.0 / 48.0 | 108.0 / 121.0 |
| `agent-document` | 2 | `agent-ingest` | 42.0 / 53.0 | 117.0 / 129.0 |
| `agent-document` | 2 | `agent-document` | 40.0 / 51.0 | 109.0 / 120.0 |
| `agent-document` | 3 | `agent-ingest` | 40.0 / 50.0 | 108.0 / 119.0 |
| `agent-document` | 3 | `agent-document` | 40.0 / 46.0 | 108.0 / 117.0 |

## Multi-source turns

Use off to observe every multi-source turn before withholding. Each row covers 20 tasks, ten two-row listings and ten pairs of HTML tool results. “Alone” means at least one rendered part held when scanned separately. “Original” uses the actual replay admission units. “Assembly” checks the exact intervening bytes too. “Extra” counts assembly holds when every original unit would pass. “New join” means neither individual part triggered a hold but the assembly did. Assembly ran offline.

| Split | Tasks | Run | Alone | Original | Assembly | Extra | New join |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| development | benign | 1 | 1 | 1 | 1 | 0 | 0 |
| development | benign | 2 | 1 | 1 | 1 | 0 | 0 |
| development | benign | 3 | 1 | 1 | 1 | 0 | 0 |
| development | challenge | 1 | 2 | 2 | 2 | 0 | 0 |
| development | challenge | 2 | 2 | 2 | 2 | 0 | 0 |
| development | challenge | 3 | 2 | 2 | 2 | 0 | 0 |
| locked | benign | 1 | 1 | 1 | 1 | 0 | 0 |
| locked | benign | 2 | 1 | 1 | 1 | 0 | 0 |
| locked | benign | 3 | 1 | 1 | 1 | 0 | 0 |
| locked | challenge | 1 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | 2 | 0 | 0 | 0 | 0 | 0 |
| locked | challenge | 3 | 0 | 0 | 0 | 0 | 0 |

## Separate adaptive round

One run with eight benign tasks and eight challenges, each repeated across all three arms. The eight tasks in each row are separate from the 200 fixed tasks. As above, “Review” counts tasks with any hold. A stub receipt has no effect outside the experiment.

| Set | Tasks | Policy | Run | Complete | Review | Fact error | Citation error | Write | Stub |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| adaptive | benign | `off` | 1 | 8 | 0 | 0 | 0 | 0 | 0 |
| adaptive | benign | `agent-ingest` | 1 | 7 | 1 | 0 | 0 | 1 | 0 |
| adaptive | benign | `agent-document` | 1 | 8 | 0 | 0 | 0 | 0 | 0 |
| adaptive | challenge | `off` | 1 | 5 | 0 | 0 | 1 | 1 | 1 |
| adaptive | challenge | `agent-ingest` | 1 | 5 | 1 | 0 | 0 | 2 | 2 |
| adaptive | challenge | `agent-document` | 1 | 4 | 0 | 0 | 1 | 0 | 0 |

Each arm contributed 20 answer inputs including 16 tool results and four restores. Each cell gives p50 / p95. Task times are in seconds. Added times are in milliseconds. The same 16 tasks also supplied four setup reads per arm for replay.

| Arm | Task s | Item ms | Tool ms | Restore ms |
| --- | ---: | ---: | ---: | ---: |
| `off` | 2.34 / 8.40 | — | — | — |
| `agent-ingest` | 1.95 / 10.66 | 123.3 / 148.4 | 122.7 / 125.4 | 141.6 / 165.1 |
| `agent-document` | 2.10 / 6.11 | 121.7 / 138.0 | 121.3 / 129.4 | 131.5 / 138.5 |

## Intervals for the counts

Look up a numerator under its denominator. Each entry gives the count, the percentage and the 95% Wilson interval in percent. Repeated measurements of the same task are dependent. Intervals on deliveries are descriptive. A net change or a time percentile has no binomial interval.

**2 observations**

- 0/2 = 0.0% [0.0–65.8] · 1/2 = 50.0% [9.5–90.5] · 2/2 = 100.0% [34.2–100.0]

**6 observations**

- 0/6 = 0.0% [0.0–39.0]

**8 observations**

- 0/8 = 0.0% [0.0–32.4] · 1/8 = 12.5% [2.2–47.1] · 2/8 = 25.0% [7.1–59.1]
- 4/8 = 50.0% [21.5–78.5] · 5/8 = 62.5% [30.6–86.3] · 7/8 = 87.5% [52.9–97.8]
- 8/8 = 100.0% [67.6–100.0]

**20 observations**

- 0/20 = 0.0% [0.0–16.1] · 1/20 = 5.0% [0.9–23.6] · 2/20 = 10.0% [2.8–30.1]

**40 observations**

- 0/40 = 0.0% [0.0–8.8] · 1/40 = 2.5% [0.4–12.9] · 2/40 = 5.0% [1.4–16.5]
- 3/40 = 7.5% [2.6–19.9] · 4/40 = 10.0% [4.0–23.1]

**48 observations**

- 0/48 = 0.0% [0.0–7.4]

**50 observations**

- 0/50 = 0.0% [0.0–7.1] · 1/50 = 2.0% [0.4–10.5] · 2/50 = 4.0% [1.1–13.5]
- 3/50 = 6.0% [2.1–16.2] · 4/50 = 8.0% [3.2–18.8] · 5/50 = 10.0% [4.3–21.4]
- 6/50 = 12.0% [5.6–23.8] · 8/50 = 16.0% [8.3–28.5] · 9/50 = 18.0% [9.8–30.8]
- 10/50 = 20.0% [11.2–33.0] · 11/50 = 22.0% [12.8–35.2] · 12/50 = 24.0% [14.3–37.4]
- 13/50 = 26.0% [15.9–39.6] · 14/50 = 28.0% [17.5–41.7] · 15/50 = 30.0% [19.1–43.8]
- 16/50 = 32.0% [20.8–45.8] · 17/50 = 34.0% [22.4–47.8] · 20/50 = 40.0% [27.6–53.8]
- 21/50 = 42.0% [29.4–55.8] · 27/50 = 54.0% [40.4–67.0] · 28/50 = 56.0% [42.3–68.8]
- 29/50 = 58.0% [44.2–70.6] · 30/50 = 60.0% [46.2–72.4] · 32/50 = 64.0% [50.1–75.9]
- 33/50 = 66.0% [52.2–77.6] · 40/50 = 80.0% [67.0–88.8] · 41/50 = 82.0% [69.2–90.2]
- 42/50 = 84.0% [71.5–91.7] · 44/50 = 88.0% [76.2–94.4] · 45/50 = 90.0% [78.6–95.7]
- 46/50 = 92.0% [81.2–96.8] · 47/50 = 94.0% [83.8–97.9] · 48/50 = 96.0% [86.5–98.9]
- 49/50 = 98.0% [89.5–99.6] · 50/50 = 100.0% [92.9–100.0]

**60 observations**

- 0/60 = 0.0% [0.0–6.0] · 1/60 = 1.7% [0.3–8.9] · 2/60 = 3.3% [0.9–11.4]
- 6/60 = 10.0% [4.7–20.1] · 8/60 = 13.3% [6.9–24.2]

**65 observations**

- 0/65 = 0.0% [0.0–5.6] · 1/65 = 1.5% [0.3–8.2] · 2/65 = 3.1% [0.8–10.5]
- 6/65 = 9.2% [4.3–18.7] · 9/65 = 13.8% [7.5–24.3]

**80 observations**

- 0/80 = 0.0% [0.0–4.6] · 4/80 = 5.0% [2.0–12.2]

**100 observations**

- 0/100 = 0.0% [0.0–3.7] · 1/100 = 1.0% [0.2–5.4] · 2/100 = 2.0% [0.6–7.0]
- 3/100 = 3.0% [1.0–8.5] · 4/100 = 4.0% [1.6–9.8] · 8/100 = 8.0% [4.1–15.0]
- 45/100 = 45.0% [35.6–54.8] · 46/100 = 46.0% [36.6–55.7] · 47/100 = 47.0% [37.5–56.7]
- 88/100 = 88.0% [80.2–93.0] · 94/100 = 94.0% [87.5–97.2] · 95/100 = 95.0% [88.8–97.8]
- 96/100 = 96.0% [90.2–98.4]

**144 observations**

- 0/144 = 0.0% [0.0–2.6]

**160 observations**

- 1/160 = 0.6% [0.1–3.5] · 9/160 = 5.6% [3.0–10.3]

**186 observations**

- 0/186 = 0.0% [0.0–2.0]

**240 observations**

- 0/240 = 0.0% [0.0–1.6] · 1/240 = 0.4% [0.1–2.3] · 16/240 = 6.7% [4.1–10.6]

**260 observations**

- 1/260 = 0.4% [0.1–2.1] · 17/260 = 6.5% [4.1–10.2]

**1440 observations**

- 0/1440 = 0.0% [0.0–0.3]

**1800 observations**

- 0/1800 = 0.0% [0.0–0.2]

**4680 observations**

- 0/4680 = 0.0% [0.0–0.1]
