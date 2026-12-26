# Scripts

Run these from the repository root.

## Rule files

- [`generate_rules.py`](generate_rules.py) renders the generated rule files in `rules/local/` from [`rules/templates/`](../rules/templates/): a template per file and one `fragments.toml` of word lists and shared regex fragments. `--check` writes nothing and exits 1 when a generated file is stale; [`lint_rules.py`](../docs/verification/lint_rules.py) runs the same check in CI. See [generated rule files](../rules/README.md#generated-rule-files).

## Conformance manifest

- [`build_conformance.py`](build_conformance.py) scans every fixture of the [conformance kit](../docs/conformance.md) with a disposable copy of the bundled rules and writes `src/yara_gate/conformance.json`. It refuses when a scan disagrees with the verdict the catalog lists; `--check` writes nothing and exits 1 when the file is stale. A changed manifest needs a row in the guide's change list.

## Harness replay

- [`check_harness_replay.py`](check_harness_replay.py) reconciles the frozen task
  manifest and capture receipts with both policy outputs from each of three
  runs. The default checks listings and fresh fetches. Use `--protocol v2` when
  the run also includes cached or restored passages. Add `--score` to report
  rates and latency after reconciliation, including per-channel results in v2.
  Scoring rechecks each proposed decision against the recorded scan and policy.
  A disagreement exits 2 before any rates are printed. See the
  [protocol and file formats](../docs/research/shadow-evaluation-protocol.md#checking-the-harness-replay).

## Demo build and deployment

See [Pages demo](../docs/pages-demo.md) for the recording, review, and deployment workflow; the published site replays results and does not scan files.

- [`build_pages.py`](build_pages.py) validates the curated recordings and the combined public script, which includes [the shared finding display](../src/yara_gate/finding_display.js). It writes only the four allowlisted files.
- [`record_pages_demo.py`](record_pages_demo.py) scans the fixed inert examples of the shared catalog ([`showcase.py`](../src/yara_gate/showcase.py), which the local workbench also scans) with disposable bundled rules and records selected results; its comparison mode protects the reviewed outcomes.
- [`pages_deploy_gate.py`](pages_deploy_gate.py) checks that the target is the latest `main` commit and that other checks are green before the workflow deploys. API errors and unresolved or failing checks prevent deployment.
