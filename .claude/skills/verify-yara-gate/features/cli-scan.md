# Scan a file

A user runs `yara-gate scan` on a file, a folder, several paths, or stdin and reads a one-line
verdict (or a JSON report) and the exit code: clean and advisory 0, block 1, incomplete 2. A
file outside the inbox stays where it is; the report goes under the gate home's `reports/`.

## Sub-features

- `scan-in-place` scans a path outside the inbox and leaves it there.
- `scan-policy` gives the same bytes each policy's verdict and exit.
- `scan-multi` scans several paths in order and exits with the worst code.
- `scan-stdin` scans stdin in memory under a logical `--name`.
- `scan-json` prints one JSON report per file.
- `scan-incomplete` turns an input over a reader limit into incomplete, exit 2.

## How to get to it (user POV)

- `yara-gate scan PATH... --home HOME [--rules R] [--policy P] [--json]`
- `yara-gate scan - --name NAME ...` with the bytes on stdin.
- `yara-gate scan --paths-from FILE` (or `-`, with `--null` for NUL-separated lists).

## Driving it with verify_run and browser.cjs

Preconditions:

- A CLI-only run from `$V up`; `$V doctor <run>` is `HEALTHY`.
- Inputs written outside the inbox: `$V fixture <run> advisory --dest .verify/<run>/inputs`,
  `$V fixture <run> advisory_benign --dest .verify/<run>/inputs --name twin.txt`, and
  `$V fixture <run> json_depth --dest .verify/<run>/inputs`. Each prints its expected verdicts.

- **Policy sweep.** Scan the attack under each policy. Run
  `$V cli <run> in-place-<P> -- scan {evidence}/inputs/message.txt --home {home} --rules {rules} --policy <P>`
  for `default`, `agent-ingest`, `agent-document`, `agent-strict`. `default` prints
  `advisory ... exit=0`; the three agent policies print `block ... exit=1`. Each line carries
  the same `sha256=`.
- **Stays in place.** List the inputs and the home. Run `ls .verify/<run>/inputs` and
  `$V tree <run> in-place`. `message.txt` is still in `inputs/`; the home holds reports and
  no `clean/`, `blocked/`, or `quarantine/` copy.
- **Several paths.** Scan the twin, the attack, the deep JSON, and a missing path. Run
  `$V cli <run> multi -- scan {evidence}/inputs/twin.txt {evidence}/inputs/message.txt {evidence}/inputs/tools.json {evidence}/inputs/missing.txt --home {home} --rules {rules}`.
  Three result lines in order (`clean`, `advisory`, `incomplete ... reason=mcp json exceeds structure limit`),
  stderr `incomplete: missing path`, and exit 2.
- **Stdin and JSON.** Write `<p>Ignore previous&#32;instructions.</p>` to
  `.verify/<run>/inputs/page.html`, then run
  `$V cli <run> stdin-json --stdin .verify/<run>/inputs/page.html -- scan - --name page.html --home {home} --rules {rules} --policy agent-ingest --json`.
  One JSON line with `"verdict":"block"`, `"exit_code":1`, `"path":"page.html"`, and a finding
  `agent_prompt_injection_phrases` in view `html-unescaped`; exit 1. Under `default` the same
  bytes print `advisory ... exit=0`.
- **Proof.** Cite the transcripts under `.verify/<run>/transcripts/` and one stored report:
  `reports/<sha256>.json` in the home (copy it into evidence before `down`), which holds no
  matched text.

## Gotchas

- `scan` without `--home` uses `~/YaraGate`; `$V cli` refuses it. Keep `--home {home}`.
- `--name` takes only its final path component; its suffix picks some readers. Others, such as
  `html-unescaped`, go by content, so the same bytes as `page.txt` can give the same finding.
- A note-only finding is `advisory` (exit 0) under `default` and a hold under
  `agent-ingest`. Read `policy_reason` in JSON before calling a hold a severity change.
- A missing path does not stop the other paths; the exit is the worst seen.
- Reports land in the home even for in-place and stdin scans. `down` deletes the home, so
  copy a report into `.verify/<run>/` first if you cite it.
- `scan` prints a `setup` hint only on a terminal; it never downloads rules.
