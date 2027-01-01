# Inbox intake and holds

A user drops files into `<home>/inbox/`, either scanning them with `yara-gate scan` or leaving
a watcher running. Each file moves by verdict: clean (and an advisory the policy admits) to
`clean/<sha256>/`, held to `blocked/<sha256>/`, incomplete to `quarantine/<sha256>/`, and a
link, other non-regular entry, or directory the watcher finds to `quarantine/_rejected/`. The report is written
first. `yara-gate held` lists what is held without opening it.

## Sub-features

- `intake-block` moves a held file to `blocked/` with its report.
- `intake-clean` moves a clean file to `clean/`.
- `intake-incomplete` keeps an incomplete scan in `quarantine/`.
- `intake-resubmit` scans identical bytes again under another policy.
- `intake-held` lists present holds with their findings and release eligibility.
- `intake-watch` moves files dropped while `watch` runs, rejects a directory intact, and
  refuses a second watcher on the same home.

## How to get to it (user POV)

- `yara-gate scan <home>/inbox/FILE --home <home> [--policy P]`
- `yara-gate watch --home <home> [--policy P]` (the macOS agent from `install-agent` runs this)
- `yara-gate held --home <home> [--json] [--since 7d]`

## Driving it with verify_run and browser.cjs

Preconditions:

- A run from `$V up` (add `--watch` for `intake-watch`); `$V doctor <run>` is `HEALTHY`.
- Inbox inputs from `$V fixture <run> advisory`, `$V fixture <run> advisory_benign --name twin.txt`,
  and `$V fixture <run> json_depth`.

- **Held.** Scan the attack under `agent-ingest`. Run
  `$V cli <run> inbox-attack -- scan {inbox}/message.txt --home {home} --rules {rules} --policy agent-ingest`.
  `block ... exit=1`; `$V tree <run> after-attack` shows `blocked/<sha256>/message.txt`,
  `reports/<sha256>.json`, and `.sarif`, and no `inbox/message.txt`.
- **Clean.** Run `$V cli <run> inbox-twin -- scan {inbox}/twin.txt --home {home} --rules {rules} --policy agent-ingest`.
  `clean ... exit=0` and `clean/<sha256>/twin.txt`.
- **Incomplete.** Run `$V cli <run> inbox-depth -- scan {inbox}/tools.json --home {home} --rules {rules}`.
  `incomplete ... reason=mcp json exceeds structure limit`, exit 2, and
  `quarantine/<sha256>/tools.json`.
- **Held list.** Run `$V cli <run> held -- held --home {home} --json`. One item per hold:
  the blocked attack with `"policy":"agent-ingest"`, its finding ids and severities, and
  `"release_eligible": false`; the incomplete file with its `incomplete_reason`. No item
  carries file content.
- **Resubmission.** Write the attack again (`$V fixture <run> advisory --name again.txt`)
  and scan it under `default`, then under `agent-ingest` once more, running `$V tree` after
  each. Record which of `clean/<sha256>/` and `blocked/<sha256>/` exists after each step and
  compare with the intake contract in `AGENTS.md`. At `86bf5bb` a `default` rescan of a digest
  held under `agent-ingest` left `clean/<sha256>/again.txt` and no `blocked/<sha256>/`.
- **Watcher.** With a `--watch` run, run `$V fixture <run> advisory`, then make a directory
  holding one file in the inbox (`mkdir <home>/inbox/adir` and write `adir/x.txt`), wait
  two seconds, and run `$V tree <run> watch-after`. The attack is in `clean/<sha256>/`
  (advisory under the watcher's `default`); the directory is in
  `quarantine/_rejected/<UTC stamp>-adir/` with `x.txt` intact; `watch.log` shows
  `incomplete ... reason=not a regular file`.
- **One watcher per home.** Run `.venv/bin/yara-gate watch --home <home> --rules <rules>` in
  the foreground. It prints `incomplete: watch already running` and exits 2.
- **Proof.** The transcripts and `*.tree.txt` under `.verify/<run>/transcripts/`, plus
  `watch.log`.

## Gotchas

- `fixture` refuses to overwrite: an attack and its twin often share a file name
  (`message.txt`), so pass `--name` for the second.
- Only a path inside `<home>/inbox/` relocates. The same file scanned from elsewhere stays put
  (see `cli-scan`).
- The `--watch` run's ready probe leaves `clean/<sha256>/_ready-probe.txt` in the home. It is
  expected, not a stray file.
- `down` stops the watcher with SIGINT, as an operator would, but the helper cannot read its
  exit code. To prove the shutdown exit, run `yara-gate watch` in the foreground on another
  run's home and interrupt it yourself.
- `held` reads metadata and reports only; release eligibility it prints authorizes nothing.
  `release` needs an `agent-document` hold, the exact release key, and a verified audit log,
  and is out of scope for a smoke run.
- Windows intake (no `O_NOFOLLOW`) and the `launchd` agent are not covered on Linux; hosted CI
  and a Mac own them.
