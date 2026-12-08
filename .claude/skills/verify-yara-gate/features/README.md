# yara-gate verification map

This directory is the maintained source for verifying what a yara-gate user touches. Read this
index, then use the matching feature file as the recipe. `$V` and `$B` are the helpers named in
[`../SKILL.md`](../SKILL.md); `<run>` is the id `$V up` printed.

## Baseline preconditions

- The locked environment is installed: `uv sync --frozen --group dev`.
- A run exists from `$V up` with the flags the feature lists, and `$V doctor <run>` prints
  `HEALTHY`.
- The run's rules are a copy of `rules/local` and `rules/rules.lock` only: bundled rules, no
  vendor packs, no network.
- The run's gate home starts with an empty `inbox/` (or, with `--watch`, only the ready probe
  in `clean/`).
- Never drive `~/YaraGate`, a server, or a watcher this run did not start.

## Driving conventions

- Inputs come from `$V fixture <run> <case-id>`, which prints each policy's expected verdict
  from `yara_gate.showcase`, or are the inert strings a feature file quotes. Treat every
  string as scan input only.
- CLI steps go through `$V cli <run> <label> -- ...` so each leaves a transcript.
- Browser steps go through `$B --url <url> --out .verify/<run>/<feature-id>`, selecting by
  element id. A step list ends with `shot:` and `aria:`.
- Exit 1 (block) and 2 (incomplete) are results. Compare them with the expected value; do not
  treat them as a failed command.
- Use relative expectations where the catalog decides a number (attacks held equal attacks,
  results as expected equal results). Do not copy a catalog count into a check.

## Proof and skip reporting

- CLI proof: the transcript (command, exit code, stdout, stderr) and, for anything under
  `--home`, a `tree` listing and the stored report.
- Browser proof: `browser.log` with every step and the text read, a screenshot, and an ARIA
  snapshot, all under `.verify/<run>/<feature-id>/`.
- Name the feature id and entry point with every artifact you cite.
- Report an entry point you could not reach with the command tried and the precondition that
  was missing. Never report it verified through another entry point.

## Feature entry contract

Each feature file starts with an H1 and one paragraph on the user-visible behavior, then
exactly four H2 sections in this order: `Sub-features` (short ids, one line each),
`How to get to it (user POV)` (every entry point), `Driving it with verify_run and browser.cjs`
(starts with `Preconditions:`, then labeled bullets pairing an action with an exact command
and the observable result), and `Gotchas`.

## Features

- [Scan a file](./cli-scan.md) (`cli-scan`): `yara-gate scan` on a path outside the inbox,
  on stdin, as JSON, under each policy, and over several paths.
- [Inbox intake and holds](./inbox-intake.md) (`intake`): scanning inbox files, where each
  lands, reports, identical-byte resubmission, `held`, and the `watch` loop.
- [Live scan workbench](./live-demo.md) (`live-demo`): `yara-gate demo` on loopback:
  workflow shortcuts, sample, pair, paste, every pair, and its request boundaries.
- [Pages replay](./pages-replay.md) (`pages`): the static site built from `web-demo/`, its
  workflows, policies, twin, totals, and the check that recordings match the scanner.
- [Consumer checks](./consumer-tools.md) (`consumer`): `yara-gate conform` and
  `yara-gate replay` for an integration measuring the gate before enforcing it.
