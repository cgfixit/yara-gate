---
name: verify-yara-gate
description: Drive the real yara-gate the way a user does and capture proof - the `yara-gate` CLI (scan, inbox intake and quarantine, held, watch, conform, replay), the loopback scan workbench (`yara-gate demo`), and the GitHub Pages replay built from `web-demo/` - each against a disposable rules copy and gate home. Use when asked to verify, smoke-test, demo, screenshot, or prove a change to the scanner, a rule, intake, a policy, the CLI, the live demo page, or the Pages site works, or to check what a user would see, even if the word "verify" is never used.
argument-hint: "[feature id from features/, or the change to prove]"
---

# Verify yara-gate by driving it

`AGENTS.md` holds the contracts (exit codes, intake, report privacy, loopback-only demo). This
skill restates none of them; it is the harness for watching them hold on a real run. The
[feature map](features/README.md) is the maintained list of user-facing journeys: pick the
feature files your change touches and drive every entry point each one lists.

Two helpers do the plumbing. Both only touch run-owned paths and 127.0.0.1.

- `scripts/verify_run.py` (run with `uv run python`): `up`, `doctor`, `fixture`, `cli`,
  `tree`, `down`. Usage is in its docstring and `--help`.
- `scripts/browser.cjs` (run with `node`): headless Chromium through Node Playwright, one step
  per argument, aborting any request off 127.0.0.1 and failing on a console or page error.
  The step list is at the top of the file.

Below, `$V` is `uv run --quiet python .claude/skills/verify-yara-gate/scripts/verify_run.py`
and `$B` is `node .claude/skills/verify-yara-gate/scripts/browser.cjs`, both from the
repository root.

## Launch

```bash
uv sync --frozen --group dev
```

```bash
$V up --demo --pages
```

`up` copies `rules/local` and `rules/rules.lock` into a new scratch directory under the system
temp dir, makes a gate home with an empty `inbox/`, and creates the evidence directory
`.verify/<run>/` (ignored by git). Add only what the journey needs:

- `--demo` starts `yara-gate demo --port 0 --rules <copy>` and reads its URL from the log.
- `--pages` runs `scripts/build_pages.py` into scratch and serves it with
  `python -m http.server 0 --bind 127.0.0.1`; the page is at `<url>` ending `/yara-gate/`.
- `--watch [--watch-policy P]` starts `yara-gate watch` on the run's home.
- No flag: CLI-only run.

Ready means usable, and `up` proves it before it prints `READY`: the workbench answers a real
`POST /api/scan` of the `plain` sample with `clean`, the Pages artifact serves its page and
three assets, and the watcher has moved an inert `_ready-probe.txt` out of the inbox. On
anything else it prints `NOT READY` and exits 1; run `down` on that run before retrying. It
prints `run:`, `rules:`, `home:`, `evidence:`, and one URL per server. Read URLs back from
`.verify/<run>/run.json` (`processes.demo.url`, `processes.pages.url`) instead of retyping.

Isolation: every run has its own rules copy, home, ports (port 0), and evidence directory, so
two runs never share state. Never pass `--home ~/YaraGate` or drive a demo, server, or watcher
this run did not start. A second watcher on the same home exits 2 by design.

## Doctor

```bash
$V doctor <run>
```

Read-only. It checks that the rules copy is unchanged since launch, `HEAD` is still the
launched revision, each process is alive and still runs this run's command line, the workbench
serves its title with a nonced CSP and scans `plain` clean (printing compiled rules and
engine), the Pages assets answer 200, and the watcher holds `.watch.lock`. Exit 0 prints
`HEALTHY`. Run it first whenever anything looks off. A failed `HEAD` check after you edited
`src/` or `rules/local/` means the demo serves old code: `down`, then `up` again before
taking evidence.

## Drive

Each feature file gives the exact commands. The shapes are:

- CLI: `$V cli <run> <label> -- <yara-gate args>`. `{rules}`, `{home}`, `{inbox}`, and
  `{evidence}` expand to the run's paths. It refuses `scan`, `watch`, `watch-inbox`, `held`, `rescan`,
  `release`, and `hunt` without `--home` (they would use `~/YaraGate`), `hunt` and
  `rules promote` without `--rules`, and `setup`,
  `install-agent`, and `rules install|update` (they download or install). It exits with the
  command's own exit code, so catch 1 and 2 as results, not shell failures.
- Inert inputs: `$V fixture <run> <case-id> [--name N] [--dest DIR]` writes one
  `yara_gate.showcase` case's bytes (into the inbox by default) and prints its expected
  verdict per policy. Ids: `uv run python -c "from yara_gate import showcase; print([c.id for c in showcase.CASES])"`.
  Prefer these to new strings; any new input must be inert and synthetic (`SECURITY.md`).
- Browser: `$B --url <url> --out .verify/<run>/<feature> STEP...`, selectors by element id,
  ending in `shot:` and `aria:` steps. Add `--scale 2` for a capture a person will look at.
- Disposition: `$V tree <run> <label>` lists the home's files after a step.

If `node` cannot load `playwright`, drive the same element ids with Computer Use or another
real browser and save the screenshots by hand into the same folder. A syntax check, a `curl`
of the HTML, or the hosted Pages site is not live scanner acceptance.

## Evidence

Everything lands in `.verify/<run>/`, which `down` never deletes:

- `run.json`: revision, whether scanner files were dirty, tool version, paths, process ids.
- `transcripts/<label>.txt`: the command, exit code, seconds, stdout, stderr of each `cli`
  step; `transcripts/<label>.tree.txt`: the home after a step.
- `<feature>/browser.log` (every step, pass or fail, with the text read), `*.png`, `*.aria.txt`.
- `demo.log`, `pages-build.log`, `pages-server.log`, `watch.log`.

Proof standards:

- Drive the user path: the CLI command, the page's buttons. `POST /api/scan` from `curl` is
  for doctor and boundary checks, not for proving the page.
- Capture the action and the resulting state: the browser log shows each step and the text it
  read, then the screenshot. For the CLI, pair the transcript (verdict and exit) with a
  `tree` (where the file went) and the stored report under `reports/`.
- Check side effects: a scan outside the inbox leaves the file in place; an inbox scan moves
  it and writes the report first; the demo and `replay` write no report; the rules copy is
  unchanged (doctor checks it).
- Mocks: none. Everything is offline by construction, and a step that would reach the network
  is refused by the helpers.
- Record the source revision, whether the tree was dirty, the engine version (doctor and
  every JSON report give it), and what was not driven.
- For a screenshot meant for the repository, follow `screenshots/README.md` for provenance;
  `.verify/` is working evidence and is never committed.

## Cleanup

```bash
$V down <run>
```

It stops only the processes in `run.json`, and only after their command line still matches
(SIGINT for the watcher, SIGTERM otherwise, SIGKILL after 5 s), removes the scratch directory
(rules copy, home, built site), marks the run down, and lists the evidence it kept. Never kill
by process name. Run `down` after every failed attempt too. Delete `.verify/<run>/` yourself
only when the evidence is no longer wanted.

## What this does not prove

Local runs are Linux or macOS here; the Windows intake path and the macOS `launchd` agent are
left to hosted CI and the maintainer's machine. The Pages preview replays
`web-demo/recordings.json` from the revision it names, not `HEAD`; the
[Pages feature](features/pages-replay.md) says how to check the current scanner against it.
Synthetic fixtures say nothing about a production false-positive rate.

A change that adds, removes, or renames a user-facing command, option, page control, or
element id updates the matching feature file in the same pull request.
