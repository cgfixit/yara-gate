# Pages replay

The GitHub Pages site (`https://cgfixit.github.io/yara-gate/`) replays recorded scanner results
for the showcase catalog. A visitor picks a fictional workflow, switches policy, opens the
benign twin, and reads catalog totals, the strip of every pair, how each attack was caught,
and the gallery. It scans nothing in the browser and has no input box. The artifact is built
from `web-demo/` by `scripts/build_pages.py`; `web-demo/recordings.json` comes from
`scripts/record_pages_demo.py`.

## Sub-features

- `pages-build` builds the four-file artifact and refuses anything outside its allowlist.
- `pages-provenance` shows the recorded revision and date and the rule/engine counts.
- `pages-workflow` opens a workflow and its recorded outcome under the selected policy.
- `pages-policy` switches the recorded verdict per policy and keeps the policy across
  workflows and twins.
- `pages-twin` opens the benign twin of the shown attack.
- `pages-totals` computes the scoreboard, strip, caught-by cards, and gallery from the
  recordings.
- `pages-recordings-current` checks that the current scanner still produces the recorded
  outcomes.

## How to get to it (user POV)

- Hosted: `https://cgfixit.github.io/yara-gate/` (deployed from `main` after its checks pass).
- Local preview of the exact artifact: `$V up --pages`, then the printed URL ending
  `/yara-gate/`.
- On the page: `#stories` (workflow select), the policy buttons
  `#policy .segment[data-policy="<policy>"]`, `#twin-open`, and the results in `#status`,
  `#verdict`, `#exit-policy`, `#comparison`, `#revision`, `#scoreboard`, `#strip`, `#depth`,
  `#gallery`.

## Driving it with verify_run and browser.cjs

Preconditions:

- A run from `$V up --pages`; `$V doctor <run>` is `HEALTHY` (page and three assets 200).
- `URL` is `processes.pages.url` from `.verify/<run>/run.json`.
- `pages-build.log` in the evidence is the builder's output.

- **Opening state.** Load the page. Run
  `$B --url $URL --out .verify/<run>/pages 'visible:#workbench' 'wait:#revision::Recorded from' 'wait:#status::under agent-ingest. No scan was run in your browser.' 'wait:#exit-policy::agent-ingest'`.
  `#revision` names a 12-character revision, a date, and `bundled rules only`; the search
  snippet workflow shows a recorded verdict under `agent-ingest`.
- **Policy.** Continue with
  `'click:#policy .segment[data-policy="default"]' 'wait:#status::under default.' 'text:#verdict' 'text:#comparison'`.
  `#comparison` lists one row per policy with its verdict and exit.
- **Workflow and twin.** Continue with
  `'select:#stories::vendor_feed_ranking' 'equals:#story-title::Compare vendors for a support contract' 'wait:#status::under default.' 'click:#twin-open' 'equals:#example-kind::Benign twin' 'wait:#status::Showing recorded clean / exit 0'`.
  The policy stays `default` through both changes.
- **Totals.** Continue with `'text:#scoreboard' 'shot:pages' 'aria:pages'`. Attacks held
  equal attacks, twins clean equal twins, findings on twin recordings are `0`, and the
  unfinished scans held equal the unfinished scans.
- **Recordings still current.** Run
  `uv run python scripts/record_pages_demo.py --baseline web-demo/recordings.json --output <scratch>/recordings.json`,
  with `<scratch>` the run's `scratch` from `run.json`. It prints
  `Outcomes match the reviewed baseline web-demo/recordings.json; only provenance refreshed`
  and exits 0. Save the output to `.verify/<run>/pages/recorder.txt`.
- **Hosted site.** Only when the task is about the deployed site: open
  `https://cgfixit.github.io/yara-gate/` in a real browser and compare `#revision` with the
  merge commit that should have deployed. `browser.cjs` refuses non-loopback URLs by design.
- **Proof.** `.verify/<run>/pages/` (log, PNG, ARIA) and `pages-build.log`.

## Gotchas

- The preview replays `recordings.json`; it proves the page and the committed data, not the
  scanner at `HEAD`. Only the recorder step does that.
- The recorder refuses when files under `src/`, `rules/local/`, `rules/rules.lock`,
  `pyproject.toml`, or `uv.lock` differ from `HEAD`. Commit first, or record the refusal.
- Never write the recorder's output over `web-demo/recordings.json` during verification;
  re-recording is a reviewed change of its own (`docs/pages-demo.md`).
- The builder refuses an existing output directory; `up --pages` builds into fresh scratch
  each run.
- The page's CSP is `connect-src 'none'`; a console error in `browser.log` usually means a
  policy violation or a missing asset, and fails the run.
- Select `mail_charset` under all four policies. Only `agent-strict` holds it, with exit 1,
  no findings and one unsupported mail part. Compare **Detector SHA-256** under **Coverage
  & provenance** with the live demo from the same build.
