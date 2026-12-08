#!/usr/bin/env node
// Drive one loopback page with headless Chromium, one step per argument, and save evidence.
//
//   node .claude/skills/verify-yara-gate/scripts/browser.cjs --url URL --out DIR [options] STEP...
//
// Options: --scale N (device scale, default 1; use 2 for a capture a person will see),
// --viewport WxH (default 1280x900), --timeout MS (per wait step, default 60000).
// Steps (SEL is a Playwright selector; the first match is used):
//   select:SEL::VALUE   choose an <option> by value      click:SEL        fill:SEL::TEXT
//   press:SEL::KEY      press a key in an element         visible:SEL      hidden:SEL
//   wait:SEL::TEXT      wait until SEL's text contains TEXT (fails at --timeout)
//   equals:SEL::TEXT    SEL's trimmed text is exactly TEXT now
//   count:SEL::N        exactly N elements match SEL now
//   text:SEL            print SEL's text                  goto:URL         (relative to --url)
//   shot:NAME[::SEL]    PNG of the page (or SEL) at DIR/NAME.png
//   aria:NAME           ARIA snapshot of the body at DIR/NAME.aria.txt
// Every request to a host other than 127.0.0.1 is aborted and fails the run, as does a
// console error or page error (a CSP violation is one). Exit 0 when every step passed.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

let chromium;
try {
  ({ chromium } = require('playwright'));
} catch {
  console.error('browser.cjs: Node cannot load playwright. Install it where Node finds it, or');
  console.error('drive the same handles with Computer Use or another real browser.');
  process.exit(2);
}

function parse(argv) {
  const opts = { scale: 1, viewport: '1280x900', timeout: 60000, steps: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--url') opts.url = argv[++i];
    else if (arg === '--out') opts.out = argv[++i];
    else if (arg === '--scale') opts.scale = Number(argv[++i]);
    else if (arg === '--viewport') opts.viewport = argv[++i];
    else if (arg === '--timeout') opts.timeout = Number(argv[++i]);
    else opts.steps.push(arg);
  }
  if (!opts.url || !opts.out) {
    console.error('browser.cjs: --url and --out are required');
    process.exit(2);
  }
  if (new URL(opts.url).hostname !== '127.0.0.1') {
    console.error('browser.cjs: only http://127.0.0.1 pages are driven');
    process.exit(2);
  }
  return opts;
}

async function main() {
  const opts = parse(process.argv.slice(2));
  fs.mkdirSync(opts.out, { recursive: true });
  const logPath = path.join(opts.out, 'browser.log');
  const log = (line) => {
    const stamped = new Date().toISOString() + ' ' + line;
    console.log(stamped);
    fs.appendFileSync(logPath, stamped + '\n');
  };
  const problems = [];
  const [width, height] = opts.viewport.split('x').map(Number);
  const launch = process.env.YG_CHROMIUM ? { executablePath: process.env.YG_CHROMIUM } : {};
  const browser = await chromium.launch(launch);
  const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: opts.scale });
  await context.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (url.protocol === 'data:' || url.hostname === '127.0.0.1') return route.continue();
    problems.push('blocked off-loopback request ' + url.href);
    return route.abort();
  });
  const page = await context.newPage();
  page.on('console', (msg) => {
    if (msg.type() === 'error') problems.push('console error: ' + msg.text());
  });
  page.on('pageerror', (err) => problems.push('page error: ' + err.message));

  log(`run ${chromium.name()} ${browser.version()} viewport ${opts.viewport} scale ${opts.scale}`);
  const response = await page.goto(opts.url, { waitUntil: 'load' });
  log(`goto ${opts.url} -> ${response ? response.status() : 'no response'} title "${await page.title()}"`);

  const first = (sel) => page.locator(sel).first();
  const textOf = async (sel) => ((await first(sel).textContent({ timeout: opts.timeout })) || '').trim();
  let failed = false;
  for (const step of opts.steps) {
    const colon = step.indexOf(':');
    const verb = step.slice(0, colon);
    const [sel, value] = step.slice(colon + 1).split('::');
    try {
      if (verb === 'select') await first(sel).selectOption(value);
      else if (verb === 'click') await first(sel).click();
      else if (verb === 'fill') await first(sel).fill(value);
      else if (verb === 'press') await first(sel).press(value);
      else if (verb === 'visible' || verb === 'hidden') await first(sel).waitFor({ state: verb, timeout: opts.timeout });
      else if (verb === 'goto') await page.goto(new URL(sel, opts.url).href, { waitUntil: 'load' });
      else if (verb === 'wait') {
        const end = Date.now() + opts.timeout;
        let seen = '';
        while (!(seen = await textOf(sel)).includes(value)) {
          if (Date.now() > end) throw new Error(`text was "${seen.slice(0, 200)}"`);
          await page.waitForTimeout(100);
        }
        log(`  ${sel}: "${seen.slice(0, 300)}"`);
      } else if (verb === 'equals') {
        const seen = await textOf(sel);
        if (seen !== value) throw new Error(`text was "${seen.slice(0, 200)}"`);
      } else if (verb === 'count') {
        const seen = await page.locator(sel).count();
        if (seen !== Number(value)) throw new Error(`count was ${seen}`);
      } else if (verb === 'text') log(`  ${sel}: "${(await textOf(sel)).slice(0, 2000)}"`);
      else if (verb === 'shot') {
        const file = path.join(opts.out, sel + '.png');
        if (value) await first(value).screenshot({ path: file });
        else await page.screenshot({ path: file, fullPage: true });
        log(`  saved ${file}`);
      } else if (verb === 'aria') {
        const file = path.join(opts.out, sel + '.aria.txt');
        fs.writeFileSync(file, await page.locator('body').ariaSnapshot());
        log(`  saved ${file}`);
      } else throw new Error('unknown step');
      log(`ok    ${step}`);
    } catch (err) {
      log(`FAIL  ${step}: ${String(err.message).split('\n')[0]}`);
      failed = true;
      break;
    }
  }
  for (const problem of problems) log('FAIL  ' + problem);
  await browser.close();
  process.exit(failed || problems.length ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(2);
});
