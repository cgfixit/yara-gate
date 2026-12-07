// Ask headless Chromium whether a start tag gives its element an event handler.
//
//   node docs/research/svg_handler_oracle.js DIR
//
// DIR holds handler.json as probe_svg_handler_browser.py writes it: the families (a document
// type, the text before and after the tag's attributes, the handler's name, the element names
// it counts on), and either an alphabet and a length to enumerate or a list of texts. For each
// document DIR/handler.chromium.txt gets one character, in the probe's order:
//
//   1  an element of a counted name, in the SVG namespace, has the handler attribute and its
//      value holds something other than white space
//   e  such an element exists and has no such value
//   0  no such element: the name ran on, or the tag was cut by the end of the document
//   x  the document is not well-formed XML (XML families only)
//
// Nothing a document holds is run or fetched. The page is served from memory with a policy that
// refuses script, DOMParser builds documents that never run one, and every other request is
// aborted. The self-check parses a handler that would set a flag and fails if it ran. Needs Node
// and Playwright with a Chromium build. Not run by CI.
const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const ORIGIN = 'https://probe.invalid/';
const POLICY =
  "script-src 'none'; object-src 'none'; img-src 'none'; media-src 'none'; style-src 'none'; " +
  "connect-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none'";

function readHandlers([family, alphabet, length, first, count, texts]) {
  const SVG = 'http://www.w3.org/2000/svg';
  const parser = new DOMParser();
  const names = new Set(family.names);
  let out = '';
  const total = texts ? texts.length : count;
  for (let step = 0; step < total; step += 1) {
    let text = '';
    if (texts) {
      text = texts[step];
    } else {
      let rest = first + step;
      for (let place = 0; place < length; place += 1) {
        text = alphabet[rest % alphabet.length] + text;
        rest = Math.floor(rest / alphabet.length);
      }
    }
    const doc = parser.parseFromString(family.open + text + family.close, family.type);
    if (family.type !== 'text/html' && doc.getElementsByTagName('parsererror').length) {
      out += 'x';
      continue;
    }
    let seen = '0';
    for (const el of doc.getElementsByTagName('*')) {
      if (el.namespaceURI !== SVG || !names.has(el.localName.toLowerCase())) continue;
      let active;
      if (family.kind === 'link') {
        // The href the browser resolves for the link: href, and xlink:href without one.
        let protocol = '';
        try {
          protocol = new URL(el.href.baseVal, 'https://probe.invalid/').protocol;
        } catch (error) {
          protocol = '';
        }
        // The plan names the schemes the rule counts. This measures a rule; it filters nothing.
        active = family.schemes.includes(protocol);
      } else if (family.kind === 'animate') {
        active = ['to', 'from', 'values'].some((name) =>
          /javascript:/i.test((el.getAttribute(name) || '').replace(/[\t\n\r]/g, '')),
        );
      } else {
        const value = el.getAttribute(family.handler);
        active = value !== null && /[^\t\n\f\r ]/.test(value);
      }
      if (active) {
        seen = '1';
        break;
      }
      seen = 'e';
    }
    out += seen;
  }
  return out;
}

function selfCheck() {
  const html = new DOMParser().parseFromString(
    '<svg><image onerror="top.probeRan = 1" href="x"/><set onbegin="top.probeRan = 2"/></svg>',
    'text/html',
  );
  const xml = new DOMParser().parseFromString('<a><b></a>', 'image/svg+xml');
  return new Promise((resolve) => {
    setTimeout(() => {
      resolve({
        nothing_ran: window.probeRan === undefined,
        handler_read: html.querySelector('image').getAttribute('onerror') === 'top.probeRan = 1',
        xml_refused: xml.getElementsByTagName('parsererror').length === 1,
      });
    }, 200);
  });
}

(async () => {
  const dir = path.resolve(process.argv[2]);
  const plan = JSON.parse(fs.readFileSync(path.join(dir, 'handler.json'), 'utf8'));
  const browser = await chromium.launch();
  const context = await browser.newContext();
  await context.route('**/*', (route) =>
    route.request().url() === ORIGIN
      ? route.fulfill({
          status: 200,
          contentType: 'text/html',
          headers: { 'Content-Security-Policy': POLICY },
          body: '<!doctype html><title>probe</title><body></body>',
        })
      : route.abort(),
  );
  const page = await context.newPage();
  await page.goto(ORIGIN);
  const checks = await page.evaluate(selfCheck);
  const out = fs.createWriteStream(path.join(dir, 'handler.chromium.txt'));
  let total = 0;
  for (const family of plan.families) {
    if (family.texts) {
      for (let first = 0; first < family.texts.length; first += 5000) {
        const texts = family.texts.slice(first, first + 5000);
        out.write(await page.evaluate(readHandlers, [family, null, 0, 0, 0, texts]));
        total += texts.length;
      }
      continue;
    }
    for (let size = 0; size <= family.length; size += 1) {
      const all = family.alphabet.length ** size;
      for (let first = 0; first < all; first += 20000) {
        const count = Math.min(20000, all - first);
        out.write(await page.evaluate(readHandlers, [family, family.alphabet, size, first, count, null]));
        total += count;
      }
    }
  }
  out.write('\n' + JSON.stringify({ browser: browser.version(), documents: total, ...checks }) + '\n');
  await new Promise((resolve) => out.end(resolve));
  await browser.close();
  if (!checks.nothing_ran || !checks.handler_read || !checks.xml_refused) {
    console.error('self-check failed', checks);
    process.exit(1);
  }
  console.log(`${total} tags read by Chromium ${browser.version()}`);
})();
