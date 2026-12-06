// Ask headless Chromium where it puts active SVG content in each document, read two ways.
//
//   node docs/research/svg_scope_oracle.js DIR
//
// DIR holds cases.jsonl as probe_svg_scope_browser.py writes it: one {"id", "html"} a line.
// DIR/chromium.jsonl gets {"id", "off": [a, h, l], "on": [a, h, l]} for each, and a last line
// that names the browser and the two self-checks. "off" is DOMParser, which parses with
// scripting off; "on" is document.write into a frame, which parses with scripting on, so a
// noscript element is markup in one and raw text in the other. In each reading, for elements at
// or under an svg element in the SVG namespace:
//
//   a: a script element, or an element with a non-empty onload
//   h: an animation element with a non-empty onbegin, or an image, feImage, svg, or use with a
//      non-empty onerror
//   l: an a element whose href under any prefix is a javascript: URL, or an animate or set whose
//      to, from, or values holds one
//
// With a second argument, `tags`, it reads DIR/tags.json ({"alphabet", "length"}) instead and
// writes DIR/tags.chromium.txt: for every string over the alphabet up to that length, in three
// documents (the string as a start tag's attributes, as the rest of its name, and as an end
// tag's attributes), one line with the element's name, whether the path written after the tag
// became its child, and the text between the two. The probe predicts the same line from the
// proof's tag pattern.
//
// Nothing a document holds is run or fetched. The page is served from memory with a policy that
// refuses script, and the frame inherits it; every other request is aborted. The first
// self-check writes a script, an onload, and an onerror and fails if any ran. The second checks
// that the two readings differ on a noscript element. Needs Node and Playwright with a Chromium
// build. Not run by CI.
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { chromium } = require('playwright');

const ORIGIN = 'https://probe.invalid/';
const POLICY =
  "script-src 'none'; object-src 'none'; img-src 'none'; media-src 'none'; style-src 'none'; " +
  "connect-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none'";

function readBatch(docs) {
  const SVG = 'http://www.w3.org/2000/svg';
  const ANIMATION = new Set(['animate', 'animatemotion', 'animatetransform', 'animatecolor', 'set']);
  const ERROR = new Set(['image', 'feimage', 'svg', 'use']);
  const script = (value) => /javascript:/i.test((value || '').replace(/[\t\n\r]/g, ''));
  const read = (doc) => {
    const seen = [0, 0, 0];
    const walk = (root, inside) => {
      for (const el of root.children) {
        const here = inside || (el.namespaceURI === SVG && el.localName === 'svg');
        if (here) {
          const name = el.localName.toLowerCase();
          if (name === 'script' || el.getAttribute('onload')) seen[0] = 1;
          if (ANIMATION.has(name) && el.getAttribute('onbegin')) seen[1] = 1;
          if (ERROR.has(name) && el.getAttribute('onerror')) seen[1] = 1;
          if (name === 'a') {
            for (const a of el.attributes) {
              if (/(^|:)href$/i.test(a.name) && script(a.value)) seen[2] = 1;
            }
          }
          if (name === 'animate' || name === 'set') {
            for (const key of ['to', 'from', 'values']) {
              if (script(el.getAttribute(key))) seen[2] = 1;
            }
          }
        }
        walk(el, here);
        // A template holds its children in a fragment; a meta element's content is a string.
        if (el.content && el.content.nodeType === 11) walk(el.content, false);
      }
    };
    walk(doc, false);
    return seen;
  };
  if (!window.probeFrame) {
    window.probeFrame = document.createElement('iframe');
    document.body.append(window.probeFrame);
  }
  const written = (html) => {
    const doc = window.probeFrame.contentDocument;
    doc.open();
    doc.write(html);
    doc.close();
    return doc;
  };
  const parser = new DOMParser();
  return docs.map(([id, html]) => ({
    id,
    off: read(parser.parseFromString(html, 'text/html')),
    on: read(written(html)),
  }));
}

function readTags([alphabet, length, family, first, count]) {
  const parser = new DOMParser();
  const lines = [];
  for (let index = first; index < first + count; index += 1) {
    let text = '';
    let rest = index;
    for (let place = 0; place < length; place += 1) {
      text = alphabet[rest % alphabet.length] + text;
      rest = Math.floor(rest / alphabet.length);
    }
    const open = family === 'name' ? '<svg><g' : family === 'end' ? '<svg><g></g ' : '<svg><g ';
    const doc = parser.parseFromString(open + text + '><path id="z"/>', 'text/html');
    const el = doc.querySelector('svg').firstElementChild;
    const z = doc.getElementById('z');
    if (!el || el === z) {
      lines.push('0');
      continue;
    }
    const node = (family === 'end' ? null : el.firstChild) || el.nextSibling;
    const between = node && node.nodeType === 3 ? node.data : '';
    const child = z ? (z.parentNode === el ? 1 : 0) : 2;
    lines.push(`${el.localName}|${child}|${JSON.stringify(between)}`);
  }
  return lines;
}

function selfCheck() {
  const frame = document.createElement('iframe');
  document.body.append(frame);
  const doc = frame.contentDocument;
  doc.open();
  doc.write(
    '<script>parent.probeRan = 1</script><svg onload="parent.probeRan = 2"></svg>' +
      '<img src="x" onerror="parent.probeRan = 3"><noscript><p id="marker"></p></noscript>',
  );
  doc.close();
  const off = new DOMParser().parseFromString('<noscript><p id="marker"></p></noscript>', 'text/html');
  return new Promise((resolve) => {
    setTimeout(() => {
      resolve({
        nothing_ran: window.probeRan === undefined,
        noscript_differs:
          doc.getElementById('marker') === null && off.getElementById('marker') !== null,
      });
      frame.remove();
    }, 200);
  });
}

(async () => {
  const dir = path.resolve(process.argv[2]);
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
  if (process.argv[3] === 'tags') {
    const { alphabet, length } = JSON.parse(fs.readFileSync(path.join(dir, 'tags.json'), 'utf8'));
    const out = fs.createWriteStream(path.join(dir, 'tags.chromium.txt'));
    let total = 0;
    for (const family of ['attributes', 'name', 'end']) {
      for (let size = 0; size <= length; size += 1) {
        const all = alphabet.length ** size;
        for (let first = 0; first < all; first += 20000) {
          const count = Math.min(20000, all - first);
          const lines = await page.evaluate(readTags, [alphabet, size, family, first, count]);
          out.write(lines.join('\n') + '\n');
          total += count;
        }
      }
    }
    await new Promise((resolve) => out.end(resolve));
    console.log(`${total} tags read by Chromium ${browser.version()}`);
    await browser.close();
    return;
  }
  const checks = await page.evaluate(selfCheck);
  const out = fs.createWriteStream(path.join(dir, 'chromium.jsonl'));
  let batch = [];
  let count = 0;
  const flush = async () => {
    if (!batch.length) return;
    for (const row of await page.evaluate(readBatch, batch)) out.write(JSON.stringify(row) + '\n');
    count += batch.length;
    batch = [];
  };
  const lines = readline.createInterface({ input: fs.createReadStream(path.join(dir, 'cases.jsonl')) });
  for await (const line of lines) {
    if (!line) continue;
    const item = JSON.parse(line);
    batch.push([item.id, item.html]);
    if (batch.length >= 2000) await flush();
  }
  await flush();
  out.write(JSON.stringify({ browser: browser.version(), documents: count, ...checks }) + '\n');
  await new Promise((resolve) => out.end(resolve));
  await browser.close();
  if (!checks.nothing_ran || !checks.noscript_differs) {
    console.error('self-check failed', checks);
    process.exit(2);
  }
  console.log(`${count} documents read by Chromium ${browser.version()}`);
})();
