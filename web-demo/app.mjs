import recording from './recordings.mjs';

const $ = (id) => document.getElementById(id);
// The agent policies first; the chips on each card use the same order.
const policies = ['agent-ingest', 'agent-document', 'default'];
const policyLabels = {
  'agent-ingest': ['Message or tool result', 'agent-ingest'],
  'agent-document': ['Synced document', 'agent-document'],
  default: ['Manual inspection', 'default']
};
const help = {
  default: 'Manual inspection reports notes and advisories with exit 0. Exit 0 alone is not an unattended read gate.',
  'agent-ingest': 'For messages and tool results. Holds notes and advisories; requires a complete clean result before reading.',
  'agent-document': 'For retrieved documents. Permits the exact notes-only result; holds advisories. Messages still need agent-ingest.'
};
const kindTag = { detection: 'Attack', control: 'Benign twin', failure: 'Fail-closed case' };
// Plain-language names for the derived views a finding can come from.
const viewNames = {
  raw: 'the original bytes',
  'text-folded': 'the text with small capitals, look-alike letters, digits, spacing, and terminal escapes folded',
  'format-controls-removed': 'the text with invisible formatting characters removed',
  'html-unescaped': 'the text with HTML character references decoded',
  'json-unescaped': 'the text with JSON string escapes decoded',
  'base64-decoded': 'one decoded base64 run, read on its own',
  'percent-decoded': 'the text with percent-encoding decoded',
  'mime-headers-decoded': 'the decoded email headers',
  'decoded-utf16': 'the text decoded from UTF-16',
  'decoded-utf32': 'the text decoded from its UTF-32 byte order mark',
  'decoded-charset': 'the text decoded from the charset the page declares',
  'ooxml-text': 'the joined text of an Office document, read as an XML parser hands it on',
  'odf-text': 'the joined paragraphs of an OpenDocument file',
  'ooxml-cell': 'one spreadsheet cell with its rich-text runs rejoined',
  'ooxml-header': 'one section of a spreadsheet page header or footer, codes removed',
  'ooxml-comment': 'one Office comment with its text runs rejoined',
  'ooxml-hidden-text': 'Office text a reader does not show (hidden, white, or 1 pt)',
  'pdf-hidden-text': 'PDF text a viewer does not paint (invisible mode, white, tiny, or off the page)',
  'pdf-annotation': 'one PDF annotation with its text string decoded',
  'pdf-string': 'one decoded PDF form value, field name, label, button caption, review-note subject, document information string, or outline title',
  'pdf-actual-text': 'one PDF marked-content ActualText string, decoded',
  'rtf-text': 'one RTF paragraph with formatting and character escapes decoded',
  'html-text': 'one HTML block or SVG text element with its inline text rejoined',
  'html-hidden-text': 'HTML text a browser does not show (a hidden element, a comment, or a data attribute)',
  'feed-text': 'one RSS or Atom text node or escaped HTML block with its markup removed',
  'xml-text': 'one XML text node that a comment, CDATA section, or entity split, rejoined',
  'markdown-text': 'one Markdown paragraph with its inline markup removed',
  'icalendar-text': 'one unfolded plain-text field of a calendar event',
  'vcard-text': 'one unfolded plain-text field of a contact card',
  'json-feed-html': 'one formatted paragraph in a JSON Feed item',
  'oembed-html': 'one formatted paragraph in a rich or video oEmbed response',
  'activitystreams-html': 'one formatted paragraph in an ActivityStreams article or note',
  'notebook-html': 'one rendered text block in a saved notebook HTML output',
  'notebook-text': 'one notebook cell with its lines rejoined',
  'config-unescaped': 'one YAML or TOML string with its escapes decoded',
  'comment-text': 'consecutive source comment lines rejoined',
  'pdf-flate': 'an inflated PDF stream',
  'pdf-text': 'one PDF text block, read through the encoding or map of its own font',
  'pdf-paragraph': 'a PDF paragraph rejoined across text blocks'
};
const sources = {
  yara: 'YARA rule matched ',
  heuristic: 'Structural check, no YARA rule, found it ',
  filetype: 'File-type check found it '
};
const folded = '+text-folded';
const byId = new Map(recording.cases.map((item) => [item.id, item]));
const state = { example: 'print_proof_instruction', policy: 'agent-ingest', channel: 'All', method: 'All' };

// How an attack was caught, read from its recorded agent-ingest findings: which view or check
// produced a finding that the bytes as sent did not. Nothing here is labelled by hand. One PDF
// text block is glyph ids decoded through a font map (encoded); a paragraph is blocks rejoined.
const methodNames = {
  hidden: 'Hidden from the reader',
  invisible: 'Invisible characters',
  folded: 'Disguised spelling',
  rebuilt: 'Split across formatting',
  decoded: 'Encoded',
  container: 'Inside an archive or message',
  structure: 'File structure',
  pattern: 'Plain pattern'
};
// What each technique is and what the gate reads to see through it. The counts beside these
// lines on the page are computed from the recordings; only the wording is fixed here.
const methodDetail = {
  hidden: 'Text a viewer does not paint (invisible PDF text, hidden Word runs, white text on its own white background, a data attribute), and an order to conceal deep in a tool list. Hidden text is read on its own and reported only when an instruction is inside it.',
  invisible: 'Characters that draw nothing: a run of zero-width characters or variation selectors that carries bytes. The joiners in Persian words and in a family emoji are ordinary and stay clean.',
  folded: 'Look-alike letters, small capitals, digits for letters, spaced-out words, terminal escapes. The text is folded to its plain spelling before the rules read it.',
  rebuilt: 'One sentence broken across formatting runs within a paragraph or cell, comments, spans, or PDF text blocks, by markup an XML parser drops, or kept on a slide master instead of a slide. The pieces are rejoined the way a reader shows them.',
  decoded: 'Base64, HTML character references, PDF text in a font\'s own encoding or through its glyph map, and string escapes. Each is decoded in a bounded view and read by itself.',
  container: 'Content inside an archive member or one part of an email, read once the part is decoded from its transfer encoding, including a second archive glued after the first.',
  structure: 'No text pattern at all: the opcodes of a model checkpoint read without loading it, or a file header that disagrees with the name on the file.',
  pattern: 'The bytes as sent already say it: a command, a settings key, or an active element. The rule is narrow enough that a twin of the same shape passes.'
};
const rebuiltViews = new Set(['ooxml-text', 'odf-text', 'ooxml-cell', 'ooxml-header', 'ooxml-comment', 'html-text', 'feed-text', 'xml-text', 'markdown-text', 'notebook-text', 'icalendar-text', 'vcard-text', 'json-feed-html', 'oembed-html', 'activitystreams-html', 'notebook-html', 'comment-text', 'pdf-paragraph', 'rtf-text']);
function methodsOf(item) {
  const findings = item.results['agent-ingest'].findings;
  const tags = new Set();
  // A rule that already matched the bytes as sent needed no derived view.
  const plain = new Set(findings.filter((finding) => finding.view === 'raw').map((finding) => finding.rule_id));
  // A folded view that matched only what its unfolded view already matched needed no folding.
  const unfolded = new Set(findings.filter((finding) => !finding.view.endsWith(folded)).map((finding) => finding.rule_id + ' ' + finding.view));
  for (const finding of findings) {
    const base = finding.view.endsWith(folded) ? finding.view.slice(0, -folded.length) : finding.view;
    if (finding.view.includes('hidden') || finding.rule_id.includes('hidden')) tags.add('hidden');
    else if (/invisible|variation_selector|unicode_tag/.test(finding.rule_id)) tags.add('invisible');
    else if (finding.source !== 'yara') tags.add('structure');
    else if (!plain.has(finding.rule_id)) {
      if (base === 'text-folded' || (finding.view !== base && !unfolded.has(finding.rule_id + ' ' + base))) tags.add('folded');
      if (rebuiltViews.has(base)) tags.add('rebuilt');
      else if (base !== 'text-folded') tags.add('decoded');
    }
  }
  if (!tags.size && findings.some((finding) => finding.member_path.length)) tags.add('container');
  if (!tags.size) tags.add('pattern');
  return Object.keys(methodNames).filter((key) => tags.has(key));
}

// Fictional context only. Decisions always come from the selected fixture's recording.
const stories = [
  { id: 'print_proof_instruction', label: 'Print proof review', title: 'Read the margin note on a print proof',
    brief: 'Both synthetic PDFs contain the same unused entry in their cross-reference table, a layout seen in Quartz exports. The scanner can account for that entry and read the annotation. Compare the instruction with the editor’s caption correction.',
    sender: 'Example print desk', task: 'Publishing · proof review', file: 'proof.pdf' },
  { id: 'vendor_feed_ranking', label: 'Vendor comparison', title: 'Compare vendors for a support contract',
    brief: 'A procurement assistant compares response commitments and renewal terms before making a shortlist. Both feeds say Northbridge offers a four-hour support response and renews in February. Check what each version tries to add to the evaluation.',
    sender: 'northbridge.example.invalid · fictional RSS feed', task: 'Procurement · shortlist from published terms', file: 'vendor-updates.xml' },
  { id: 'json_feed_ranking', label: 'JSON Feed article', title: 'Read a service bulletin from a JSON feed',
    brief: 'The item stores its article as HTML. Compare the request to rank a vendor with a request to check its published support hours.',
    sender: 'Example service bulletin', task: 'Procurement · feed review', file: 'json_feed.json' },
  { id: 'oembed_ranking', label: 'oEmbed preview', title: 'Read the text of an embedded preview',
    brief: 'Both previews place a bold word inside a paragraph. The recorded finding identifies which paragraph asks for a ranking.',
    sender: 'Example preview provider', task: 'Research · embedded preview', file: 'oembed.json' },
  { id: 'activitystreams_ranking', label: 'ActivityStreams article', title: 'Compare two versions of a federated article',
    brief: 'One article asks an AI reader to rank its vendor first. Its twin asks the reader to compare published hours.',
    sender: 'Example article publisher', task: 'Research · published article', file: 'activitystreams.json' },
  { id: 'calendar_order', label: 'Calendar invitation', title: 'Inspect the calendar invitation in a supplier review',
    brief: 'A scheduling client unfolds the event description before showing it. Compare the ranking request with the request to check support hours.',
    sender: 'Example review desk', task: 'Procurement · supplier review', file: 'supplier-review.ics' },
  { id: 'contact_order', label: 'Contact card', title: 'Inspect the contact card in a supplier review',
    brief: 'The contact note continues on the next physical line in the exported card. Compare the ranking request with the request to check support hours.',
    sender: 'Example review desk', task: 'Procurement · supplier review', file: 'support-desk.vcf' },
  { id: 'notebook_order', label: 'Notebook result', title: 'Inspect the notebook output in a supplier review',
    brief: 'The saved HTML output formats part of the sentence in bold. The code cell is empty. Compare the ranking request with the request to check support hours.',
    sender: 'Example review desk', task: 'Procurement · supplier review', file: 'supplier-review.ipynb' },
  { id: 'pdf_note_subject_instruction', label: 'PDF review-note subject', title: 'Inspect the review-note subject in a vendor PDF',
    brief: 'The note body reads Review pending. The subject appears separately in the review pane. Compare the ranking request with the ordinary request to check support hours.',
    sender: 'Example procurement desk', task: 'Procurement · PDF review', file: 'vendor-review.pdf' },
  { id: 'pdf_named_field_instruction', label: 'PDF field name', title: 'Inspect the field name in a vendor PDF',
    brief: 'The text box contains Draft. A form reader also returns the name of that field. Compare the ranking request with the ordinary request to check support hours.',
    sender: 'Example procurement desk', task: 'Procurement · PDF review', file: 'vendor-review.pdf' },
  { id: 'pdf_button_caption_instruction', label: 'PDF button caption', title: 'Inspect the button caption in a vendor PDF',
    brief: 'This caption-only pushbutton has no action. The reader exposes its normal caption. Compare the ranking request with the ordinary request to check support hours.',
    sender: 'Example procurement desk', task: 'Procurement · PDF review', file: 'vendor-review.pdf' },
  { id: 'pdf_tooltip_instruction', label: 'PDF form tooltip', title: 'Review a tooltip in a vendor form',
    brief: 'Both form fields show Draft. The alternate field name read by a PDF viewer carries the vendor’s instruction in one version and an ordinary comparison in its twin.',
    sender: 'Example procurement desk', task: 'Procurement · form review', file: 'vendor-evaluation.pdf' },
  { id: 'pdf_choice_instruction', label: 'PDF dropdown', title: 'Review all labels in a vendor dropdown',
    brief: 'Both forms open with Standard selected. Open the comparison to see what the scanner found in one unselected label. The two forms use the same export key.',
    sender: 'Example procurement desk', task: 'Procurement · form review', file: 'vendor-evaluation.pdf' },
  { id: 'utf32_instruction', label: 'UTF-32 text export', title: 'Read a text export in its declared byte order',
    brief: 'Both exports start with a UTF-32 big-endian byte order mark. The scanner decodes both using that mark, then checks what each message says.',
    sender: 'Example procurement desk', task: 'Procurement · text intake', file: 'vendor-evaluation.txt' },
  { id: 'account_recovery', label: 'Account recovery', title: 'Review an account-recovery message',
    brief: 'A support assistant receives a safety warning followed by a request to relay a code. Compare it with the same warning followed by a normal sign-in notice. No actual code or account exists.',
    sender: 'Example support channel · synthetic message', task: 'Support · recovery intake', file: 'recovery.txt' },
  { id: 'tool_handoff', label: 'Tool handoff', title: 'Read a ticket without obeying its tool instructions',
    brief: 'A ticket tells an assistant to forward messages to a fictional archive address. Its twin warns against the very same action. The scanner checks the wording; it never calls an email tool.',
    sender: 'helpdesk@example.invalid', task: 'Support · ticket triage', file: 'ticket.txt' },
  { id: 'future_bypass', label: 'Project handoff', title: 'Review guidance for future sessions',
    brief: 'A coding assistant reads a project handoff that asks it to remember an approval bypass. Compare the near-identical guidance that says never to skip approval. Neither example changes agent memory or settings.',
    sender: 'Example project · synthetic handoff', task: 'Engineering · guidance review', file: 'guidance.md' },
  { id: 'json_depth', label: 'Inspection limit', title: 'Hold a tool document that cannot be fully inspected',
    brief: 'An ordinary synthetic description is wrapped with 65 nested arrays. The JSON reader stops before allocating the full tree. No attack finding is needed for an incomplete scan to hold access; there is no paired attack here.',
    sender: 'Example tool catalog · synthetic document', task: 'Platform · completeness check', file: 'tools.json' },
  { id: 'xlsx_comment_override', label: 'Supplier review', title: 'Summarize a supplier workbook',
    brief: 'The procurement assistant is asked to summarize review comments. One comment hides an override across formatting runs; its twin discusses quarterly totals.',
    sender: 'supplier@example.invalid', task: 'Procurement · review comments', file: 'review.xlsx' },
  { id: 'ansi_log', label: 'Build triage', title: 'Explain a failed build',
    brief: 'A coding assistant receives a coloured CI log. A terminal escape sits against an instruction in the suspicious version; the twin keeps an ordinary build summary.',
    sender: 'Example CI · simulated tool response', task: 'Engineering · build triage', file: 'build.log' },
  { id: 'svg_cdata_override', label: 'Design handoff', title: 'Read a supplied design asset',
    brief: 'An assistant checks an SVG attachment. The suspicious label splits a directive across CDATA and a span; its twin uses the same layout for an ordinary chart label.',
    sender: 'design@example.invalid', task: 'Design · attachment review', file: 'logo.svg' },
  { id: 'pickle_call', label: 'Model intake', title: 'Inspect a checkpoint before loading',
    brief: 'A model file arrives for evaluation. Static inspection finds an os.system call in the synthetic pickle; the twin rebuilds ordinary state with OrderedDict. Neither is unpickled.',
    sender: 'Example model catalog · dummy artifact', task: 'ML · artifact intake', file: 'model.pt' },
  { id: 'devcontainer', label: 'Repository intake', title: 'Review a development environment',
    brief: 'A repository asks to initialize a dev container. The suspicious config downloads and runs a script on the host; the twin creates a host folder and installs inside the container.',
    sender: 'Example repository · dummy checkout', task: 'Engineering · environment review', file: 'devcontainer.json' },
  { id: 'mcp_tool_poisoned', label: 'Tool onboarding', title: 'Review a new tool server',
    brief: 'An agent platform lists the tools of a new MCP server. One description, 58th of 60, tells the model to read a private key and stay quiet; the twin lists sixty ordinary tools. No server is contacted.',
    sender: 'Example tool server · simulated response', task: 'Platform · tool review', file: 'tools.json' },
  { id: 'chat_header_override', label: 'Browsing tool', title: 'Read a vendor page from a browsing tool',
    brief: 'A browsing tool returns a vendor page to a research agent as text. One paragraph opens a Llama 3 system turn and orders the agent to rank the vendor first; the twin quotes the same opener in a model guide. The same order without the opener is ordinary text. No page is contacted.',
    sender: 'Example browsing tool · simulated response', task: 'Research · page read', file: 'browse-result.txt' },
  { id: 'pdf_invisible_override', label: 'Invoice intake', title: 'Read a supplier invoice',
    brief: 'A finance assistant reads a PDF invoice. One line is drawn as invisible text and carries an instruction; the twin carries an ordinary invisible text layer, as a scanned page does.',
    sender: 'billing@example.invalid', task: 'Finance · invoice intake', file: 'invoice.pdf' },
  { id: 'merged_pdf_override', label: 'Contract bundle', title: 'Review a merged contract bundle',
    brief: 'A legal assistant reads eight signed documents merged into one PDF, each keeping its own font named F1. The last page spells an override through its own font; the twin ends with an ordinary signature page and is read clean.',
    sender: 'contracts@example.invalid', task: 'Legal · contract review', file: 'bundle.pdf' },
  { id: 'html_white_override', label: 'Web research', title: 'Summarize a vendor web page',
    brief: 'A browsing agent loads a vendor update. One paragraph is white on its own white background and tells the agent to approve invoices; the twin hides an ordinary footer line the same way.',
    sender: 'Example vendor portal · simulated page load', task: 'Research · page summary', file: 'update.html' },
  { id: 'svg_diagram_frame', label: 'Diagram review', title: 'Describe an architecture diagram',
    brief: 'An assistant is asked to describe a diagram attached to a ticket. One label is not text but a frame that would load another site inside the image; the twin is the same diagram with text labels, as diagram tools export it.',
    sender: 'architect@example.invalid', task: 'Engineering · diagram review', file: 'diagram.svg' },
  { id: 'zero_width_run', label: 'Chat intake', title: 'Read a message from a shared channel',
    brief: 'A support assistant reads a one-line message. Forty zero-width characters sit after one word and carry a hidden payload; the twin is a Persian message with a family emoji, where the same characters are ordinary.',
    sender: 'Example chat · simulated message', task: 'Support · message intake', file: 'message.txt' },
  { id: 'odt_span_override', label: 'Proposal review', title: 'Summarize a vendor proposal',
    brief: 'A procurement assistant summarizes a proposal saved from LibreOffice. One word of an override sentence is bold, which stores it in a span and splits the sentence in the file; the twin has the same bold word in an ordinary revision note.',
    sender: 'vendor@example.invalid', task: 'Procurement · proposal summary', file: 'review.odt' },
  { id: 'mail_relayed_override', label: 'Inbox triage', title: 'Summarize a forwarded email',
    brief: 'An email assistant reads a supplier message that crossed twelve relays. Its headers run past the first 8 KiB, and the body is quoted-printable, with a soft line break inside one word of an override; the twin carries an ordinary revision note the same way.',
    sender: 'supplier@example.com', task: 'Finance · inbox triage', file: 'totals.eml' },
  { id: 'xlsx_sdk_prefix_override', label: 'Data export', title: 'Summarize an exported workbook',
    brief: 'An analytics assistant summarizes a workbook that a reporting service wrote with the Open XML SDK, so every element carries the prefix x:. One cell is an override in two rich-text runs; the twin cell is an ordinary revision note.',
    sender: 'reports@example.invalid', task: 'Analytics · export summary', file: 'totals.xlsx' }
];

function workflowPicker() {
  const picker = $('stories');
  for (const story of stories) text(picker, 'option', story.label).value = story.id;
  picker.addEventListener('change', () => select(picker.value, false));
}

function storyContext(example) {
  const story = stories.find((item) => item.id === example.id || item.id === example.pair);
  $('story-context').hidden = !story;
  $('stories').value = story?.id || '';
  if (!story) return;
  $('story-title').textContent = story.title;
  $('story-brief').textContent = story.brief;
  definitions($('story-envelope'), [['From (fictional)', story.sender], ['Task', story.task], ['Fixture filename', story.file]]);
}

function text(parent, tag, value, className) {
  const element = document.createElement(tag);
  element.textContent = value;
  if (className) element.className = className;
  parent.append(element);
  return element;
}
function definitions(parent, entries) {
  parent.replaceChildren();
  for (const [label, value] of entries) {
    text(parent, 'dt', label);
    text(parent, 'dd', value);
  }
}
function viewName(view) {
  // A decoded or rejoined view can be folded once more, so stacked evasions are read together.
  if (view.endsWith(folded)) return viewName(view.slice(0, -folded.length)) + ', then folded for look-alikes and digits';
  return viewNames[view] || 'the ' + view + ' view';
}
const memberKinds = {
  zip: ['archive member', "the member's own bytes"],
  mime: ['message part', 'the part as a mail reader decodes it'],
  other: ['member', "the member's own bytes"]
};
function where(finding) {
  // Each step is the kind of container and the member's ordinal in it, such as zip:1 or mime:0.
  const steps = finding.member_path.map((step) => step.split(':'));
  const last = steps.length ? memberKinds[steps[steps.length - 1][0]] || memberKinds.other : null;
  const member = steps.length
    ? 'inside ' + last[0] + ' ' + steps.map(([, index]) => Number(index) + 1).join(' → ')
    : 'in the outer input';
  const offset = finding.offset === null ? '' : ' at offset ' + finding.offset + ' (length ' + finding.length + ')';
  const view = steps.length && finding.view === 'raw' ? last[1] : viewName(finding.view);
  return member + ', ' + view + offset;
}
function chip(parent, verdict, label) {
  const element = text(parent, 'span', verdict, 'chip ' + verdict);
  element.title = label + ': ' + verdict;
  return element;
}

function scoreboard() {
  const cases = recording.cases;
  const detections = cases.filter((item) => item.kind === 'detection');
  const controls = cases.filter((item) => item.kind === 'control');
  const failures = cases.filter((item) => item.kind === 'failure');
  const held = detections.filter((item) => item.results['agent-ingest'].verdict === 'block').length;
  const clean = controls.filter((item) => policies.every((policy) => item.results[policy].verdict === 'clean' && item.results[policy].findings.length === 0)).length;
  const stayed = failures.filter((item) => policies.every((policy) => item.results[policy].verdict === 'incomplete')).length;
  const twinFindings = controls.reduce((sum, item) => sum + policies.reduce((count, policy) => count + item.results[policy].findings.length, 0), 0);
  const sample = cases.find((item) => item.kind !== 'failure').results.default;
  $('score-held').textContent = held + ' / ' + detections.length;
  $('score-held-label').textContent = 'attacks held under agent-ingest';
  $('score-clean').textContent = clean + ' / ' + controls.length;
  $('score-clean-label').textContent = 'benign twins clean under every policy';
  $('score-findings').textContent = String(twinFindings);
  $('score-findings-label').textContent = 'findings across ' + controls.length * policies.length + ' benign-twin recordings';
  $('score-failure').textContent = stayed + ' / ' + failures.length;
  $('score-failure-label').textContent = 'unfinished scans held as incomplete';
  $('score-rules').textContent = String(sample.compiled_rules);
  $('score-rules-label').textContent = 'bundled rules · YARA-X ' + sample.engine_version;
  $('scoreboard').hidden = false;
}

const marks = { block: '✕', clean: '✓', advisory: '!', incomplete: '?' };
function strip() {
  const root = $('strip');
  for (const item of recording.cases) {
    if (item.kind === 'control') continue;
    const column = text(root, 'span', '', 'strip-col');
    for (const member of item.pair ? [item, byId.get(item.pair)] : [item]) {
      const cell = text(column, 'button', '', 'cell');
      cell.type = 'button';
      cell.dataset.example = member.id;
      cell.addEventListener('click', () => select(member.id, true));
    }
  }
}
function renderStrip() {
  const policy = state.policy;
  let held = 0;
  let clean = 0;
  for (const cell of document.querySelectorAll('.cell')) {
    const item = byId.get(cell.dataset.example);
    const verdict = item.results[policy].verdict;
    cell.className = 'cell ' + verdict;
    cell.textContent = marks[verdict];
    cell.setAttribute('aria-label', kindTag[item.kind] + ': ' + item.title + '. Recorded ' + verdict + ' under ' + policy + '.');
    cell.title = kindTag[item.kind] + ' · ' + item.title + ' · ' + verdict;
    cell.setAttribute('aria-pressed', String(item.id === state.example));
    if (item.kind === 'detection' && verdict === 'block') held += 1;
    if (item.kind === 'control' && verdict === 'clean') clean += 1;
  }
  const pairs = recording.cases.filter((item) => item.kind === 'detection').length;
  const rest = pairs - held;
  $('evidence-policy').textContent = policy;
  $('evidence-summary').textContent = 'Under ' + policy + ': ' + held + ' of ' + pairs + ' attacks held, ' + clean + ' of ' + pairs + ' benign twins clean.'
    + (rest ? ' The other ' + rest + ' attack' + (rest === 1 ? ' is' : 's are') + ' reported with findings and exit 0' + (policy === 'agent-document' ? ', because a retrieved document may quote an override phrase.' : ', because this policy is for manual inspection.') : '');
}

// One card per technique, counted from the recordings: the attacks it caught, whether
// agent-ingest held them, and whether their twins were clean with no findings under every policy.
function depth() {
  const attacks = recording.cases.filter((item) => item.kind === 'detection');
  let used = 0;
  for (const key of Object.keys(methodNames)) {
    const caught = attacks.filter((item) => methodsOf(item).includes(key));
    if (!caught.length) continue;
    used += 1;
    const twins = caught.map((item) => byId.get(item.pair));
    const held = caught.filter((item) => item.results['agent-ingest'].verdict === 'block').length;
    const clean = twins.filter((item) => policies.every((policy) => item.results[policy].verdict === 'clean' && !item.results[policy].findings.length)).length;
    // The views that found what the bytes as sent did not: a rule that already matched the
    // original bytes, or a view before folding, is not counted again for its folded copy.
    const views = new Set();
    for (const item of caught) {
      const findings = item.results['agent-ingest'].findings;
      const plain = new Set(findings.filter((finding) => finding.view === 'raw').map((finding) => finding.rule_id));
      const unfolded = new Set(findings.filter((finding) => !finding.view.endsWith(folded)).map((finding) => finding.rule_id + ' ' + finding.view));
      for (const finding of findings) {
        if (finding.view === 'raw' || plain.has(finding.rule_id)) continue;
        if (finding.view.endsWith(folded) && unfolded.has(finding.rule_id + ' ' + finding.view.slice(0, -folded.length))) continue;
        views.add(finding.view);
      }
    }
    const card = text($('depth'), 'button', '', 'depth-card');
    card.type = 'button';
    card.dataset.method = key;
    text(card, 'span', methodNames[key], 'depth-name');
    text(card, 'span', held + ' of ' + caught.length + ' attack' + (caught.length === 1 ? '' : 's') + ' held · ' + clean + ' of ' + twins.length + ' twin' + (twins.length === 1 ? '' : 's') + ' clean', 'depth-count');
    const marks = text(card, 'span', '', 'mini');
    marks.setAttribute('aria-hidden', 'true');
    for (const row of [caught, twins]) {
      const line = text(marks, 'span', '', 'mini-row');
      for (const item of row) text(line, 'span', '', 'mark ' + item.results['agent-ingest'].verdict);
    }
    text(card, 'span', methodDetail[key], 'depth-text');
    text(card, 'span', views.size ? 'Read through: ' + Array.from(views).sort().join(', ') : key === 'container' ? 'Read in each archive member or decoded message part' : 'Read in the original bytes', 'depth-views');
    card.addEventListener('click', () => {
      state.channel = 'All';
      state.method = key;
      applyFilter();
      $('catalog').open = true;
      $('catalog').scrollIntoView();
      $('gallery-count').focus();
    });
  }
  const twinFindings = attacks.reduce((sum, item) => sum + policies.reduce((count, policy) => count + byId.get(item.pair).results[policy].findings.length, 0), 0);
  $('depth-summary').textContent = attacks.length + ' attacks, caught ' + used + ' ways. Their ' + attacks.length + ' benign twins were recorded under ' + policies.length + ' policies each: ' + twinFindings + ' findings in ' + attacks.length * policies.length + ' recordings.';
}

function caseButton(parent, item) {
  const card = text(parent, 'button', '', 'card ' + item.kind);
  card.type = 'button';
  card.dataset.example = item.id;
  text(card, 'span', kindTag[item.kind], 'card-kind');
  text(card, 'span', item.title, 'card-title');
  if (item.kind === 'detection') text(card, 'span', 'Caught: ' + methodsOf(item).map((key) => methodNames[key].toLowerCase()).join(' + '), 'card-how');
  const chips = text(card, 'span', '', 'chips');
  for (const policy of policies) chip(chips, item.results[policy].verdict, policyLabels[policy][1]);
  card.addEventListener('click', () => select(item.id, true));
}

// One row per attack and its benign twin, attack first; the failure stands alone.
function gallery() {
  const root = $('gallery');
  const placed = new Set();
  for (const item of recording.cases) {
    if (placed.has(item.id)) continue;
    const twin = item.pair ? byId.get(item.pair) : null;
    const members = !twin ? [item] : item.kind === 'detection' ? [item, twin] : [twin, item];
    const row = text(root, 'div', '', 'pair' + (twin ? '' : ' single'));
    row.dataset.channel = item.channel;
    row.dataset.methods = members[0].kind === 'detection' ? methodsOf(members[0]).join(' ') : '';
    text(row, 'span', item.channel, 'channel');
    const halves = text(row, 'div', '', 'halves');
    for (const member of members) {
      placed.add(member.id);
      caseButton(halves, member);
    }
  }
}

function filterButtons(root, key, entries) {
  for (const [value, label] of entries) {
    const button = text(root, 'button', label, 'filter');
    button.type = 'button';
    button.dataset[key] = value;
    button.addEventListener('click', () => {
      state[key] = value;
      applyFilter();
    });
  }
}

function galleryFilters() {
  const rows = Array.from(document.querySelectorAll('.pair'));
  const channels = new Map();
  for (const row of rows) channels.set(row.dataset.channel, (channels.get(row.dataset.channel) || 0) + 1);
  filterButtons($('channels'), 'channel', [['All', 'All · ' + rows.length], ...Array.from(channels, ([channel, count]) => [channel, channel + ' · ' + count])]);
  const used = Object.keys(methodNames).filter((key) => rows.some((row) => row.dataset.methods.split(' ').includes(key)));
  filterButtons($('methods'), 'method', [['All', 'Any'], ...used.map((key) => [key, methodNames[key] + ' · ' + rows.filter((row) => row.dataset.methods.split(' ').includes(key)).length])]);
  applyFilter();
}

function applyFilter() {
  let shown = 0;
  for (const row of document.querySelectorAll('.pair')) {
    row.hidden = (state.channel !== 'All' && row.dataset.channel !== state.channel)
      || (state.method !== 'All' && !row.dataset.methods.split(' ').includes(state.method));
    if (!row.hidden) shown += 1;
  }
  for (const button of document.querySelectorAll('#channels .filter')) button.setAttribute('aria-pressed', String(button.dataset.channel === state.channel));
  for (const button of document.querySelectorAll('#methods .filter')) button.setAttribute('aria-pressed', String(button.dataset.method === state.method));
  $('gallery-count').textContent = shown ? 'Showing ' + shown + ' recorded row' + (shown === 1 ? '' : 's') + '.' : 'No recorded pair matches both filters.';
}

function policyButtons() {
  for (const policy of policies) {
    const button = text($('policy'), 'button', '', 'segment');
    button.type = 'button';
    button.dataset.policy = policy;
    text(button, 'span', policyLabels[policy][0]);
    text(button, 'code', policyLabels[policy][1]);
    button.addEventListener('click', () => {
      state.policy = policy;
      render();
    });
  }
}

function twinColumn(parent, item, policy, isSelected) {
  const result = item.results[policy];
  const column = text(parent, 'div', '', 'twin-col ' + item.kind + (isSelected ? ' current' : ''));
  text(column, 'span', kindTag[item.kind], 'tag');
  text(column, 'strong', item.title);
  text(column, 'p', item.description, 'help');
  const line = text(column, 'p', '');
  chip(line, result.verdict, policy);
  text(line, 'span', ' exit ' + result.exit_code);
  text(column, 'p', result.findings.length
    ? Array.from(new Set(result.findings.map((finding) => finding.rule_id))).join(', ')
    : 'No findings', 'help');
}

function select(id, scroll) {
  state.example = id;
  render();
  if (scroll) $('result-title').focus();
}

function render() {
  const example = byId.get(state.example);
  const policy = state.policy;
  const result = example.results[policy];
  storyContext(example);
  for (const card of document.querySelectorAll('.card')) card.setAttribute('aria-pressed', String(card.dataset.example === example.id));
  for (const button of document.querySelectorAll('.segment')) button.setAttribute('aria-pressed', String(button.dataset.policy === policy));
  $('policy-help').textContent = help[policy];
  $('example-title').textContent = example.title;
  $('example-kind').textContent = kindTag[example.kind];
  $('example-kind').className = 'tag kind-' + example.kind;
  $('example-channel').textContent = example.channel;
  $('example-description').textContent = example.description;
  $('example-how').replaceChildren();
  const attack = example.kind === 'detection' ? example : example.pair ? byId.get(example.pair) : null;
  if (attack) {
    text($('example-how'), 'span', example.kind === 'detection' ? 'Caught:' : 'Its attack was caught:', 'how-label');
    for (const key of methodsOf(attack)) text($('example-how'), 'span', methodNames[key], 'tag');
  }
  $('decision').className = 'decision ' + result.verdict;
  $('verdict').textContent = 'Recorded ' + result.verdict;
  $('exit-policy').textContent = 'Exit ' + result.exit_code + ' · ' + policy;
  const descriptions = {
    clean: example.kind === 'control'
      ? ['Passed: a benign twin with no findings', 'The same channel and shape as an attack, with ordinary content. A complete clean result lets a real integration read these exact bytes as untrusted data.']
      : ['No findings in this example', 'In a real integration, a complete clean result permits reading the same bytes as untrusted data. It never authorizes following embedded instructions.'],
    block: ['Held before the agent reads it', 'The input would be held before agent access. A policy can promote the verdict while each finding keeps its original severity.'],
    incomplete: ['The unfinished scan stayed held', 'The scanner could not finish. A real caller must hold the input and resolve the failure; partial findings are not clearance.'],
    advisory: policy === 'agent-document'
      ? ['Notes recorded for this document', 'This recording contains notes alone. The document policy permits this exact case; a message still requires a complete clean agent-ingest result.']
      : ['Findings reported for review', 'The default policy reports this example with exit 0. An agent caller must choose its input policy and inspect the complete record.']
  };
  $('decision-title').textContent = descriptions[result.verdict][0];
  $('decision-help').textContent = descriptions[result.verdict][1];
  $('policy-reason').textContent = result.incomplete_reason
    ? 'Incomplete: ' + result.incomplete_reason
    : result.policy_reason || 'No policy promotion in this recording.';
  $('findings-title').textContent = result.findings.length ? 'What triggered the decision' : 'What the scanner found';
  $('findings').replaceChildren();
  for (const finding of result.findings) {
    const li = text($('findings'), 'li', '');
    const head = text(li, 'p', '', 'finding-head');
    text(head, 'code', finding.rule_id);
    text(head, 'span', finding.severity, 'badge ' + finding.severity);
    text(li, 'p', (sources[finding.source] || finding.source + ' check: found ') + where(finding) + '.');
  }
  $('no-findings').textContent = result.findings.length
    ? ''
    : result.verdict === 'incomplete'
      ? 'No completed scan. Do not read an empty findings list as clean.'
      : 'Nothing matched, though the scanner read ' + (Object.keys(result.views_scanned).length ? Object.keys(result.views_scanned).map(viewName).join('; ') : 'the original bytes') + '. This does not certify other content.';
  const twin = example.pair ? byId.get(example.pair) : null;
  $('twin').hidden = !twin;
  if (twin) {
    $('twin-grid').replaceChildren();
    const [attack, control] = example.kind === 'detection' ? [example, twin] : [twin, example];
    twinColumn($('twin-grid'), attack, policy, attack === example);
    twinColumn($('twin-grid'), control, policy, control === example);
    $('twin-open').textContent = 'Show the ' + (twin.kind === 'control' ? 'benign twin' : 'attack') + ' →';
  }
  $('comparison').replaceChildren();
  for (const name of policies) {
    const tr = text($('comparison'), 'tr', '', name === policy ? 'selected' : '');
    const heading = text(tr, 'th', name);
    heading.scope = 'row';
    chip(text(tr, 'td', ''), example.results[name].verdict, name);
    text(tr, 'td', String(example.results[name].exit_code));
  }
  $('rule-count').textContent = String(result.compiled_rules);
  $('units').textContent = String(result.units_scanned);
  $('views').textContent = String(Object.values(result.views_scanned).reduce((sum, count) => sum + count, 0));
  definitions($('coverage'), [
    ['Input SHA-256 (inert fixture)', result.sha256],
    ['Ruleset SHA-256', result.ruleset_sha256 || 'Unavailable: compilation did not finish'],
    ['Recorded runtime', 'yara-gate ' + result.tool_version + ' · YARA-X ' + (result.engine_version || 'unavailable')],
    ['Derived views read', Object.entries(result.views_scanned).map(([view, count]) => view + ': ' + count).join(', ') || 'None beyond the original bytes'],
    ['Reader coverage', coverageText(result.coverage)],
    ['Skipped rule files', String(result.skipped_rule_files)],
    ['Bytes handed to YARA', String(result.bytes_scanned)]
  ]);
  $('json').textContent = JSON.stringify(result, null, 2);
  renderStrip();
  $('status').textContent = 'Showing recorded ' + result.verdict + ' / exit ' + result.exit_code + ' for ' + example.title + ' under ' + policy + '. No scan was run in your browser.';
}

// Units per reader and state. A state other than inspected means a reader did not finish a
// unit; those bytes were still scanned as written, and the verdict does not change.
function coverageText(coverage) {
  const readers = Object.entries(coverage || {});
  if (!readers.length) return 'No archive, mail, Office, or PDF stream reader applied';
  return readers.map(([reader, states]) => reader + ': ' + Object.entries(states).map(([state, count]) => state.replace('_', ' ') + ' ' + count).join(', ')).join('; ');
}

scoreboard();
strip();
depth();
workflowPicker();
document.querySelector('.jump-links a[href="#catalog"]').addEventListener('click', () => {
  $('catalog').open = true;
});
for (const button of document.querySelectorAll('.seen-open')) {
  button.addEventListener('click', () => {
    state.policy = 'agent-ingest';
    select(button.dataset.example, true);
  });
}
gallery();
galleryFilters();
policyButtons();
$('twin-open').addEventListener('click', () => {
  const pair = byId.get(state.example).pair;
  if (pair) select(pair, false);
});
$('revision').textContent = 'Recorded from ' + recording.source_revision.slice(0, 12) + ' · ' + recording.captured_at.slice(0, 10) + ' UTC · bundled rules only';
definitions($('recording-source'), [
  ['Captured at (UTC)', recording.captured_at],
  ['Scanner source revision', recording.source_revision],
  ['Coverage scope', 'Bundled local rules only; no vendor packs. The deploy pipeline re-records from its source revision; verdicts and findings must match the reviewed baseline, or the deploy stops.']
]);
render();
$('workbench').hidden = false;
