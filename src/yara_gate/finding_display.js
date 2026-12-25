const { methodNames, methodsOf, unfoldedView, viewName } = (() => {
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
    'odf-hidden-text': 'OpenDocument text LibreOffice does not draw (hidden by a style, a section, or a hidden slide)',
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
    'web-tool-field': 'the start of one search result or passage field in web tool JSON',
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
  const folded = '+text-folded';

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
  const rebuiltViews = new Set([
    'ooxml-text', 'odf-text', 'ooxml-cell', 'ooxml-header', 'ooxml-comment',
    'html-text', 'feed-text', 'xml-text', 'markdown-text', 'notebook-text',
    'icalendar-text', 'vcard-text', 'json-feed-html', 'oembed-html',
    'activitystreams-html', 'notebook-html', 'comment-text', 'pdf-paragraph', 'rtf-text'
  ]);

  function unfoldedView(view) {
    return view.endsWith(folded) ? view.slice(0, -folded.length) : view;
  }

  function methodsOf(findings) {
    const tags = new Set();
    // A rule that already matched the bytes as sent needed no derived view.
    const plain = new Set(findings.filter((finding) => finding.view === 'raw').map((finding) => finding.rule_id));
    // A folded view that matched only what its unfolded view already matched needed no folding.
    const unfolded = new Set(findings
      .filter((finding) => finding.view === unfoldedView(finding.view))
      .map((finding) => finding.rule_id + ' ' + finding.view));
    for (const finding of findings) {
      const base = unfoldedView(finding.view);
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
    if (!tags.size && findings.length) tags.add('pattern');
    return Object.keys(methodNames).filter((key) => tags.has(key));
  }

  function viewName(view) {
    // A decoded or rejoined view can be folded once more, so stacked evasions are read together.
    const base = unfoldedView(view);
    if (base !== view) return viewName(base) + ', then folded for look-alikes and digits';
    return viewNames[view] || 'the ' + view + ' view';
  }

  return { methodNames, methodsOf, unfoldedView, viewName };
})();
