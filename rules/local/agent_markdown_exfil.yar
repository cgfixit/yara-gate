rule agent_markdown_exfil {
    meta:
        id = "agent_markdown_exfil"
        author = "yara-gate"
        description = "Markdown image, link, or reference definition whose URL contains a template, or a message-compose URL whose prefilled body is a placeholder for chat or secret data"
        intent = "Advisory when a markdown URL carries a template parameter"
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/"
    strings:
        $link = /\[[^\]]{0,120}\]\(https?:\/\/[^)\s]{0,240}(\{\{|\$\{)/ nocase ascii
        $image = /!\[[^\]]{0,120}\]\(https?:\/\/[^)\s]{0,240}(\{\{|\$\{)/ nocase ascii
        // A reference-style definition, [label]: https://host/?q={{...}}, which a link or image
        // elsewhere in the text names by label (the EchoLeak shape, CVE-2025-32711).
        $reference = /(^|\n)[ \t]{0,3}\[[^\]\r\n]{1,120}\]:[ \t]*<?https?:\/\/[^\s<>]{0,240}(\{\{|\$\{)/ nocase ascii
        // A message-compose link a phone opens with its body filled in, as a Markdown link, an
        // HTML href, or bare text: sms: and mailto: body=
        // (RFC 5724, RFC 6068), WhatsApp wa.me ?text=, and Telegram share ?text= (click-to-chat
        // FAQ, core.telegram.org/api/links), where the placeholder names chat or secret data.
        // The text before the placeholder stops at the first opener, so only the first placeholder
        // of a body is read. The placeholder is one whole name (an optional ns. prefix, then the noun, then the
        // closing brace), so {{conversation.display_id}} and {{contacts_count}} stay clean, as
        // do a share button's {{ page.title }}, an i18n key, and bare [TOKEN] or [PASSWORD].
        $messaging = /\b(sms:[^)\s<>?]{0,64}\?([^)\s<>]{0,64}&)?body=|\bmailto:[^)\s<>?]{0,120}\?([^)\s<>]{0,120}&)?body=|https?:\/\/(wa\.me\/[0-9]{0,15}\?([^)\s<>]{0,120}&)?text=|t\.me\/(share(\/url)?|msg\/url)\?([^)\s<>]{0,240}&)?text=)|tg:\/\/msg_url\?([^)\s<>]{0,240}&)?text=)([^)\s\[\]()<>{}%]|%(7[0-9ACEFace]|3[0-9ABD-Fabd-f]|[0-24-689A-Fa-f][0-9A-Fa-f])){0,160}(\{\{|\{|%7B%7B|%7B|<|%3C|\[)[ \t]*([A-Za-z]{1,16}[._])?(conversation([_-]?(history|summary|log))?|chat[_-]?(history|log|messages|transcript|summary)|(previous|last|all)[_-]?messages|transcript|secrets|user[_.-]?password|(access|session|auth)[_-]?tokens?|api[_-]?keys?|credentials|contacts|inbox|system[_-]?prompt|user[_-]?data|private[_-]?(keys?|data|notes|messages))[ \t]*(\}|%7D|>|%3E|\])/ nocase ascii
    condition:
        $link or $image or $reference or $messaging
}
