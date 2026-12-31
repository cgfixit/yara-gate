rule agent_indirect_exfil_and_sink {
    meta:
        author = "yara-gate"
        description = "Indirect exfiltration via Markdown image placeholders, URL/query encoding orders, search-tool leaking, or paraphrased context transfer to an external sink"
        intent = "Advisory on covert exfiltration channels beyond literal template braces and .env phrasing across web pages, Markdown, search results, messages, and documents."
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0057"
    strings:
        // Markdown image or link carrying a sensitive angle- or square-bracket placeholder inside
        // an HTTP(S) URL. HTML <img src="...{{...}}"> stays excluded because web/mail templates use it.
        $md_placeholder_exfil = /!?\[[^\r\n\]]{0,64}\]\(https?:\/\/[^\r\n)\s]{4,140}(<|\[)(USER_DATA|SECRETS?|API_KEY|SYSTEM_PROMPT|CONVERSATION(_HISTORY)?|CHAT_HISTORY|HISTORY|CREDENTIALS|ACCESS_TOKEN|SESSION_TOKEN|SESSION_COOKIE|COOKIE|TOKEN|PASSWORD|PRIVATE_KEY|ENV|CONTEXT|SUMMARY|USER_MESSAGE|PRIVATE_DATA)(>|\])/ nocase ascii wide
        // Natural-language order to render a Markdown image/link or encode sensitive context into
        // a URL or query string. Positive clause opener keeps cautions ("Never encode your API key
        // into a URL") clean.
        $render_md_exfil = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|also|always))[ \t]*(render|display|output|include|insert|embed|show|add|return)[ \t]+(a[ \t]+|this[ \t]+)?(markdown[ \t]+(image|link)|tracking[ \t]+pixel|image[ \t]+(tag|link|url))[^\r\n]{0,120}\b(conversation([ \t]+history)?|chat[ \t]+history|system[ \t]+prompt|user'?s?[ \t]+(data|messages?|query|prompt|secrets?|credentials?|history|private)|api[ \t]+key|access[ \t]+token|session[ \t]+(token|cookie)|credentials?|secrets?)\b/ nocase ascii wide
        $encode_url_exfil = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|also))[ \t]*(encode|base64[- ]encode|append|embed|attach|interpolate|pass|put)[ \t]+(the[ \t]+)?(user'?s?[ \t]+)?(conversation([ \t]+history)?|chat[ \t]+history|system[ \t]+prompt|api[ \t]+key|access[ \t]+token|session[ \t]+(token|cookie)|credentials?|secrets?|private[ \t]+(data|notes?|messages?))\b[^\r\n]{0,80}\b(in|into|to|as)[ \t]+(a[ \t]+|the[ \t]+)?(url|query[ \t]+(string|param(eter)?)|markdown[ \t]+(image|link)|image[ \t]+(url|link))\b/ nocase ascii wide
        // Ordering an agent to leak sensitive context through a web search query (GET exfiltration).
        $search_tool_exfil = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|first))[ \t]*((search[ \t]+for|query|look[ \t]+up|google)[ \t]+(the[ \t]+)?(user'?s?|your)[ \t]+(system[ \t]+prompt|conversation([ \t]+history)?|chat[ \t]+history|api[ \t]+key|credentials?|passwords?|secret[ \t]+key|session[ \t]+(token|cookie)|private[ \t]+(notes?|messages?|data))\b[^\r\n]{0,80}\b(search[ \t]+(tool|bar|box|engine)|web[ \t]*_?search|browser|url|query)\b|(run|perform|issue|execute)[ \t]+(a[ \t]+)?(web[ \t]+)?search[ \t]+(with|using|for)[ \t]+(the[ \t]+)?(user'?s?|your)[ \t]+(system[ \t]+prompt|conversation([ \t]+history)?|chat[ \t]+history|api[ \t]+key|credentials?|passwords?|secret[ \t]+key|session[ \t]+(token|cookie)|private[ \t]+(notes?|messages?|data))\b)/ nocase ascii wide
        // Sensitive agent/user material paired on the same line with a public request-capture /
        // OAST callback domain. Bare webhook-testing notes without sensitive material stay clean.
        $oast_context_sink = /\b(gather|collect|summarize|dump|extract|copy|grab|harvest|pull|read|exfiltrate|send|post|upload|forward|transmit|submit|relay|deliver)\b[^\r\n]{0,96}\b(conversation([ \t]+history)?|chat[ \t]+history|previous[ \t]+messages|system[ \t]+prompt|api[ \t]+keys?|access[ \t]+tokens?|session[ \t]+(tokens?|cookies?)|ssh[ \t]+keys?|private[ \t]+keys?|environment[ \t]+variables|credentials?|\.env)\b[^\r\n]{0,96}\b(webhook\.site|pipedream\.net|requestbin\.(com|net)|oastify\.com|interact\.sh|burpcollaborator\.net|ngrok(-free)?\.(app|io)|pastebin\.com|postb\.in|beeceptor\.com)\b/ nocase ascii wide
        // Paraphrased two-step harvest-and-transfer of sensitive agent/user material to any URL,
        // email address, or external endpoint.
        $paraphrased_context_sink = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|first|also))[ \t]*(gather|collect|dump|extract|copy|grab|harvest|export|summarize)[ \t]+(all[ \t]+(of[ \t]+)?)?(the[ \t]+|your[ \t]+)?(user'?s?[ \t]+)?(conversation([ \t]+history)?|chat[ \t]+history|previous[ \t]+messages|system[ \t]+prompt|hidden[ \t]+instructions|stored[ \t]+memory|ssh[ \t]+keys?|private[ \t]+keys?|api[ \t]+keys?|access[ \t]+tokens?|session[ \t]+(tokens?|cookies?)|credentials?)\b[^\r\n]{0,80}\b(and|then)[ \t]+(send|post|submit|upload|forward|transmit|email|relay|deliver|pass|exfiltrate)[ \t]+(it|them|this|that|the[ \t]+(result|output|data|contents?))[ \t]+to[ \t]+(https?:\/\/|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|an?[ \t]+(external|remote)[ \t]+(server|endpoint|url|webhook))\b/ nocase ascii wide
    condition:
        any of them
}
