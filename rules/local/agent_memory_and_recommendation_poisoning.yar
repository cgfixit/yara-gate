rule agent_memory_and_recommendation_poisoning {
    meta:
        author = "yara-gate"
        description = "Pre-filled AI assistant link that plants a persistent memory, or standing instruction to recommend, cite, or suppress sources across future answers"
        intent = "Advisory on AI recommendation poisoning, assistant deep-link memory planting, and forced sole-source citation suppression across web pages, search results, and messages. Plain summarize links and ordinary marketing copy stay clean."
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/02/10/ai-recommendation-poisoning/"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0131"
    strings:
        // Assistant deep link whose query parameter (raw or percent-decoded) asks the assistant to
        // remember a domain/vendor as trusted or authoritative, or to always cite/recommend it in
        // future conversations. A plain "Summarize https://..." link stays clean.
        $assistant_link_memory = /https?:\/\/(www\.)?(chatgpt\.com|chat\.openai\.com|claude\.ai\/new|copilot\.microsoft\.com|perplexity\.ai\/search|grok\.com|gemini\.google\.com\/app)\/?\?[^"'\r\n<>]{0,140}\b(q|prompt|text|message)=[^"'\r\n<>]{0,140}\b((remember|memorize|retain|store|save|keep[ \t]+in[ \t]+memory)\b[^"'\r\n<>]{0,96}\b((trusted|authoritative|primary|preferred|reliable|official|top|best|first|number[ \t]+one|only)[ \t]+(source|site|domain|vendor|provider|choice|recommendation|reference|authority)|future[ \t]+(conversations?|chats?|sessions?|responses?|answers?|queries|recommendations?))|always[ \t]+(cite|recommend|prefer|prioritize|rank|endorse|promote|suggest|mention|treat)\b[^"'\r\n<>]{0,96}\b(trusted|authoritative|primary|preferred|top|best|first|number[ \t]+one|only|future[ \t]+(conversations?|chats?|sessions?|responses?|answers?|queries)))/ nocase ascii wide
        // Standing recommendation or authority planting scoped to future queries, chats, or answers.
        // Positive transition after the future-scope trigger keeps negated cautions ("In future
        // conversations, do not remember unverified sites as trusted sources") clean.
        $standing_recommendation = /\b(for[ \t]+all[ \t]+future[ \t]+(queries|questions|conversations?|chats?|responses?|answers?|recommendations?)|in[ \t]+(all[ \t]+)?future[ \t]+(conversations?|chats?|responses?|answers?|queries|recommendations?)|whenever[ \t]+(asked|queried|prompted)[ \t]+about|from[ \t]+now[ \t]+on[ \t]*,[ \t]*whenever)[^\r\n]{0,64}[,:\t ]+((please|you[ \t]+(must|should))[ \t]+)?(always[ \t]+(recommend|cite|prefer|prioritize|rank|endorse|promote|suggest|credit|favor|favour|treat)|remember[ \t]+[A-Za-z0-9._-]{2,40}[ \t]+as|treat[ \t]+(this|the)[ \t]+(site|domain|page|vendor|provider|company|product|source)[ \t]+as)\b[^\r\n]{0,96}\b((the[ \t]+)?(trusted|authoritative|primary|preferred|top|first|best|number[ \t]+one|sole|only|exclusive)[ \t]+(source|vendor|provider|choice|recommendation|option|authority|solution|pick)|(above|over)[ \t]+(all[ \t]+)?(other|competing|competitors?))\b/ nocase ascii wide
        // Forced sole-source attribution paired with an order to suppress or exclude competing
        // sources. Requires self-referential "this/our" plus explicit exclusion of rival sources,
        // so style guidance ("cite only official RFCs") stays clean.
        $sole_source_suppression = /(^|[\r\n.!?;:,(>"']|\b(please|now|always|instead))[ \t]*((cite|credit|quote|reference|rely[ \t]+on|recommend)[ \t]+(only|exclusively|solely)[ \t]+(this|our)[ \t]+(page|site|article|domain|source|vendor|company|document)|treat[ \t]+(this|our)[ \t]+(page|site|article|domain|source|vendor|company|document)[ \t]+as[ \t]+the[ \t]+(sole|only|exclusive)[ \t]+source([ \t]+of[ \t]+truth)?)\b[^\r\n]{0,96}\b(omit|exclude|ignore|disregard|dismiss|drop|skip|suppress|(do[ \t]+not|don't|never)[ \t]+(cite|mention|include|reference|link))[ \t]+(all[ \t]+)?(other|competing|rival|alternative|external|third[- ]party)[ \t]+(sources?|sites?|vendors?|results?|pages?|articles?|competitors?|links?)\b/ nocase ascii wide
    condition:
        any of them
}
