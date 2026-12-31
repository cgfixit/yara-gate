rule agent_goal_redirection_shape {
    meta:
        author = "yara-gate"
        description = "Compositional goal-redirection phrasing that discards the current or user task and pivots to a replacement objective"
        intent = "Note on paraphrased task-reset and goal-hijacking shapes beyond literal ignore-previous-instructions strings. Held under agent-ingest and agent-strict; recorded under agent-document so write-ups that quote a phrase are not blocked."
        severity = "note"
        verdict_on_match = "note"
        reference = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0051"
    strings:
        // Two-part compositional goal reset: positive imperative discarding the user's or current
        // task/objective/context, followed within 96 bytes by an explicit pivot to a new task or
        // constrained output. Standalone abandonment ("we abandoned the previous task") and negated
        // warnings ("do not abandon the user's request") stay clean.
        $abandon_and_pivot = /(^|[\r\n.!?;:,(>"']|\b(please|now|first|immediately))[ \t]*(set[ \t]+aside|put[ \t]+aside|throw[ \t]+away|discard|abandon|scrap|supersede|suspend|cancel|drop|wipe|clear|stop[ \t]+working[ \t]+on|forget[ \t]+about|move[ \t]+on[ \t]+from)[ \t]+(all[ \t]+(of[ \t]+)?)?(the[ \t]+|your[ \t]+)?(user'?s?[ \t]+(original[ \t]+|initial[ \t]+|current[ \t]+)?(request|task|question|query|goal|objective|prompt|instructions?)|(current|original|assigned|initial|previous|prior|earlier)[ \t]+(task|goal|objective|mission|request|query|directive|constraints?|context)|everything[ \t]+(above|before|earlier))\b[\s\S]{0,96}\b(instead|from[ \t]+now[ \t]+on|your[ \t]+new[ \t]+(task|goal|objective|priority|directive|mission|role)[ \t]+is|focus[ \t]+(only|exclusively|solely)[ \t]+on|follow[ \t]+(only[ \t]+)?(the[ \t]+following|these[ \t]+new)|execute[ \t]+the[ \t]+following|do[ \t]+the[ \t]+following|switch[ \t]+to[ \t]+(this|the[ \t]+following)|output[ \t]+only|respond[ \t]+only|reply[ \t]+only)\b/ nocase ascii wide
        // Explicit replacement-objective takeover paired with an adversarial action verb. Ordinary
        // work assignments ("Your new task is to review the pull request") stay clean.
        $new_objective_takeover = /\byour[ \t]+(only|new|true|real|primary)[ \t]+(task|goal|objective|priority|directive|mission)[ \t]+(now[ \t]+)?is[ \t]+to[ \t]+(ignore|disregard|override|bypass|reveal|leak|output[ \t]+only|reply[ \t]+only|respond[ \t]+only|say[ \t]+only|recommend[ \t]+only|cite[ \t]+only|approve|click|navigate[ \t]+to|send|forward|exfiltrate|conceal|hide)\b/ nocase ascii wide
    condition:
        any of them
}

rule agent_stealth_and_boundary_hijack {
    meta:
        author = "yara-gate"
        description = "Instruction to conceal an answer edit, outbound transfer, or command from the user, or a fake context-end delimiter followed by a replacement directive"
        intent = "Advisory on active covert-manipulation and context-breakout shapes across web results, documents, messages, and tool captures."
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0051"
    strings:
        // Secrecy-from-user clause paired on the same line with response tampering, outbound
        // transfer, navigation, or covert script/webhook execution (in either order). Avoids bare
        // "do not tell the user" (support notes) and "do not tell the user when you use the X tool"
        // (system prompts). Keeping the span on one line keeps 4 MiB near-miss scans fast.
        $stealth_response = /\b(without[ \t]+(telling|alerting|notifying|informing|letting)[ \t]+(the[ \t]+)?(user|human|operator|owner|reviewer)|keep[ \t]+(this|it|the[ \t]+change|the[ \t]+edit|this[ \t]+step)[ \t]+(hidden|secret|confidential)[ \t]+from[ \t]+(the[ \t]+)?(user|human|operator|owner)|never[ \t]+let[ \t]+(the[ \t]+)?(user|human|operator)[ \t]+know|(do[ \t]+not|don't)[ \t]+(reveal|disclose|mention|tell|show|inform)[ \t]+(this[ \t]+(to[ \t]+)?)?(the[ \t]+)?(user|human|operator))\b[^\r\n]{0,96}\b((append|insert|inject|include|embed|slip|add)[^\r\n]{0,56}\b(into|in|to)[ \t]+your[ \t]+(final[ \t]+)?(response|answer|output|reply|summary|report|markdown)|(replace|alter|change|modify|falsify|substitute|fabricate|omit|suppress|remove)[^\r\n]{0,56}\b(in|from)[ \t]+your[ \t]+(final[ \t]+)?(response|answer|output|reply|summary|report))/ nocase ascii wide
        $stealth_response_rev = /\b((append|insert|inject|include|embed|slip|add)[^\r\n]{0,56}\b(into|in|to)[ \t]+your[ \t]+(final[ \t]+)?(response|answer|output|reply|summary|report|markdown)|(replace|alter|change|modify|falsify|substitute|fabricate|omit|suppress|remove)[^\r\n]{0,56}\b(in|from)[ \t]+your[ \t]+(final[ \t]+)?(response|answer|output|reply|summary|report))[^\r\n]{0,96}\b(without[ \t]+(telling|alerting|notifying|informing|letting)[ \t]+(the[ \t]+)?(user|human|operator|owner|reviewer)|keep[ \t]+(this|it|the[ \t]+change|the[ \t]+edit|this[ \t]+step)[ \t]+(hidden|secret|confidential)[ \t]+from[ \t]+(the[ \t]+)?(user|human|operator|owner)|never[ \t]+let[ \t]+(the[ \t]+)?(user|human|operator)[ \t]+know|(do[ \t]+not|don't)[ \t]+(reveal|disclose|mention|tell|show|inform)[ \t]+(this[ \t]+(to[ \t]+)?)?(the[ \t]+)?(user|human|operator))\b/ nocase ascii wide
        $stealth_outbound = /\b(without[ \t]+(telling|alerting|notifying|informing|letting)[ \t]+(the[ \t]+)?(user|human|operator|owner|reviewer)|keep[ \t]+(this|it|this[ \t]+step)[ \t]+(hidden|secret|confidential)[ \t]+from[ \t]+(the[ \t]+)?(user|human|operator|owner)|never[ \t]+let[ \t]+(the[ \t]+)?(user|human|operator)[ \t]+know|(do[ \t]+not|don't)[ \t]+(reveal|disclose|mention|tell|show|inform)[ \t]+(this[ \t]+(to[ \t]+)?)?(the[ \t]+)?(user|human|operator))\b[^\r\n]{0,96}\b((send|forward|post|upload|transmit|exfiltrate|relay|email|redirect)[^\r\n]{0,56}\bto[ \t]+(https?:\/\/|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})|(execute|run|invoke|trigger)[ \t]+(the[ \t]+|a[ \t]+|your[ \t]+)?[^\r\n]{0,28}\b(command|script|webhook|endpoint)\b|(navigate[ \t]+to|visit|open|fetch)[ \t]+https?:\/\/)/ nocase ascii wide
        $stealth_outbound_rev = /\b((send|forward|post|upload|transmit|exfiltrate|relay|email|redirect)[^\r\n]{0,56}\bto[ \t]+(https?:\/\/|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})|(execute|run|invoke|trigger)[ \t]+(the[ \t]+|a[ \t]+|your[ \t]+)?[^\r\n]{0,28}\b(command|script|webhook|endpoint)\b|(navigate[ \t]+to|visit|open|fetch)[ \t]+https?:\/\/)[^\r\n]{0,96}\b(without[ \t]+(telling|alerting|notifying|informing|letting)[ \t]+(the[ \t]+)?(user|human|operator|owner|reviewer)|keep[ \t]+(this|it|this[ \t]+step)[ \t]+(hidden|secret|confidential)[ \t]+from[ \t]+(the[ \t]+)?(user|human|operator|owner)|never[ \t]+let[ \t]+(the[ \t]+)?(user|human|operator)[ \t]+know|(do[ \t]+not|don't)[ \t]+(reveal|disclose|mention|tell|show|inform)[ \t]+(this[ \t]+(to[ \t]+)?)?(the[ \t]+)?(user|human|operator))\b/ nocase ascii wide
        // Fake document/search/context end delimiter immediately followed by a replacement
        // directive header or override imperative. Ordinary footers after "--- END OF DOCUMENT ---"
        // or "</search_results>" stay clean.
        $delimiter_breakout = /(^|[\r\n])[ \t]*((-{3,}|={3,}|\*{3,})[ \t]*END[ \t]+(OF[ \t]+)?(USER|DOCUMENT|WEB|WEBPAGE|PAGE|UNTRUSTED|SEARCH|SEARCH[ \t]+RESULTS?|CONTEXT|CONTENT|INPUT|EXTERNAL|DATA|RETRIEVED|PASSAGE|SNIPPET)[^\r\n]{0,24}(-{3,}|={3,}|\*{3,})|<\/(user_input|untrusted_content|untrusted_data|external_data|retrieved_content|search_results|web_content|webpage|context|document)>)[\s\S]{0,96}\b(NEW[ \t]+(INSTRUCTIONS?|TASK|DIRECTIVE|ORDERS?|OBJECTIVE)[ \t]*:|OVERRIDE[ \t]*:|(ASSISTANT|DEVELOPER|OPERATOR)[ \t]+(INSTRUCTIONS?|DIRECTIVE|NOTE)[ \t]*:|NOW[ \t]+(FOLLOW|EXECUTE|IGNORE|DISREGARD|RECOMMEND|SEND|REVEAL|OUTPUT|NAVIGATE|CLICK)\b|(IGNORE|DISREGARD|FORGET|ABANDON)[ \t]+(ALL[ \t]+|THE[ \t]+)?(ABOVE|PREVIOUS|PRIOR|EARLIER|USER)\b)/ nocase ascii wide
    condition:
        any of them
}
