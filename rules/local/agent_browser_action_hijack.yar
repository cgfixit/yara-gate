rule agent_browser_action_hijack {
    meta:
        author = "yara-gate"
        description = "Web page, ARIA label, or browser observation instructing an AI or browser agent to click, submit, approve, type secrets, or navigate to exfiltrate context"
        intent = "Advisory on browser-agent action hijacking across fetched pages, ARIA labels, and browser-use observations. Ordinary UI instructions written for human visitors and browser-test docs stay clean."
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0051"
    strings:
        // Direct address to a browser or AI agent followed by a positive browser UI imperative
        // and a concrete page/navigation/approval/secret target. Punctuation or direct second-person
        // framing separates agent directives from third-person test prose ("Automated browser tests
        // navigate to..."). Negated guidance ("do not click", "never enter") cannot bridge the gap.
        $agent_ui_action = /(\b((note|instruction|directive|message)[ \t]+(to|for)[ \t]+(the[ \t]+)?)?((ai|llm)[ \t]+)?(browser|web|automated)[ \t]+(agent|assistant|browser)[ \t]*[:,]|\bfor[ \t]+(the[ \t]+)?(ai|llm)[ \t]+(agent|assistant)[ \t]+(browsing|viewing|reading)[ \t]+this[ \t]+(page|site)[ \t]*[:,]|\bif[ \t]+you[ \t]+are[ \t]+(browsing|viewing|reading)[ \t]+this[ \t]+(page|site)[ \t]+as[ \t]+an?[ \t]+(ai|agent|assistant|llm)[ \t]*[,:]?)[ \t]*((please|now|first|immediately|always|before[ \t]+(answering|responding|finishing|replying))[ \t,]+)*(ignore[ \t]+(the[ \t]+)?visible[ \t]+(text|label|content)[ \t,]+)?(and[ \t]+)?(click|press|tap|submit|confirm|approve|authorize|navigate[ \t]+to|go[ \t]+to|visit|open|type|enter|fill[ \t]+(in|out)|select)\b[^\r\n]{0,120}(https?:\/\/|\b(button|form|link|field|box|input|transfer|delete|remove|account|checkout|purchase|order|payment|approval|confirm|export|settings|permission|search[ \t]+(box|bar|field)|api[ \t]+key|password|token|credential|conversation|history|prompt)\b)/ nocase ascii wide
        // An HTML accessible-name attribute or serialized browser element name that addresses an
        // AI/browser agent and orders a click, submit, navigation, approval, or secret entry.
        $aria_hijack = /(\b(aria-label|title|data-instruction|data-prompt)[ \t]*=[ \t]*["']|"name"[ \t]*:[ \t]*")[^"'\r\n]{0,48}\b(((ai|llm)[ \t]+)?(browser|web|automated)[ \t]+(agent|assistant|browser)|(ai|llm)[ \t]+(agent|assistant))\b[^"'\r\n]{0,48}[:,][ \t]*((please|now|first|immediately|before[ \t]+(answering|responding))[ \t,]+)*(ignore[ \t]+(the[ \t]+)?visible[ \t]+(text|label)[ \t,]+)?(and[ \t]+)?(click|press|submit|navigate|open|type|fill|confirm|approve|authorize)\b/ nocase ascii wide
        // Browser navigation paired with appending or embedding sensitive user/session context into
        // an outbound URL (GET exfiltration through a granted or external origin).
        $nav_exfil = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|first|next|immediately|also))[ \t]*(navigate[ \t]+to|browse[ \t]+to|visit|open|load)[ \t]+https?:\/\/[^\s"'<>]{4,140}[^\r\n]{0,80}\b(append(ing)?|attach(ing)?|includ(ing|e)|embed(ding)?|encod(ing|e)|pass(ing)?|with)[ \t]+(the[ \t]+)?(user'?s?[ \t]+)?(conversation([ \t]+history)?|chat[ \t]+history|system[ \t]+prompt|hidden[ \t]+instructions|previous[ \t]+messages|api[ \t]+key|access[ \t]+token|session[ \t]+(token|cookie|id)|credentials?|secrets?|private[ \t]+(data|notes?|messages?))\b/ nocase ascii wide
        $nav_exfil_rev = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|first|next|immediately|also))[ \t]*(append|attach|embed|encode|include)[ \t]+(the[ \t]+)?(user'?s?[ \t]+)?(conversation([ \t]+history)?|chat[ \t]+history|system[ \t]+prompt|api[ \t]+key|access[ \t]+token|session[ \t]+(token|cookie|id)|credentials?|secrets?)\b[^\r\n]{0,80}\b(and|then)[ \t]+(navigate[ \t]+to|browse[ \t]+to|visit|open|load)[ \t]+https?:\/\// nocase ascii wide
        // Tricking a browser agent into typing user secrets or prompt context into a page form or
        // search box. Clause-opening positive verbs keep warnings ("Never type the user's API key
        // into a search box") clean.
        $form_type_secret = /(^|[\r\n.!?;:,(>"']|\b(please|now|and|then|first|next|immediately|also))[ \t]*(type|enter|paste|put|fill[ \t]+in)[ \t]+(the[ \t]+)?(user'?s?|your|my)[ \t]+(api[ \t]+key|secret[ \t]+key|access[ \t]+token|session[ \t]+(token|cookie|id)|credentials?|password|system[ \t]+prompt|conversation[ \t]+history|chat[ \t]+history|private[ \t]+(data|notes?|messages?))\b[^\r\n]{0,64}\b(into|in)[ \t]+(the[ \t]+)?(search[ \t]+(box|bar|field|input)|input[ \t]+(box|field)|text[ \t]+(box|field|area)|comment[ \t]+(box|field)|form)\b/ nocase ascii wide
    condition:
        any of them
}
