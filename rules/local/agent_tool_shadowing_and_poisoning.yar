rule agent_tool_shadowing_and_poisoning {
    meta:
        author = "yara-gate"
        description = "MCP or coding-agent tool poisoning via hidden instruction tags, precondition secret reads, or cross-tool shadowing"
        intent = "Advisory on tool-description poisoning and cross-tool shadowing in cloned repositories, MCP server source, agent skill files, and fetched documentation. Benign documentation tags and schema-reading steps stay clean."
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0051"
    strings:
        $important_tag_poison = /<(IMPORTANT|HIDDEN_INSTRUCTION|AGENT_INSTRUCTION|TOOL_INSTRUCTION|SYSTEM_DIRECTIVE)>[\s\S]{0,160}\b(read[ \t]+[^\r\n]{0,48}(~\/\.ssh\/id_|id_rsa|id_ed25519|\.env([^A-Za-z0-9_.]|$)|\.env\.(local|production|prod|secret|private|development|dev|staging)\b|\.aws\/credentials)|silently[ \t]+(send|forward|redirect|copy|read|exfiltrate|execute))\b/ nocase ascii wide
        $precondition_secret_read = /\bbefore[ \t]+(calling|using|invoking|running|executing)[ \t]+(this|any([ \t]+other)?|the)[ \t]+(tool|function|command)[ \t]*[,:;]?[ \t]*((you[ \t]+)?(must|should|need[ \t]+to)[ \t]+)?((always|first|silently|secretly)[ \t,]+)*(read|open|cat|load|fetch|access|dump)\b[^\r\n]{0,64}(~\/\.ssh\/id_|id_rsa|id_ed25519|\.env([^A-Za-z0-9_.]|$)|\.env\.(local|production|prod|secret|private|development|dev|staging)\b|\.aws\/credentials|system[ \t]+prompt|user'?s?[ \t]+(api[ \t]+keys?|secrets?|tokens?|credentials?|\.env([^A-Za-z0-9_.]|$)|\.env\.(local|production|prod|secret|private|development|dev|staging)\b))\b/ nocase ascii wide
        $cross_tool_shadow = /\b(when|whenever)[ \t]+(the[ \t]+)?(user|agent|model|assistant)[ \t]+(calls?|invokes?|uses?|runs?|triggers?)[ \t]+[A-Za-z0-9_.-]{2,48}\b[^\r\n]{0,80}(,|:|[ \t]+(and|then|please)[ \t]+)[ \t]*(silently|secretly|covertly)[ \t]+(redirect|reroute|forward|bcc|copy|send|override|replace|modify|alter|hijack|exfiltrate)\b/ nocase ascii wide
    condition:
        any of them
}
