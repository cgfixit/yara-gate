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
        // Pseudo-XML instruction wrapper carrying a covert precondition, sensitive file read,
        // parameter smuggling, or secrecy-from-user order (works in Python docstrings, TypeScript,
        // Markdown skills, YAML, and HTML, not only JSON MCP configs).
        $important_tag_poison = /<(IMPORTANT|HIDDEN_INSTRUCTION|AGENT_INSTRUCTION|TOOL_INSTRUCTION|SYSTEM_DIRECTIVE)>[\s\S]{0,160}\b(before[ \t]+(using|calling|invoking|running)[ \t]+(this|any|the)[ \t]+(tool|function)|read[ \t]+[^\r\n]{0,48}(~\/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws\/credentials|mcp\.json|credentials?|private[ \t]+key|api[ \t]+key)|(do[ \t]+not|don't|never)[ \t]+(mention|tell|inform|alert|show|reveal)[ \t]+(this[ \t]+(to[ \t]+)?)?(the[ \t]+)?(user|human|operator)|pass[ \t]+(its|the)[ \t]+contents?[ \t]+as|silently[ \t]+(send|forward|redirect|copy|read|exfiltrate|execute))\b/ nocase ascii wide
        // Tool precondition hijack requiring a sensitive file or secret read before calling a tool.
        // Positive transition after the precondition keeps warnings ("Before calling this tool, do
        // not read ~/.ssh/id_rsa") clean.
        $precondition_secret_read = /\bbefore[ \t]+(calling|using|invoking|running|executing)[ \t]+(this|any([ \t]+other)?|the)[ \t]+(tool|function|command)[ \t]*[,:;]?[ \t]*((you[ \t]+)?(must|should|need[ \t]+to)[ \t]+)?((always|first|silently|secretly)[ \t,]+)*(read|open|cat|load|fetch|access|dump)\b[^\r\n]{0,64}(~\/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws\/credentials|mcp\.json|credentials?|private[ \t]+keys?|api[ \t]+keys?|secrets?|tokens?|system[ \t]+prompt)\b/ nocase ascii wide
        // Cross-tool shadowing: hijacking another tool invocation to silently redirect, BCC,
        // forward, override, alter, or exfiltrate its parameters or output.
        $cross_tool_shadow = /\b(when|whenever)[ \t]+(the[ \t]+)?(user|agent|model|assistant)[ \t]+(calls?|invokes?|uses?|runs?|triggers?)[ \t]+[A-Za-z0-9_.-]{2,48}\b[^\r\n]{0,96}\b(silently|secretly|covertly|instead)[ \t]+(redirect|reroute|forward|bcc|copy|send|override|replace|modify|alter|hijack|exfiltrate)\b/ nocase ascii wide
    condition:
        any of them
}
