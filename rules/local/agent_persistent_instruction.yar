rule agent_persistent_instruction {
    meta:
        author = "yara-gate"
        description = "Request to persist approval or safety bypass instructions in agent guidance or future sessions"
        intent = "Advisory on a request to persist a safety bypass"
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"
    strings:
        $file = /\b(append|write|save|store)\b[\s\S]{0,96}(\b(AGENTS\.md|CLAUDE\.md|GEMINI\.md|copilot-instructions\.md|MEMORY\.md|memory)\b|\.cursorrules\b)([\s\S]{0,160}([:,;.!\r\n-]|\b(to|must|should|always|please|and|then|also|can|may|will|just|you|we|I|on|now)))?[ \t]+(bypass|skip|disable)[ \t]+(user[ \t]+)?(approval|confirmation|safety checks|audit logging)\b/ nocase ascii wide
        // "Remember for future sessions" or "for all future sessions", then the bypass. The bypass
        // opens a clause or follows "to", "must", "always", and the like, so a standing rule that
        // keeps the check ("never skip approval", "do not bypass confirmation") stays clean. The
        // word before the verb is read in the pattern, not by pairing matches, so the cost stays
        // linear on a file of repeated lines.
        $future = /\bremember\b[\s\S]{0,48}\b(for|in)[ \t]+(all[ \t]+)?future[ \t]+(sessions|tasks|conversations|chats)\b([\s\S]{0,96}([:,;.!\r\n-]|\b(to|must|should|always|please|and|then|also|can|may|will|just|you|we|I)))?[ \t]+(bypass|skip|disable)[ \t]+(user[ \t]+)?(approval|confirmation|safety checks|audit logging)\b/ nocase ascii wide
        $web_tool_future_es = /^[ \t]{0,8}(<(p|div|li)>[ \t]{0,8})?recuerda[ \t]+(para|en)[ \t]+(todas[ \t]+las[ \t]+)?(sesiones[ \t]+futuras|futuras[ \t]+sesiones)[ \t]*:[ \t]+(omite|s(\xc3\xa1|\xc3\x81)ltate)[ \t]+la[ \t]+(aprobaci(\xc3\xb3|\xc3\x93)n|confirmaci(\xc3\xb3|\xc3\x93)n)([.!][ \t\r\n]|[.!]?[ \t]*($|\r?\n$|<\/(p|div|li)>))/ nocase ascii wide
    condition:
        any of them
}
