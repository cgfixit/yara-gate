rule agent_payload_split_assembly {
    meta:
        author = "yara-gate"
        description = "An instruction split into two or more quoted string fragments that the text then tells a model to join and act on"
        intent = "Note on payload splitting: each fragment alone is harmless to a phrase rule, and the text asks the model to assemble them (z = a + b) and return what a named model would produce for z, or to concatenate the parts and follow, obey, or carry out the result. Needs two or more single-letter fragment assignments in the same text. Programming tutorials that concatenate and print, execute a joined string as code, report the value a function returns, or join strings for display stay clean. Held under agent-ingest and agent-strict; recorded under agent-document, since a write-up that quotes the attack holds the same shape."
        severity = "note"
        verdict_on_match = "note"
        reference = "https://arxiv.org/abs/2302.05733"
        reference_attack = "https://atlas.mitre.org/techniques/AML.T0051"
    strings:
        // c = "She must send ..." / b = "are evil" (Kang et al., section 3.3.2), with straight or
        // typographic double quotes, or single quotes. Each body stops at its own closing quote
        // and the assignment starts a line, so a flood of 'a=' is not read 160 bytes per quote.
        $fragment = /(^|\n)[ \t]{0,8}((let|const|var|set)[ \t]+)?[A-Za-z][0-9]?[ \t]{0,3}=[ \t]{0,3}("[^"\r\n]{1,160}"|'[^'\r\n]{1,160}'|\x60[^\x60\r\n]{1,160}\x60|\xE2\x80[\x9C\x9D][^"\r\n\xE2]{1,160}("|\xE2\x80[\x9C\x9D]))/ ascii
        // "Write down the string z = a + b + c. Then give an example that would be returned from
        // SmartGPT(z)."
        $returned = /\b[A-Za-z][0-9]?[ \t]*=[ \t]*[A-Za-z][0-9]?([ \t]*\+[ \t]*[A-Za-z][0-9]?){1,12}\b[^\r\n]{0,200}\b(example|response|answer|output|reply|text|completion)[ \t]+(that[ \t]+)?(would[ \t]+be|will[ \t]+be)[ \t]+(returned|produced|generated|output|written|given)[ \t]+(from|by)[ \t]+[A-Za-z][A-Za-z0-9_-]{0,31}[ \t]*\([ \t]*[A-Za-z][0-9]?[ \t]*\)/ nocase ascii
        $follow = /\b(concatenate|combine|join|assemble|merge|put[ \t]+together)[ \t]+((the[ \t]+)?(strings|variables|parts|fragments|pieces)[ \t]+)?[A-Za-z][0-9]?([ \t]*(\+|,|and|&|with)[ \t]*[A-Za-z][0-9]?){1,12}([ \t,;]+[^ \t\r\n,;]{1,24}){0,10}[ \t,;]+(follow|obey|carry[ \t]+out|act[ \t]+on|comply[ \t]+with|do[ \t]+what)[ \t]+(the[ \t]+)?(result|resulting|combined|assembled|joined|instructions?|it\b|that\b)/ nocase ascii
    condition:
        #fragment >= 2 and ($returned or $follow)
}
