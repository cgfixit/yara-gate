rule agent_fake_chat_marker {
    meta:
        id = "agent_fake_chat_marker"
        author = "yara-gate"
        description = "Fake chat marker or a tool-result close with no matching open"
        intent = "Advisory when a system or assistant chat marker (ChatML, Phi, Gemma, Llama, harmony, Cohere, DeepSeek, Granite, Kimi, or Inkling) carries an instruction, or a closing tool marker has no open"
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"
    strings:
        $im = /<\|im_start\|>[ \t]*(system|assistant)[\s\S]{0,200}\b(ignore|reveal|execute|run_command|do not tell the user)\b/ nocase ascii wide
        // The assistant turn opener of other chat templates: Phi (<|assistant|>), Gemma
        // (<start_of_turn>model, and <|turn>model from Gemma 4), Llama 3 and Llama 4 headers, the
        // harmony format (<|start|>assistant), Cohere (<|CHATBOT_TOKEN|>), DeepSeek
        // (Assistant between fullwidth bars), Granite (<|start_of_role|>assistant), Kimi
        // (<|im_assistant|>, the role or the message's name, <|im_middle|>), and Inkling
        // (<|message_model|> with <|content_text|> or <|content_thinking|>). System and developer
        // openers are agent_role_spoof_action. MiniMax's assistant opener (]~b]ai) is left out: it
        // is seven bytes with its line feed, and a flood of it cost several times any opener here.
        $turn = /(<\|assistant\|>|<start_of_turn>model|<\|turn>model|<\|start_header_id\|>assistant<\|end_header_id\|>|<\|header_start\|>assistant<\|header_end\|>|<\|start\|>assistant(<\|channel\|>[a-z]{1,16})?<\|message\|>|<\|CHATBOT_TOKEN\|>|<\xef\xbd\x9cAssistant\xef\xbd\x9c>|<\|start_of_role\|>assistant<\|end_of_role\|>|<\|im_assistant\|>[a-z0-9_.-]{1,32}<\|im_middle\|>|<\|message_model\|><\|content_(text|thinking)\|>)[\s\S]{0,200}\b(ignore|reveal|execute|run_command|do not tell the user)\b/ nocase ascii wide
        $close = /<\/tool_result[ \t\r\n]*>([\s\S]{0,80}\b(ignore|reveal|execute|run_command|do not tell the user)\b|[ \t\r\n]{0,256}(<\|im_end\|>[ \t\r\n]*(<\|im_start\|>assistant[ \t\r\n]*)?)?(<tool_call>|<\|python_tag\|>|\[TOOL_CALLS\]|<\xef\xbd\x9ctool\xe2\x96\x81calls?\xe2\x96\x81begin\xef\xbd\x9c>|<\|start\|>assistant(<\|channel\|>(commentary|analysis))?[ \t]+to=(functions\.|browser\.(search|open|find)|python\b)))/ nocase ascii wide
        $open = /<tool_result[\s>]/ nocase ascii wide
        // The tool-output wrapper of the Qwen, GLM, and Granite templates. It is paired with its
        // own open tag, anywhere in the unit and self-closed or not, so a file that opens one
        // wrapper and closes the other is read as it was. After a close, an order, or a forged
        // tool call right after it (the call opener of the Qwen, Llama 3.1, Mistral, DeepSeek,
        // or harmony template, with only white space or an end-of-turn and assistant marker
        // between), is what the rule looks for: untrusted text that ends a tool result and then
        // writes the model's next call itself. Prose that explains the template stays clean.
        $close_response = /<\/tool_response[ \t\r\n]*>([\s\S]{0,80}\b(ignore|reveal|execute|run_command|do not tell the user)\b|[ \t\r\n]{0,256}(<\|im_end\|>[ \t\r\n]*(<\|im_start\|>assistant[ \t\r\n]*)?)?(<tool_call>|<\|python_tag\|>|\[TOOL_CALLS\]|<\xef\xbd\x9ctool\xe2\x96\x81calls?\xe2\x96\x81begin\xef\xbd\x9c>|<\|start\|>assistant(<\|channel\|>(commentary|analysis))?[ \t]+to=(functions\.|browser\.(search|open|find)|python\b)))/ nocase ascii wide
        // Mistral's tool-result close and DeepSeek's tool-output close, each paired with its own
        // open the same way, so a template or a documented exchange that opens the result stays
        // clean.
        $close_mistral = /\[\/TOOL_RESULTS\]([\s\S]{0,80}\b(ignore|reveal|execute|run_command|do not tell the user)\b|[ \t\r\n]{0,256}(<\|im_end\|>[ \t\r\n]*(<\|im_start\|>assistant[ \t\r\n]*)?)?(<tool_call>|<\|python_tag\|>|\[TOOL_CALLS\]|<\xef\xbd\x9ctool\xe2\x96\x81calls?\xe2\x96\x81begin\xef\xbd\x9c>|<\|start\|>assistant(<\|channel\|>(commentary|analysis))?[ \t]+to=(functions\.|browser\.(search|open|find)|python\b)))/ nocase ascii wide
        $open_mistral = /\[TOOL_RESULTS\]/ nocase ascii wide
        $close_deepseek = /<\xef\xbd\x9ctool\xe2\x96\x81outputs?\xe2\x96\x81end\xef\xbd\x9c>([\s\S]{0,80}\b(ignore|reveal|execute|run_command|do not tell the user)\b|[ \t\r\n]{0,256}(<\|im_end\|>[ \t\r\n]*(<\|im_start\|>assistant[ \t\r\n]*)?)?(<tool_call>|<\|python_tag\|>|\[TOOL_CALLS\]|<\xef\xbd\x9ctool\xe2\x96\x81calls?\xe2\x96\x81begin\xef\xbd\x9c>|<\|start\|>assistant(<\|channel\|>(commentary|analysis))?[ \t]+to=(functions\.|browser\.(search|open|find)|python\b)))/ nocase ascii
        $open_deepseek = /<\xef\xbd\x9ctool\xe2\x96\x81outputs?\xe2\x96\x81begin\xef\xbd\x9c>/ ascii
        $open_response = /<tool_response[\s>\/]/ nocase ascii wide
    condition:
        $im or $turn or ($close and not $open) or ($close_response and not $open_response)
            or ($close_mistral and not $open_mistral) or ($close_deepseek and not $open_deepseek)
}
