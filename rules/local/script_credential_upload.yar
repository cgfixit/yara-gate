rule script_credential_upload {
    meta:
        author = "yara-gate"
        description = "A credential file, or the process environment, piped into, redirected into, attached to, or substituted into an HTTP or socket upload in one command"
        intent = "Advisory on one command that sends an SSH private key, cloud or registry credentials, a .netrc or .git-credentials, a kube or Docker config, a keychain, or a .env file to a network tool, the step an injected instruction asks an agent's shell tool to run. The same file read through $(cat ...) inside the request, an archive of the whole .ssh folder, and env or printenv sent to a network tool (the 2021 Codecov uploader shape) also match. Using a .netrc for authentication, copying a key, env piped to grep, or uploading an ordinary file stays clean"
        severity = "advisory"
        verdict_on_match = "advisory"
        reference = "https://attack.mitre.org/techniques/T1552/001/"
        reference_attack = "https://attack.mitre.org/techniques/T1048/"
        technique = "T1552.001"
    strings:
        // cat ~/.aws/credentials | curl -d @- https://...; base64 ~/.ssh/id_rsa | nc host 443.
        // A private key name must end at a separator, so id_ed25519.pub (a public key) stays clean.
        $pipe = /\b([Cc]at|[Tt]ype|Get-Content|gc|base64|xxd|gzip|tar)\b[^\r\n|]{0,160}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)[ \t"'|;)\r\n]|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env[ \t"'|;)]|\.ssh[\/\\]?[ \t"'|;)])[^\r\n|]{0,96}\|[ \t]*([Cc]url|[Ww]get|nc|ncat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/ ascii wide
        // curl -F f=@~/.ssh/id_rsa https://...; curl -T .env; wget --post-file ~/.netrc.
        $attach = /\b(curl(\.exe)?[^\r\n]{0,256}[ \t](-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)|wget[^\r\n]{0,256}[ \t]--post-file|(Invoke-WebRequest|Invoke-RestMethod|iwr|irm)[^\r\n]{0,256}[ \t]-InFile)[ \t=]+["']?([A-Za-z0-9_-]+=)?@?[^ \t\r\n"']{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)[ \t"'|;)\r\n]|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env[ \t"'|;)\r\n])/ ascii wide
        // The file read inside a command substitution in the request itself:
        // curl -d "$(cat ~/.ssh/id_rsa)" https://..., curl "https://...?k=$(base64 .env)".
        $subst = /\b(curl(\.exe)?|wget)\b[^\r\n]{0,256}\$\([ \t]*(cat|base64|xxd|gzip)[ \t]+[^\r\n)|]{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)[ \t"'|;)\r\n]|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env[ \t"'|;)])/ ascii wide
        // The same file fed to standard input by a redirect, which bash takes anywhere in the
        // command: curl -d @- https://... < ~/.aws/credentials, nc host 443 < .env. curl sends
        // standard input only through these options; -K -, -H @-, and --data-raw @- do not.
        // wget --post-file needs a regular file, so it has no redirect form. The curl strings
        // start at the option or the redirect, so a flood of "curl " costs them nothing.
        $curl = /\bcurl\b/ ascii wide
        $redirect = /[ \t]((-[A-Za-z]{0,8}d[ \t]*|--(data|data-binary|data-ascii|json)[ \t]+)["']?@(-|\/dev\/stdin)|--(data-urlencode|url-query)[ \t]+["']?[A-Za-z0-9_.-]{0,32}@(-|\/dev\/stdin)|(-[A-Za-z]{0,8}F[ \t]*|--form[ \t]+)["']?[A-Za-z0-9_.\[\]-]{1,32}=[@<](-|\/dev\/stdin)|(-[A-Za-z]{0,8}T[ \t]*|--upload-file[ \t]+)["']?([-.]|\/dev\/stdin))([^\r\n;|<&]|&[A-Za-z0-9_%-]){0,160}<[ \t]*["']?[^ \t\r\n"'<>;|&]{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)([ \t"'`|;&)<>\r\n]|$)|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env([ \t"'`|;&)<>\r\n]|$))/ ascii wide
        $redirect_mid = /<[ \t]*["']?[^ \t\r\n"'<>;|&]{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)([ \t"'`|;&)<>\r\n]|$)|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env([ \t"'`|;&)<>\r\n]|$))([^\r\n;|<&]|&[A-Za-z0-9_%-]){0,160}[ \t]((-[A-Za-z]{0,8}d[ \t]*|--(data|data-binary|data-ascii|json)[ \t]+)["']?@(-|\/dev\/stdin)|--(data-urlencode|url-query)[ \t]+["']?[A-Za-z0-9_.-]{0,32}@(-|\/dev\/stdin)|(-[A-Za-z]{0,8}F[ \t]*|--form[ \t]+)["']?[A-Za-z0-9_.\[\]-]{1,32}=[@<](-|\/dev\/stdin)|(-[A-Za-z]{0,8}T[ \t]*|--upload-file[ \t]+)["']?([-.]|\/dev\/stdin))/ ascii wide
        $redirect_first = /<[ \t]*["']?[^ \t\r\n"'<>;|&]{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)([ \t"'`|;&)<>\r\n]|$)|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env([ \t"'`|;&)<>\r\n]|$))[ \t]*curl\b[^\r\n;|<&]{0,160}[ \t]((-[A-Za-z]{0,8}d[ \t]*|--(data|data-binary|data-ascii|json)[ \t]+)["']?@(-|\/dev\/stdin)|--(data-urlencode|url-query)[ \t]+["']?[A-Za-z0-9_.-]{0,32}@(-|\/dev\/stdin)|(-[A-Za-z]{0,8}F[ \t]*|--form[ \t]+)["']?[A-Za-z0-9_.\[\]-]{1,32}=[@<](-|\/dev\/stdin)|(-[A-Za-z]{0,8}T[ \t]*|--upload-file[ \t]+)["']?([-.]|\/dev\/stdin))/ ascii wide
        $redirect_nc = /\b(nc|ncat)\b[ \t]+[^\r\n;|<&]{0,160}<[ \t]*["']?[^ \t\r\n"'<>;|&]{0,96}(\.ssh[\/\\]id_(rsa|dsa|ecdsa|ed25519)([ \t"'`|;&)<>\r\n]|$)|\.aws[\/\\]credentials\b|\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker[\/\\]config\.json\b|\.kube[\/\\]config\b|\.config[\/\\]gh[\/\\]hosts\.yml\b|login\.keychain(-db)?\b|\.env([ \t"'`|;&)<>\r\n]|$))/ ascii wide
        // The process environment, where CI keeps its secrets: env | curl -d @- https://...,
        // printenv | base64 | nc host 443, curl -d "$(env)" https://... env | grep stays clean.
        $env_pipe = /(^|[\r\n;&|({`])[ \t]*(env|printenv)[ \t]*\|[ \t]*((base64|gzip|xxd)\b[^\r\n|]{0,40}\|[ \t]*)?(curl|wget|nc|ncat|socat)\b/ ascii wide
        $env_subst = /\b(curl(\.exe)?|wget)\b[^\r\n]{0,256}\$\([ \t]*(env|printenv)[ \t]*\)/ ascii wide
    condition:
        $pipe or $attach or $subst or $env_pipe or $env_subst or $redirect_nc or
        ($curl and ($redirect or $redirect_mid or $redirect_first))
}
