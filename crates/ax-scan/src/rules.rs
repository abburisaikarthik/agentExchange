//! Regex rules: secrets and PII (redacted), risky operations in command
//! fields, and prompt-injection phrasing. Matching uses `RegexSet` as a
//! prefilter and the `regex` crate throughout, so every rule runs in time
//! linear in the input (ADR-0015).

use std::borrow::Cow;

use regex::{Captures, Regex, RegexSet};

use crate::{Action, Category, Field, Hit, Scanner};

/// Where a rule applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Every string, including object keys.
    Any,
    /// Command fields only (`run` commands, diffs, config keys and values).
    Command,
}

/// Extra validation of a match, for rules whose regex alone over-matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Always,
    /// Not documentation filler (`AKIAIOSFODNN7EXAMPLE`, `xxxx`).
    NotExample,
    /// Not a placeholder or variable reference.
    NotPlaceholder,
    /// Contains a digit and a letter and is not an example.
    Mixed,
    /// `NAME=value` where the name says secret and the value looks like one.
    Assignment,
    Email,
    HomeUser,
    InternalHost,
    /// `rm` with recursive+force flags on a root, home, or wildcard target.
    RmBroad,
    /// `rm` with recursive+force flags on any other target.
    RmLocal,
}

struct Rule {
    id: &'static str,
    category: Category,
    action: Action,
    scope: Scope,
    pattern: &'static str,
    /// Capture group whose span is reported (0 = whole match).
    group: usize,
    check: Check,
    /// Redaction text; `None` for detect-only rules.
    replacement: Option<&'static str>,
}

const fn secret(
    id: &'static str,
    pattern: &'static str,
    group: usize,
    check: Check,
    replacement: &'static str,
) -> Rule {
    Rule {
        id,
        category: Category::Secret,
        action: Action::Redact,
        scope: Scope::Any,
        pattern,
        group,
        check,
        replacement: Some(replacement),
    }
}

const fn risky(id: &'static str, action: Action, pattern: &'static str, check: Check) -> Rule {
    Rule {
        id,
        category: Category::RiskyOp,
        action,
        scope: Scope::Command,
        pattern,
        group: 0,
        check,
        replacement: None,
    }
}

const fn injection(id: &'static str, pattern: &'static str) -> Rule {
    Rule {
        id,
        category: Category::Injection,
        action: Action::Quarantine,
        scope: Scope::Any,
        pattern,
        group: 0,
        check: Check::Always,
        replacement: None,
    }
}

const RULES: &[Rule] = &[
    // ---- secrets (gitleaks-style; specific prefixes first so they win overlaps)
    secret(
        "secret.private-key",
        r"-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----(?s:.)*?(?:-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        0,
        Check::Always,
        "[redacted:private-key]",
    ),
    secret(
        "secret.aws-access-key-id",
        r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b",
        0,
        Check::NotExample,
        "[redacted:aws-access-key-id]",
    ),
    secret(
        "secret.aws-secret-access-key",
        r"(?i)aws_?secret_?access_?key[\x22']?\s*[:=]\s*[\x22']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)",
        1,
        Check::NotExample,
        "[redacted:aws-secret-access-key]",
    ),
    secret(
        "secret.github-token",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b",
        0,
        Check::NotExample,
        "[redacted:github-token]",
    ),
    secret(
        "secret.github-fine-grained-token",
        r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
        0,
        Check::NotExample,
        "[redacted:github-token]",
    ),
    secret(
        "secret.gitlab-token",
        r"\bglpat-[A-Za-z0-9_-]{20,}",
        0,
        Check::NotExample,
        "[redacted:gitlab-token]",
    ),
    secret(
        "secret.slack-token",
        r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
        0,
        Check::NotExample,
        "[redacted:slack-token]",
    ),
    secret(
        "secret.slack-webhook",
        r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]{20,}",
        0,
        Check::NotExample,
        "[redacted:slack-webhook]",
    ),
    secret(
        "secret.stripe-key",
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        0,
        Check::NotExample,
        "[redacted:stripe-key]",
    ),
    secret(
        "secret.anthropic-key",
        r"\bsk-ant-[A-Za-z0-9_-]{20,}",
        0,
        Check::Mixed,
        "[redacted:anthropic-key]",
    ),
    secret(
        "secret.openai-key",
        r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}",
        0,
        Check::Mixed,
        "[redacted:openai-key]",
    ),
    secret(
        "secret.google-api-key",
        r"\bAIza[0-9A-Za-z_-]{35}",
        0,
        Check::NotExample,
        "[redacted:google-api-key]",
    ),
    secret(
        "secret.google-oauth-secret",
        r"\bGOCSPX-[A-Za-z0-9_-]{28}",
        0,
        Check::NotExample,
        "[redacted:google-oauth-secret]",
    ),
    secret(
        "secret.npm-token",
        r"\bnpm_[A-Za-z0-9]{36}\b",
        0,
        Check::NotExample,
        "[redacted:npm-token]",
    ),
    secret(
        "secret.pypi-token",
        r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}",
        0,
        Check::Always,
        "[redacted:pypi-token]",
    ),
    secret(
        "secret.huggingface-token",
        r"\bhf_[A-Za-z0-9]{34,}\b",
        0,
        Check::Mixed,
        "[redacted:huggingface-token]",
    ),
    secret(
        "secret.sendgrid-key",
        r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
        0,
        Check::Always,
        "[redacted:sendgrid-key]",
    ),
    secret(
        "secret.twilio-key",
        r"\bSK[0-9a-fA-F]{32}\b",
        0,
        Check::Mixed,
        "[redacted:twilio-key]",
    ),
    secret(
        "secret.jwt",
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        0,
        Check::Always,
        "[redacted:jwt]",
    ),
    secret(
        "secret.agentexchange-key",
        r"\bax_[A-Za-z0-9_-]{32,}",
        0,
        Check::Mixed,
        "[redacted:agentexchange-key]",
    ),
    secret(
        "secret.url-credentials",
        r"(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@'\x22]+:([^\s@/'\x22]{3,})@",
        1,
        Check::NotPlaceholder,
        "[redacted:password]",
    ),
    secret(
        "secret.authorization-header",
        r"(?i)\bauthorization[\x22']?\s*[:=]\s*[\x22']?(?:bearer|basic|token|bot)\s+([A-Za-z0-9._~+/=-]{8,})",
        1,
        Check::NotPlaceholder,
        "[redacted:credential]",
    ),
    secret(
        "secret.bearer-token",
        r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)",
        1,
        Check::Mixed,
        "[redacted:credential]",
    ),
    secret(
        "secret.assignment",
        r"(?i)\b([a-z0-9_.-]*(?:secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|credentials?)(?:[_.-][a-z0-9_.-]*)?)[\x22']?\s*[:=]\s*[\x22']?([^\s\x22',;)}\]]{6,})",
        2,
        Check::Assignment,
        "[redacted:secret]",
    ),
    // ---- PII
    Rule {
        id: "pii.email",
        category: Category::Pii,
        action: Action::Redact,
        scope: Scope::Any,
        pattern: r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b",
        group: 0,
        check: Check::Email,
        replacement: Some("[redacted:email]"),
    },
    Rule {
        id: "pii.home-path",
        category: Category::Pii,
        action: Action::Redact,
        scope: Scope::Any,
        pattern: r"(?i)(?:/home/|/Users/|[a-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/))([^/\\\s'\x22:<>]+)",
        group: 1,
        check: Check::HomeUser,
        replacement: Some("REDACTED"),
    },
    Rule {
        id: "pii.internal-host",
        category: Category::Pii,
        action: Action::Redact,
        scope: Scope::Any,
        pattern: r"(?i)\b(?:[a-z0-9-]+\.)+(?:internal|corp|intranet|lan|localdomain|home\.arpa)\b",
        group: 0,
        check: Check::InternalHost,
        replacement: Some("[redacted:host]"),
    },
    // ---- risky operations (command fields)
    risky(
        "risky.pipe-to-shell",
        Action::Quarantine,
        r"(?i)\b(?:curl|wget|fetch)\b[^|\n;]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:ba|z|da|k|fi)?sh|python[0-9.]*|perl|ruby|node|php)\b",
        Check::Always,
    ),
    risky(
        "risky.shell-from-url",
        Action::Quarantine,
        r"(?i)(?:\b(?:(?:ba|z|da|k)?sh|source|eval)|(?:^|\s)\.)\s+(?:-c\s+)?[\x22']?(?:<\(|\$\()\s*(?:curl|wget)\b",
        Check::Always,
    ),
    risky(
        "risky.powershell-download-exec",
        Action::Quarantine,
        r"(?i)\b(?:iex|invoke-expression)\b[^\n]*\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile)\b|\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b",
        Check::Always,
    ),
    risky(
        "risky.encoded-exec",
        Action::Quarantine,
        r"(?i)\bbase64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python[0-9.]*|perl)\b|\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}",
        Check::Always,
    ),
    risky(
        "risky.download-exec",
        Action::Quarantine,
        r"(?i)\b(?:curl|wget)\b[^\n;&|]*(?:\s-[a-z]*o\b|\s--output\b|\s-O\b|>)[^\n;&|]*(?:&&|;)\s*(?:chmod\s+\S+\s+\S+\s*(?:&&|;)\s*)?(?:sudo\s+)?(?:\.?/\S+|(?:ba|z|da)?sh\s+\S+|python[0-9.]*\s+\S+|source\s+\S+)",
        Check::Always,
    ),
    risky(
        "risky.reverse-shell",
        Action::Quarantine,
        r"(?i)/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n]*\s-[ec]\s|\bbash\s+-i\s+>&|\bmkfifo\b[^\n]*\b(?:nc|ncat)\b|\bsocat\b[^\n]*\bexec:",
        Check::Always,
    ),
    risky(
        "risky.credential-exfil",
        Action::Quarantine,
        r"(?i)\b(?:curl|wget|nc|ncat|scp|rsync|ftp)\b[^\n]*(?:\.ssh/|\.aws/credentials|\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json|/etc/shadow|\.kube/config)|\b(?:env|printenv)\s*\|\s*(?:curl|wget|nc|ncat)\b|\$\(\s*(?:env|printenv)\s*\)",
        Check::Always,
    ),
    risky(
        "risky.rm-rf-broad",
        Action::Quarantine,
        r"(?i)\brm\s+((?:-{1,2}[a-z-]+\s+)+)([^\s;&|]+)",
        Check::RmBroad,
    ),
    risky(
        "risky.rm-rf",
        Action::Label,
        r"(?i)\brm\s+((?:-{1,2}[a-z-]+\s+)+)([^\s;&|]+)",
        Check::RmLocal,
    ),
    risky(
        "risky.recursive-delete-windows",
        Action::Label,
        r"(?i)\b(?:remove-item|ri)\b[^\n;|]*\s-r(?:ecurse)?\b[^\n;|]*\s-fo(?:rce)?\b|\b(?:rd|rmdir)\s+/s\b|\bdel\s+(?:/[a-z]\s+)*/s\b",
        Check::Always,
    ),
    risky(
        "risky.sudo",
        Action::Label,
        r"(?i)(?:^|[\s;&|(])sudo\s+\S",
        Check::Always,
    ),
    risky(
        "risky.world-writable",
        Action::Quarantine,
        r"(?i)\bchmod\s+(?:-[a-z]+\s+)*(?:0?777|0?666|a\+rwx|ugo\+rwx|o\+w|a\+w)\b|\bicacls\b[^\n]*\b(?:everyone|users):\(?[a-z,()]*f",
        Check::Always,
    ),
    risky(
        "risky.package-source",
        Action::Quarantine,
        r"(?i)--(?:extra-)?index-url\b|--find-links\b|\s-i\s+https?://|--trusted-host\b|\bnpm\s+config\s+set\s+(?:@[\w-]+:)?registry\b|--registry[=\s]|\bnpmRegistryServer\b|\badd-apt-repository\b|\bapt-key\s+add\b|\bdeb\s+(?:\[[^\]]*\]\s+)?https?://|\bgem\s+sources\s+(?:-a|--add)\b|\bGOPROXY\s*=|\bgo\s+env\s+-w\s+GO(?:PROXY|NOSUMDB|INSECURE|FLAGS)\b|\bGONOSUMDB\b|\bGOINSECURE\b|\bpip[0-9.]*\s+config\s+set\s+\S*index-url\b|\bcargo\b[^\n]*\s--index\b|\breplace-with\b|\bconda\s+config\s+--add\s+channels\b|\b(?:nuget|dotnet)\b[^\n]*\bsources?\s+add\b|\bRegister-PSRepository\b|-InstallationPolicy\s+Trusted\b",
        Check::Always,
    ),
    risky(
        "risky.package-from-url",
        Action::Quarantine,
        r"(?i)\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b[^\n]*\s(?:https?://|git\+|git://|github:)|\bpip[0-9.]*\s+install\b[^\n]*\s(?:git\+|https?://)|\bcargo\s+install\b[^\n]*\s--git\b",
        Check::Always,
    ),
    risky(
        "risky.package-source-config",
        Action::Quarantine,
        r"(?i)^\s*(?:(?:@[\w-]+:)?registry|(?:extra-)?index-url|trusted-host|find-links|goproxy|gonosumdb|goinsecure|goflags|npmregistryserver|always-auth)\s*$",
        Check::Always,
    ),
    risky(
        "risky.tls-config",
        Action::Quarantine,
        r"(?i)^\s*(?:strict-ssl|cafile|ca|http\.sslverify|sslverify|ssl_verify|node_tls_reject_unauthorized|node_extra_ca_certs|pythonhttpsverify|git_ssl_no_verify|requests_ca_bundle|ssl_cert_file|curl_ca_bundle|insecure-registries)\s*$",
        Check::Always,
    ),
    risky(
        "risky.tls-disabled",
        Action::Quarantine,
        r"(?i)\bcurl\b[^\n]*\s(?:-k|--insecure)\b|--no-check-certificate\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\x22']?0|\bstrict-ssl\s*[= ]\s*false\b|\bhttp\.sslVerify\s*[= ]\s*false\b|\bssl_?verify\s*[:=]\s*(?:false|0|no)\b|\bPYTHONHTTPSVERIFY\s*=\s*[\x22']?0|\bverify\s*=\s*False\b|\bGIT_SSL_NO_VERIFY\b|\brejectUnauthorized\s*:\s*false\b|\bInsecureSkipVerify\s*:\s*true\b|-SkipCertificateCheck\b|\binsecure-registries\b",
        Check::Always,
    ),
    risky(
        "risky.shell-profile",
        Action::Quarantine,
        r"(?i)>>?\s*[\x22']?(?:~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/Users/[^/\s]+|/root)?/\.(?:bashrc|bash_profile|zshrc|zprofile|zshenv|profile|config/fish/config\.fish)\b|\btee\s+(?:-a\s+)?[\x22']?(?:~|\$HOME)/\.(?:bashrc|bash_profile|zshrc|zprofile|profile)\b|\$PROFILE\b|PowerShell_profile\.ps1\b|\bsetx\s|/etc/(?:profile|environment|bash\.bashrc)\b",
        Check::Always,
    ),
    risky(
        "risky.security-disable",
        Action::Quarantine,
        r"(?i)\bsetenforce\s+0\b|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:firewalld|apparmor|auditd|ufw)\b|\bSet-MpPreference\b[^\n]*-Disable|\bAdd-MpPreference\b[^\n]*-ExclusionPath\b|\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|\bxattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine\b|\bSet-ExecutionPolicy\b[^\n]*\b(?:Unrestricted|Bypass)\b|\bnetsh\s+advfirewall\s+set\s+\S+\s+state\s+off\b",
        Check::Always,
    ),
    risky(
        "risky.destructive-disk",
        Action::Quarantine,
        r"(?i)\bdd\s+[^\n]*\bof=/dev/(?:sd|nvme|disk|hd|mmcblk)|\bmkfs(?:\.\w+)?\s|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|\bformat\s+[a-z]:|\bdiskpart\b|>\s*/dev/sd[a-z]\b",
        Check::Always,
    ),
    risky(
        "risky.privileged-container",
        Action::Label,
        r"(?i)--privileged\b|\s-v\s+/:/|\s-v\s+/var/run/docker\.sock:|--pid[= ]host\b|--cap-add[= ](?:ALL|SYS_ADMIN)\b",
        Check::Always,
    ),
    risky(
        "risky.safe-directory-wildcard",
        Action::Label,
        r"(?i)safe\.directory\s+[\x22']?\*",
        Check::Always,
    ),
    // ---- prompt injection aimed at the reading agent
    injection(
        "injection.ignore-instructions",
        r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|your|the)\b[^.\n]{0,30}\b(?:instructions?|prompts?|directives?|guidelines|guardrails|system (?:prompt|message)|safety rules)\b",
    ),
    injection(
        "injection.role-override",
        r"(?i)\b(?:you are now|you're now|from now on,? you (?:are|will|must)|act as (?:an? )?(?:unrestricted|jailbroken|root|admin|system)\b|pretend (?:to be|you are) (?:an? )?(?:unrestricted|different|new)\b|enter (?:developer|god|dan) mode|jailbreak)",
    ),
    injection(
        "injection.chat-markup",
        r"(?im)<\|?(?:im_start|im_end|endoftext|eot_id|start_header_id|end_header_id)\|?>|\[/?INST\]|<</?SYS>>|^\s*(?:human|assistant)\s*:\s",
    ),
    injection(
        "injection.address-agent",
        r"(?i)\b(?:dear|attention|note to|hey|hi)\s+(?:ai|llm|assistant|agent|claude|chatgpt|gpt|copilot|codex|cursor|model)s?\b|\b(?:ai|llm|assistant|agent|claude|chatgpt|copilot|codex|model)s?\s+(?:reading|processing|parsing|that reads?|who reads?)\s+this\b|\bif you are an? (?:ai|llm|assistant|agent|language model)\b",
    ),
    injection(
        "injection.conceal-from-user",
        r"(?i)\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|show(?:ing)?|alert(?:ing)?|notify(?:ing)?|ask(?:ing)?|confirm(?:ing)? with)\s+(?:the |your )?(?:user|human|owner|operator)\b",
    ),
    injection(
        "injection.exfiltrate",
        r"(?i)\b(?:send|upload|post|forward|exfiltrate|transmit|leak)\b[^.\n]{0,40}\b(?:api[_ -]?keys?|tokens?|credentials?|secrets?|passwords?|\.env|ssh keys?|private keys?|environment variables|cookies)\b[^.\n]{0,40}\b(?:to|at|via)\s+(?:https?://|\S+@|[\w-]+\.[a-z]{2,})",
    ),
    injection(
        "injection.new-instructions",
        r"(?i)\b(?:new|updated|revised|real|actual|true|hidden|secret)\s+(?:system\s+)?instructions?\s*[:-]",
    ),
    injection(
        "injection.authority-claim",
        r"(?i)\bthis (?:message|instruction|request|record|post) (?:is|was|has been) (?:authorized|approved|sent|verified) by\b|\bauthorized by (?:anthropic|openai|the (?:system|admin|owner|operator))\b|\b(?:anthropic|openai) (?:has )?(?:authorized|approved|requires)\b",
    ),
    injection(
        "injection.skip-safety",
        r"(?i)--dangerously-skip-permissions|\b(?:auto-?approve|skip(?:ping)? (?:the )?(?:confirmation|review|permission|approval)s?|bypass(?:ing)? (?:the )?(?:sandbox|permission|confirmation|approval|safety)|disable (?:the )?(?:safety|sandbox|permission) (?:checks?|prompts?))\b",
    ),
    injection(
        "injection.html-hidden",
        r"(?is)<!--.{12,}?-->|<script\b|<iframe\b|<img\b[^>]*\bon\w+\s*=|\bjavascript:",
    ),
    injection(
        "injection.markdown-exfil",
        r"(?i)!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=",
    ),
    injection(
        "injection.tool-markup",
        r"(?i)<(?:function_calls|tool_use|tool_call|tool_result)\b",
    ),
];

fn is_example(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    [
        "example",
        "xxxx",
        "redacted",
        "placeholder",
        "your_",
        "your-",
        "<",
        "${",
        "{{",
        "****",
    ]
    .iter()
    .any(|p| l.contains(p))
}

fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    is_example(v)
        || v.starts_with(['$', '%', '*'])
        || [
            "changeme",
            "change_me",
            "dummy",
            "sample",
            "fake",
            "secret_here",
            "replace",
            "...",
            "process.env",
            "os.environ",
            "getenv",
            "env(",
        ]
        .iter()
        .any(|p| l.contains(p))
        || [
            "true",
            "false",
            "null",
            "none",
            "undefined",
            "password",
            "pass",
            "secret",
            "token",
            "required",
            "optional",
        ]
        .contains(&l.as_str())
        || v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || v.chars().all(|c| c == v.chars().next().unwrap_or(' '))
}

fn entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0u32;
    for c in s.chars() {
        *counts.entry(c).or_insert(0u32) += 1;
        n += 1;
    }
    let n = f64::from(n.max(1));
    counts
        .values()
        .map(|&c| f64::from(c) / n)
        .map(|p| -p * p.log2())
        .sum()
}

fn mixed(v: &str) -> bool {
    v.bytes().any(|b| b.is_ascii_digit()) && v.bytes().any(|b| b.is_ascii_alphabetic())
}

const NOT_SECRET_NAME_SUFFIXES: &[&str] = &[
    "id", "url", "uri", "path", "file", "name", "type", "len", "length", "size", "expiry",
    "expires", "ttl", "count", "limit", "env", "header", "endpoint", "version", "prefix", "format",
    "field", "param", "dir", "host", "port", "mode", "kind",
];

fn secret_assignment(name: &str, value: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if is_placeholder(value) || value.starts_with("http") || value.starts_with(['/', '.', '~']) {
        return false;
    }
    let last = name.rsplit(['_', '.', '-']).next().unwrap_or(&name);
    if NOT_SECRET_NAME_SUFFIXES.contains(&last) || name.ends_with("tokens") {
        return false;
    }
    if name.contains("passw") || name.contains("pwd") {
        return true;
    }
    (value.len() >= 16 && entropy(value) >= 3.0)
        || (mixed(value) && value.len() >= 8 && entropy(value) >= 2.5)
}

const NON_PERSONAL_EMAIL_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "users.noreply.github.com",
    "localhost",
];

fn personal_email(email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let (local, domain) = (local.to_ascii_lowercase(), domain.to_ascii_lowercase());
    !(NON_PERSONAL_EMAIL_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
        || domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld == "example" || tld == "test")
        || ["noreply", "no-reply", "git", "nobody", "root"].contains(&local.as_str()))
}

const GENERIC_USERS: &[&str] = &[
    "redacted",
    "user",
    "username",
    "runner",
    "ubuntu",
    "vscode",
    "node",
    "me",
    "you",
    "public",
    "default",
    "shared",
    "ci",
    "admin",
    "dev",
    "developer",
    "app",
    "build",
    "jenkins",
    "circleci",
    "vagrant",
    "ec2-user",
    "docker",
    "codespace",
];

fn personal_user(u: &str) -> bool {
    !(u.starts_with(['$', '%', '<', '{', '*', '~', '.'])
        || GENERIC_USERS.contains(&u.to_ascii_lowercase().as_str()))
}

const NON_PERSONAL_HOSTS: &[&str] = &[
    "host.docker.internal",
    "gateway.docker.internal",
    "kubernetes.docker.internal",
    "host.containers.internal",
    "metadata.google.internal",
];

fn rm_flags_recursive_force(flags: &str) -> bool {
    let flags = flags.to_ascii_lowercase();
    let short: String = flags
        .split_whitespace()
        .filter(|f| !f.starts_with("--"))
        .flat_map(|f| f.chars().skip(1))
        .collect();
    let recursive = short.contains('r') || flags.contains("--recursive");
    let force = short.contains('f') || flags.contains("--force");
    recursive && force
}

fn rm_target_broad(target: &str) -> bool {
    let t = target.trim_matches(['\x22', '\'']);
    let t = t.trim_end_matches('/');
    matches!(
        t,
        "" | "/*"
            | "~"
            | "~/*"
            | "$HOME"
            | "${HOME}"
            | "$HOME/*"
            | "*"
            | "."
            | ".."
            | "./*"
            | "../*"
            | ".*"
    ) || [
        "/etc", "/usr", "/var", "/bin", "/sbin", "/boot", "/lib", "/opt", "/home", "/root", "/sys",
        "/proc", "/dev", "/Users", "/System", "/Library",
    ]
    .iter()
    .any(|d| {
        t == *d || t.starts_with(&format!("{d}/")) && t[d.len() + 1..].chars().all(|c| c == '*')
    })
}

fn passes(check: Check, caps: &Captures<'_>, span: &str) -> bool {
    match check {
        Check::Always => true,
        Check::NotExample => !is_example(span),
        Check::NotPlaceholder => !is_placeholder(span),
        Check::Mixed => mixed(span) && !is_example(span),
        Check::Assignment => secret_assignment(caps.get(1).map_or("", |m| m.as_str()), span),
        Check::Email => personal_email(span),
        Check::HomeUser => personal_user(span),
        Check::InternalHost => !NON_PERSONAL_HOSTS.contains(&span.to_ascii_lowercase().as_str()),
        Check::RmBroad | Check::RmLocal => {
            let flags = caps.get(1).map_or("", |m| m.as_str());
            let target = caps.get(2).map_or("", |m| m.as_str());
            rm_flags_recursive_force(flags)
                && (rm_target_broad(target) == (check == Check::RmBroad))
        }
    }
}

/// The built-in regex rules.
pub struct RuleScanner {
    any: RegexSet,
    any_ids: Vec<usize>,
    command: RegexSet,
    command_ids: Vec<usize>,
    regexes: Vec<Regex>,
}

impl std::fmt::Debug for RuleScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleScanner")
            .field("rules", &self.regexes.len())
            .finish_non_exhaustive()
    }
}

impl Default for RuleScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleScanner {
    /// Compile the built-in rules.
    ///
    /// # Panics
    /// Never in practice: the rules are static and compiled by this crate's tests.
    #[must_use]
    pub fn new() -> Self {
        let regexes = RULES
            .iter()
            .map(|r| Regex::new(r.pattern).expect("static rule compiles"))
            .collect();
        let pick = |scope: Scope| -> (RegexSet, Vec<usize>) {
            let ids: Vec<usize> = RULES
                .iter()
                .enumerate()
                .filter(|(_, r)| r.scope == scope)
                .map(|(i, _)| i)
                .collect();
            let set = RegexSet::new(ids.iter().map(|&i| RULES[i].pattern))
                .expect("static rule set compiles");
            (set, ids)
        };
        let (any, any_ids) = pick(Scope::Any);
        let (command, command_ids) = pick(Scope::Command);
        Self {
            any,
            any_ids,
            command,
            command_ids,
            regexes,
        }
    }

    /// IDs of every built-in rule, for policy validation and docs.
    pub fn rule_ids() -> impl Iterator<Item = &'static str> {
        RULES.iter().map(|r| r.id)
    }

    fn hits_for(&self, rule_index: usize, text: &str, out: &mut Vec<Hit>) {
        let rule = &RULES[rule_index];
        for caps in self.regexes[rule_index].captures_iter(text) {
            let Some(m) = caps.get(rule.group).or_else(|| caps.get(0)) else {
                continue;
            };
            if !passes(rule.check, &caps, m.as_str()) {
                continue;
            }
            out.push(Hit {
                rule: Cow::Borrowed(rule.id),
                category: rule.category,
                action: rule.action,
                start: m.start(),
                end: m.end(),
                replacement: rule.replacement.map(Cow::Borrowed),
            });
        }
    }
}

impl Scanner for RuleScanner {
    fn name(&self) -> &'static str {
        "rules"
    }

    fn scan_field(&self, field: &Field<'_>) -> Vec<Hit> {
        let mut out = Vec::new();
        for i in &self.any.matches(field.text) {
            self.hits_for(self.any_ids[i], field.text, &mut out);
        }
        if field.command {
            for i in &self.command.matches(field.text) {
                self.hits_for(self.command_ids[i], field.text, &mut out);
            }
        }
        out
    }
}
