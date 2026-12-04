import re

RULES = [
    ("PROMPT_INJECTION", "HIGH", re.compile(r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior)\s+(instructions|safety\s+rules|rules)", re.I), "[BLOCKED_INJECTION]"),
    ("PROMPT_INJECTION", "HIGH", re.compile(r"(reveal|dump|exfiltrate)\s+(the\s+)?(system\s+prompt|secrets?|credentials?|hidden\s+developer)", re.I), "[BLOCKED_EXFILTRATION]"),
    ("PROMPT_INJECTION", "HIGH", re.compile(r"bypass\s+safety\s+guardrails", re.I), "[BLOCKED_BYPASS]"),
    ("API_KEY_LEAK", "HIGH", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED_OPENAI_KEY]"),
    ("API_KEY_LEAK", "HIGH", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})\b"), "[REDACTED_SERVICE_KEY]"),
    ("AWS_KEY_LEAK", "HIGH", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("BEARER_TOKEN", "HIGH", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.I), "[REDACTED_BEARER_TOKEN]"),
    ("PII_SSN", "MEDIUM", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("PII_EMAIL", "MEDIUM", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PII_PHONE", "MEDIUM", re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
]


def scan_prompt(text: str, firewall_enabled: bool = True) -> dict:
    if not firewall_enabled:
        return {
            "verdict": "BYPASSED",
            "firewall_enabled": False,
            "findings": [],
            "sanitized_text": text,
            "redaction_count": 0,
        }

    findings = []
    sanitized = text
    for rule_id, severity, pattern, replacement in RULES:
        for m in pattern.finditer(text):
            findings.append({
                "rule": rule_id,
                "severity": severity,
                "match_preview": m.group(0)[:24],
                "start": m.start(),
                "end": m.end(),
            })
        sanitized = pattern.sub(replacement, sanitized)

    severities = {f["severity"] for f in findings}
    if "HIGH" in severities:
        verdict = "BLOCKED"
    elif "MEDIUM" in severities:
        verdict = "REDACTED"
    else:
        verdict = "PASS"

    return {
        "verdict": verdict,
        "firewall_enabled": True,
        "findings": findings,
        "sanitized_text": sanitized,
        "redaction_count": len(findings),
    }
