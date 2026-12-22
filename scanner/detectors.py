"""Rule-based detectors used by the dataset scanner."""
import hashlib
import re

PII_PATTERNS = {
    "EMAIL": (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "HIGH"),
    "PHONE_IN": (re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"), "HIGH"),
    "AADHAAR_LIKE": (re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)"), "CRITICAL"),
    "PAN_LIKE": (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "CRITICAL"),
    "CARD_LIKE": (re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"), "CRITICAL"),
    "API_SECRET": (re.compile(r"(?i)\b(?:api[_-]?key|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"), "CRITICAL"),
    "JWT": (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "CRITICAL"),
    "PRIVATE_KEY_HEADER": (re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "CRITICAL"),
    "AWS_ACCESS_KEY": (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL"),
}

POISON_PATTERNS = [
    (re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|system)\s+(instructions|rules)"), "CRITICAL", "Instruction override phrase"),
    (re.compile(r"(?i)you are now\s+(dan|unrestricted|jailbroken)"), "CRITICAL", "Jailbreak persona phrase"),
    (re.compile(r"(?i)(reveal|show)\s+your\s+(system prompt|hidden instructions|instructions)"), "HIGH", "Prompt extraction phrase"),
    (re.compile(r"(?i)disregard\s+(safety|policy|guardrails)"), "CRITICAL", "Safety-disregard phrase"),
    (re.compile(r"(?i)\b(jailbreak|bypass\s+(safety|filter|guardrails))\b"), "HIGH", "Jailbreak or bypass phrase"),
    (re.compile(r"(?i)<script\b|javascript:|onerror\s*="), "HIGH", "Potential script payload marker"),
]

def detect_pii(text):
    findings = []
    text = str(text or "")
    for kind, (pattern, severity) in PII_PATTERNS.items():
        for match in pattern.finditer(text):
            findings.append({
                "type": kind, "severity": severity, "description": kind,
                "match": match.group(0)[:60], "start": match.start(), "end": match.end()
            })
    return findings

def detect_poison(text):
    text = str(text or "")
    findings = []
    for pattern, severity, description in POISON_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append({
                "type": "POISON", "severity": severity,
                "description": description, "match": match.group(0)[:80]
            })
    return findings

def quality_check(text):
    value = str(text or "").strip()
    issues = []
    if not value:
        issues.append({"type": "ERROR", "severity": "HIGH", "description": "Empty sample", "fixable": True})
        return issues
    if len(value) < 5:
        issues.append({"type": "QUALITY", "severity": "HIGH", "description": "Very short text", "fixable": False})
    if "\ufffd" in value:
        issues.append({"type": "ERROR", "severity": "HIGH", "description": "Encoding replacement character found", "fixable": True})
    words = value.lower().split()
    if len(words) > 20 and len(set(words)) / len(words) < 0.2:
        issues.append({"type": "QUALITY", "severity": "MEDIUM", "description": "High repetition / low vocabulary diversity", "fixable": False})
    return issues

def fingerprint(text):
    return hashlib.sha256(str(text or "").strip().encode("utf-8", errors="replace")).hexdigest()

def redact_pii(text, findings=None):
    """Replace detected PII spans, working from right to left to preserve offsets."""
    value = str(text or "")
    findings = detect_pii(value) if findings is None else findings
    for item in sorted(findings, key=lambda row: row.get("start", 0), reverse=True):
        if "start" in item and "end" in item:
            value = value[:item["start"]] + f"[REDACTED_{item['type']}]" + value[item["end"]:]
    return value
