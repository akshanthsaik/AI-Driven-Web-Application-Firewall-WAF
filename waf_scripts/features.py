"""Feature extraction shared by training (data_loader.py) and serving (proxy.py).

Both sides MUST go through `extract_features` so the model sees identically
computed inputs at train time and at request time.

A request is described by:
  target -- the raw (still URL-encoded) request target, e.g. "/shop/item.jsp?id=3"
  body   -- the raw request body as text ("" for GET)
"""

import re
from urllib.parse import unquote_plus

SQLI_RE = re.compile(
    r"(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|\binsert\b.*\binto\b|\bdrop\s+table\b"
    r"|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*(or|and)\s|--|/\*|\bsleep\s*\("
    r"|\bbenchmark\s*\(|;\s*(select|drop|insert|update|delete)\b|\bexec\b)",
    re.IGNORECASE,
)
XSS_RE = re.compile(
    r"(<\s*script|javascript:|\bon\w+\s*=|<\s*(img|iframe|svg|body|object|embed)\b"
    r"|alert\s*\(|document\.cookie)",
    re.IGNORECASE,
)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini|boot\.ini)", re.IGNORECASE)
CMD_INJECTION_RE = re.compile(r"(\|\s*\w+|;\s*(ls|cat|rm|wget|curl|nc)\b|`|\$\()", re.IGNORECASE)

SPECIAL_CHARS = frozenset("!@#$%^&*()+={}[]|\\:;\"'<>,?/`~")

FEATURE_NAMES = [
    "length",
    "path_length",
    "num_params",
    "max_param_length",
    "num_encoded",
    "num_semicolons",
    "num_quotes",
    "num_angle_brackets",
    "num_special_chars",
    "special_char_ratio",
    "digit_ratio",
    "num_non_ascii",
    "has_sql_keywords",
    "has_xss_patterns",
    "has_path_traversal",
    "has_cmd_injection",
]


def decode_payload(target: str, body: str = "") -> str:
    """Return the URL-decoded text that pattern matching should look at."""
    raw = target + ("?" + body if body else "")
    return unquote_plus(raw)


def extract_features(target: str, body: str = "") -> dict:
    target = target or ""
    body = body or ""
    raw = target + ("?" + body if body else "")
    decoded = unquote_plus(raw)

    path, _, query = target.partition("?")
    params = [p for p in f"{query}&{body}".split("&") if p]
    values = [unquote_plus(p.partition("=")[2]) for p in params]

    n = max(len(decoded), 1)
    num_special = sum(c in SPECIAL_CHARS for c in decoded)

    features = {
        "length": len(decoded),
        "path_length": len(path),
        "num_params": len(params),
        "max_param_length": max((len(v) for v in values), default=0),
        "num_encoded": raw.count("%"),
        "num_semicolons": decoded.count(";"),
        "num_quotes": decoded.count("'") + decoded.count('"'),
        "num_angle_brackets": decoded.count("<") + decoded.count(">"),
        "num_special_chars": num_special,
        "special_char_ratio": num_special / n,
        "digit_ratio": sum(c.isdigit() for c in decoded) / n,
        "num_non_ascii": sum(ord(c) > 127 for c in decoded),
        "has_sql_keywords": int(bool(SQLI_RE.search(decoded))),
        "has_xss_patterns": int(bool(XSS_RE.search(decoded))),
        "has_path_traversal": int(bool(TRAVERSAL_RE.search(decoded))),
        "has_cmd_injection": int(bool(CMD_INJECTION_RE.search(decoded))),
    }
    return features


def detect_attack_type(target: str, body: str = "") -> str:
    """Best-effort label for a request the model already flagged as malicious."""
    decoded = decode_payload(target, body)
    if SQLI_RE.search(decoded):
        return "SQL Injection"
    if XSS_RE.search(decoded):
        return "XSS"
    if TRAVERSAL_RE.search(decoded):
        return "Path Traversal"
    if CMD_INJECTION_RE.search(decoded):
        return "Command Injection"
    return "Anomalous Request"
