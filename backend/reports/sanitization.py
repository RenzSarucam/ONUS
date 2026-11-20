"""Sanitize copies of report content while preserving private source records."""
import re

_SECRET_KEYS = {"authorization", "proxy_authorization", "cookie", "set_cookie", "password", "passwd", "access_token", "refresh_token", "api_key", "client_secret", "session_token"}

_PATTERNS = [
    (re.compile(r"(?im)\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*:[^\r\n]*"), "[REDACTED HEADER]"),
    (re.compile(r"""(?i)(["']?(?:password|passwd|access_token|refresh_token|api_key|client_secret|session_token)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s&;,<>]+)"""), r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://)[^\s/@]+(?::[^\s/@]*)?@"), r"\1[REDACTED]@"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED EMAIL]"),
]


def sanitize_report(value):
    if isinstance(value, dict):
        return {key: "[REDACTED]" if str(key).lower().replace("-", "_") in _SECRET_KEYS else sanitize_report(item) for key, item in value.items()}
    if isinstance(value, list):
        return [sanitize_report(item) for item in value]
    if isinstance(value, str):
        for pattern, replacement in _PATTERNS:
            value = pattern.sub(replacement, value)
    return value
