"""Validation helpers for Pi-hole v6 domain, regex, and adlist inputs."""

from __future__ import annotations

import re
from urllib.parse import urlparse


def validate_domain_rule(kind: str, pattern: str) -> list[str]:
    """Return a list of validation errors/warnings for an exact or regex rule.

    Catches common Pi-hole configuration mistakes such as glob wildcards
    (``*example*`` or ``*.example.com``) and double-escaped regex anchors
    (``\\\\.`` or ``$$``).
    """
    issues: list[str] = []
    cleaned = pattern.strip()
    if not cleaned:
        return ["Pattern must not be empty."]

    if kind == "exact":
        if "*" in cleaned:
            issues.append(
                "Exact domain rules do not support '*' wildcards; use kind='regex' "
                "with a pattern like '(^|\\.)example\\.com$'."
            )
        if any(ch.isspace() for ch in cleaned):
            issues.append("Exact domain must not contain whitespace.")
        return issues

    if kind == "regex":
        if cleaned.startswith("*"):
            issues.append(
                "Regex starts with '*', which is invalid glob syntax in POSIX ERE "
                "(Pi-hole uses regex, not globs). For subdomain matching use "
                "'(^|\\.)example\\.com$', or remove leading '*' for substring match."
            )
        if re.search(r"(^|[^\\])\*\.|\.\*$", cleaned) and cleaned.startswith("*."):
            issues.append("Use '(^|\\.)domain\\.tld$' instead of '*.domain.tld'.")
        if "\\\\." in cleaned or "$$" in cleaned:
            issues.append(
                "Pattern contains double-escaped sequences ('\\\\.' or '$$') that "
                "match literal backslashes or double end-anchors and will fail to match domains."
            )
        if r"(\.|^)(^|\.)" in cleaned or r"(\.|^)(\\.|^)" in cleaned:
            issues.append("Pattern contains duplicated start anchors.")
        try:
            re.compile(cleaned)
        except re.error as exc:
            issues.append(f"Invalid regex syntax: {exc}")
        return issues

    return [f"Unknown rule kind '{kind}'. Expected 'exact' or 'regex'."]


def validate_adlist_url(url: str) -> list[str]:
    """Validate that an adlist URL looks like a raw HTTP(S) host/domain list."""
    issues: list[str] = []
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        issues.append("Adlist URL must be a valid http:// or https:// URL.")
        return issues

    lower_url = url.lower()
    if "whitelist" in lower_url:
        issues.append(
            "URL contains 'whitelist'. Every Pi-hole adlist defaults to blocking "
            "(unless explicitly added with type='allow'); verify you meant to subscribe to this URL."
        )
    if parsed.netloc == "adsense.google.com":
        issues.append("adsense.google.com dashboard URLs are HTML pages, not blocklists.")
    return issues
