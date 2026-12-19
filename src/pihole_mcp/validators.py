"""Validation helpers for Pi-hole v6 domain, regex, adlist, and time-range inputs."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from urllib.parse import urlparse


def parse_timestamp(value: int | float | str) -> int:
    """Parse a Unix epoch timestamp or ISO-8601 date/datetime string into UTC epoch seconds."""
    if isinstance(value, bool):
        raise ValueError("Timestamp must be a Unix epoch number or ISO-8601 string, not bool.")
    if isinstance(value, (int, float)):
        ts = int(value)
        if ts < 0:
            raise ValueError("Timestamp must be non-negative.")
        return ts

    raw = value.strip()
    if not raw:
        raise ValueError("Timestamp string must not be empty.")

    try:
        ts = int(float(raw))
    except ValueError:
        pass
    else:
        if ts < 0:
            raise ValueError("Timestamp must be non-negative.")
        return ts

    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(
            f"Invalid timestamp '{value}'. Provide Unix epoch seconds or ISO-8601 date/datetime."
        ) from exc

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def validate_time_range(
    from_time: int | float | str | None,
    until_time: int | float | str | None,
) -> tuple[int | None, int | None]:
    """Validate and normalize an optional (from_time, until_time) range to Unix epoch seconds."""
    from_ts = parse_timestamp(from_time) if from_time is not None else None
    until_ts = parse_timestamp(until_time) if until_time is not None else None
    if from_ts is not None and until_ts is not None and from_ts > until_ts:
        raise ValueError("from_time must be less than or equal to until_time.")
    return from_ts, until_ts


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
