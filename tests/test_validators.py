"""Unit tests for domain, regex, and adlist input validators."""

import pytest

from pihole_mcp.validators import (
    parse_timestamp,
    validate_adlist_url,
    validate_domain_rule,
    validate_time_range,
)


def test_valid_exact_domain() -> None:
    assert validate_domain_rule("exact", "ads.example.com") == []


def test_exact_domain_rejects_wildcard() -> None:
    issues = validate_domain_rule("exact", "*.example.com")
    assert issues
    assert "wildcard" in issues[0].lower()


def test_valid_regex_domain() -> None:
    assert validate_domain_rule("regex", r"(^|\.)facebook\.com$") == []


def test_regex_rejects_glob_wildcard() -> None:
    issues = validate_domain_rule("regex", "*ccleaner*")
    assert issues
    assert "glob" in issues[0].lower()


def test_regex_rejects_double_escaped_anchors() -> None:
    issues = validate_domain_rule("regex", r"(\.|^)(\\.|^)fb\\.me$$")
    assert len(issues) >= 1


def test_adlist_url_flags_whitelist_and_adsense() -> None:
    assert validate_adlist_url("https://raw.githubusercontent.com/org/repo/WHITELIST.txt")
    assert validate_adlist_url("https://adsense.google.com/adsense/u/0/pub-123/home")
    assert validate_adlist_url("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.plus.txt") == []


def test_parse_timestamp_accepts_epoch_and_iso8601() -> None:
    assert parse_timestamp(1797609600) == 1797609600
    assert parse_timestamp("1797609600") == 1797609600
    assert parse_timestamp("2026-12-19T00:00:00Z") == 1797638400
    assert parse_timestamp("2026-12-19") == 1797638400


def test_parse_timestamp_and_range_reject_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        parse_timestamp(True)
    with pytest.raises(ValueError):
        parse_timestamp(-10)
    with pytest.raises(ValueError):
        parse_timestamp("not-a-date")
    with pytest.raises(ValueError, match="less than or equal"):
        validate_time_range(200, 100)
