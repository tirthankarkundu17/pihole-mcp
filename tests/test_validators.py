"""Unit tests for domain, regex, and adlist input validators."""

from pihole_mcp.validators import validate_adlist_url, validate_domain_rule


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
