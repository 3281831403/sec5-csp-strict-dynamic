"""Public smoke tests for strict-dynamic policy evaluation."""

from __future__ import annotations

from cspstrict import allows, merge_policies, parse_policy


def test_strict_dynamic_ignores_host_sources() -> None:
    policy = parse_policy("script-src 'strict-dynamic' https://cdn.example.com")
    script = {"type": "classic", "url": "https://cdn.example.com/app.js"}
    assert allows(script, policy, None) is False


def test_inline_script_needs_the_nonce_when_a_nonce_is_declared() -> None:
    policy = parse_policy("script-src 'unsafe-inline' 'nonce-abc123'")
    assert allows({"type": "classic"}, policy, "zzz999") is False


def test_report_only_policy_never_blocks() -> None:
    policy = parse_policy("script-src 'none'")
    policy["mode"] = "report-only"
    script = {"type": "classic", "url": "https://evil.example.com/x.js"}
    assert allows(script, policy, None) is True


def test_json_data_block_is_not_governed_by_script_src() -> None:
    policy = parse_policy("script-src 'none'")
    assert allows({"type": "json"}, policy, None) is True


def test_merging_disjoint_policies_yields_none() -> None:
    first = parse_policy("script-src 'self'")
    second = parse_policy("script-src https://cdn.example.com")
    merged = merge_policies(first, second)
    assert merged["directives"]["script-src"] == ["'none'"]