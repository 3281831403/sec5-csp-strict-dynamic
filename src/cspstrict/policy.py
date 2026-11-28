"""CSP strict-dynamic evaluation, policy merging and report-only handling."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit


def parse_policy(header: str) -> Dict[str, Any]:
    """Parse one policy header value into directives."""
    directives: Dict[str, List[str]] = {}
    for chunk in str(header or "").split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name in directives:
            continue
        directives[name] = parts[1:]
    return {"mode": "enforce", "directives": directives}


def check_report_only(policy: Mapping[str, Any]) -> bool:
    """Report whether the policy is enforced."""
    mode = str((policy or {}).get("mode") or "enforce").strip().lower()
    return mode == "enforce"


def _nonce_matches(tokens: Sequence[str], nonce: Optional[str]) -> bool:
    if not nonce:
        return False
    value = str(nonce)
    for token in tokens:
        if token.lower().startswith("'nonce-"):
            entry = token[len("'nonce-"):].rstrip("'")
            if entry.startswith(value):
                return True
    return False


def _hash_matches(tokens: Sequence[str], script_hash: Optional[str]) -> bool:
    if not script_hash:
        return False
    target = str(script_hash).strip().strip("'").lower()
    for token in tokens:
        if token.strip().strip("'").lower() == target:
            return True
    return False


def _origin_of(url: str) -> Optional[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.scheme or not parts.hostname:
        return None
    origin = parts.scheme.lower() + "://" + parts.hostname.lower()
    if parts.port:
        origin += ":" + str(parts.port)
    return origin


def _host_allowed(url: str, tokens: Sequence[str], page_origin: Optional[str]) -> bool:
    target = _origin_of(url)
    if target is None:
        return False
    host = urlsplit(url).hostname or ""
    page = _origin_of(page_origin) if page_origin else None
    for token in tokens:
        entry = token.strip()
        low = entry.lower()
        if low == "'self'":
            if page is not None and page == target:
                return True
            continue
        if entry.startswith("'"):
            continue
        if entry == "*":
            return True
        if entry.startswith("*."):
            suffix = entry[2:].lower()
            if host.lower().endswith("." + suffix):
                return True
            continue
        if "://" in entry:
            candidate = _origin_of(entry)
            if candidate is not None and candidate == target:
                return True
            continue
        if entry.lower() == host.lower():
            return True
    return False


def allows(
    script_src: Mapping[str, Any],
    policy: Mapping[str, Any],
    nonce: Optional[str],
) -> bool:
    """Return whether one script element is allowed by the policy."""
    payload = script_src or {}
    directives = (policy or {}).get("directives") or {}
    if "script-src" not in directives:
        return True
    tokens = [str(token) for token in directives.get("script-src") or []]
    lowered = [token.lower() for token in tokens]
    if "'none'" in lowered:
        return False
    if _nonce_matches(tokens, nonce):
        return True
    if _hash_matches(tokens, payload.get("hash")):
        return True
    url = payload.get("url")
    if "'unsafe-inline'" in lowered and not url:
        return True
    if url and _host_allowed(str(url), tokens, payload.get("page_origin")):
        return True
    return False


def merge_policies(
    first: Mapping[str, Any],
    second: Mapping[str, Any],
) -> Dict[str, Any]:
    """Merge two policies."""
    left = (first or {}).get("directives") or {}
    right = (second or {}).get("directives") or {}
    merged: Dict[str, List[str]] = {}
    for name in list(left) + [name for name in right if name not in left]:
        tokens = list(left.get(name, []))
        for token in right.get(name, []):
            if token not in tokens:
                tokens.append(token)
        merged[name] = tokens
    return {"mode": "enforce", "directives": merged}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[bool]:
    """Evaluate several script elements."""
    shared: Dict[str, Any] = {"mode": "enforce", "directives": {}}
    results: List[bool] = []
    for item in items:
        shared = merge_policies(shared, item.get("policy") or {})
        results.append(
            allows(item.get("script_src") or {}, shared, item.get("nonce"))
        )
    return results