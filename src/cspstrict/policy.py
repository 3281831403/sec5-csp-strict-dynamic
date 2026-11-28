"""CSP strict-dynamic evaluation, policy merging and report-only handling."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

_DIRECTIVE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_BASE64_VALUE_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_NONCE_TOKEN_RE = re.compile(r"^'nonce-([A-Za-z0-9+/_-]+={0,2})'$", re.IGNORECASE)
_HASH_TOKEN_RE = re.compile(
    r"^'(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})'$", re.IGNORECASE
)
_HASH_ALGORITHMS = ("sha256", "sha384", "sha512")
_HASH_PREFIXES = tuple("'" + alg + "-" for alg in _HASH_ALGORITHMS)

_CLASSIC_TYPES = {"classic", "module"}
_DATA_TYPES = {"json", "application/json"}


def _validate_source_token(token: str) -> None:
    """Reject malformed nonce/hash source tokens instead of dropping them."""
    if not token:
        raise ValueError("empty source token")
    low = token.lower()
    if low.startswith("'nonce-"):
        if not _NONCE_TOKEN_RE.match(token):
            raise ValueError("invalid nonce source token: %r" % (token,))
        return
    if low.startswith(_HASH_PREFIXES):
        if not _HASH_TOKEN_RE.match(token):
            raise ValueError("invalid hash source token: %r" % (token,))
        return
    if token.startswith("'") and (len(token) < 2 or not token.endswith("'")):
        raise ValueError("unterminated quoted source token: %r" % (token,))


def parse_policy(header: str) -> Dict[str, Any]:
    """Parse one policy header value into directives.

    Directive names are case-insensitive and normalized to lowercase; the
    first declaration of a directive wins. Invalid directive names or
    malformed nonce/hash source tokens raise ValueError.
    """
    directives: Dict[str, List[str]] = {}
    for chunk in str(header or "").split(";"):
        parts = chunk.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if not _DIRECTIVE_NAME_RE.match(name):
            raise ValueError("invalid directive name: %r" % (parts[0],))
        if name in directives:
            continue
        tokens = [str(token) for token in parts[1:]]
        for token in tokens:
            _validate_source_token(token)
        directives[name] = tokens
    return {"mode": "enforce", "directives": directives}


def check_report_only(policy: Mapping[str, Any]) -> bool:
    """Return True for report-only policies, False for enforced ones."""
    mode = str((policy or {}).get("mode") or "enforce").strip().lower()
    return mode == "report-only"


def _nonce_entry(token: str) -> Optional[str]:
    """Extract the nonce value of a token, or None if it is not a valid one."""
    match = _NONCE_TOKEN_RE.match(token.strip())
    return match.group(1) if match else None


def _nonce_matches(tokens: Sequence[str], nonce: Optional[str]) -> bool:
    if not nonce:
        return False
    value = str(nonce)
    if not _BASE64_VALUE_RE.match(value):
        return False
    for token in tokens:
        entry = _nonce_entry(token)
        if entry is not None and entry == value:
            return True
    return False


def _hash_entry(token: str) -> Optional[Tuple[str, str]]:
    """Extract (algorithm, digest) of a hash token, or None if invalid."""
    match = _HASH_TOKEN_RE.match(token.strip())
    if not match:
        return None
    return match.group(1).lower(), match.group(2)


def _hash_matches(tokens: Sequence[str], script_hash: Optional[str]) -> bool:
    if not script_hash:
        return False
    target = str(script_hash).strip()
    if target.startswith("'") and target.endswith("'") and len(target) >= 2:
        target = target[1:-1]
    algorithm, sep, digest = target.partition("-")
    if not sep or not digest:
        return False
    algorithm = algorithm.lower()
    if algorithm not in _HASH_ALGORITHMS:
        return False
    for token in tokens:
        entry = _hash_entry(token)
        # Algorithm names compare case-insensitively; digests must be
        # character-for-character identical (case matters).
        if entry is not None and entry[0] == algorithm and entry[1] == digest:
            return True
    return False


def _has_nonce_or_hash_source(tokens: Sequence[str]) -> bool:
    for token in tokens:
        if _nonce_entry(token) is not None or _hash_entry(token) is not None:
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
    # A report-only policy never blocks anything.
    if check_report_only(policy):
        return True
    payload = script_src or {}
    script_type = str(payload.get("type") or "classic").strip().lower()
    # JSON data blocks are not governed by script-src.
    if script_type in _DATA_TYPES:
        return True
    # Only classic and module scripts are governed; every other type is
    # rejected outright.
    if script_type not in _CLASSIC_TYPES:
        return False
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
    # strict-dynamic disables host sources, 'self' and 'unsafe-inline':
    # only an exact nonce or hash match (checked above) can allow a script.
    if "'strict-dynamic'" in lowered:
        return False
    url = payload.get("url")
    # 'unsafe-inline' is ignored whenever a nonce or hash source is present.
    if (
        "'unsafe-inline'" in lowered
        and not _has_nonce_or_hash_source(tokens)
        and not url
    ):
        return True
    if url and _host_allowed(str(url), tokens, payload.get("page_origin")):
        return True
    return False


def merge_policies(
    first: Mapping[str, Any],
    second: Mapping[str, Any],
) -> Dict[str, Any]:
    """Merge two policies with intersection semantics.

    Directives declared in both policies keep only the sources present in
    each, in the first policy's order; an empty intersection becomes
    'none'. Directives declared in only one policy are kept as declared.
    """
    left = (first or {}).get("directives") or {}
    right = (second or {}).get("directives") or {}
    merged: Dict[str, List[str]] = {}
    for name, tokens in left.items():
        if name in right:
            right_tokens = {str(token) for token in right.get(name) or []}
            seen = set()
            intersection: List[str] = []
            for token in tokens:
                token = str(token)
                if token in right_tokens and token not in seen:
                    seen.add(token)
                    intersection.append(token)
            merged[name] = intersection if intersection else ["'none'"]
        else:
            merged[name] = [str(token) for token in tokens]
    for name, tokens in right.items():
        if name not in left:
            merged[name] = [str(token) for token in tokens]
    return {"mode": "enforce", "directives": merged}


def batch_check(items: Sequence[Mapping[str, Any]]) -> List[bool]:
    """Evaluate several script elements, each against its own policy/nonce."""
    results: List[bool] = []
    for item in items:
        results.append(
            allows(
                item.get("script_src") or {},
                item.get("policy") or {},
                item.get("nonce"),
            )
        )
    return results
