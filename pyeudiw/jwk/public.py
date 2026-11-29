"""Helpers to publish only public JWK material.

Private JWK members must never appear in metadata served over HTTP
(OpenID4VCI well-known, OpenID4VP JAR issuer, federation entity statements).
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

# JWK members that carry private key material (RFC 7518 sections 6.2.2, 6.3.2, 6.4)
PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


def public_jwk(jwk: dict) -> dict | None:
    """
    Return a copy of `jwk` without private key members.

    Symmetric keys (kty "oct") have no public part and are dropped (None).
    Public members such as kid, use and alg are preserved.
    """
    if jwk.get("kty") == "oct":
        return None
    return {k: v for k, v in jwk.items() if k not in PRIVATE_JWK_MEMBERS}


def public_jwks(jwks: list[dict]) -> list[dict]:
    """Return public-only copies of the JWKs in `jwks`, dropping symmetric keys."""
    return [pub for pub in (public_jwk(k) for k in jwks) if pub is not None]


def sanitize_jwks_for_publication(jwks: Any) -> Any:
    """
    Return public-only JWKS preserving the input shape.

    Accepts a list of JWK dicts or a JWKS object ``{"keys": [...]}``.
    Other values are returned unchanged.
    """
    if isinstance(jwks, dict) and "keys" in jwks and isinstance(jwks["keys"], list):
        return {"keys": public_jwks(jwks["keys"])}
    if isinstance(jwks, list):
        return public_jwks(jwks)
    return jwks


def sanitize_metadata_jwks(metadata: dict) -> dict:
    """
    Deep-copy `metadata` and replace every nested ``jwks`` with public-only material.

    List-form ``jwks`` under a metadata block are normalized to
    ``{"keys": [...]}`` (federation entity-statement shape).
    Dict-form ``jwks`` are sanitized in place on the copy.
    """
    out = deepcopy(metadata)
    for block in out.values():
        if not isinstance(block, dict) or "jwks" not in block:
            continue
        jwks = block["jwks"]
        if isinstance(jwks, dict):
            block["jwks"] = sanitize_jwks_for_publication(jwks)
        elif isinstance(jwks, list):
            block["jwks"] = {"keys": public_jwks(jwks)}
    return out
