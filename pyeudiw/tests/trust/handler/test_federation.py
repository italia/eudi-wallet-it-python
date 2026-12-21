from unittest.mock import MagicMock, patch

import pytest
from cryptojwt.jwk.ec import new_ec_key
from cryptojwt.jws.jws import JWS
from requests import Response

from pyeudiw.tests.federation.base import (
    EXP,
    NOW,
    leaf_cred,
    leaf_cred_jwk,
    leaf_cred_signed,
    leaf_wallet,
    ta_ec_signed,
    ta_jwk,
    trust_chain_issuer,
)
from pyeudiw.tests.federation.mocked_response import EntityResponseWithIntermediate
from pyeudiw.tests.settings import httpc_params
from pyeudiw.trust.exceptions import UnknownTrustAnchor
from pyeudiw.trust.handler.federation import FederationHandler
from pyeudiw.trust.model.trust_source import TrustSourceData

TRUSTED_TA = "https://trust-anchor.example.org"
FAKE_TA = "https://fake-authority.example.org"
FAKE_ISSUER = "https://attacker-issuer.example.org"


def _sign(payload: dict, key, typ: str = "entity-statement+jwt") -> str:
    return JWS(payload, alg="ES256", typ=typ, kid=key.kid).sign_compact([key])


def _make_handler(trust_anchors: dict) -> FederationHandler:
    rp_jwk = new_ec_key("P-256", alg="ES256")
    fed_jwk = new_ec_key("P-256", alg="ES256")
    return FederationHandler(
        metadata={"jwks": {"keys": [rp_jwk.serialize(private=True)]}},
        authority_hints=list(trust_anchors.keys()),
        trust_anchors=trust_anchors,
        default_sig_alg="ES256",
        federation_jwks=[fed_jwk.serialize(private=True)],
        trust_marks=[],
        federation_entity_metadata={"organization_name": "Example RP"},
        client_id="https://rp.example",
        httpc_params=httpc_params,
        metadata_type="openid_credential_verifier",
    )


def _response(body: str | bytes, status_code: int = 200) -> Response:
    response = Response()
    response.status_code = status_code
    response._content = body.encode() if isinstance(body, str) else body
    return response


def test_flatten_trust_chain_nested_lists():
    flat = FederationHandler._flatten_trust_chain(
        ["leaf", ["mid-a", b"mid-b"], "ta"]
    )
    assert flat == ["leaf", "mid-a", "mid-b", "ta"]


def test_extract_rejects_self_declared_authority():
    """Issuer-named authority outside trust_anchors must not yield federation JWKS."""
    trusted_ta_key = new_ec_key("P-256", alg="ES256")
    fake_ta_key = new_ec_key("P-256", alg="ES256")
    issuer_key = new_ec_key("P-256", alg="ES256")

    issuer_ec = _sign(
        {
            "iss": FAKE_ISSUER,
            "sub": FAKE_ISSUER,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [issuer_key.serialize(private=False)]},
            "metadata": {
                "openid_credential_issuer": {
                    "jwks": {"keys": [issuer_key.serialize(private=False)]}
                }
            },
            "authority_hints": [FAKE_TA],
        },
        issuer_key,
    )
    fake_ta_ec = _sign(
        {
            "iss": FAKE_TA,
            "sub": FAKE_TA,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [fake_ta_key.serialize(private=False)]},
            "metadata": {
                "federation_entity": {
                    "federation_fetch_endpoint": f"{FAKE_TA}/fetch"
                }
            },
        },
        fake_ta_key,
    )
    fake_subordinate = _sign(
        {
            "iss": FAKE_TA,
            "sub": FAKE_ISSUER,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [issuer_key.serialize(private=False)]},
        },
        fake_ta_key,
    )
    # Configured TA has no subordinate statement for the attacker issuer.
    trusted_ta_ec = _sign(
        {
            "iss": TRUSTED_TA,
            "sub": TRUSTED_TA,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [trusted_ta_key.serialize(private=False)]},
            "metadata": {
                "federation_entity": {
                    "federation_fetch_endpoint": f"{TRUSTED_TA}/fetch"
                }
            },
            "constraints": {"max_path_length": 1},
        },
        trusted_ta_key,
    )

    docs = {
        f"{FAKE_ISSUER}/.well-known/openid-federation": issuer_ec,
        f"{FAKE_TA}/.well-known/openid-federation": fake_ta_ec,
        f"{FAKE_TA}/fetch?sub={FAKE_ISSUER}": fake_subordinate,
        f"{TRUSTED_TA}/.well-known/openid-federation": trusted_ta_ec,
    }

    def fake_get(url, **kwargs):
        return _response(docs.get(url, ""), status_code=200 if url in docs else 404)

    handler = _make_handler(
        {TRUSTED_TA: [trusted_ta_key.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty(FAKE_ISSUER)

    with patch("requests.get", side_effect=fake_get):
        result = handler.extract_and_update_trust_materials(FAKE_ISSUER, trust_source)

    assert not result.has_trust_param("federation")


def test_validate_trust_material_rejects_unknown_trust_anchor():
    """Presented trust_chain ending at a non-configured anchor raises."""
    fake_ta_key = new_ec_key("P-256", alg="ES256")
    issuer_key = new_ec_key("P-256", alg="ES256")

    leaf = _sign(
        {
            "iss": FAKE_ISSUER,
            "sub": FAKE_ISSUER,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [issuer_key.serialize(private=False)]},
            "authority_hints": [FAKE_TA],
        },
        issuer_key,
    )
    subordinate = _sign(
        {
            "iss": FAKE_TA,
            "sub": FAKE_ISSUER,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [issuer_key.serialize(private=False)]},
        },
        fake_ta_key,
    )
    fake_ta_ec = _sign(
        {
            "iss": FAKE_TA,
            "sub": FAKE_TA,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [fake_ta_key.serialize(private=False)]},
        },
        fake_ta_key,
    )

    handler = _make_handler(
        {TRUSTED_TA: [ta_jwk.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty(FAKE_ISSUER)

    with pytest.raises(UnknownTrustAnchor, match="is not a recognizable Trust Anchor"):
        handler.validate_trust_material(
            [leaf, subordinate, fake_ta_ec], trust_source
        )


def test_validate_trust_material_accepts_configured_anchor_chain():
    handler = _make_handler(
        {TRUSTED_TA: [ta_jwk.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty(leaf_cred["sub"])

    status, updated = handler.validate_trust_material(
        trust_chain_issuer, trust_source
    )

    assert status is True
    assert updated.has_trust_param("federation")
    assert len(updated.federation.jwks) >= 1
    assert updated.federation.jwks[0]["kid"] == leaf_cred_jwk.kid


def test_validate_trust_material_rejects_leaf_sub_mismatch():
    handler = _make_handler(
        {TRUSTED_TA: [ta_jwk.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty("https://issuer-b.example.org")

    status, updated = handler.validate_trust_material(
        trust_chain_issuer, trust_source
    )

    assert status is False
    assert not updated.has_trust_param("federation")


@patch("requests.get", return_value=EntityResponseWithIntermediate())
def test_extract_accepts_issuer_under_configured_trust_anchor(mock_get):
    handler = _make_handler(
        {TRUSTED_TA: [ta_jwk.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty(leaf_wallet["sub"])

    result = handler.extract_and_update_trust_materials(
        leaf_wallet["sub"], trust_source
    )

    assert result.has_trust_param("federation")
    assert len(result.federation.jwks) >= 1
    assert result.federation.trust_chain


def test_extract_does_not_store_keys_when_builder_chain_fails_validation():
    handler = _make_handler(
        {TRUSTED_TA: [ta_jwk.serialize(private=False)]}
    )
    trust_source = TrustSourceData.empty(FAKE_ISSUER)

    fake_builder = MagicMock()
    fake_builder.is_valid = True
    fake_builder.get_trust_chain.return_value = [
        leaf_cred_signed,
        ta_ec_signed,  # chain that cannot validate against the leaf path
    ]

    with patch(
        "pyeudiw.trust.handler.federation.TrustChainBuilder",
        return_value=fake_builder,
    ):
        result = handler.extract_and_update_trust_materials(
            FAKE_ISSUER, trust_source
        )

    assert not result.has_trust_param("federation")


def test_validate_trust_material_fetches_keys_of_trust_anchor_without_jwks():
    """A trust anchor configured with no keys is resolved from its entity configuration."""
    handler = _make_handler({TRUSTED_TA: []})
    trust_source = TrustSourceData.empty(leaf_cred["sub"])

    with patch("requests.get", return_value=_response(ta_ec_signed)) as mock_get:
        status, updated = handler.validate_trust_material(
            trust_chain_issuer, trust_source
        )

    assert mock_get.call_args.args[0] == (
        f"{TRUSTED_TA}/.well-known/openid-federation"
    )
    assert status is True
    assert updated.federation.jwks[0]["kid"] == leaf_cred_jwk.kid


def test_validate_trust_material_rejects_trust_anchor_ec_with_other_subject():
    """The fetched entity configuration must be the trust anchor's own one."""
    other_key = new_ec_key("P-256", alg="ES256")
    other_ec = _sign(
        {
            "iss": FAKE_TA,
            "sub": FAKE_TA,
            "iat": NOW,
            "exp": EXP,
            "jwks": {"keys": [other_key.serialize(private=False)]},
        },
        other_key,
    )
    handler = _make_handler({TRUSTED_TA: []})
    trust_source = TrustSourceData.empty(leaf_cred["sub"])

    with patch("requests.get", return_value=_response(other_ec)):
        with pytest.raises(UnknownTrustAnchor, match="unexpected iss/sub"):
            handler.validate_trust_material(trust_chain_issuer, trust_source)
