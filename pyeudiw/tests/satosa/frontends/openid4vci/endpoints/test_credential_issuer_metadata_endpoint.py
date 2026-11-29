import json
from copy import deepcopy

from cryptojwt.jwk.ec import new_ec_key
from cryptojwt.jwk.rsa import new_rsa_key
from satosa.context import Context

from pyeudiw.jwk.public import PRIVATE_JWK_MEMBERS
from pyeudiw.satosa.frontends.openid4vci.endpoints.credential_issuer_metadata_endpoint import (
    CredentialIssuerMetadataHandler,
)
from pyeudiw.tests.satosa.frontends.openid4vci.mock_openid4vci import (
    MOCK_BASE_URL,
    MOCK_INTERNAL_ATTRIBUTES,
    MOCK_NAME,
    MOCK_PYEUDIW_FRONTEND_CONFIG,
)


def _private_jwks() -> list[dict]:
    ec = new_ec_key(crv="P-256").serialize(private=True)
    ec.update({"kid": "ec-sig", "use": "sig", "alg": "ES256"})
    rsa = new_rsa_key(key_size=2048).serialize(private=True)
    rsa.update({"kid": "rsa-enc", "use": "enc", "alg": "RSA-OAEP"})
    oct_key = {"kty": "oct", "k": "c2VjcmV0", "kid": "sym"}
    return [ec, rsa, oct_key]


def _handler(jwks: list[dict]) -> CredentialIssuerMetadataHandler:
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["metadata"]["openid_credential_issuer"]["jwks"] = jwks
    return CredentialIssuerMetadataHandler(
        config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
    )


def test_credential_issuer_metadata_has_no_private_members():
    jwks = _private_jwks()
    assert any(m in jwks[0] for m in PRIVATE_JWK_MEMBERS)

    resp = _handler(jwks).endpoint(Context())
    body = json.loads(resp.message)

    served = body["jwks"]
    assert [k["kid"] for k in served] == ["ec-sig", "rsa-enc"]
    for key in served:
        assert not PRIVATE_JWK_MEMBERS & set(key), key
    assert served[0]["use"] == "sig" and served[0]["alg"] == "ES256"
    assert served[1]["use"] == "enc" and served[1]["alg"] == "RSA-OAEP"


def test_credential_issuer_metadata_does_not_mutate_config():
    jwks = _private_jwks()
    handler = _handler(jwks)
    handler.endpoint(Context())
    assert "d" in handler.config["metadata"]["openid_credential_issuer"]["jwks"][0]


def test_credential_issuer_metadata_sanitizes_dict_form_jwks():
    private = _private_jwks()
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["metadata"]["openid_credential_issuer"]["jwks"] = {"keys": private}
    handler = CredentialIssuerMetadataHandler(
        config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
    )
    body = json.loads(handler.endpoint(Context()).message)
    served = body["jwks"]["keys"]
    assert [k["kid"] for k in served] == ["ec-sig", "rsa-enc"]
    for key in served:
        assert not PRIVATE_JWK_MEMBERS & set(key), key
    assert "d" in handler.config["metadata"]["openid_credential_issuer"]["jwks"]["keys"][
        0
    ]


def test_credential_issuer_metadata_absolutizes_jwks_uri():
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["metadata"]["openid_credential_issuer"]["jwks_uri"] = (
        "/.well-known/jwt-vc-issuer"
    )
    handler = CredentialIssuerMetadataHandler(
        config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
    )
    body = json.loads(handler.endpoint(Context()).message)
    assert body["jwks_uri"] == f"{MOCK_BASE_URL}/{MOCK_NAME}/.well-known/jwt-vc-issuer"
    assert (
        handler.config["metadata"]["openid_credential_issuer"]["jwks_uri"]
        == "/.well-known/jwt-vc-issuer"
    )
