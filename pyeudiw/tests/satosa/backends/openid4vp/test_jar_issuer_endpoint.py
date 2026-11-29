import json

from cryptojwt.jwk.ec import new_ec_key
from cryptojwt.jwk.rsa import new_rsa_key
from satosa.context import Context

from pyeudiw.jwk.public import PRIVATE_JWK_MEMBERS
from pyeudiw.satosa.backends.openid4vp.endpoints.jar_issuer_endpoint import (
    JarIssuerMetadataHandler,
)


def _private_jwks() -> list[dict]:
    ec = new_ec_key(crv="P-256").serialize(private=True)
    ec.update({"kid": "ec-sig", "use": "sig", "alg": "ES256"})
    rsa = new_rsa_key(key_size=2048).serialize(private=True)
    rsa.update({"kid": "rsa-enc", "use": "enc", "alg": "RSA-OAEP"})
    oct_key = {"kty": "oct", "k": "c2VjcmV0", "kid": "sym"}
    return [ec, rsa, oct_key]


def _handler(jwks: list[dict]) -> JarIssuerMetadataHandler:
    return JarIssuerMetadataHandler(
        {"metadata_jwks": jwks}, {}, "https://verifier.example.org", "OpenID4VP"
    )


def test_jar_issuer_metadata_has_no_private_members():
    jwks = _private_jwks()
    assert any(m in jwks[0] for m in PRIVATE_JWK_MEMBERS)  # sanity: input is private

    resp = _handler(jwks).endpoint(Context())
    body = json.loads(resp.message)

    served = body["jwks"]
    assert [k["kid"] for k in served] == ["ec-sig", "rsa-enc"]  # oct key dropped
    for key in served:
        assert not PRIVATE_JWK_MEMBERS & set(key), key
    assert served[0]["use"] == "sig" and served[0]["alg"] == "ES256"
    assert served[1]["use"] == "enc" and served[1]["alg"] == "RSA-OAEP"
    assert {"x", "y", "crv"} <= set(served[0])
    assert {"n", "e"} <= set(served[1])


def test_jar_issuer_metadata_does_not_mutate_config():
    jwks = _private_jwks()
    handler = _handler(jwks)
    handler.endpoint(Context())
    assert "d" in handler.config["metadata_jwks"][0]
