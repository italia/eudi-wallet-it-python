from cryptojwt.jwk.ec import new_ec_key
from cryptojwt.jwk.rsa import new_rsa_key

from pyeudiw.jwk.public import (
    PRIVATE_JWK_MEMBERS,
    public_jwk,
    public_jwks,
    sanitize_jwks_for_publication,
    sanitize_metadata_jwks,
)


def _private_jwks() -> list[dict]:
    ec = new_ec_key(crv="P-256").serialize(private=True)
    ec.update({"kid": "ec-sig", "use": "sig", "alg": "ES256"})
    rsa = new_rsa_key(key_size=2048).serialize(private=True)
    rsa.update({"kid": "rsa-enc", "use": "enc", "alg": "RSA-OAEP"})
    oct_key = {"kty": "oct", "k": "c2VjcmV0", "kid": "sym"}
    return [ec, rsa, oct_key]


def test_public_jwk_strips_private_members_and_keeps_use_alg():
    jwks = _private_jwks()
    pub = public_jwk(jwks[0])
    assert pub is not None
    assert not PRIVATE_JWK_MEMBERS & set(pub)
    assert pub["use"] == "sig" and pub["alg"] == "ES256"
    assert {"x", "y", "crv"} <= set(pub)


def test_public_jwk_drops_oct():
    assert public_jwk({"kty": "oct", "k": "c2VjcmV0", "kid": "sym"}) is None


def test_public_jwks_filters_oct_and_strips_private():
    served = public_jwks(_private_jwks())
    assert [k["kid"] for k in served] == ["ec-sig", "rsa-enc"]
    for key in served:
        assert not PRIVATE_JWK_MEMBERS & set(key)


def test_sanitize_jwks_preserves_list_and_dict_shapes():
    private = _private_jwks()
    as_list = sanitize_jwks_for_publication(private)
    assert isinstance(as_list, list)
    assert [k["kid"] for k in as_list] == ["ec-sig", "rsa-enc"]

    as_dict = sanitize_jwks_for_publication({"keys": private})
    assert as_dict == {"keys": as_list}


def test_sanitize_metadata_jwks_normalizes_list_and_sanitizes_dict():
    private = _private_jwks()
    metadata = {
        "openid_credential_issuer": {"jwks": private, "credential_issuer": "https://x"},
        "oauth_authorization_server": {
            "jwks": {"keys": private},
            "issuer": "https://x",
        },
    }
    out = sanitize_metadata_jwks(metadata)
    assert out["openid_credential_issuer"]["jwks"] == {
        "keys": public_jwks(private)
    }
    assert out["oauth_authorization_server"]["jwks"] == {
        "keys": public_jwks(private)
    }
    # input not mutated
    assert "d" in metadata["openid_credential_issuer"]["jwks"][0]
