import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptojwt.jwk.ec import ECKey

import pyeudiw.tests.x509.test_x509 as test_x509
from pyeudiw.jwk.parse import parse_certificate
from pyeudiw.jwt.jws_helper import DEFAULT_SIG_KTY_MAP, JWSHelper
from pyeudiw.jwt.utils import decode_jwt_header
from pyeudiw.sd_jwt.common import SDObj
from pyeudiw.sd_jwt.holder import SDJWTHolder
from pyeudiw.sd_jwt.issuer import SDJWTIssuer
from pyeudiw.sd_jwt.vc_verifier import SdJwtVcVerificationOptions, SdJwtVcVerifier
from pyeudiw.tools.utils import exp_from_now, iat_now
from pyeudiw.x509.verify import DER_cert_to_B64DER_cert


def _ec_private_jwk(private_key, *, with_kid: bool = True) -> dict:
    key = ECKey()
    key.load_key(private_key)
    if with_kid:
        key.kid = "issuer-key"
    jwk = key.serialize(private=True)
    if not with_kid:
        jwk.pop("kid", None)
    return jwk


def _issue_sd_jwt(
    issuer_private_jwk: dict,
    *,
    extra_header_parameters: dict | None = None,
    holder_jwk: dict | None = None,
) -> str:
    claims = {
        "iss": "https://issuer.example.org",
        "iat": iat_now(),
        "exp": exp_from_now(60),
        SDObj("given_name"): "Mario",
        SDObj("family_name"): "Rossi",
    }
    headers = {"typ": "dc+sd-jwt"}
    if extra_header_parameters:
        headers.update(extra_header_parameters)
    return SDJWTIssuer(
        user_claims=claims,
        issuer_keys=[issuer_private_jwk],
        holder_key=holder_jwk,
        add_decoy_claims=False,
        extra_header_parameters=headers,
    ).sd_jwt_issuance


def _holder_jwk() -> dict:
    key = ECKey()
    key.load_key(ec.generate_private_key(ec.SECP256R1()))
    key.kid = "holder-key"
    return key.serialize(private=True)


@pytest.fixture
def kid_issuance():
    private_key = ec.generate_private_key(ec.SECP256R1())
    issuer_jwk = _ec_private_jwk(private_key, with_kid=True)
    token = _issue_sd_jwt(issuer_jwk)
    public = {k: v for k, v in issuer_jwk.items() if k != "d"}
    return token, public


@pytest.fixture
def x5c_issuance_without_kid():
    private_key = ec.generate_private_key(ec.SECP256R1())
    chain = test_x509.gen_chain(leaf_private_key=private_key)
    x5c = [DER_cert_to_B64DER_cert(cert) for cert in chain[:-1]]
    issuer_jwk = _ec_private_jwk(private_key, with_kid=False)

    claims = {
        "iss": "https://issuer.example.org",
        "iat": iat_now(),
        "exp": exp_from_now(60),
        SDObj("given_name"): "Mario",
        SDObj("family_name"): "Rossi",
    }
    issuer = SDJWTIssuer(
        user_claims=claims,
        issuer_keys=[issuer_jwk],
        add_decoy_claims=False,
        extra_header_parameters={"typ": "dc+sd-jwt", "x5c": x5c},
    )
    # Force issuance without kid (Credo-TS shaped header).
    signed = JWSHelper(issuer_jwk).sign(
        issuer.sd_jwt_payload,
        protected={"alg": "ES256", "typ": "dc+sd-jwt", "x5c": x5c},
        kid_in_header=False,
    )
    sep = "~"
    token = sep.join([signed] + [d.b64 for d in issuer.ii_disclosures] + [""])
    assert "kid" not in decode_jwt_header(token)

    trusted = parse_certificate(chain[0]).as_public_dict()
    trusted.pop("kid", None)
    return token, trusted


def test_verify_with_kid_and_jwks(kid_issuance):
    token, public = kid_issuance
    claims = SdJwtVcVerifier(issuer_jwks=[public]).verify(token)
    assert claims["given_name"] == "Mario"
    assert claims["family_name"] == "Rossi"
    assert claims["iss"] == "https://issuer.example.org"


def test_verify_x5c_without_kid_against_jwks(x5c_issuance_without_kid):
    token, trusted = x5c_issuance_without_kid
    assert "kid" not in decode_jwt_header(token)
    claims = SdJwtVcVerifier(issuer_jwks=[trusted]).verify(token)
    assert claims["given_name"] == "Mario"


def test_require_kid_rejects_missing_kid(x5c_issuance_without_kid):
    token, trusted = x5c_issuance_without_kid
    verifier = SdJwtVcVerifier(
        issuer_jwks=[trusted],
        options=SdJwtVcVerificationOptions(require_kid=True),
    )
    with pytest.raises(ValueError, match=r"\[kid\]"):
        verifier.verify(token)


def test_require_x5c_rejects_missing_x5c(kid_issuance):
    token, public = kid_issuance
    verifier = SdJwtVcVerifier(
        issuer_jwks=[public],
        options=SdJwtVcVerificationOptions(require_x5c=True),
    )
    with pytest.raises(ValueError, match=r"\[x5c\]"):
        verifier.verify(token)


def test_unsupported_alg_rejected(kid_issuance):
    token, public = kid_issuance
    verifier = SdJwtVcVerifier(
        issuer_jwks=[public],
        options=SdJwtVcVerificationOptions(sig_algs=("ES512",)),
    )
    with pytest.raises(ValueError, match="Unsupported algorithm"):
        verifier.verify(token)


def test_constructor_requires_exactly_one_key_source(kid_issuance):
    _, public = kid_issuance
    with pytest.raises(ValueError, match="exactly one"):
        SdJwtVcVerifier()
    with pytest.raises(ValueError, match="exactly one"):
        SdJwtVcVerifier(issuer_jwks=[public], trust_evaluator=object())  # type: ignore[arg-type]


def test_challenge_requires_kb_jwt(kid_issuance):
    token, public = kid_issuance
    verifier = SdJwtVcVerifier(issuer_jwks=[public])
    with pytest.raises(ValueError, match="Key Binding"):
        verifier.verify(token, challenge={"aud": "rp.example.org", "nonce": "n1"})


def test_verify_with_key_binding():
    private_key = ec.generate_private_key(ec.SECP256R1())
    issuer_jwk = _ec_private_jwk(private_key, with_kid=True)
    holder = _holder_jwk()
    issuance = _issue_sd_jwt(issuer_jwk, holder_jwk=holder)

    aud = "https://rp.example.org"
    nonce = "nonce-1"
    sdjwt_holder = SDJWTHolder(issuance)
    sdjwt_holder.create_presentation(
        {"given_name": True, "family_name": True},
        nonce,
        aud,
        holder_key=holder,
        sign_alg=DEFAULT_SIG_KTY_MAP[holder["kty"]],
    )
    presentation = sdjwt_holder.sd_jwt_presentation

    public = {k: v for k, v in issuer_jwk.items() if k != "d"}
    claims = SdJwtVcVerifier(issuer_jwks=[public]).verify(
        presentation,
        challenge={"aud": aud, "nonce": nonce},
    )
    assert claims["given_name"] == "Mario"
    assert "cnf" in claims
