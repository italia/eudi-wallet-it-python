import binascii
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import cbor2
import pycose.algorithms
import pytest
from cryptography.hazmat.primitives import serialization
from pycose.headers import Algorithm
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.messages import Sign1Message
from pymdoccbor.mdoc.issuer import MdocCborIssuer
from pymdoccbor.mdoc.verifier import MdocCbor
from requests import Response

from pyeudiw.jwk.parse import parse_certificate
from pyeudiw.satosa.backends.openid4vp.authorization_request import (
    jwk_thumbprint_sha256,
)
from pyeudiw.satosa.backends.openid4vp.exceptions import (
    MdocCborValidationError,
    VPRevoked,
)
from pyeudiw.satosa.backends.openid4vp.vp_mdoc_cbor import (
    VpMDocCbor,
    build_openid4vp_session_transcript,
    openid4vp_handover_info_hash,
)

ISSUER_PKEY = {
    "KTY": "EC2",
    "CURVE": "P_256",
    "ALG": "ES256",
    "D": b"<\xe5\xbc;\x08\xadF\x1d\xc5\x0czR'T&\xbb\x91\xac\x84\xdc\x9ce\xbf\x0b,\x00\xcb\xdd\xbf\xec\xa2\xa5",
    "KID": b"demo-kid",
}

PID_DATA = {
    "eu.europa.ec.eudiw.pid.1": {
        "family_name": "Raffaello",
        "given_name": "Mascetti",
        "birth_date": "1922-03-13",
        "birth_place": "Rome",
        "birth_country": "IT",
    },
    "eu.europa.ec.eudiw.pid.it.1": {"tax_id_code": "TINIT-XXXXXXXXXXXXXXX"},
}

VERIFIER_ID = "https://example.com/"
VERIFIER_NONCE = "1234567890"
RESPONSE_URI = "https://example.com/response"


def _device_key_pair():
    private = EC2Key.generate_key(crv=P256)
    public = {1: 2, -1: 1, -2: private.x, -3: private.y}
    return private, public


def _cert_info(san_url: str = "https://credential-issuer.example.org") -> dict:
    return {
        "country_name": "US",
        "state_or_province_name": "California",
        "locality_name": "San Francisco",
        "organization_name": "Micov",
        "common_name": "My Company",
        "not_valid_before": datetime.now(timezone.utc) - timedelta(days=1),
        "not_valid_after": datetime.now(timezone.utc) + timedelta(days=10),
        "san_url": san_url,
    }


def _attach_device_signed(
    signed: dict,
    device_private_key: EC2Key,
    *,
    verifier_id: str = VERIFIER_ID,
    verifier_nonce: str = VERIFIER_NONCE,
    response_uri: str = RESPONSE_URI,
    jwk_thumbprint: bytes | None = None,
) -> str:
    session_transcript = build_openid4vp_session_transcript(
        verifier_id, verifier_nonce, jwk_thumbprint, response_uri
    )
    device_ns = cbor2.CBORTag(24, cbor2.dumps({}))
    doctype = signed["documents"][0]["docType"]
    payload = cbor2.dumps(
        cbor2.CBORTag(
            24,
            cbor2.dumps(
                ["DeviceAuthentication", session_transcript, doctype, device_ns]
            ),
        )
    )
    msg = Sign1Message(phdr={Algorithm: pycose.algorithms.Es256}, payload=payload)
    msg.key = device_private_key
    cose_obj = list(cbor2.loads(msg.encode(tag=False, sign=True)))
    cose_obj[2] = None
    signed["documents"][0]["deviceSigned"] = {
        "nameSpaces": device_ns,
        "deviceAuth": {"deviceSignature": cose_obj},
    }
    return binascii.hexlify(cbor2.dumps(signed, canonical=True)).decode()


def issue_mdoc_cbor(
    status_list: bool = False,
    idx: int = 1,
    *,
    with_device_auth: bool = True,
    issuer_private_key: dict | None = None,
    san_url: str = "https://credential-issuer.example.org",
    claims: dict | None = None,
    device_private_key: EC2Key | None = None,
    verifier_id: str = VERIFIER_ID,
    verifier_nonce: str = VERIFIER_NONCE,
    response_uri: str = RESPONSE_URI,
    jwk_thumbprint: bytes | None = None,
):
    status = None
    if status_list:
        status = {
            "status_list": {"idx": idx, "uri": "https://example.com/statuslists/1"}
        }

    if device_private_key is None:
        device_private_key, device_public = _device_key_pair()
    else:
        device_public = {
            1: 2,
            -1: 1,
            -2: device_private_key.x,
            -3: device_private_key.y,
        }

    mdoci = MdocCborIssuer(
        private_key=issuer_private_key or ISSUER_PKEY,
        alg="ES256",
        cert_info=_cert_info(san_url),
    )
    mdoci.new(
        doctype="eu.europa.ec.eudiw.pid.1",
        data=claims or PID_DATA,
        validity={"issuance_date": "2024-12-31", "expiry_date": "2050-12-31"},
        revocation=status,
        devicekeyinfo=device_public,
    )

    if not with_device_auth:
        return mdoci.dumps().decode(), device_private_key

    token = _attach_device_signed(
        mdoci.signed,
        device_private_key,
        verifier_id=verifier_id,
        verifier_nonce=verifier_nonce,
        response_uri=response_uri,
        jwk_thumbprint=jwk_thumbprint,
    )
    return token, device_private_key


def _leaf_jwk_from_token(token: str) -> dict:
    mdoc = MdocCbor()
    mdoc.loads(token)
    mdoc.verify(allow_untrusted_issuer=True)
    x5c = [
        cert.public_bytes(encoding=serialization.Encoding.PEM).decode()
        for cert in mdoc.documents[0].issuersigned.issuer_auth.x509_certificates
    ]
    return parse_certificate(x5c[0]).as_dict()


def _trust_evaluator_returning_leaf(token: str) -> MagicMock:
    trust = MagicMock()
    trust.get_public_keys.return_value = [_leaf_jwk_from_token(token)]
    return trust


def _trust_evaluator_returning_other_key() -> MagicMock:
    other = EC2Key.generate_key(crv=P256)
    trust = MagicMock()
    trust.get_public_keys.return_value = [
        {
            "kty": "EC",
            "crv": "P-256",
            "x": binascii.b2a_base64(other.x, newline=False)
            .decode()
            .rstrip("=")
            .replace("+", "-")
            .replace("/", "_"),
            "y": binascii.b2a_base64(other.y, newline=False)
            .decode()
            .rstrip("=")
            .replace("+", "-")
            .replace("/", "_"),
        }
    ]
    return trust


resp = Response()
resp.status_code = 200
resp.headers.update({"Content-Type": "application/statuslist+cwt"})
resp._content = b"d2845820a2012610781a6170706c69636174696f6e2f7374617475736c6973742b637774a1044231325850a502782168747470733a2f2f6578616d706c652e636f6d2f7374617475736c697374732f31061a648c5bea041a8898dfea19fffe19a8c019fffda2646269747301636c73744a78dadbb918000217015d584027d5535dfe0a33291cc9bfb41053ad2493c49d1ee4635e12548a79bac92916845fee76799c42762f928441c5c344e3612381e0cf88f2f160b3e1f97728ec8403"

mock_staus_list_endpoint = patch(
    "pyeudiw.status_list.helper.http_get_sync",
    return_value=[resp],
)


def test_handler_initialization():
    ps = VpMDocCbor(trust_evaluator=MagicMock())
    assert isinstance(ps, VpMDocCbor)


def test_handler_correct_parsing():
    vp_token, _ = issue_mdoc_cbor(with_device_auth=False)
    parsed_tokens = VpMDocCbor(trust_evaluator=MagicMock()).parse(vp_token)

    assert parsed_tokens["doctype"] == "eu.europa.ec.eudiw.pid.1"
    expected_birth_date = (date(1922, 3, 13), "1922-03-13")
    assert parsed_tokens["eu.europa.ec.eudiw.pid.1"]["family_name"] == "Raffaello"
    assert parsed_tokens["eu.europa.ec.eudiw.pid.1"]["given_name"] == "Mascetti"
    assert (
        parsed_tokens["eu.europa.ec.eudiw.pid.1"]["birth_date"] in expected_birth_date
    )
    assert parsed_tokens["eu.europa.ec.eudiw.pid.1"]["birth_place"] == "Rome"
    assert parsed_tokens["eu.europa.ec.eudiw.pid.1"]["birth_country"] == "IT"
    assert parsed_tokens["eu.europa.ec.eudiw.pid.it.1"] == {
        "tax_id_code": "TINIT-XXXXXXXXXXXXXXX"
    }


def test_handler_correct_validation():
    vp_token, _ = issue_mdoc_cbor()
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    with pytest.raises(VPRevoked, match="credential status list is missing"):
        ps.validate(
            vp_token,
            VERIFIER_ID,
            VERIFIER_NONCE,
            response_uri=RESPONSE_URI,
        )


def test_short_lived_mdoc_without_status_accepted(monkeypatch):
    from pymdoccbor import settings as pymdoccbor_settings

    # validUntil = signing time + 1 hour: short-lived, status not required.
    monkeypatch.setattr(pymdoccbor_settings, "PYMDOC_EXP_DELTA_HOURS", 1)
    vp_token, _ = issue_mdoc_cbor()
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    ps.validate(
        vp_token,
        VERIFIER_ID,
        VERIFIER_NONCE,
        response_uri=RESPONSE_URI,
    )


def test_openid4vp_handover_matches_spec_example():
    public_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": "DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0",
        "y": "XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc",
        "use": "enc",
        "alg": "ECDH-ES",
        "kid": "1",
    }
    digest = openid4vp_handover_info_hash(
        "x509_san_dns:example.com",
        "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
        jwk_thumbprint_sha256(public_jwk),
        "https://example.com/response",
    )
    assert (
        digest.hex()
        == "048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
    )


def test_handler_correct_validation_with_status_list():
    vp_token, _ = issue_mdoc_cbor(status_list=True)
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    mock_staus_list_endpoint.start()
    try:
        ps.validate(
            vp_token,
            VERIFIER_ID,
            VERIFIER_NONCE,
            response_uri=RESPONSE_URI,
        )
    finally:
        mock_staus_list_endpoint.stop()


def test_handler_correct_validation_with_status_list_revoked():
    vp_token, _ = issue_mdoc_cbor(status_list=True, idx=0)
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    mock_staus_list_endpoint.start()
    try:
        with pytest.raises(VPRevoked, match="Status list indicates that the token is revoked"):
            ps.validate(
                vp_token,
                VERIFIER_ID,
                VERIFIER_NONCE,
                response_uri=RESPONSE_URI,
            )
    finally:
        mock_staus_list_endpoint.stop()


def test_rejects_missing_device_auth():
    vp_token, _ = issue_mdoc_cbor(status_list=True, with_device_auth=False)
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    mock_staus_list_endpoint.start()
    try:
        with pytest.raises(MdocCborValidationError, match="deviceSigned is required"):
            ps.validate(
                vp_token,
                VERIFIER_ID,
                VERIFIER_NONCE,
                response_uri=RESPONSE_URI,
            )
    finally:
        mock_staus_list_endpoint.stop()


def test_rejects_device_auth_for_other_nonce():
    vp_token, _ = issue_mdoc_cbor(status_list=True, verifier_nonce="original-nonce")
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))

    mock_staus_list_endpoint.start()
    try:
        with pytest.raises(MdocCborValidationError, match="DeviceAuth signature is invalid"):
            ps.validate(
                vp_token,
                VERIFIER_ID,
                "attacker-nonce",
                response_uri=RESPONSE_URI,
            )
    finally:
        mock_staus_list_endpoint.stop()


def test_rejects_mdoc_when_leaf_key_not_among_trusted_keys():
    """Federation/direct-trust fall-through returning another issuer key must not accept the mdoc."""
    mallory_priv = EC2Key.generate_key(crv=P256)
    mallory_issuer = {
        "KTY": "EC2",
        "CURVE": "P_256",
        "ALG": "ES256",
        "D": mallory_priv.d,
        "KID": b"mallory-iss",
    }
    vp_token, _ = issue_mdoc_cbor(
        status_list=True,
        issuer_private_key=mallory_issuer,
        claims={
            "eu.europa.ec.eudiw.pid.1": {"given_name": "Mallory-as-anyone"},
            "eu.europa.ec.eudiw.pid.it.1": {"tax_id_code": "TINIT-FORGED000000000"},
        },
    )
    # Trust evaluator returns a trusted issuer key that is not Mallory's leaf.
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_other_key())

    mock_staus_list_endpoint.start()
    try:
        with pytest.raises(
            MdocCborValidationError,
            match="mdoc issuer authentication key is not among trusted issuer keys",
        ):
            ps.validate(
                vp_token,
                VERIFIER_ID,
                VERIFIER_NONCE,
                response_uri=RESPONSE_URI,
            )
    finally:
        mock_staus_list_endpoint.stop()


def test_rejects_presentation_without_response_uri():
    vp_token, _ = issue_mdoc_cbor(status_list=True)
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token))
    with pytest.raises(MdocCborValidationError, match="response_uri is required"):
        ps.validate(vp_token, VERIFIER_ID, VERIFIER_NONCE)


def test_accepts_base64url_device_response():
    import base64

    vp_token_hex, _ = issue_mdoc_cbor(status_list=True)
    vp_token_b64 = base64.urlsafe_b64encode(binascii.unhexlify(vp_token_hex)).decode().rstrip("=")
    ps = VpMDocCbor(trust_evaluator=_trust_evaluator_returning_leaf(vp_token_hex))

    mock_staus_list_endpoint.start()
    try:
        ps.validate(
            vp_token_b64,
            VERIFIER_ID,
            VERIFIER_NONCE,
            response_uri=RESPONSE_URI,
        )
    finally:
        mock_staus_list_endpoint.stop()
