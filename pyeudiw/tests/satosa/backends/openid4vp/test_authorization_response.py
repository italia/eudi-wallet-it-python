import json

import pytest
from cryptojwt.jwk.rsa import new_rsa_key
from satosa.context import Context

from pyeudiw.jwk import JWK

from pyeudiw.jwt.jwe_helper import JWEHelper
from pyeudiw.jwt.jws_helper import JWSHelper
from pyeudiw.satosa.backends.openid4vp.authorization_response import (
    DirectPostJwtJweParser,
    DirectPostParser,
    detect_response_mode,
    normalize_jsonstring_to_string,
)
from pyeudiw.satosa.backends.openid4vp.exceptions import (
    AuthRespParsingException,
    AuthRespValidationException,
)
from pyeudiw.tests.settings import CONFIG


def _encrypt(helper, data):
    return helper.encrypt(data, alg="ECDH-ES", enc="A256GCM")


@pytest.fixture
def jwe_helper():
    key = JWK(key_type="EC", ec_crv="P-256")
    private_jwk = dict(key.jwk)
    private_jwk["use"] = "enc"
    private_jwk["alg"] = "ECDH-ES"
    return JWEHelper(private_jwk)


@pytest.fixture
def jws_helper():
    private_key = new_rsa_key()
    jws_helper = JWSHelper(private_key)
    return jws_helper


def test_direct_post_parser_good_case():
    parser = DirectPostParser()

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    # case 0: vp_token is dict (DCQL flow)
    ctx.request = {
        "vp_token": json.dumps(vp_token),
        "state": state,
    }

    resp = parser.parse_and_validate(ctx)
    assert resp.vp_token == vp_token
    assert resp.state == state

    # case 1: vp_token as parsed dict (when framework parses form)
    ctx.request = {"vp_token": vp_token, "state": state}
    resp = parser.parse_and_validate(ctx)
    assert resp.vp_token == vp_token
    assert resp.state == state


def test_direct_post_parser_without_content_type_header():
    """http_headers present but without HTTP_CONTENT_TYPE (e.g. uWSGI
    --http-socket behind a plain HTTP proxy): must not raise KeyError."""
    parser = DirectPostParser()

    ctx = Context()
    ctx.request_method = "POST"
    ctx.http_headers = {"HTTP_HOST": "verifier.example.org", "REMOTE_ADDR": "127.0.0.1"}
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    ctx.request = {"vp_token": json.dumps(vp_token), "state": "123456"}

    resp = parser.parse_and_validate(ctx)
    assert resp.vp_token == vp_token
    assert resp.state == "123456"


def test_direct_post_parser_rejects_wrong_content_type():
    parser = DirectPostParser()

    ctx = Context()
    ctx.request_method = "POST"
    ctx.http_headers = {"HTTP_CONTENT_TYPE": "application/json"}
    ctx.request = {"vp_token": "x", "state": "123456"}

    with pytest.raises(AuthRespParsingException):
        parser.parse_and_validate(ctx)


def test_direct_post_response_bad_parse_case():
    # case 0: bad method
    parser = DirectPostParser()

    ctx = Context()
    ctx.request_method = "GET"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    ctx.qs_params = {
        "vp_token": json.dumps(vp_token),
        "state": state,
    }

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted a GET request when only POST can be accepted"
    except AuthRespParsingException:
        assert True
    except AuthRespValidationException as e:
        assert False, f"obtained unexpected validation exception: {e}"

    # case 1: bad shape
    ctx = Context()
    ctx.request_method = "POST"
    ctx.request = {
        "bad_param_name": "bad parameter value",
    }

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted an direct post with invalid parameters"
    except AuthRespParsingException:
        assert True
    except AuthRespValidationException as e:
        assert False, f"obtained unexpected validation exception: {e}"


def test_direct_post_jwt_jwe_parser_good_case(jwe_helper, jws_helper):

    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"

    data = {"vp_token": vp_token, "state": state}
    ctx.request = {"response": _encrypt(jwe_helper, data)}

    resp = parser.parse_and_validate(ctx)
    assert resp.vp_token == vp_token
    assert resp.state == state


def test_direct_post_jwt_jwe_parser_bad_parse_case(jwe_helper, jws_helper):
    # case 0: bad method
    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    ctx = Context()
    ctx.request_method = "GET"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    ctx.qs_params = {
        "response": _encrypt(jwe_helper, {"vp_token": vp_token, "state": state})
    }

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted a GET request when only POST can be accepted"
    except AuthRespParsingException:
        assert True
    except AuthRespValidationException as e:
        assert False, f"obtained unexpected validation exception: {e}"

    # case 1: bad shape
    ctx = Context()
    ctx.request_method = "POST"
    ctx.request = {
        "response": _encrypt(jwe_helper, {"bad_param_name": "bad parameter value"}),
    }

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted an direct post with invalid parameters"
    except AuthRespParsingException:
        assert True
    except AuthRespValidationException as e:
        assert False, f"obtained unexpected validation exception: {e}"


def test_direct_post_jwt_jwe_parser_bad_validation_case(jwe_helper, jws_helper):
    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    wrong_public_key = {
        "kid": "ybmSufrnl3Cu6OrNcsOF_g95g5zShf2aKpg59PMcMm8",
        "e": "AQAB",
        "kty": "RSA",
        "n": "sCLDmvDKr4y7EHLf4TbjNqa3_p4GnTLqPXdvi0ce2BW2NIK1vYtz9uk8oIlResIWJk1T59LAS8YGF5BLkjLLSyMjrhHySoyRDrBEk_cz-F3Mabc7x-5GDAbxvFDZKQ2n5UVQUWgboFISGp2zpmrYzvewv2WCxZ4a3mS6kwAvjl_S9kahD-SFjiNyHsSaA0lDrF5xQpT2MaMha0dPwgNrChCcG4TTG5YBy4zgktlfA9GRnrEKUJioiKYapMAotziNRBoH128CJGAdMxaO5SVYC0PVLnmKd3cv4bPqGYMRszI6x3i5YUTLk8HwWPL9SUV25pAFp_nDRlgQTdvxssClhZ8VbMZQ3x2I738ixGud_1ggBVFTGDDGDQem4jOz6AsPBVrwtwWStVpA5V5FyEhbgZmE7Orb0cNsmIBjVIPBuFtLBmSELAiJ_WK7ajo3xKtIMTFB-JVX1PVawZOkUzS94BnJ0i7RGc4uzZBhhiOWxBHQGIFhfJnD1OggXnHkVYRn",
        "use": "enc",
    }
    wrong_helper = JWEHelper(wrong_public_key)

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    data = {"vp_token": vp_token, "state": state}
    ctx.request = {"response": wrong_helper.encrypt(data)}

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted an direct post with wrong encryption"
    except AuthRespParsingException as e:
        assert False, f"obtained unexpected parsing exception: {e}"
    except AuthRespValidationException:
        assert True


def test_direct_post_jwt_rejects_rsa_oaep(jwe_helper, jws_helper):
    sample_algs = CONFIG["jwt"].get("enc_alg_supported", [])
    assert "RSA-OAEP" not in sample_algs

    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        sample_algs,
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    rsa_key = new_rsa_key()
    rsa_helper = JWEHelper(rsa_key)
    ctx = Context()
    ctx.request_method = "POST"
    data = {"vp_token": {"claim": "value"}, "state": "123456"}
    ctx.request = {
        "response": rsa_helper.encrypt(data, alg="RSA-OAEP", enc="A256GCM")
    }

    with pytest.raises(AuthRespValidationException):
        parser.parse_and_validate(ctx)


def test_normalize_json_string():
    s = "asd"
    assert s == normalize_jsonstring_to_string(s)
    assert s == normalize_jsonstring_to_string(f'"{s}"')

    sl = ["asd", "fgh"]
    assert sl == normalize_jsonstring_to_string(sl)
    assert sl == normalize_jsonstring_to_string([f'"{sl[0]}"', f'"{sl[1]}"'])


def test_direct_post_jwt_jws_parser_good_case(jwe_helper, jws_helper):
    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"

    data = {"vp_token": vp_token, "state": state}
    ctx.request = {"response": jws_helper.sign(data)}

    with pytest.raises(AuthRespValidationException):
        parser.parse_and_validate(ctx)


def test_direct_post_is_detected():
    ctx = Context()
    ctx.request = {"vp_token": "token", "state": "123456"}
    assert detect_response_mode(ctx) == "direct_post"


def test_direct_post_jwt_jws_parser_bad_parse_case(jwe_helper, jws_helper):
    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    wrong_public_key = new_rsa_key()
    wrong_helper = JWSHelper(wrong_public_key)

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    data = {"vp_token": vp_token, "state": state}
    ctx.request = {"response": wrong_helper.sign(data)}

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted a signed JWT"
    except AuthRespValidationException:
        assert True


def test_direct_post_jwt_jws_parser_bad_validation_case(jwe_helper, jws_helper):
    parser = DirectPostJwtJweParser(
        jwe_helper,
        jws_helper,
        CONFIG["jwt"].get("enc_alg_supported", []),
        CONFIG["jwt"].get("enc_enc_supported", []),
    )

    ctx = Context()
    ctx.request_method = "POST"
    vp_token = {"personal id data": ["qwe.rty.uio~asd.fgh.jkl"]}
    state = "123456"
    data = {"vp_token": vp_token, "state": state}
    ctx.request = {"response": jws_helper.sign(data)[:-1]}  # tamper with the signature

    try:
        parser.parse_and_validate(ctx)
        assert False, "accepted a signed JWT"
    except AuthRespValidationException:
        assert True
