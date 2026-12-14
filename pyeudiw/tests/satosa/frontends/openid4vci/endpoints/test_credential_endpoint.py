import datetime
import json
import time
from copy import deepcopy
from unittest.mock import MagicMock, patch

import pytest
from cryptojwt import JWS
from cryptojwt.jwk.ec import new_ec_key
from cryptojwt.jwk.jwk import key_from_jwk_dict
from satosa.context import Context

from pyeudiw.jwk import JWK
from pyeudiw.jwt.jws_helper import JWSHelper
from pyeudiw.oauth2.dpop.issuer import DPoPIssuer
from pyeudiw.satosa.utils.validation import (
    AUTHORIZATION_HEADER,
    DPOP_HEADER,
)
from pyeudiw.satosa.frontends.openid4vci.endpoints.credential_endpoint import (
    CredentialHandler,
    _wallet_provider_attestation_keys,
)
from pyeudiw.satosa.frontends.openid4vci.models.auhtorization_detail import (
    OPEN_ID_CREDENTIAL_TYPE,
)
from pyeudiw.satosa.frontends.openid4vci.models.credential_endpoint_request import (
    JWT_PROOF_TYP,
)
from pyeudiw.storage.credential_entity import CredentialEntity
from pyeudiw.trust.exceptions import NoCriptographicMaterial
from pyeudiw.trust.model.trust_source import TrustEvaluationType
from pyeudiw.storage.user_entity import UserEntity
from pyeudiw.tests.satosa.frontends.openid4vci.endpoints.endpoints_test import (
    assert_invalid_request_application_json,
    do_test_invalid_content_type,
    do_test_invalid_oauth_client_attestation,
    do_test_invalid_request_method,
    do_test_missing_configurations_raises,
)
from pyeudiw.tests.satosa.frontends.openid4vci.mock_openid4vci import (
    BASE_PACKAGE,
    INVALID_ATTESTATION_HEADERS,
    INVALID_CONTENT_TYPES_NOT_APPLICATION_JSON,
    INVALID_METHOD_FOR_POST_REQ,
    JWS_HELPER_VERIFY_MODULE,
    MOCK_BASE_URL,
    MOCK_CREDENTIAL_CONFIGURATIONS,
    MOCK_INTERNAL_ATTRIBUTES,
    MOCK_NAME,
    MOCK_OPENID_CREDENTIAL_ISSUER_CONFIG,
    MOCK_PYEUDIW_FRONTEND_CONFIG,
    get_mocked_openid4vpi_entity,
    get_mocked_satosa_context,
    mock_deserialized_overridable,
)
from pyeudiw.tools.content_type import APPLICATION_JSON, HTTP_CONTENT_TYPE_HEADER

VALID_PROOFS = {"jwt": ["my_jwt"]}


@pytest.fixture
def valid_request_proof_jwt():
    return {
        "alg": "ES256",
        "typ": JWT_PROOF_TYP,
        "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
        "iss": "client123",
        "aud": "example.com/openid4vcimock",
        "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp()) + 30,
        "nonce": "random-nonce-abc123",
    }


@pytest.fixture
def request_without_open_id_credential():
    return {
        "credential_configuration_id": "example_configuration_id_456",
        "proofs": VALID_PROOFS,
    }


@pytest.fixture
def request_with_open_id_credential():
    return {
        "credential_identifier": "example_credential_id_123",
        "proofs": VALID_PROOFS,
    }


_CREDENTIAL_BASE_PATH = f"{BASE_PACKAGE}.endpoints.base_credential_endpoint"


@pytest.fixture
def credential_handler() -> CredentialHandler:
    with (
        patch(f"{_CREDENTIAL_BASE_PATH}.UserCredentialEngine") as user_cred_eng_class,
        patch(f"{_CREDENTIAL_BASE_PATH}.CombinedTrustEvaluator") as trust_evaluator,
    ):
        usc_mock_engine = MagicMock()
        usc_mock_engine.db_user_storage_engine = MagicMock()
        usc_mock_engine.db_credential_storage_engine = MagicMock()
        user_cred_eng_class.return_value = usc_mock_engine

        config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
        config["security"]["dpop_required"] = True

        handler = CredentialHandler(
            config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
        )
        handler.db_engine = MagicMock()
        handler.jws_helper = MagicMock()
        handler._trust_evaluator = trust_evaluator
        return handler


_ACCESS_TOKEN_JTI = "access-token-jti"


def _dpop_bound_headers() -> dict:
    """Build DPoP + Authorization headers with a DPoP-bound access token (RFC 9449).

    The access token carries ``cnf.jkt`` matching the DPoP key thumbprint, as
    required by DPoPVerifier's token binding check.
    """
    dpop_key = new_ec_key("P-256")
    dpop_pub = dpop_key.serialize(private=False)
    # JWK.thumbprint is already the base64url SHA-256 thumbprint as ASCII bytes.
    thumbprint = JWK(key=dpop_pub).thumbprint
    jkt = (
        thumbprint.decode("utf-8")
        if isinstance(thumbprint, (bytes, bytearray))
        else thumbprint
    )
    access_token = JWSHelper(dpop_key).sign(
        {"jti": _ACCESS_TOKEN_JTI, "cnf": {"jkt": jkt}},
        protected={"typ": "at+jwt"},
    )
    issuer = DPoPIssuer(
        htu="https://example.org/redirect",
        private_jwk=dpop_key,
        token=access_token,
    )
    return {
        DPOP_HEADER: issuer.proof,
        AUTHORIZATION_HEADER: f"DPoP {access_token}",
    }


@pytest.fixture
def context() -> Context:
    verifier = DPoPIssuer(
        htu="https://example.org/redirect",
        private_jwk=new_ec_key("P-256"),
        token="valid-token",
    )
    return get_mocked_satosa_context(
        content_type=APPLICATION_JSON,
        headers={"DPoP": verifier.proof, "Authorization": f"DPoP {verifier.token}"},
    )


@pytest.fixture
def dpop_context() -> Context:
    return get_mocked_satosa_context(
        content_type=APPLICATION_JSON,
        headers=_dpop_bound_headers(),
    )


def _mock_configurations(overrides=None):
    return mock_deserialized_overridable(MOCK_PYEUDIW_FRONTEND_CONFIG, overrides)


_removed_credential_specification_template = {
    k: v
    for k, v in deepcopy(MOCK_CREDENTIAL_CONFIGURATIONS).items()
    if k != "credential_specification"
}
_removed_credential_configurations_supported = {
    k: v
    for k, v in deepcopy(MOCK_OPENID_CREDENTIAL_ISSUER_CONFIG).items()
    if k != "credential_configurations_supported"
}


@pytest.mark.parametrize(
    "config, missing_fields",
    [
        (
            _mock_configurations(
                {
                    "credential_configurations": _removed_credential_specification_template
                }
            ),
            ["credential_configurations.credential_specification"],
        ),
        (
            _mock_configurations(
                {
                    "metadata": {
                        "openid_credential_issuer": _removed_credential_configurations_supported
                    }
                }
            ),
            ["metadata.openid_credential_issuer.credential_configurations_supported"],
        ),
    ],
)
def test_missing_configurations_raises(config, missing_fields):
    do_test_missing_configurations_raises(CredentialHandler, config, missing_fields)


@pytest.mark.parametrize("method", INVALID_METHOD_FOR_POST_REQ)
def test_invalid_request_method(credential_handler, context, method):
    do_test_invalid_request_method(credential_handler, context, method)


@pytest.mark.parametrize("content_type", INVALID_CONTENT_TYPES_NOT_APPLICATION_JSON)
def test_invalid_content_type(credential_handler, context, content_type):
    do_test_invalid_content_type(credential_handler, context, content_type)


@pytest.mark.parametrize("headers", INVALID_ATTESTATION_HEADERS)
def test_invalid_oauth_client_attestation(credential_handler, headers):
    headers[HTTP_CONTENT_TYPE_HEADER] = APPLICATION_JSON
    do_test_invalid_oauth_client_attestation(credential_handler, headers)


@pytest.mark.parametrize(
    "credential_configuration_id,credential_identifier,error_desc",
    [
        ("", "", "missing `credential_configuration_id` parameter"),
        (None, "", "missing `credential_configuration_id` parameter"),
        (" ", "", "missing `credential_configuration_id` parameter"),
        (
            "credential_configuration_id",
            "credential_identifier",
            "`credential_identifier` and `credential_configuration_id` both evaluated in `credential` endpoint",
        ),
    ],
)
def test_invalid_request_credential_id_without_openid_credential_in_auth_details(
    credential_handler,
    context,
    credential_configuration_id,
    credential_identifier,
    error_desc,
):
    credential_handler.db_engine.search_session_by_field.return_value = (
        get_mocked_openid4vpi_entity()
    )
    req = {"proofs": VALID_PROOFS}
    if credential_configuration_id:
        req["credential_configuration_id"] = credential_configuration_id
    if credential_identifier:
        req["credential_identifier"] = credential_identifier

    context.request = req

    assert_invalid_request_application_json(
        credential_handler.endpoint(context), error_desc
    )


@pytest.mark.parametrize(
    "credential_identifier,credential_configuration_id,error_desc",
    [
        ("", "", "missing `credential_identifier` parameter"),
        (None, "", "missing `credential_identifier` parameter"),
        (" ", "", "missing `credential_identifier` parameter"),
        (
            "cred1",
            "cred_config_id",
            "`credential_identifier` and `credential_configuration_id` both evaluated in `credential` endpoint",
        ),
        ("cred21", None, "invalid `credential_identifier` parameter"),
    ],
)
def test_invalid_request_credential_id_with_openid_credential_in_auth_details(
    credential_handler,
    context,
    credential_identifier,
    credential_configuration_id,
    error_desc,
):
    entity = deepcopy(get_mocked_openid4vpi_entity())
    entity["authorization_details"] = [
        {
            "type": OPEN_ID_CREDENTIAL_TYPE,
            "credential_configuration_id": "credential_configuration_id_test",
            "credential_identifiers": ["cred1", "cred2"],
        }
    ]
    credential_handler.db_engine.search_session_by_field.return_value = entity
    req = {"proofs": VALID_PROOFS}
    if credential_configuration_id:
        req["credential_configuration_id"] = credential_configuration_id
    if credential_identifier:
        req["credential_identifier"] = credential_identifier

    context.request = req

    assert_invalid_request_application_json(
        credential_handler.endpoint(context), error_desc
    )


@pytest.mark.parametrize(
    "value,error_desc",
    [
        ("", "invalid `proofs` parameter"),
        (None, "invalid `proofs` parameter"),
        ([], "missing `proofs.jwt` parameter"),
        ([""], "missing `proofs.jwt` parameter"),
        ([" "], "missing `proofs.jwt` parameter"),
    ],
)
def test_request_invalid_proofs_jwt(
    credential_handler, context, request_without_open_id_credential, value, error_desc
):
    req = deepcopy(request_without_open_id_credential)
    req["proofs"]["jwt"] = value
    context.request = req
    assert_invalid_request_application_json(
        credential_handler.endpoint(context), error_desc
    )


def test_proof_jwt_required_and_missing_raises_missing_proof_jwt_exception(
    credential_handler, dpop_context, request_without_open_id_credential
):
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["security"] = config.get("security", {}) | {
        "dpop_required": True,
        "proof_jwt_required": True,
    }
    with (
        patch(f"{_CREDENTIAL_BASE_PATH}.UserCredentialEngine"),
        patch(f"{_CREDENTIAL_BASE_PATH}.CombinedTrustEvaluator"),
    ):
        handler = CredentialHandler(
            config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
        )
        handler.db_engine = MagicMock()
        handler.db_engine.search_session_by_field.return_value = (
            get_mocked_openid4vpi_entity()
        )
    req = deepcopy(request_without_open_id_credential)
    del req["proofs"]
    dpop_context.request = req
    result = handler.endpoint(dpop_context)
    assert result.status == "400"
    response = json.loads(result.message)
    assert "missing proof jwt" in response.get("error_description", "").lower()


def test_legacy_proof_alone_is_rejected(
    credential_handler, dpop_context, request_without_open_id_credential
):
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["security"] = config.get("security", {}) | {
        "dpop_required": True,
        "proof_jwt_required": True,
    }
    with (
        patch(f"{_CREDENTIAL_BASE_PATH}.UserCredentialEngine"),
        patch(f"{_CREDENTIAL_BASE_PATH}.CombinedTrustEvaluator"),
    ):
        handler = CredentialHandler(
            config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
        )
        handler.db_engine = MagicMock()
        handler.db_engine.search_session_by_field.return_value = (
            get_mocked_openid4vpi_entity()
        )
    req = {
        "credential_configuration_id": "example_configuration_id_456",
        "proof": {"proof_type": "jwt", "jwt": "my_jwt"},
    }
    dpop_context.request = req
    result = handler.endpoint(dpop_context)
    assert result.status == "400"
    response = json.loads(result.message)
    assert "missing proof jwt" in response.get("error_description", "").lower()


def test_proof_jwt_not_required_and_missing_logs_debug(
    caplog, credential_handler, dpop_context, request_without_open_id_credential
):
    config = deepcopy(MOCK_PYEUDIW_FRONTEND_CONFIG)
    config["security"] = config.get("security", {}) | {
        "dpop_required": True,
        "proof_jwt_required": False,
    }
    with (
        patch(f"{_CREDENTIAL_BASE_PATH}.UserCredentialEngine") as user_cred_eng_class,
        patch(f"{_CREDENTIAL_BASE_PATH}.CombinedTrustEvaluator"),
    ):
        usc_mock_engine = MagicMock()
        usc_mock_engine.db_user_storage_engine = MagicMock()
        usc_mock_engine.db_credential_storage_engine = MagicMock()
        user_cred_eng_class.return_value = usc_mock_engine
        handler = CredentialHandler(
            config, MOCK_INTERNAL_ATTRIBUTES, MOCK_BASE_URL, MOCK_NAME
        )
        handler.db_engine = MagicMock()
        handler.db_engine.search_session_by_field.return_value = (
            get_mocked_openid4vpi_entity()
        )
    req = deepcopy(request_without_open_id_credential)
    del req["proofs"]
    dpop_context.request = req
    with caplog.at_level("DEBUG"):
        handler.endpoint(dpop_context)
    assert "Missing JWTProof since it is not configured" in caplog.text


@pytest.mark.parametrize(
    "value,error_desc",
    [
        (
            {
                "alg": "",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.alg` parameter",
        ),
        (
            {
                "alg": None,
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "invalid `alg` parameter",
        ),
        (
            {
                "alg": " ",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.alg` parameter",
        ),
        (
            {
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.alg` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.iss` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": None,
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "invalid `iss` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": " ",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.iss` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.iss` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "randomiss",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "invalid `proofs.jwt.iss` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.aud` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": None,
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "invalid `aud` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": " ",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.aud` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing `proofs.jwt.aud` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "randomaud",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "invalid `proofs.jwt.aud` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                - 30000,
                "nonce": "random-nonce-abc123",
            },
            "invalid `proofs.jwt.iat` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": None,
                "nonce": "random-nonce-abc123",
            },
            "invalid `iat` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": 0,
                "nonce": "random-nonce-abc123",
            },
            "invalid `proofs.jwt.iat` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "nonce": "random-nonce-abc123",
            },
            "invalid `proofs.jwt.iat` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "",
            },
            "missing `proofs.jwt.nonce` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": None,
            },
            "invalid `nonce` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": " ",
            },
            "missing `proofs.jwt.nonce` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
            },
            "missing `proofs.jwt.nonce` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-random-nonce-abc123",
            },
            "invalid `proofs.jwt.nonce` parameter",
        ),
        (
            {
                "alg": "ES256",
                "typ": JWT_PROOF_TYP,
                "jwk": '{"crv":"P-256","x":"abc","y":"def"}',
                "iss": "client123",
                "aud": "example.com/openid4vcimock",
                "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp())
                + 30,
                "nonce": "random-nonce-abc123",
            },
            "missing proofs.jwt.jwk kty",
        ),
    ],
)
def test_request_invalid_prof_jwt_decoded(
    credential_handler, context, request_without_open_id_credential, value, error_desc
):
    with patch(JWS_HELPER_VERIFY_MODULE, return_value=value):
        context.request = request_without_open_id_credential
        entity = deepcopy(get_mocked_openid4vpi_entity())
        entity["c_nonce"] = "random-nonce-abc123"
        credential_handler.db_engine.search_session_by_field.return_value = entity
        result = credential_handler.endpoint(context)
        assert_invalid_request_application_json(result, error_desc)


_USER_DOC_ID = "e133546a-6095-40f3-8489-5c1cfa25b3a6"


def side_effect_user_entity(fields) -> tuple[str, UserEntity]:
    if fields == {"fiscal_code": "RSSMRA80A01H501T"}:
        return _USER_DOC_ID, UserEntity(
            **{
                "name": "Mario",
                "surname": "Rossi",
                "fiscal_code": "RSSMRA80A01H501T",
                "dateOfBirth": "1980-01-01",
                "placeOfBirth": "Roma",
                "countyOfBirth": "IT",
                "mail": "mario.rossi@example.com",
            }
        )
    pytest.fail(f"Unexpected lookup fields: {fields}")


def side_effect_credential_entity(user_id) -> CredentialEntity:
    if user_id == _USER_DOC_ID:
        return CredentialEntity(
            **{
                "user_id": _USER_DOC_ID,
                "incremental_id": 1,
                "identifier": "dc_sd_jwt_mDL",
            }
        )
    pytest.fail(f"Unexpected user_id value: {user_id}")


def _build_proof_with_key_attestation(x5c: list[str] | None = None):
    """Build a real proof JWT carrying a key_attestation (WUA) in its header.

    Returns a tuple ``(proof_jwt, holder_thumbprint, wallet_provider_pub_jwk)``.
    """
    holder_key = new_ec_key(crv="P-256", use="sig", kid="holder", alg="ES256")
    holder_pub = holder_key.serialize(private=False)
    holder_thumb = key_from_jwk_dict(holder_pub).thumbprint("SHA-256").decode()

    wp_key = new_ec_key(crv="P-256", use="sig", kid="wp", alg="ES256")
    wp_pub = wp_key.serialize(private=False)

    wua_header = {"alg": "ES256", "typ": "key-attestation+jwt", "kid": wp_key.kid}
    if x5c is not None:
        wua_header["x5c"] = x5c
    wua = JWS(
        json.dumps({"iss": "https://wp.example.org", "attested_keys": [holder_pub]}),
        alg="ES256",
    ).sign_compact([wp_key], protected=wua_header)

    proof_header = {
        "alg": "ES256",
        "typ": JWT_PROOF_TYP,
        "jwk": holder_pub,
        "key_attestation": wua,
        "kid": holder_key.kid,
    }
    proof_payload = {
        "iss": holder_thumb,
        "aud": "example.com/openid4vcimock",
        "iat": int(datetime.datetime.now(datetime.timezone.utc).timestamp()),
        "nonce": "random-nonce-abc123",
    }
    proof_jwt = JWS(json.dumps(proof_payload), alg="ES256").sign_compact(
        [holder_key], protected=proof_header
    )
    return proof_jwt, holder_thumb, wp_pub


def test_request_without_open_id_credential_for_sd_jwt(credential_handler, dpop_context):
    proof_jwt, holder_thumb, wp_pub = _build_proof_with_key_attestation()

    dpop_context.request = {
        "credential_configuration_id": "dc_sd_jwt_mDL",
        "proofs": {"jwt": [proof_jwt]},
    }

    entity = deepcopy(get_mocked_openid4vpi_entity())
    entity["client_id"] = holder_thumb
    entity["c_nonce"] = "random-nonce-abc123"

    credential_handler.db_engine.search_session_by_field.return_value = entity
    credential_handler.db_engine.get.return_value = {
        "created_at": int(time.time() * 1000),
        "expires_in": 1_000_000,
    }
    credential_handler.db_engine.write.return_value = 1

    class _FederationHandler:
        authority_hints = ["http://trust-anchor.example.org:5002"]
        httpc_params = {"connection": {"ssl": False}}

    credential_handler._trust_evaluator.handlers = [_FederationHandler()]

    with (
        patch.object(
            CredentialHandler, "build_credential", return_value=["fake-credential"]
        ),
        patch(
            "pyeudiw.satosa.frontends.openid4vci.endpoints.credential_endpoint.validate_subject_trust_chain",
            return_value={
                "metadata": {"wallet_solution": {"jwks": {"keys": [wp_pub]}}}
            },
        ),
    ):
        result = credential_handler.endpoint(dpop_context)

    assert result.status == "200 OK"
    response = json.loads(result.message)
    assert response["credentials"] is not None
    assert isinstance(response["credentials"], list)
    assert len(response["credentials"]) == 1


class _AcceptingX509Handler:
    def __init__(self, public_jwk: dict):
        self.name = "X509Handler"
        self._public_jwk = public_jwk

    def get_handled_trust_material_name(self) -> str:
        return "x5c"

    def validate_trust_material(self, chain, trust_source):
        trust_source.add_trust_param(
            "x509",
            TrustEvaluationType(
                attribute_name="x5c",
                expiration_date=9999999999,
                jwks=[self._public_jwk],
                trust_handler_name=self.name,
                x5c=chain,
            ),
        )
        return True, trust_source


class _RejectingX509Handler:
    name = "X509Handler"

    def get_handled_trust_material_name(self) -> str:
        return "x5c"

    def validate_trust_material(self, chain, trust_source):
        return False, trust_source


def test_wallet_provider_keys_from_x5c_without_federation():
    wp_pub = new_ec_key(crv="P-256", use="sig", kid="wp", alg="ES256").serialize(
        private=False
    )
    evaluator = MagicMock()
    evaluator.handlers = [_AcceptingX509Handler(wp_pub)]

    keys = _wallet_provider_attestation_keys(
        "https://wp.example.org", evaluator, x5c=["leaf-cert"]
    )

    assert keys[0]["kid"] == wp_pub["kid"]


def test_wallet_provider_keys_use_federation_when_x5c_is_untrusted():
    wp_pub = new_ec_key(crv="P-256", use="sig", kid="wp", alg="ES256").serialize(
        private=False
    )

    class _FederationHandler:
        authority_hints = ["http://trust-anchor.example.org:5002"]
        httpc_params = {"connection": {"ssl": False}}

    evaluator = MagicMock()
    evaluator.handlers = [_RejectingX509Handler(), _FederationHandler()]

    with patch(
        "pyeudiw.satosa.frontends.openid4vci.endpoints.credential_endpoint.validate_subject_trust_chain",
        return_value={"metadata": {"wallet_solution": {"jwks": {"keys": [wp_pub]}}}},
    ):
        keys = _wallet_provider_attestation_keys(
            "https://wp.example.org", evaluator, x5c=["untrusted-cert"]
        )

    assert keys[0]["kid"] == wp_pub["kid"]


def test_wallet_provider_keys_missing_when_neither_framework_resolves():
    evaluator = MagicMock()
    evaluator.handlers = [_RejectingX509Handler()]

    with pytest.raises(NoCriptographicMaterial):
        _wallet_provider_attestation_keys(
            "https://wp.example.org", evaluator, x5c=["untrusted-cert"]
        )


def test_request_accepts_key_attestation_by_x5c(credential_handler, dpop_context):
    proof_jwt, holder_thumb, wp_pub = _build_proof_with_key_attestation(
        x5c=["leaf-cert"]
    )

    dpop_context.request = {
        "credential_configuration_id": "dc_sd_jwt_mDL",
        "proofs": {"jwt": [proof_jwt]},
    }

    entity = deepcopy(get_mocked_openid4vpi_entity())
    entity["client_id"] = holder_thumb
    entity["c_nonce"] = "random-nonce-abc123"

    credential_handler.db_engine.search_session_by_field.return_value = entity
    credential_handler.db_engine.get.return_value = {
        "created_at": int(time.time() * 1000),
        "expires_in": 1_000_000,
    }
    credential_handler.db_engine.write.return_value = 1
    credential_handler._trust_evaluator.handlers = [_AcceptingX509Handler(wp_pub)]

    with patch.object(
        CredentialHandler, "build_credential", return_value=["fake-credential"]
    ):
        result = credential_handler.endpoint(dpop_context)

    assert result.status == "200 OK"


# TODO: fix me
# def test_request_with_open_id_credential_for_sd_jwt(credential_handler, context, valid_request_proof_jwt):
#     context.request = {
#         "credential_identifier": "dc_sd_jwt_mDL",
#         "proofs": VALID_PROOFS
#     }
#     entity = deepcopy(get_mocked_openid4vpi_entity())
#     entity.authorization_details = [
#         {
#             "type": OPEN_ID_CREDENTIAL_TYPE,
#             "credential_configuration_id": "credential_configuration_id_test",
#             "credential_identifiers": ["cred1", "cred2", "example_credential_id_123"]
#         }
#     ]
#     _do_test_request_valid(credential_handler, context, valid_request_proof_jwt, entity)

# TODO: fix me
# def test_request_with_open_id_credential_for_mso_mdoc(credential_handler, context, valid_request_proof_jwt):
#     context.request = {
#         "credential_identifier": "mso_mdoc_mDL",
#         "proofs": VALID_PROOFS
#     }
#     entity = deepcopy(get_mocked_openid4vpi_entity())
#     entity.authorization_details = [
#         {
#             "type": OPEN_ID_CREDENTIAL_TYPE,
#             "credential_configuration_id": "credential_configuration_id_test",
#             "credential_identifiers": ["cred1", "cred2", "mso_mdoc_mDL"]
#         }
#     ]
#     _do_test_request_valid(credential_handler, context, valid_request_proof_jwt, entity)


def _do_test_request_valid(
    credential_handler, context, valid_request_proof_jwt, entity
):
    with patch(JWS_HELPER_VERIFY_MODULE, return_value=valid_request_proof_jwt):
        entity["c_nonce"] = "random-nonce-abc123"
        entity["attributes"] = {
            "name": ["Mario"],
            "surname": ["Rossi"],
            "fiscal_number": ["RSSMRA80A01H501T"],
            "birthdate": ["1980-01-01"],
            "place_of_birth": ["Roma"],
            "gender": ["M"],
        }
        db_user_mock = MagicMock()
        db_user_mock.get_by_fields.side_effect = side_effect_user_entity
        credential_handler._db_user_engine = db_user_mock

        db_credential_mock = MagicMock()
        db_credential_mock.get_credential_by_user_id.side_effect = (
            side_effect_credential_entity
        )
        credential_handler._db_credential_engine = db_credential_mock

        credential_handler.db_engine.search_session_by_field.return_value = entity
        result = credential_handler.endpoint(context)

        assert result.status == "200 OK"
        response = json.loads(result.message)
        assert response["credentials"] is not None
        assert isinstance(response["credentials"], list)
        assert len(response["credentials"]) == 1
