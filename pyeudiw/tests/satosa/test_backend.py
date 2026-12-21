import base64
import json
import unittest.mock
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest
from bs4 import BeautifulSoup
from cryptojwt.jws.jws import JWS
from pymdoccbor.mdoc.issuer import MdocCborIssuer
from satosa.context import Context
from satosa.internal import InternalData
from satosa.state import State

from pyeudiw.jwk import JWK
from pyeudiw.jwk.parse import parse_pem
from pyeudiw.jwk import JWK
from pyeudiw.jwt.jwe_helper import JWEHelper
from pyeudiw.jwt.jws_helper import DEFAULT_SIG_KTY_MAP, JWSHelper
from pyeudiw.jwt.utils import decode_jwt_header, decode_jwt_payload
from pyeudiw.oauth2.dpop.issuer import DPoPIssuer
from pyeudiw.satosa.backends.openid4vp.openid4vp import OpenID4VPBackend
from pyeudiw.satosa.utils.response import JsonResponse
from pyeudiw.sd_jwt.holder import SDJWTHolder
from pyeudiw.sd_jwt.issuer import SDJWTIssuer
from pyeudiw.sd_jwt.utils.yaml_specification import yaml_load_specification
from pyeudiw.storage.db_engine import DBEngine, TrustType
from pyeudiw.tests.federation.base import (
    EXP,
    NOW,
    leaf_cred,
    leaf_cred_jwk,
    leaf_wallet_jwk,
    ta_jwk,
    trust_chain_issuer,
    trust_chain_wallet,
)
from pyeudiw.tests.settings import (
    BACKEND_NAME,
    BASE_URL,
    CONFIG,
    CREDENTIAL_ISSUER_CONF,
    CREDENTIAL_ISSUER_ENTITY_ID,
    DEFAULT_X509_CHAIN,
    DEFAULT_X509_LEAF_JWK,
    INTERNAL_ATTRIBUTES,
    PRIVATE_JWK,
    WALLET_INSTANCE_ATTESTATION,
)
from pyeudiw.tools.utils import exp_from_now, iat_now
from pyeudiw.trust.model.trust_source import TrustEvaluationType, TrustSourceData
from pyeudiw.x509.verify import PEM_cert_to_B64DER_cert, to_pem_list

PKEY = {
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

mdoci = MdocCborIssuer(
    private_key=PKEY,
    alg="ES256",
    cert_info={
        "country_name": "US",
        "state_or_province_name": "California",
        "locality_name": "San Francisco",
        "organization_name": "Micov",
        "common_name": "My Company",
        "not_valid_before": datetime.now(timezone.utc) - timedelta(days=1),
        "not_valid_after": datetime.now(timezone.utc) + timedelta(days=10),
        "san_url": "https://credential-issuer.example.org",
    },
)


def issue_sd_jwt(
    specification: dict,
    settings: dict,
    issuer_key: JWK,
    holder_key: JWK,
    additional_headers: dict,
) -> dict:
    claims = {
        "iss": settings["issuer"],
        "iat": iat_now(),
        "exp": exp_from_now(settings["default_exp"]),
    }  # in seconds

    specification.update(claims)
    use_decoys = specification.get("add_decoy_claims", True)

    additional_headers["kid"] = issuer_key["kid"]

    sdjwt_at_issuer = SDJWTIssuer(
        user_claims=specification,
        issuer_keys=[issuer_key],
        holder_key=holder_key,
        add_decoy_claims=use_decoys,
        extra_header_parameters=additional_headers,
    )

    return {
        "jws": sdjwt_at_issuer.serialized_sd_jwt,
        "issuance": sdjwt_at_issuer.sd_jwt_issuance,
    }


def _mock_auth_callback_function(context: Context, internal_data: InternalData):
    return JsonResponse({"response": "Authentication successful"}, status="200")


class TestOpenID4VPBackend:
    @pytest.fixture(autouse=True)
    def create_backend(self):
        db_engine_inst = DBEngine(CONFIG["storage"])

        self.chain = to_pem_list(DEFAULT_X509_CHAIN)
        issuer_pem = self.chain[-1]
        self.x509_leaf_private_key = DEFAULT_X509_LEAF_JWK

        db_engine_inst.add_trust_anchor(
            entity_id="ca.example.com",
            entity_configuration=issuer_pem,
            exp=EXP,
            trust_type=TrustType.X509,
        )

        db_engine_inst.add_trust_anchor(
            entity_id="https://credential-issuer.example.org",
            entity_configuration="-----BEGIN CERTIFICATE-----\nMIIB/jCCAaSgAwIBAgIUUMBi34bUh6gnoMbxypdmBk/JeUMwCgYIKoZIzj0EAwIw\nZDELMAkGA1UEBhMCVVMxEzARBgNVBAgMCkNhbGlmb3JuaWExFjAUBgNVBAcMDVNh\nbiBGcmFuY2lzY28xEzARBgNVBAoMCk15IENvbXBhbnkxEzARBgNVBAMMCm15c2l0\nZS5jb20wHhcNMjUwMzI1MTQyMTE0WhcNMjUwNDA0MTQyMTE0WjBkMQswCQYDVQQG\nEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNj\nbzETMBEGA1UECgwKTXkgQ29tcGFueTETMBEGA1UEAwwKbXlzaXRlLmNvbTBZMBMG\nByqGSM49AgEGCCqGSM49AwEHA0IABEXbtJ1tl7OFv1FF4q3BSy7kFlDUxvdQr03c\ncT72OoZw/BR+q735qhltuHSuDeAt5O7yNbSbS0KQbQvf4HQWzDujNDAyMDAGA1Ud\nEQQpMCeGJWh0dHBzOi8vY3JlZGVudGlhbC1pc3N1ZXIuZXhhbXBsZS5vcmcwCgYI\nKoZIzj0EAwIDSAAwRQIgFgMjgF11XRv0E1rtNmWWOarprjbmu6tqOsulAMFXxV4C\nIQDrpFoPCc2uDlEY4BzS10prwAgonpZeg/lm8/ll0IjVkQ==\n-----END CERTIFICATE-----\n",
            exp=EXP,
            trust_type=TrustType.X509,
        )

        self.issuer_jwk = leaf_cred_jwk.serialize(private=True)
        self.holder_jwk = leaf_wallet_jwk.serialize(private=True)

        db_engine_inst.add_or_update_trust_attestation(
            entity_id=CREDENTIAL_ISSUER_ENTITY_ID,
            trust_type=TrustType.DIRECT_TRUST_SD_JWT_VC,
            jwks=[self.issuer_jwk],
        )

        tsd = TrustSourceData.empty(CREDENTIAL_ISSUER_ENTITY_ID)
        tsd.add_trust_param(
            "direct_trust_sd_jwt_vc",
            TrustEvaluationType(
                "jwks",
                jwks=[JWK(key=self.issuer_jwk).as_dict()],
                expiration_date=datetime.fromtimestamp(
                    exp_from_now(CONFIG["jwt"]["default_exp"])
                ),
                trust_handler_name="DirectTrustSdJwtVc",
            ),
        )

        db_engine_inst.add_trust_source(tsd.serialize())
        db_engine_inst.close()

        self.backend = OpenID4VPBackend(
            Mock(side_effect=_mock_auth_callback_function),
            INTERNAL_ATTRIBUTES,
            CONFIG,
            BASE_URL,
            BACKEND_NAME,
        )

        url_map = self.backend.register_endpoints()
        assert len(url_map) == 7

    @pytest.fixture
    def internal_attributes(self):
        return {
            "attributes": {
                "givenname": {"openid": ["given_name"]},
                "mail": {"openid": ["email"]},
                "edupersontargetedid": {"openid": ["sub"]},
                "surname": {"openid": ["family_name"]},
            }
        }

    @pytest.fixture
    def context(self):
        context = Context()
        context.target_frontend = "someFrontend"
        context.state = State()
        return context

    def _generate_payload(self, issuer_jwk, holder_jwk, nonce, state, aud, x509=False):
        settings = CREDENTIAL_ISSUER_CONF
        settings["default_exp"] = CONFIG["jwt"]["default_exp"]

        sd_specification = yaml_load_specification(settings["sd_specification"])

        if x509:
            settings["issuer"] = "https://example.com"
            additional_headers = {
                "x5c": [PEM_cert_to_B64DER_cert(pem) for pem in self.chain]
            }
        else:
            settings["issuer"] = leaf_cred["sub"]
            additional_headers = {"trust_chain": trust_chain_issuer}

        issued_jwt = issue_sd_jwt(
            sd_specification, settings, issuer_jwk, holder_jwk, additional_headers
        )

        sdjwt_at_holder = SDJWTHolder(
            issued_jwt["issuance"],
            serialization_format="compact",
        )

        sdjwt_at_holder.create_presentation(
            {"user_claims": {"given_name": "Mario", "family_name": "Rossi"}},
            nonce,
            aud,
            holder_key=holder_jwk,
            sign_alg=DEFAULT_SIG_KTY_MAP[holder_jwk["kty"]],
        )

        vp_token = sdjwt_at_holder.sd_jwt_presentation

        return {
            "state": state,
            "vp_token": {
                "personal id data": [vp_token],
            },
        }

    def _initialize_session(
        self, nonce, state, session_id, remote_flow_typ="same_device", exp=None
    ):
        self.backend.db_engine.init_session(
            state=state, session_id=session_id, remote_flow_typ=remote_flow_typ
        )

        doc_id = self.backend.db_engine.get_by_state(state)["document_id"]

        request_object = {"nonce": nonce, "state": state}

        if exp:
            request_object["exp"] = exp

        encryption_key = JWK(key_type="EC", ec_crv="P-256")
        private_jwk = dict(encryption_key.jwk)
        private_jwk["use"] = "enc"
        private_jwk["alg"] = "ECDH-ES"
        public_jwk = {
            claim: private_jwk[claim]
            for claim in ("kty", "crv", "x", "y", "kid")
            if claim in private_jwk
        }
        public_jwk["use"] = "enc"
        public_jwk["alg"] = "ECDH-ES"
        self.response_encryption_public_jwk = public_jwk
        self.backend.db_engine.update_request_object(
            document_id=doc_id,
            request_object=request_object,
            response_encryption_jwk=private_jwk,
        )

    def _encrypt_response(self, response):
        return JWEHelper(self.response_encryption_public_jwk).encrypt(
            response, alg="ECDH-ES", enc="A256GCM"
        )

    def test_backend_init(self):
        assert self.backend.name == BACKEND_NAME

    # TODO: Move to trust evaluation handlers tests
    def test_entity_configuration(self, context):
        context.qs_params = {}

        _fedback = self.backend.get_trust_backend_by_class_name("FederationHandler")
        assert _fedback

        entity_config = _fedback.entity_configuration_endpoint(context)
        assert entity_config
        assert entity_config.status == "200"
        assert entity_config.message

        # TODO: decode EC jwt, validate signature and both header and payload schema validation

    def test_pre_request_without_frontend(self):
        context = Context()
        context.state = State()
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.90 Safari/537.36"
        )

        pre_request = self.backend.endpoints.get("pre_request")
        assert pre_request is not None, "Pre-request endpoint not found"

        resp = pre_request(context)
        assert resp is not None
        assert resp.status == "400"
        assert resp.message is not None

    def test_pre_request_with_client_id_hint(self, context):
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.92 Mobile Safari/537.36"
        )
        context.qs_params = {
            "client_id_hint": f"openid_federation:{BASE_URL}/{BACKEND_NAME}"
        }

        pre_request = self.backend.endpoints.get("pre_request")
        assert pre_request is not None, "Pre-request endpoint not found"

        resp = pre_request(context)

        assert resp is not None
        assert resp.status == "302 Found"
        assert resp.message is not None

        parsed = urllib.parse.unquote(resp.message, encoding="utf-8", errors="replace")

        assert "openid_federation:https://example.com/OpenID4VP" in parsed

    def test_pre_request_endpoint(self, context):
        InternalData()
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.90 Safari/537.36"
        )

        pre_request = self.backend.endpoints.get("pre_request")
        assert pre_request is not None, "Pre-request endpoint not found"

        resp = pre_request(context)

        assert resp
        assert resp.status == "200"
        assert resp.message

        assert "src='data:image/svg+xml;base64," in resp.message

        soup = BeautifulSoup(resp.message, "html.parser")
        # get the img tag with src attribute starting with data:image/svg+xml;base64,
        img_tag = soup.find(
            lambda tag: tag.name == "img"
            and tag.get("src", "").startswith("data:image/svg+xml;base64,")
        )
        assert img_tag
        # get the src attribute
        src = img_tag["src"]
        # remove the data:image/svg+xml;base64, part
        data = src.replace("data:image/svg+xml;base64,", "")
        # decode the base64 data
        base64.b64decode(data).decode("utf-8")

        # get the div with id "state"
        state_div = soup.find("div", {"id": "state"})
        assert state_div
        assert state_div["value"]
        document = self.backend.db_engine.get_by_state(state_div["value"])
        assert document.get("request_id")

        request_endpoint = self.backend.endpoints.get("request")
        assert request_endpoint is not None, "Request endpoint not found"

        context.request_method = "GET"
        context.qs_params = {}
        missing = request_endpoint(context)
        assert missing.status == "400"

        context.qs_params = {"request_uri_id": document["request_id"]}
        first = request_endpoint(context)
        assert first.status == "200"
        second = request_endpoint(context)
        assert second.status == "400"

        pre_request = self.backend.endpoints.get("pre_request")
        post_page = pre_request(context)
        post_soup = BeautifulSoup(post_page.message, "html.parser")
        post_state = post_soup.find("div", {"id": "state"})["value"]
        post_document = self.backend.db_engine.get_by_state(post_state)

        context.state = State()
        context.request_method = "POST"
        context.qs_params = {"request_uri_id": post_document["request_id"]}
        context.request = {
            "wallet_metadata": {
                "alg_values_supported": ["ES256"],
                "vp_formats_supported": {
                    "dc+sd-jwt": {
                        "sd-jwt_alg_values": ["ES256"],
                        "kb-jwt_alg_values": ["ES256"],
                    }
                },
            },
            "wallet_nonce": "qPmxiNFCR3QTm19POc8u",
        }
        post_resp = request_endpoint(context)
        assert post_resp.status == "200"

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_pre_request_endpoint_mobile(self, context):
        InternalData()
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.92 Mobile Safari/537.36"
        )

        pre_request = self.backend.endpoints.get("pre_request")
        assert pre_request is not None, "Pre-request endpoint not found"

        resp = pre_request(context)

        assert resp
        assert "302" in resp.status

        assert f"{CONFIG['authorization']['url_scheme']}://" in resp.message

        unquoted = urllib.parse.unquote(
            resp.message, encoding="utf-8", errors="replace"
        )
        parsed = urllib.parse.urlparse(unquoted)

        assert parsed.scheme == "haip-vp"
        assert parsed.path == ""
        assert parsed.query

        qs = urllib.parse.parse_qs(parsed.query)
        assert (
            qs["client_id"][0]
            == f"openid_federation:{CONFIG['metadata']['client_id']}"
        )
        assert qs["request_uri"][0].startswith(CONFIG["metadata"]["request_uris"][0])

    def test_fail_vp_validation_in_response_endpoint(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, self.backend.client_id
        )

        session_id = context.state["SESSION_ID"]
        # Put a different nonce in the stored request object.
        # This will trigger a `VPInvalidNonce` error
        self._initialize_session(str(uuid.uuid4()), state, session_id)

        encrypted_response = self._encrypt_response(response)

        context.request = {"response": encrypted_response}

        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }
        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)
        assert resp.status == "400"
        msg = json.loads(resp.message)
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] in (
            "invalid DCQL response: validation error",
            "invalid DCQL response: vp_format not supported",
        )

        # check that malformed jwt result in 400 response
        response["vp_token"]["personal id data"] = ["asd.fgh.jkl"]
        encrypted_response = self._encrypt_response(response)
        context.request = {"response": encrypted_response}
        resp = response_endpoint(context)
        assert resp.status == "400"
        msg = json.loads(resp.message)
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] in (
            "invalid DCQL response: validation error",
            "invalid DCQL response: vp_format not supported",
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_response_endpoint(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id, exp=exp_from_now(3000))

        bad_nonce = str(uuid.uuid4())
        bad_state = str(uuid.uuid4())
        bad_aud = str(uuid.uuid4())

        # case (1): bad nonce
        bad_nonce_response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, bad_nonce, state, self.backend.client_id
        )

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        encrypted_response = self._encrypt_response(
            bad_nonce_response
        )
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"
        resp = response_endpoint(context)

        msg = json.loads(resp.message)
        assert resp.status.startswith("4")
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] in (
            "invalid DCQL response: validation error",
            "invalid DCQL response: vp_format not supported",
        )

        # case (2): bad state
        bad_state_response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, bad_state, self.backend.client_id
        )

        encrypted_response = self._encrypt_response(
            bad_state_response
        )
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        resp = response_endpoint(context)
        msg = json.loads(resp.message)
        assert resp.status == "400"
        assert msg["error"] == "invalid_request"
        assert (
            msg["error_description"]
            == "invalid authorization response: cannot find the session associated to the state"
        )

        # case (3): bad aud
        bad_aud_response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, bad_aud
        )

        encrypted_response = self._encrypt_response(
            bad_aud_response
        )
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        resp = response_endpoint(context)
        msg = json.loads(resp.message)
        assert resp.status.startswith("4")
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] in (
            "invalid DCQL response: validation error",
            "invalid DCQL response: vp_format not supported",
        )

        # case (4): good aud, nonce and state
        good_response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, self.backend.client_id
        )
        encrypted_response = self._encrypt_response(
            good_response
        )
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }
        resp = response_endpoint(context)

        assert resp.status == "200"
        assert "redirect_uri" in resp.message

        # test status endpoint
        msg = json.loads(resp.message)

        resp_code = msg["redirect_uri"].split("=")[1]
        session_id = context.state.get("SESSION_ID", None)

        state = response_endpoint.response_code_helper.recover_state(resp_code)

        assert state is not None

        finalized_session = self.backend.db_engine.get_by_state_and_session_id(
            state=state, session_id=session_id
        )

        assert finalized_session is not None
        assert "internal_response" in finalized_session
        assert finalized_session["internal_response"] is not None
        assert "attributes" in finalized_session["internal_response"]
        assert finalized_session["internal_response"]["attributes"] is not None
        assert (
            "edupersontargetedid"
            in finalized_session["internal_response"]["attributes"]
        )
        assert "spidcode" in finalized_session["internal_response"]["attributes"]
        assert (
            len(
                finalized_session["internal_response"]["attributes"][
                    "edupersontargetedid"
                ]
            )
            == 1
        )
        assert (
            len(finalized_session["internal_response"]["attributes"]["spidcode"]) == 1
        )

        context.request_method = "GET"
        context.qs_params = {"response_code": resp_code}

        get_response_endpoint = self.backend.endpoints.get("get_response")

        assert get_response_endpoint is not None, "Get response endpoint not found"

        response = get_response_endpoint(context)

        assert response.status == "200"
        assert response.message
        assert "Authentication successful" in response.message

        context.request_method = "GET"
        context.qs_params = {"id": state}
        status_endpoint = self.backend.endpoints.get("status")

        assert status_endpoint is not None, "Status endpoint not found"

        response = status_endpoint(context)

        assert response.status == "200"
        assert "redirect_uri" in response.message

    def test_response_endpoint_no_key_binding_jwt(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id)

        response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, None, state, self.backend.client_id
        )

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        encrypted_response = self._encrypt_response(response)
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)

        msg = json.loads(resp.message)
        assert resp.status == "400"
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] == "invalid DCQL response: validation error"

    def test_response_endpoint_invalid_signature(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id)

        response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, self.backend.client_id
        )

        jwt_segments = response["vp_token"]["personal id data"][0].split(".")

        midlen = len(jwt_segments[2]) // 2
        jwt_segments[2] = jwt_segments[2][:midlen] + jwt_segments[2][midlen + 1 :]

        response["vp_token"]["personal id data"] = [".".join(jwt_segments)]

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        encrypted_response = self._encrypt_response(response)

        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)
        msg = json.loads(resp.message)

        assert resp.status == "400"
        assert msg["error"] == "invalid_request"
        assert msg["error_description"] in (
            "invalid DCQL response: validation error",
            "invalid DCQL response: vp_format not supported",
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_response_endpoint_no_typ_session_must_fail(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id, None)

        response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, self.backend.client_id
        )

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        encrypted_response = self._encrypt_response(response)
        context.request = {"response": encrypted_response}
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)
        assert resp.status == "500"
        msg = json.loads(resp.message)
        assert msg["error"] == "server_error"
        assert msg["error_description"] in (
            "flow error: unable to identify flow from stored session",
            "invalid DCQL response: unknown error",
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_response_endpoint_already_finalized_session_must_fail(self, context):
        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id)

        good_response = self._generate_payload(
            self.issuer_jwk, self.holder_jwk, nonce, state, self.backend.client_id
        )

        encrypted_response = self._encrypt_response(
            good_response
        )
        context.request = {"response": encrypted_response}
        context.request_method = "POST"
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)
        assert resp.status == "200"
        assert "redirect_uri" in resp.message

        resp = response_endpoint(context)

        msg = json.loads(resp.message)
        assert resp.status == "400"
        assert msg["error"] == "invalid_request"
        assert (
            msg["error_description"]
            == "invalid authorization response: session already finalized or corrupted"
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_response_endpoint_x5c_chain(self, context):

        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self._initialize_session(nonce, state, session_id)

        parse_pem(self.chain[0])

        good_response = self._generate_payload(
            self.x509_leaf_private_key,
            self.holder_jwk,
            nonce,
            state,
            self.backend.client_id,
            x509=True,
        )

        encrypted_response = self._encrypt_response(
            good_response
        )
        context.request = {"response": encrypted_response}
        context.request_method = "POST"
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        # Test with x5c chain
        resp = response_endpoint(context)

        assert resp.status == "200"
        assert "redirect_uri" in resp.message

    def test_status_endpoint_no_session(self, context):

        status_endpoint = self.backend.endpoints.get("status")

        assert status_endpoint is not None, "Status endpoint not found"

        # The browser poll identifies the session from the cookie.
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

        context.qs_params = {"id": None}
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"]
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

        # Unexistent session
        context.qs_params = {"id": str(uuid.uuid4())}
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

    def test_response_endpoint_error_flow(self, context):
        self.backend.register_endpoints()

        settings = CREDENTIAL_ISSUER_CONF
        settings["issuer"] = CREDENTIAL_ISSUER_ENTITY_ID
        settings["default_exp"] = CONFIG["jwt"]["default_exp"]

        nonce = str(uuid.uuid4())
        state = str(uuid.uuid4())

        session_id = context.state["SESSION_ID"]
        self.backend.db_engine.init_session(
            state=state, session_id=session_id, remote_flow_typ="same_device"
        )
        doc_id = self.backend.db_engine.get_by_state(state)["document_id"]

        self.backend.db_engine.update_request_object(
            document_id=doc_id, request_object={"nonce": nonce, "state": state}
        )

        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )

        response_with_error = {
            "state": state,
            "error": "invalid_request",
            "error_description": "invalid request",
        }

        context.request = response_with_error
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }

        response_endpoint = self.backend.endpoints.get("response")

        assert response_endpoint is not None, "Response endpoint not found"

        resp = response_endpoint(context)
        assert resp.status == "200"

        doc = self.backend.db_engine.get_by_state(state)

        assert doc["finalized"] is True
        assert "error_response" in doc
        assert doc["error_response"] == response_with_error

    def test_request_endpoint(self, context):
        status_endpoint = self.backend.endpoints.get("status")

        assert status_endpoint is not None, "Status endpoint not found"

        # No session created. The poll does not send the state.
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

        context.qs_params = {"id": None}
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

        # Unexistent session
        context.qs_params = {"id": str(uuid.uuid4())}
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "401"
        assert state_endpoint_response.message
        request_object_jwt = json.loads(state_endpoint_response.message)
        assert request_object_jwt["error"] == "invalid_client"
        assert (
            request_object_jwt["error_description"]
            == "client error: no session associated to the state"
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_request_endpoint_no_id(self, context):
        context.qs_params = {}
        context.request_method = "GET"
        context.qs_params = {"request_uri_id": str(uuid.uuid4())}
        request_uri = CONFIG["metadata"]["request_uris"][0]
        context.request_uri = request_uri

        request_endpoint = self.backend.endpoints.get("request")

        assert request_endpoint is not None, "Request endpoint not found"

        req_resp = request_endpoint(context)
        req_resp_str = f"Response(status={req_resp.status}, message={req_resp.message}, headers={req_resp.headers}"
        assert req_resp
        assert (
            req_resp.status == "401"
        ), f"invalid status in request object response {req_resp_str}"
        assert (
            req_resp.message
        ), f"invalid message in request object response {req_resp_str}"

        msg = json.loads(req_resp.message)
        assert msg["error"] == "invalid_client"
        assert (
            msg["error_description"]
            == "session error: cannot find the session associated to the request_uri_id"
        )

        context.qs_params = {"request_uri_id": None}
        req_resp = request_endpoint(context)

        assert req_resp.status == "400"
        assert req_resp.message

        msg = json.loads(req_resp.message)
        assert msg["error"] == "invalid_request"
        assert (
            msg["error_description"]
            == "request error: missing or invalid parameter [request_uri_id]"
        )

        context.qs_params = {}
        req_resp = request_endpoint(context)

        assert req_resp.status == "400"
        assert req_resp.message

        msg = json.loads(req_resp.message)
        assert msg["error"] == "invalid_request"
        assert (
            msg["error_description"]
            == "request error: missing or invalid parameter [request_uri_id]"
        )

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_pre_request_endpoint_flow(self, context):
        InternalData()
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.92 Mobile Safari/537.36"
        )

        pre_request_endpoint = self.backend.endpoints.get("pre_request")

        assert pre_request_endpoint is not None, "Pre-request endpoint not found"

        pre_request_endpoint = pre_request_endpoint(context)
        state = urllib.parse.unquote(pre_request_endpoint.message).split("=")[-1]
        request_id = self.backend.db_engine.get_by_state(state)["request_id"]

        jwshelper = JWSHelper(PRIVATE_JWK)

        wia = jwshelper.sign(
            plain_dict=WALLET_INSTANCE_ATTESTATION,
            protected={
                "trust_chain": trust_chain_wallet,
                "x5c": [],
            },
        )

        dpop_wia = wia

        dpop_proof = DPoPIssuer(
            htu=CONFIG["metadata"]["request_uris"][0],
            token=dpop_wia,
            private_jwk=PRIVATE_JWK,
        ).proof

        context.http_headers = dict(
            HTTP_AUTHORIZATION=f"DPoP {dpop_wia}", HTTP_DPOP=dpop_proof
        )

        context.qs_params = {"request_uri_id": state}

        # put a trust attestation related itself into the storage
        # this then is used as trust_chain header parameter in the signed
        # request object
        _fedback = self.backend.get_trust_backend_by_class_name("FederationHandler")
        assert _fedback

        _es = {
            "exp": EXP,
            "iat": NOW,
            "iss": "https://trust-anchor.example.org",
            "sub": self.backend.client_id,
            "jwks": _fedback.entity_configuration_as_dict["jwks"],
        }
        ta_signer = JWS(_es, alg="ES256", typ="application/entity-statement+jwt")

        its_trust_chain = [
            _fedback.entity_configuration,
            ta_signer.sign_compact([ta_jwk]),
        ]
        self.backend.db_engine.add_or_update_trust_attestation(
            entity_id=self.backend.client_id,
            attestation=its_trust_chain,
            exp=datetime.now().isoformat(),
        )

        status_endpoint = self.backend.endpoints.get("status")

        assert status_endpoint is not None, "Status endpoint not found"

        # End RP trust chain
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "201"
        assert state_endpoint_response.message

        # The poll ignores a state query parameter and uses the cookie session.
        context.qs_params = {"id": "WRONG"}
        state_endpoint_response = status_endpoint(context)
        assert state_endpoint_response.status == "201"
        assert state_endpoint_response.message

        context.request_method = "GET"
        context.qs_params = {"request_uri_id": request_id}
        request_uri = CONFIG["metadata"]["request_uris"][0]
        context.request_uri = request_uri

        request_endpoint = self.backend.endpoints.get("request")

        assert request_endpoint is not None, "Request endpoint not found"

        req_resp = request_endpoint(context)
        req_resp_str = f"Response(status={req_resp.status}, message={req_resp.message}, headers={req_resp.headers})"
        obtained_content_types = list(
            map(
                lambda header_name_value_pair: header_name_value_pair[1],
                filter(
                    lambda header_name_value_pair: header_name_value_pair[0].lower()
                    == "content-type",
                    req_resp.headers,
                ),
            )
        )
        assert req_resp
        assert (
            req_resp.status == "200"
        ), f"invalid status in request object response {req_resp_str}"
        assert (
            len(obtained_content_types) > 0
        ), f"missing Content-Type in request object response {req_resp_str}"
        assert (
            obtained_content_types[0] == "application/oauth-authz-req+jwt"
        ), f"invalid Content-Type in request object response {req_resp_str}"
        assert (
            req_resp.message
        ), f"invalid message in request object response {req_resp_str}"
        request_object_jwt = req_resp.message

        header = decode_jwt_header(request_object_jwt)
        payload = decode_jwt_payload(request_object_jwt)
        assert header["alg"]
        assert header["kid"]
        assert header["typ"] == "oauth-authz-req+jwt"
        assert (
            "dcql_query" in payload
        ), "DCQL flow must include dcql_query in request object"
        assert (
            payload["client_id"]
            == f"openid_federation:{CONFIG['metadata']['client_id']}"
        )
        assert "client_id_scheme" not in payload
        assert payload["response_mode"] == CONFIG["authorization"]["response_mode"]
        assert "client_metadata" in payload
        assert payload["response_uri"] == CONFIG["metadata"]["response_uris"][0]

        datetime_mock = Mock(wraps=datetime)
        datetime_mock.now.return_value = datetime(2999, 1, 1)
        with patch("datetime.datetime", new=datetime_mock):
            status_endpoint(context)
            state_endpoint_response = status_endpoint(context)
            assert state_endpoint_response.status == "403"
            assert state_endpoint_response.message
            err = json.loads(state_endpoint_response.message)
            assert err["error"] == "expired"

        # TODO - the authentication is successful ONLY if redirect_endpoints gets a valid presentation!
        # state_endpoint_response = self.backend.status_endpoint(context)
        # assert state_endpoint_response.status == "302"
        # assert state_endpoint_response.message
        # msg = json.loads(state_endpoint_response.message)
        # assert msg["response"] == "Authentication successful"

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_request_endpoint_post(self, context):
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.92 Mobile Safari/537.36"
        )

        pre_request_endpoint = self.backend.endpoints.get("pre_request")

        assert pre_request_endpoint is not None, "Pre-request endpoint not found"

        resp = pre_request_endpoint(context)
        state = urllib.parse.unquote(resp.message).split("=")[-1]
        request_id = self.backend.db_engine.get_by_state(state)["request_id"]

        jwshelper = JWSHelper(PRIVATE_JWK)

        wia = jwshelper.sign(
            plain_dict=WALLET_INSTANCE_ATTESTATION,
            protected={
                "trust_chain": trust_chain_wallet,
                "x5c": [],
            },
        )

        dpop_wia = wia

        dpop_proof = DPoPIssuer(
            htu=CONFIG["metadata"]["request_uris"][0],
            token=dpop_wia,
            private_jwk=PRIVATE_JWK,
        ).proof

        context.http_headers = dict(
            HTTP_AUTHORIZATION=f"DPoP {dpop_wia}", HTTP_DPOP=dpop_proof
        )

        context.qs_params = {"request_uri_id": request_id}

        # put a trust attestation related itself into the storage
        # this then is used as trust_chain header parameter in the signed
        # request object
        _fedback = self.backend.get_trust_backend_by_class_name("FederationHandler")
        assert _fedback

        _es = {
            "exp": EXP,
            "iat": NOW,
            "iss": "https://trust-anchor.example.org",
            "sub": self.backend.client_id,
            "jwks": _fedback.entity_configuration_as_dict["jwks"],
        }
        ta_signer = JWS(_es, alg="ES256", typ="application/entity-statement+jwt")

        its_trust_chain = [
            _fedback.entity_configuration,
            ta_signer.sign_compact([ta_jwk]),
        ]
        self.backend.db_engine.add_or_update_trust_attestation(
            entity_id=self.backend.client_id,
            attestation=its_trust_chain,
            exp=datetime.now().isoformat(),
        )
        # End RP trust chain

        context.request_method = "POST"
        context.request = {
            "wallet_metadata": {
                "alg_values_supported": ["ES256"],
                "vp_formats_supported": {
                    "dc+sd-jwt": {
                        "sd-jwt_alg_values": ["ES256"],
                        "kb-jwt_alg_values": ["ES256"],
                    }
                },
            },
            "wallet_nonce": "qPmxiNFCR3QTm19POc8u",
        }
        request_uri = CONFIG["metadata"]["request_uris"][0]
        context.request_uri = request_uri

        request_endpoint = self.backend.endpoints.get("request")

        assert request_endpoint is not None, "Request endpoint not found"

        req_resp = request_endpoint(context)
        req_resp_str = f"Response(status={req_resp.status}, message={req_resp.message}, headers={req_resp.headers})"
        obtained_content_types = list(
            map(
                lambda header_name_value_pair: header_name_value_pair[1],
                filter(
                    lambda header_name_value_pair: header_name_value_pair[0].lower()
                    == "content-type",
                    req_resp.headers,
                ),
            )
        )
        assert req_resp
        assert (
            req_resp.status == "200"
        ), f"invalid status in request object response {req_resp_str}"
        assert (
            len(obtained_content_types) > 0
        ), f"missing Content-Type in request object response {req_resp_str}"
        assert (
            obtained_content_types[0] == "application/oauth-authz-req+jwt"
        ), f"invalid Content-Type in request object response {req_resp_str}"
        assert (
            req_resp.message
        ), f"invalid message in request object response {req_resp_str}"
        request_object_jwt = req_resp.message

        header = decode_jwt_header(request_object_jwt)
        payload = decode_jwt_payload(request_object_jwt)
        assert header["alg"]
        assert header["alg"] == "ES256"
        assert header["kid"]
        assert header["typ"] == "oauth-authz-req+jwt"
        assert (
            "dcql_query" in payload
        ), "DCQL flow must include dcql_query in request object"
        assert (
            payload["client_id"]
            == f"openid_federation:{CONFIG['metadata']['client_id']}"
        )
        assert "client_id_scheme" not in payload
        assert payload["response_mode"] == CONFIG["authorization"]["response_mode"]
        assert "client_metadata" in payload
        assert payload["client_metadata"]["encrypted_response_enc_values_supported"] == [
            "A128GCM",
            "A256GCM",
        ]
        assert payload["response_uri"] == CONFIG["metadata"]["response_uris"][0]
        assert payload["wallet_nonce"] == "qPmxiNFCR3QTm19POc8u"

        document = self.backend.db_engine.get_by_session_id(context.state["SESSION_ID"])

        assert document

        assert document["request_object"]["wallet_metadata"] == {
            "authorization_endpoint": None,
            "request_object_signing_alg_values_supported": None,
            "response_modes_supported": None,
            "response_types_supported": None,
            "client_id_schemes_supported": None,
            "client_id_prefixes_supported": None,
            "alg_values_supported": ["ES256"],
            "vp_formats_supported": {
                "dc+sd-jwt": {
                    "sd-jwt_alg_values": ["ES256"],
                    "kb-jwt_alg_values": ["ES256"],
                }
            },
        }

        assert document["request_object"]["wallet_nonce"] == "qPmxiNFCR3QTm19POc8u"

        context.request = {
            "wallet_metadata": {
                "alg_values_supported": ["RS256"],
                "vp_formats_supported": {
                    "dc+sd-jwt": {
                        "sd-jwt_alg_values": ["ES256"],
                        "kb-jwt_alg_values": ["ES256"],
                    }
                },
            },
            "wallet_nonce": "qPmxiNFCR3QTm19POc8u",
        }

        req_resp = request_endpoint(context)

        assert req_resp
        assert req_resp.status == "400"

    # TODO: Check the test and restore it
    @pytest.mark.skip(reason="Test temporarily disabled; verification and analysis required")
    def test_trust_parameters_in_response(self, context):
        context.http_headers = dict(
            HTTP_USER_AGENT="Mozilla/5.0 (Linux; Android 10; SM-G960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/77.0.3865.92 Mobile Safari/537.36"
        )

        pre_request_endpoint = self.backend.endpoints.get("pre_request")

        assert pre_request_endpoint is not None, "Pre-request endpoint not found"

        resp = pre_request_endpoint(context)
        state = urllib.parse.unquote(resp.message).split("=")[-1]
        request_id = self.backend.db_engine.get_by_state(state)["request_id"]

        context.qs_params = {"request_uri_id": request_id}
        context.request_method = "GET"
        request_uri = CONFIG["metadata"]["request_uris"][0]
        context.request_uri = request_uri

        tsd = TrustSourceData.empty(CREDENTIAL_ISSUER_ENTITY_ID)
        tsd.add_trust_param(
            "federation",
            TrustEvaluationType(
                attribute_name="trust_chain",
                jwks=[JWK(key=ta_jwk).as_dict()],
                expiration_date=datetime.now(),
                trust_chain=trust_chain_wallet,
                trust_handler_name="FederationHandler",
            ),
        )

        mocked_jwks_document_endpoint = unittest.mock.patch(
            "pyeudiw.trust.handler.federation.FederationHandler.extract_and_update_trust_materials",
            return_value=tsd,
        )

        mocked_jwks_document_endpoint.start()

        request_endpoint = self.backend.endpoints.get("request")

        assert request_endpoint is not None, "Request endpoint not found"

        req_resp = request_endpoint(context)
        mocked_jwks_document_endpoint.stop()

        assert req_resp
        assert req_resp.status == "200"

        header = decode_jwt_header(req_resp.message)

        assert header["trust_chain"]
        assert header["trust_chain"] == trust_chain_wallet
        assert header["x5c"]
        assert len(header["x5c"]) == 2

        # verify that the JWT is signed using the leaf key from the x5c certificate chain
        leaf_key = parse_pem(header["x5c"][0]).as_dict()

        verification = JWSHelper(leaf_key).verify(
            req_resp.message,
        )

        assert verification
