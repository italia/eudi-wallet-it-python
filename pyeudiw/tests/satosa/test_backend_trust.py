"""
Presentations whose issuer is not known to the backend yet.

Credentials here carry neither a ``trust_chain`` nor an ``x5c`` header and
nothing about the issuer is written to the storage beforehand: the only way for
the backend to verify them is to fetch the issuer keys. Every HTTP call made
while the presentation is evaluated is answered by a map of urls.
"""

import base64
import json
import uuid
import zlib
from unittest.mock import Mock, patch

import pytest
from requests import Response
from satosa.context import Context
from satosa.state import State

from pyeudiw.jwk import JWK
from pyeudiw.jwt.jwe_helper import JWEHelper
from pyeudiw.jwt.jws_helper import DEFAULT_SIG_KTY_MAP, JWSHelper
from pyeudiw.satosa.backends.openid4vp.openid4vp import OpenID4VPBackend
from pyeudiw.sd_jwt.holder import SDJWTHolder
from pyeudiw.sd_jwt.issuer import SDJWTIssuer
from pyeudiw.storage.exceptions import EntryNotFound
from pyeudiw.tests.federation.base import ta_ec, ta_jwk
from pyeudiw.tests.settings import (
    BACKEND_NAME,
    BASE_URL,
    CONFIG,
    INTERNAL_ATTRIBUTES,
)
from pyeudiw.tools.utils import exp_from_now, iat_now

CREDENTIAL_QUERY = CONFIG["dcql_query"]["credentials"][0]
TRUST_ANCHOR = "https://trust-anchor.example.org"
STATUS_LIST_URI = "https://status.example.org/statuslists/1"


def _new_jwk() -> dict:
    return JWK(key_type="EC", ec_crv="P-256").as_dict()


def _public(jwk: dict) -> dict:
    return {k: v for k, v in jwk.items() if k != "d"}


def _response(
    content: str | dict, content_type: str, status_code: int = 200
) -> Response:
    response = Response()
    response.status_code = status_code
    response.headers["Content-Type"] = content_type
    if isinstance(content, dict):
        content = json.dumps(content)
    response._content = content.encode()
    return response


def _json(content: dict) -> Response:
    return _response(content, "application/json")


def _entity_statement(content: dict, jwk: dict) -> Response:
    token = JWSHelper(jwk).sign(content, protected={"typ": "entity-statement+jwt"})
    return _response(token, "application/entity-statement+jwt")


def _status_list() -> Response:
    """A status list where every credential is valid."""
    lst = base64.urlsafe_b64encode(zlib.compress(bytes(1))).decode().rstrip("=")
    token = JWSHelper(_new_jwk()).sign(
        {
            "sub": STATUS_LIST_URI,
            "iat": iat_now(),
            "exp": exp_from_now(5),
            "status_list": {"bits": 1, "lst": lst},
        },
        protected={"typ": "statuslist+jwt"},
    )
    return _response(token, "application/statuslist+jwt")


class TestIssuerTrustResolution:

    @pytest.fixture(autouse=True)
    def setup_backend(self):
        self.backend = OpenID4VPBackend(
            Mock(), INTERNAL_ATTRIBUTES, CONFIG, BASE_URL, BACKEND_NAME
        )
        self.backend.register_endpoints()

        # a new issuer every time, so that no test finds the keys of another one
        self.issuer = f"https://{uuid.uuid4()}.example.org"
        self.issuer_jwk = _new_jwk()

    def _is_known(self, issuer: str) -> bool:
        try:
            return bool(self.backend.db_engine.get_trust_source(issuer))
        except EntryNotFound:
            return False

    def _direct_trust(self, **jwt_vc_issuer) -> dict:
        """The documents published by an issuer trusted through its own metadata."""
        return {
            f"{self.issuer}/.well-known/openid-credential-issuer": _json(
                {"credential_issuer": self.issuer}
            ),
            f"{self.issuer}/.well-known/jwt-vc-issuer": _json(
                {
                    "issuer": self.issuer,
                    "jwks": {"keys": [_public(self.issuer_jwk)]},
                    **jwt_vc_issuer,
                }
            ),
        }

    def _federation(self, attested_jwk: dict | None = None) -> dict:
        """
        The documents of an issuer registered in the federation, right below the
        trust anchor. ``attested_jwk`` is the key that the anchor states for the
        issuer, by default the right one.
        """
        jwks = {"keys": [_public(self.issuer_jwk)]}
        times = {"iat": iat_now(), "exp": exp_from_now(5)}
        entity_configuration = {
            **times,
            "iss": self.issuer,
            "sub": self.issuer,
            "jwks": jwks,
            "metadata": {"openid_credential_issuer": {"jwks": jwks}},
            "authority_hints": [TRUST_ANCHOR],
        }
        subordinate_statement = {
            **times,
            "iss": TRUST_ANCHOR,
            "sub": self.issuer,
            "jwks": {"keys": [_public(attested_jwk or self.issuer_jwk)]},
        }
        return {
            f"{self.issuer}/.well-known/openid-federation": _entity_statement(
                entity_configuration, self.issuer_jwk
            ),
            f"{TRUST_ANCHOR}/.well-known/openid-federation": _entity_statement(
                ta_ec, ta_jwk.serialize(private=True)
            ),
            f"{TRUST_ANCHOR}/fetch?sub={self.issuer}": _entity_statement(
                subordinate_statement, ta_jwk.serialize(private=True)
            ),
        }

    def _presentation(self, nonce: str) -> str:
        holder_jwk = _new_jwk()
        issued = SDJWTIssuer(
            user_claims={
                "iss": self.issuer,
                "iat": iat_now(),
                "exp": exp_from_now(5),
                "vct": CREDENTIAL_QUERY["meta"]["vct_values"][0],
                "status": {"status_list": {"idx": 0, "uri": STATUS_LIST_URI}},
                "user_claims": {"given_name": "Mario", "family_name": "Rossi"},
            },
            issuer_keys=[self.issuer_jwk],
            holder_key=holder_jwk,
            extra_header_parameters={
                "typ": "dc+sd-jwt",
                "kid": self.issuer_jwk["kid"],
            },
        )
        holder = SDJWTHolder(issued.sd_jwt_issuance, serialization_format="compact")
        holder.create_presentation(
            {},
            nonce,
            self.backend.client_id,
            holder_key=holder_jwk,
            sign_alg=DEFAULT_SIG_KTY_MAP[holder_jwk["kty"]],
        )
        return holder.sd_jwt_presentation

    def _present(self, documents: dict) -> tuple[str, dict, list[str]]:
        """
        Send a presentation to the response endpoint, while ``documents`` is all
        that can be downloaded.

        :returns: the status and the body of the response, and the urls requested
        """
        nonce, state = str(uuid.uuid4()), str(uuid.uuid4())

        context = Context()
        context.target_frontend = "someFrontend"
        context.state = State()

        encryption_jwk = {**_new_jwk(), "use": "enc", "alg": "ECDH-ES"}
        db_engine = self.backend.db_engine
        db_engine.init_session(
            state=state,
            session_id=context.state["SESSION_ID"],
            remote_flow_typ="same_device",
        )
        db_engine.update_request_object(
            document_id=db_engine.get_by_state(state)["document_id"],
            request_object={"nonce": nonce, "state": state},
            response_encryption_jwk=encryption_jwk,
        )

        vp_token = self._presentation(nonce)
        context.request_method = "POST"
        context.request_uri = CONFIG["metadata"]["response_uris"][0].removeprefix(
            CONFIG["base_url"]
        )
        context.http_headers = {
            "HTTP_CONTENT_TYPE": "application/x-www-form-urlencoded"
        }
        context.request = {
            "response": JWEHelper(_public(encryption_jwk)).encrypt(
                {"state": state, "vp_token": {CREDENTIAL_QUERY["id"]: [vp_token]}},
                alg="ECDH-ES",
                enc="A256GCM",
            )
        }

        documents = {STATUS_LIST_URI: _status_list(), **documents}
        not_found = _response("", "text/plain", status_code=404)
        requested = []

        def fake_get(url, *args, **kwargs):
            requested.append(url)
            return documents.get(url, not_found)

        with patch("requests.get", side_effect=fake_get):
            response = self.backend.endpoints["response"](context)
        return response.status, json.loads(response.message), requested

    def _assert_refused(self, status: str, body: dict, requested: list) -> None:
        assert status == "400"
        assert body["error_description"] == "invalid DCQL response: validation error"
        # the presentation is refused for the issuer keys, before its status
        assert STATUS_LIST_URI not in requested

    def test_keys_from_issuer_metadata(self):
        assert not self._is_known(self.issuer)

        status, body, requested = self._present(self._direct_trust())

        assert status == "200", body
        assert "redirect_uri" in body
        assert f"{self.issuer}/.well-known/jwt-vc-issuer" in requested
        assert STATUS_LIST_URI in requested
        assert self._is_known(self.issuer)

    def test_keys_from_jwks_uri(self):
        documents = self._direct_trust()
        documents[f"{self.issuer}/.well-known/jwt-vc-issuer"] = _json(
            {"issuer": self.issuer, "jwks_uri": f"{self.issuer}/jwks"}
        )
        documents[f"{self.issuer}/jwks"] = _json({"keys": [_public(self.issuer_jwk)]})

        status, body, requested = self._present(documents)

        assert status == "200", body
        assert f"{self.issuer}/jwks" in requested

    def test_credential_issuer_metadata_is_not_required(self):
        documents = self._direct_trust()
        del documents[f"{self.issuer}/.well-known/openid-credential-issuer"]

        status, body, _ = self._present(documents)

        assert status == "200", body

    def test_keys_from_federation(self):
        assert not self._is_known(self.issuer)

        status, body, requested = self._present(self._federation())

        assert status == "200", body
        assert f"{self.issuer}/.well-known/openid-federation" in requested
        assert self._is_known(self.issuer)

    def test_federation_issuer_not_registered_by_the_anchor_is_refused(self):
        documents = self._federation()
        del documents[f"{TRUST_ANCHOR}/fetch?sub={self.issuer}"]

        self._assert_refused(*self._present(documents))

    def test_federation_keys_not_attested_by_the_anchor_are_refused(self):
        documents = self._federation(attested_jwk=_new_jwk())

        self._assert_refused(*self._present(documents))

    def test_issuer_without_documents_is_refused(self):
        self._assert_refused(*self._present({}))

    def test_jwks_of_another_issuer_is_refused(self):
        documents = self._direct_trust(issuer="https://another-issuer.example.org")

        self._assert_refused(*self._present(documents))

    def test_wrong_issuer_keys_are_refused(self):
        documents = self._direct_trust(jwks={"keys": [_public(_new_jwk())]})

        self._assert_refused(*self._present(documents))

    def test_wrong_issuer_key_with_the_same_kid_is_refused(self):
        other = {**_public(_new_jwk()), "kid": self.issuer_jwk["kid"]}
        documents = self._direct_trust(jwks={"keys": [other]})

        self._assert_refused(*self._present(documents))
