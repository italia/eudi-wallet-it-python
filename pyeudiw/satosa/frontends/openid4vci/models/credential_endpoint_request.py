import logging
from typing import cast

from pydantic import model_validator

from pyeudiw.satosa.exceptions import InvalidRequestException
from pyeudiw.satosa.frontends.openid4vci.models.auhtorization_detail import (
    OPEN_ID_CREDENTIAL_TYPE,
)
from pyeudiw.satosa.frontends.openid4vci.models.openid4vci_basemodel import (
    AUTHORIZATION_DETAILS_CTX,
    CLIENT_ID_CTX,
    ENTITY_ID_CTX,
    PROOF_JWT_REQUIRED_CTX,
    OpenId4VciBaseModel,
)
from pyeudiw.tools.date import is_valid_unix_timestamp

logger = logging.getLogger(__name__)

CREDENTIAL_ENDPOINT = "credential"
JWT_PROOF_TYP = "openid4vci-proof+jwt"


class ProofJWT(OpenId4VciBaseModel):
    """
    Represents the decoded JWT used in proof of possession.

    Attributes:
        alg (str): JWT signing algorithm used.
        typ (str): JWT type, MUST be "openid4vci-proof+jwt".
        jwk (str): The public key in JWK format.
        iss (str): JWT issuer, MUST match the client_id.
        aud (str): Audience, MUST match the entity_id of the Credential Issuer.
        iat (int): Issued At, a valid UNIX timestamp.
        nonce (str): One-time nonce for replay protection.

    Validation:
        - Each field must be non-empty (where required).
        - JWT `typ` must be "openid4vci-proof+jwt".
        - JWT `iss`, `aud`, and `nonce` must match contextual values.
    """

    alg: str = None
    typ: str = None
    jwk: dict = None
    iss: str = None
    aud: str = None
    iat: int = None
    nonce: str = None

    @model_validator(mode="after")
    def check_proof(self) -> "ProofJWT":
        self.validate_alg()
        self.validate_typ()
        self.validate_jwk()
        self.validate_iss()
        self.validate_aud()
        self.validate_iat()
        self.validate_nonce()
        return self

    def validate_alg(self):
        self.alg = self.strip(self.alg)
        self.check_missing_parameter(self.alg, "proofs.jwt.alg", CREDENTIAL_ENDPOINT)

    def validate_typ(self):
        self.typ = self.strip(self.typ)
        self.check_missing_parameter(self.typ, "proofs.jwt.typ", CREDENTIAL_ENDPOINT)
        self.check_invalid_parameter(
            self.typ != JWT_PROOF_TYP, self.typ, "proofs.jwt.typ", CREDENTIAL_ENDPOINT
        )

    def validate_jwk(self):
        self.check_missing_parameter(self.jwk, "proofs.jwt.jwk", CREDENTIAL_ENDPOINT)
        if not isinstance(self.jwk, dict) or "kty" not in self.jwk:
            logger.error("proofs.jwt.jwk missing kty in request `credential` endpoint")
            raise InvalidRequestException("missing proofs.jwt.jwk kty")

    def validate_iss(self):
        self.iss = self.strip(self.iss)
        self.check_missing_parameter(self.iss, "proofs.jwt.iss", CREDENTIAL_ENDPOINT)
        self.check_invalid_parameter(
            self.iss != self.get_ctx(CLIENT_ID_CTX),
            self.iss,
            "proofs.jwt.iss",
            CREDENTIAL_ENDPOINT,
        )

    def validate_aud(self):
        self.aud = self.strip(self.aud)
        self.check_missing_parameter(self.aud, "proofs.jwt.aud", CREDENTIAL_ENDPOINT)
        self.check_invalid_parameter(
            self.aud != self.get_ctx(ENTITY_ID_CTX),
            self.aud,
            "proofs.jwt.aud",
            CREDENTIAL_ENDPOINT,
        )

    def validate_iat(self):
        self.check_invalid_parameter(
            not is_valid_unix_timestamp(self.iat),
            self.iat,
            "proofs.jwt.iat",
            CREDENTIAL_ENDPOINT,
        )

    def validate_nonce(self):
        self.nonce = self.strip(self.nonce)
        self.check_missing_parameter(self.nonce, "proofs.jwt.nonce", CREDENTIAL_ENDPOINT)


class Proofs(OpenId4VciBaseModel):
    """
    Represents the 'proofs' object required in the Credential Endpoint request, used to
    verify possession of key material by the Credential holder.

    Attributes:
        jwt (list[str]): Array of JWT strings, each a proof of possession.

    Validation:
        - jwt must be a non-empty list of non-empty strings.
    """

    jwt: list[str] = None

    @model_validator(mode="after")
    def check_proofs(self) -> "Proofs":
        self.validate_jwt()
        return self

    def validate_jwt(self):
        if not isinstance(self.jwt, list) or not self.jwt:
            self.check_missing_parameter(None, "proofs.jwt", CREDENTIAL_ENDPOINT)
        stripped = []
        for item in self.jwt:
            value = self.strip(item) if isinstance(item, str) else item
            self.check_missing_parameter(value, "proofs.jwt", CREDENTIAL_ENDPOINT)
            stripped.append(value)
        self.jwt = stripped


class CredentialEndpointRequest(OpenId4VciBaseModel):
    """
    Model for incoming Credential Endpoint requests.

    Attributes:
        credential_identifier (str): Required if authorization_details include openid_credential.
        credential_configuration_id (str): Required only if credential_identifiers is not present.
        proofs (Proofs): Required. Contains the JWT-based proofs of possession.
        transaction_id (str): Optional. Required only in deferred flows.

    Validation:
        - credential_identifier must be present if openid_credential is in use.
        - credential_configuration_id must not be used when credential_identifier is present.
        - proofs must include at least one valid JWT.
    """

    credential_identifier: str = None
    credential_configuration_id: str = None
    proofs: Proofs = None
    transaction_id: str = None

    @model_validator(mode="after")
    def check_credential_endpoint_request(self) -> "CredentialEndpointRequest":
        self.validate_credential_id()
        self.validate_proofs()
        self.validate_transaction_id()
        return self

    def validate_credential_id(self):
        auth_det_req = cast(list[dict], self.get_ctx(AUTHORIZATION_DETAILS_CTX))
        self.credential_identifier = self.strip(self.credential_identifier)
        self.credential_configuration_id = self.strip(self.credential_configuration_id)

        if self.credential_identifier and self.credential_configuration_id:
            raise InvalidRequestException(
                "`credential_identifier` and `credential_configuration_id` both evaluated in `credential` endpoint"
            )

        has_openid_credential = any(
            ad.get("type") == OPEN_ID_CREDENTIAL_TYPE for ad in auth_det_req
        )

        if has_openid_credential:
            self.check_missing_parameter(
                self.credential_identifier, "credential_identifier", CREDENTIAL_ENDPOINT
            )
            self.check_unexpected_parameter(
                self.credential_configuration_id,
                "credential_configuration_id",
                CREDENTIAL_ENDPOINT,
            )
            valid_identifiers = []
            for ad in auth_det_req:
                if ad.get("type") == OPEN_ID_CREDENTIAL_TYPE:
                    valid_identifiers.extend(ad.get("credential_identifiers"))
            self.check_invalid_parameter(
                self.credential_identifier not in valid_identifiers,
                self.credential_identifier,
                "credential_identifier",
                CREDENTIAL_ENDPOINT,
            )
        else:
            self.check_missing_parameter(
                self.credential_configuration_id,
                "credential_configuration_id",
                CREDENTIAL_ENDPOINT,
            )
            self.check_unexpected_parameter(
                self.credential_identifier, "credential_identifier", CREDENTIAL_ENDPOINT
            )

    def validate_proofs(self):
        try:
            proof_required = self.get_ctx(PROOF_JWT_REQUIRED_CTX)
        except ValueError:
            proof_required = False
        if proof_required:
            self.check_missing_parameter(self.proofs, "proofs", CREDENTIAL_ENDPOINT)
        if self.proofs:
            Proofs.model_validate(self.proofs)

    def validate_transaction_id(self):
        pass
