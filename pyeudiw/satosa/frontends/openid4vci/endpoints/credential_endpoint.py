import json
import logging
import inspect

from cryptojwt.jwk.jwk import key_from_jwk_dict
from satosa.context import Context
from satosa.response import Response

from pyeudiw.jwt.exceptions import JWSVerificationError
from pyeudiw.jwt.jws_helper import JWSHelper
from pyeudiw.jwt.utils import decode_jwt_header, decode_jwt_payload
from pyeudiw.satosa.exceptions import InvalidRequestException
from pyeudiw.satosa.frontends.openid4vci.endpoints.base_credential_endpoint import (
    BaseCredentialEndpoint,
    extract_credential_proof_jwt,
)
from pyeudiw.satosa.frontends.openid4vci.models.credential_endpoint_request import (
    CredentialEndpointRequest,
    ProofJWT,
)
from pyeudiw.satosa.frontends.openid4vci.models.credential_endpoint_response import (
    CredentialEndpointResponse,
)
from pyeudiw.satosa.frontends.openid4vci.models.deferred_credential_endpoint_response import (
    CredentialItem,
)
from pyeudiw.satosa.frontends.openid4vci.models.openid4vci_basemodel import (
    AUTHORIZATION_DETAILS_CTX,
    CLIENT_ID_CTX,
    ENTITY_ID_CTX,
    NONCE_CTX,
    PROOF_JWT_REQUIRED_CTX,
    OpenId4VciBaseModel,
)
from pyeudiw.satosa.frontends.openid4vci.storage.entity import AuthorizationSession
from pyeudiw.satosa.frontends.openid4vci.tools.exceptions import (
    MissingProofJWTException,
)
from pyeudiw.satosa.utils.validation import (
    METADATA_TYPE_WALLET_PROVIDER,
    validate_subject_trust_chain,
)
from pyeudiw.trust.exceptions import NoCriptographicMaterial
from pyeudiw.trust.model.trust_source import TrustSourceData

logger = logging.getLogger(__name__)


def _jwk_thumbprint(jwk_dict: dict) -> str:
    return key_from_jwk_dict(jwk_dict).thumbprint("SHA-256")


def _wallet_provider_x5c_keys(
    issuer: str, x5c: list, trust_evaluator
) -> list[dict]:
    """Return leaf keys when the key attestation x5c chains to a configured CA."""
    handlers = getattr(trust_evaluator, "handlers", None) or []
    for handler in handlers:
        material_name = getattr(handler, "get_handled_trust_material_name", None)
        if not callable(material_name) or material_name() != "x5c":
            continue
        trust_source = TrustSourceData.empty(issuer)
        try:
            status, trust_source = handler.validate_trust_material(x5c, trust_source)
        except Exception as exc:
            logger.debug(
                "key_attestation x5c validation failed for %s: %s", issuer, exc
            )
            continue
        if not status:
            continue
        evaluation = trust_source.get_trust_evaluation_type_by_handler_name(
            handler.name
        )
        if evaluation and evaluation.jwks:
            return list(evaluation.jwks)
    return []


def _wallet_provider_federation_keys(issuer: str, trust_evaluator) -> list[dict]:
    """Return wallet_solution keys after a valid federation trust chain."""
    handlers = getattr(trust_evaluator, "handlers", None) or []
    for handler in handlers:
        authority_hints = getattr(handler, "authority_hints", None)
        httpc_params = getattr(handler, "httpc_params", None)
        if not isinstance(authority_hints, list) or not authority_hints:
            continue
        if not isinstance(httpc_params, dict):
            continue
        entity = validate_subject_trust_chain(issuer, authority_hints, httpc_params)
        metadata = (entity or {}).get("metadata") or {}
        provider = metadata.get(METADATA_TYPE_WALLET_PROVIDER) or {}
        keys = (provider.get("jwks") or {}).get("keys") or []
        if keys:
            return keys
    return []


def _wallet_provider_attestation_keys(
    issuer: str, trust_evaluator, x5c: list | None = None
) -> list[dict]:
    """Return the Wallet Provider keys that sign a key attestation.

    A certificate chain in the ``x5c`` header is sufficient when it validates
    against a configured CA. Otherwise the keys are the ``wallet_solution``
    keys of the provider entity configuration.
    """
    if x5c:
        if keys := _wallet_provider_x5c_keys(issuer, x5c, trust_evaluator):
            return keys
        logger.debug(
            "key_attestation x5c for %s is not a chain to a configured CA", issuer
        )
    if keys := _wallet_provider_federation_keys(issuer, trust_evaluator):
        return keys
    raise NoCriptographicMaterial(f"no wallet provider attestation keys for {issuer}")


def _verify_key_attestation(
    proof_jwt: str, proof_payload: dict, trust_evaluator
) -> None:
    """Verify key_attestation (WUA) in proof JWT header when present."""
    logger.debug(f"Entering method: {inspect.getframeinfo(inspect.currentframe()).function}. Params [proof_jwt: {proof_jwt}, proof_payload: {proof_payload}, trust_evaluator: {trust_evaluator}]")

    try:
        header = decode_jwt_header(proof_jwt)
    except Exception:
        return

    wua_jwt = header.get("key_attestation")

    if not wua_jwt:
        return
    try:
        wua_header = decode_jwt_header(wua_jwt)
        wua_payload_unverified = decode_jwt_payload(wua_jwt)
        wua_iss = wua_payload_unverified.get("iss")
    except Exception:
        raise InvalidRequestException("invalid key_attestation in credential proof")


    if not wua_iss:
        raise InvalidRequestException("key_attestation missing iss")

    x5c = wua_header.get("x5c")
    if not isinstance(x5c, list):
        x5c = None

    try:
        wp_keys = _wallet_provider_attestation_keys(
            wua_iss, trust_evaluator, x5c=x5c
        )
    except NoCriptographicMaterial:
        raise InvalidRequestException(
            "cannot resolve Wallet Provider keys for key_attestation"
        )
    wua_helper = JWSHelper(wp_keys)

    try:
        wua_payload = wua_helper.verify(wua_jwt)
    except JWSVerificationError:
        raise InvalidRequestException("invalid key_attestation signature")

    # cnf = wua_payload.get("cnf") or {}
    # print(f"cnf: {cnf}")
    wua_jwk = wua_payload.get("attested_keys")[0] # @Todo Talking with Giuseppe -> https://italia.github.io/eid-wallet-it-docs/releases/1.3.3/en/wallet-provider-endpoint.html#wallet-unit-attestation-jwt
    if not wua_jwk:
        raise InvalidRequestException("key_attestation missing cnf.jwk")

    # proof_jwk_str = proof_payload.get("jwk")
    # print(f"proof_jwk_str: {proof_jwk_str}")
    proof_jwk_str = header.get("jwk") # @Todo Talking with Giuseppe -> https://italia.github.io/eid-wallet-it-docs/releases/1.3.3/en/credential-issuance-endpoint.html#credential-request:~:text=The%20JWT%20proof%20type%20MUST

    if not proof_jwk_str:
        raise InvalidRequestException("proof missing jwk")

    try:
        proof_jwk = (
            json.loads(proof_jwk_str)
            if isinstance(proof_jwk_str, str)
            else proof_jwk_str
        )

    except (json.JSONDecodeError, TypeError):
        raise InvalidRequestException("invalid proof.jwk")
    if _jwk_thumbprint(proof_jwk) != _jwk_thumbprint(wua_jwk):
        raise InvalidRequestException(
            "proof jwk does not match key_attestation cnf.jwk"
        )


class CredentialHandler(BaseCredentialEndpoint):
    """
    Handle a POST request to the credential endpoint.
    """

    def validate_request(self, context: Context, entity: dict) -> OpenId4VciBaseModel:
        """
        Validate a POST request to the credential endpoint.

        This method checks whether the body of the incoming HTTP request
        contains a valid JSON structure that conforms to the
        CredentialEndpointRequest model.

        Args:
            context (Context): The SATOSA context containing request data.
            entity (dict): The stored session/entity related to the request.

        Raises:
            pydantic.ValidationError: If the request body does not match the expected schema.
        """
        body = self._get_body(context)
        if body is None:
            body_dict = {}
        elif isinstance(body, dict):
            body_dict = body
        else:
            try:
                body_dict = json.loads(body) if isinstance(body, str) else {}
            except (json.JSONDecodeError, TypeError):
                body_dict = {}
        proof_jwt = extract_credential_proof_jwt(body_dict) or None

        if self.proof_jwt_required and not proof_jwt:
            raise MissingProofJWTException("missing proof JWT")
        if not self.proof_jwt_required and not proof_jwt:
            logger.debug("Missing JWTProof since it is not configured")

        c_req = CredentialEndpointRequest.model_validate(
            body_dict,
            context={
                AUTHORIZATION_DETAILS_CTX: entity.get("authorization_details", {}),
                PROOF_JWT_REQUIRED_CTX: self.proof_jwt_required,
            },
        )

        if not c_req.proofs or not c_req.proofs.jwt:
            return c_req

        proof_jwt = c_req.proofs.jwt[0]
        proof_header = decode_jwt_header(proof_jwt)
        proof_jws_helper = JWSHelper(proof_header.get("jwk"))
        proof_payload = proof_jws_helper.verify(proof_jwt)
        _verify_key_attestation(proof_jwt, proof_payload, self._trust_evaluator)
        ProofJWT.model_validate(
            (proof_payload | proof_header), #todo split header and payload for Proof model
            context={
                CLIENT_ID_CTX: entity["client_id"],
                ENTITY_ID_CTX: self.entity_id
            },
        )
        return c_req

    def to_response(
        self, context: Context, auth_session: AuthorizationSession, credential_id: str | None
    , **kwargs) -> Response:
        """
        Generate a response containing the issued credential.

        This method handles the issuance of the requested credential (e.g., SD-JWT)
        and formats it into a compliant response using the
        CredentialEndpointResponse helper.

        Args:
            context (Context): The SATOSA context.
            auth_session (AuthorizationSession): session data.

        Returns:
            Response: A SATOSA HTTP response with the issued credential.
        """
        return CredentialEndpointResponse.to_response(
            [
                CredentialItem(credential=cred)
                for cred in self.build_credential(auth_session, credential_id, **kwargs)
            ]
        )
