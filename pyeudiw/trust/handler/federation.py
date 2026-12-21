import json
import logging
import inspect
from typing import Any, Callable, List, Union

from satosa.context import Context
from satosa.response import Response

from pyeudiw.federation.exceptions import TimeValidationError
from pyeudiw.federation.policy import TrustChainPolicy
from pyeudiw.federation.statements import get_entity_configurations
from pyeudiw.federation.trust_chain_builder import TrustChainBuilder
from pyeudiw.federation.trust_chain_validator import StaticTrustChainValidator
from pyeudiw.jwk import JWK
from pyeudiw.jwt.jws_helper import JWSHelper
from pyeudiw.jwt.utils import decode_jwt_payload
from pyeudiw.storage.exceptions import EntryNotFound
from pyeudiw.tools.base_logger import BaseLogger
from pyeudiw.tools.utils import exp_from_now, iat_now
from pyeudiw.trust.exceptions import MissingProtocolSpecificJwks, UnknownTrustAnchor
from pyeudiw.trust.handler.commons import DEFAULT_HTTPC_PARAMS
from pyeudiw.trust.handler.interface import TrustHandlerInterface
from pyeudiw.trust.model.trust_source import TrustEvaluationType, TrustSourceData

logger = logging.getLogger(__name__)

_ISSUER_METADATA_TYPE = "openid_credential_issuer"


class FederationHandler(TrustHandlerInterface, BaseLogger):

    _TRUST_TYPE = "federation"
    _TRUST_PARAMETER_NAME = "trust_chain"

    def __init__(
        self,
        metadata: dict,
        authority_hints: List[str],
        trust_anchors: dict[str, dict[str, str]],
        default_sig_alg: str,
        federation_jwks: List[dict[str, Union[str, List[str]]]],
        trust_marks: List[dict],
        federation_entity_metadata: dict[str, str],
        client_id: str,
        entity_configuration_exp: int = 800,
        httpc_params: dict = DEFAULT_HTTPC_PARAMS,
        cache_ttl: int = 0,
        metadata_type: str = _ISSUER_METADATA_TYPE,
        include_issued_jwt_header_param: bool = False,
        **kwargs,
    ):

        self.httpc_params = httpc_params
        self.cache_ttl = cache_ttl
        # TODO - this MUST be handled in httpc_params ...
        self.http_async_calls = False
        self.client_id = client_id

        self.metadata_type = metadata_type
        self.metadata: dict = metadata
        self.authority_hints: List[str] = authority_hints
        self.trust_anchors: dict[str, dict[str, str]] = trust_anchors
        self.default_sig_alg: str = default_sig_alg
        self.federation_jwks: List[dict[str, Union[str, List[str]]]] = federation_jwks
        self.trust_marks: List[dict] = trust_marks
        self.federation_entity_metadata: dict[str, str] = federation_entity_metadata
        self.client_id: str = federation_entity_metadata.get("iss", client_id)
        self.entity_configuration_exp = entity_configuration_exp
        self.include_issued_jwt_header_param = include_issued_jwt_header_param

        self.federation_public_jwks = [
            JWK(i).as_public_dict() for i in self.federation_jwks
        ]

        if isinstance(self.metadata["jwks"], dict) and self.metadata["jwks"].get(
            "keys"
        ):
            self.metadata["jwks"] = self.metadata["jwks"].pop("keys")

        self.metadata_jwks = [JWK(i) for i in self.metadata["jwks"]]
        self.metadata["jwks"] = {
            "keys": [i.as_public_dict() for i in self.metadata_jwks]
        }

        self.metadata_policy_resolver = TrustChainPolicy()

        for k, v in kwargs.items():
            if not hasattr(self, k):
                logger.warning(
                    f"Trust - FederationHandler. {k} was provided in the init but not handled."
                )

    @staticmethod
    def _flatten_trust_chain(chain: list) -> list[str]:
        """Flatten nested JWT lists produced by TrustChainBuilder.get_trust_chain()."""
        flat: list[str] = []
        for item in chain:
            if isinstance(item, list):
                flat.extend(FederationHandler._flatten_trust_chain(item))
            elif isinstance(item, (bytes, bytearray)):
                flat.append(item.decode())
            elif item:
                flat.append(item)
        return flat

    def extract_and_update_trust_materials(self, issuer, trust_source):
        logger.debug(
            f"Entering method: {inspect.getframeinfo(inspect.currentframe()).function}. "
            f"Params [issuer: {issuer}, trust_source: {trust_source}]"
        )
        if not issuer:
            return trust_source

        for ta_id in self.trust_anchors:
            try:
                builder = TrustChainBuilder(
                    subject=issuer,
                    trust_anchor=ta_id,
                    httpc_params=self.httpc_params,
                )
                builder.start()
                if not builder.is_valid:
                    logger.warning(
                        f"Trust chain discovery for issuer {issuer} "
                        f"toward trust anchor {ta_id} is not valid"
                    )
                    continue

                chain = self._flatten_trust_chain(builder.get_trust_chain())
                if not chain:
                    logger.warning(
                        f"Empty trust chain for issuer {issuer} "
                        f"toward trust anchor {ta_id}"
                    )
                    continue

                status, trust_source = self.validate_trust_material(
                    chain, trust_source
                )
                if status:
                    return trust_source
            except Exception as e:
                logger.warning(
                    f"Cannot resolve trust chain for issuer {issuer} "
                    f"toward trust anchor {ta_id}: {e}"
                )
                continue

        logger.warning(
            f"Cannot extract federation trust materials for issuer {issuer}: "
            "no valid chain to a configured trust anchor"
        )
        return trust_source

    def get_metadata(self, issuer, trust_source):
        return trust_source

    @property
    def entity_configuration(self) -> str:
        """
        Returns the entity configuration as a JWT.

        :return: The entity configuration
        :rtype: str
        """

        data = self.entity_configuration_as_dict
        _jwk = self.federation_jwks[0]
        jwshelper = JWSHelper(_jwk)
        return jwshelper.sign(
            protected={
                "alg": self.default_sig_alg,
                "kid": _jwk["kid"],
                "typ": "entity-statement+jwt",
            },
            plain_dict=data,
        )

    @property
    def entity_configuration_as_dict(self) -> dict:
        """Returns the entity configuration as a dictionary."""

        ec_payload = {
            "exp": exp_from_now(minutes=self.entity_configuration_exp),
            "iat": iat_now(),
            "iss": self.client_id,
            "sub": self.client_id,
            "jwks": {"keys": self.federation_public_jwks},
            "metadata": {
                self.metadata_type: self.metadata,
                "federation_entity": self.federation_entity_metadata,
            },
            "authority_hints": self.authority_hints,
        }
        if self.trust_marks:
            ec_payload["trust_marks"] = self.trust_marks
        return ec_payload

    def entity_configuration_endpoint(self, context: Context, *args ) -> Response:
        """
        Entity Configuration endpoint.

        :param context: The current context
        :type context: Context

        :return: The entity configuration
        :rtype: Response
        """

        if context.qs_params.get("format", "") == "json":
            return Response(
                json.dumps(self.entity_configuration_as_dict),
                status="200",
                content="application/json",
            )
        else:
            return Response(
                self.entity_configuration,
                status="200",
                content="application/entity-statement+jwt",
            )

    def build_metadata_endpoints(
        self, backend_name: str, entity_uri: str
    ) -> list[tuple[str, Callable[[Context, Any], Response]]]:
        metadata_path = f'{backend_name.strip("/")}/.well-known/openid-federation'
        return [(metadata_path, self.entity_configuration_endpoint)]

    def get_handled_trust_material_name(self) -> str:
        return FederationHandler._TRUST_PARAMETER_NAME

    def extract_jwt_header_trust_parameters(
        self, trust_source: TrustSourceData
    ) -> dict:
        tp: dict = trust_source.serialize().get(FederationHandler._TRUST_TYPE, {})
        if trust_chain := tp.get(FederationHandler._TRUST_PARAMETER_NAME, None):
            return {"trust_chain": trust_chain}
        return {}

    def validate_trust_material(
        self,
        chain: list[str],
        trust_source: TrustSourceData,
    ) -> tuple[bool, TrustSourceData]:
        """
        Validate the trust chain of the trust source.

        :param trust_source: The trust source
        :type trust_source: TrustSourceData

        :returns: If the trust chain is valid
        :rtype: bool
        """

        _first_statement = decode_jwt_payload(chain[-1])
        trust_anchor_eid = _first_statement.get("iss", None)

        if not trust_anchor_eid:
            raise UnknownTrustAnchor(
                "Unknown Trust Anchor: can't find 'iss' in the "
                f"first entity statement: {_first_statement} "
            )

        if trust_anchor_eid not in self.trust_anchors:
            raise UnknownTrustAnchor(
                f"Unknown Trust Anchor: '{trust_anchor_eid}' is not "
                "a recognizable Trust Anchor."
            )

        if len(self.trust_anchors[trust_anchor_eid]) != 0:
            jwks = self.trust_anchors[trust_anchor_eid]
        else:
            try:
                ta_ec = get_entity_configurations(
                    trust_anchor_eid, self.httpc_params, False
                )[0]
                if isinstance(ta_ec, bytes):
                    ta_ec = ta_ec.decode("utf-8")
                decoded_ec = decode_jwt_payload(ta_ec)
            except Exception as e:
                raise UnknownTrustAnchor(
                    f"Cannot fetch Trust Anchor '{trust_anchor_eid}' entity configuration: {e}"
                ) from e

            if (
                decoded_ec.get("iss") != trust_anchor_eid
                or decoded_ec.get("sub") != trust_anchor_eid
            ):
                raise UnknownTrustAnchor(
                    f"Trust Anchor '{trust_anchor_eid}' entity configuration "
                    "has unexpected iss/sub"
                )
            jwks = (decoded_ec.get("jwks") or {}).get("keys") or []

        if not jwks:
            raise MissingProtocolSpecificJwks(
                f"Cannot find any jwks in for the Trust Anchor '{trust_anchor_eid}'"
            )

        tc = StaticTrustChainValidator(chain, jwks, self.httpc_params)

        _is_valid = False

        try:
            _is_valid = tc.validate()
        except TimeValidationError:
            logger.warning(f"Trust Chain {tc.entity_id} is expired")
        except Exception as e:
            logger.warning(
                f"Cannot validate Trust Chain {tc.entity_id} for the following reason: {e}"
            )

        db_chain = None

        if not _is_valid:
            try:
                db_chain = getattr(trust_source, "federation").trust_chain

                if StaticTrustChainValidator(
                    db_chain, jwks, self.httpc_params
                ).is_valid:
                    self.is_trusted = True
                    return self.is_trusted, trust_source

            except (EntryNotFound, Exception):
                pass

            _is_valid = tc.update()

        if not _is_valid:
            return False, trust_source

        leaf_payload = decode_jwt_payload(chain[0])
        if leaf_payload.get("sub") != trust_source.entity_id:
            logger.warning(
                "Trust chain leaf sub %s does not match entity_id %s",
                leaf_payload.get("sub"),
                trust_source.entity_id,
            )
            return False, trust_source

        leaf_jwks = leaf_payload.get("jwks", {}).get("keys", [])

        trust_source.add_trust_param(
            FederationHandler._TRUST_TYPE,
            TrustEvaluationType(
                attribute_name=FederationHandler._TRUST_PARAMETER_NAME,
                trust_chain=chain,
                jwks=[JWK(key=jwk).as_dict() for jwk in leaf_jwks],
                expiration_date=0,
                trust_handler_name=str(self.__class__.__name__),
            ),
        )

        return True, trust_source
