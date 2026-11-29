import copy
import json

from satosa.context import Context
from satosa.response import Response

from pyeudiw.jwk.public import public_jwks, sanitize_metadata_jwks
from pyeudiw.jwt.jws_helper import JWSHelper
from pyeudiw.satosa.frontends.openid4vci.endpoints.vci_base_endpoint import (
    VCIBaseEndpoint,
)
from pyeudiw.tools.content_type import APPLICATION_JSON, ENTITY_STATEMENT_JWT
from pyeudiw.tools.utils import exp_from_now, iat_now

# COSE algorithm identifiers (RFC 8152) for mso_mdoc credential signing.
# The live configuration keeps JOSE names, because CredentialConfiguration
# validates credential_signing_alg_values_supported as a list of strings.
# IT Wallet 1.4 entity statements require the numeric identifiers instead.
_JOSE_TO_COSE_ALG = {
    "ES256": -7,
    "ES384": -35,
    "ES512": -36,
}


def _cose_signing_algs_for_mdoc(metadata: dict) -> None:
    """Rewrite mso_mdoc signing algorithms to COSE integers on a metadata copy."""
    issuer = metadata.get("openid_credential_issuer")
    if not isinstance(issuer, dict):
        return
    configs = issuer.get("credential_configurations_supported")
    if not isinstance(configs, dict):
        return
    for cred in configs.values():
        if not isinstance(cred, dict) or cred.get("format") != "mso_mdoc":
            continue
        algs = cred.get("credential_signing_alg_values_supported")
        if not isinstance(algs, list):
            continue
        cred["credential_signing_alg_values_supported"] = [
            _JOSE_TO_COSE_ALG.get(alg, alg) if isinstance(alg, str) else alg
            for alg in algs
        ]


class MetadataHandler(VCIBaseEndpoint):

    def __init__(
        self,
        config: dict,
        internal_attributes: dict[str, dict[str, str | list[str]]],
        base_url: str,
        name: str,
        *args
    ):
        """
        Initialize the OpenID4VCI metadata endpoint class.

        Args:
            config (dict): The configuration dictionary.
            internal_attributes (dict): The internal attributes config.
            base_url (str): The base URL of the service.
            name (str): The name of the SATOSA module to append to the URL.
        """

        self.federation_config = (
            config.get("trust", {}).get("federation", {}).get("config", {})
        )
        super().__init__(config, internal_attributes, base_url, name)
        self.federation_jwks = self.federation_config.get("federation_jwks", [])

    def _ensure_credential_issuer(
        self, metadata: dict, metadata_key: str, issuer_key: str
    ):
        metadata_val = metadata.get(metadata_key)
        if (
            metadata_val
            and isinstance(metadata_val, dict)
            and not metadata_val.get(issuer_key)
        ):
            metadata_val[issuer_key] = self._backend_url

    @property
    def metadata(self) -> dict:
        # Work on a copy: never mutate live config (private jwks stay private there).
        metadata = sanitize_metadata_jwks(self.config.get("metadata", {}))
        for mapping_config in self.credential_configuration.ensure_credential_issuer:
            if isinstance(mapping_config, dict):
                for metadata_key, issuer_key in mapping_config.items():
                    self._ensure_credential_issuer(metadata, metadata_key, issuer_key)
        for cred_issuer in metadata.values():
            if not isinstance(cred_issuer, dict):
                continue
            for k in cred_issuer:
                if not isinstance(cred_issuer[k], str):
                    continue
                # path-only endpoint URLs and jwks_uri must be absolute when published
                if "endpoint" in k or k == "jwks_uri":
                    value = cred_issuer[k]
                    if "http" in value:
                        continue
                    if value.startswith("/"):
                        cred_issuer[k] = f"{self._backend_url}{value}"
                    else:
                        cred_issuer[k] = f"{self._backend_url}/{value}"
        return metadata

    @property
    def pub_federation_jwks(self) -> list:
        return public_jwks(self.federation_jwks)

    @property
    def entity_configuration_as_dict(self) -> dict:
        """Returns the entity configuration as a dictionary."""

        metadata = copy.deepcopy(self.metadata)
        _cose_signing_algs_for_mdoc(metadata)
        ec_payload = {
            "exp": exp_from_now(
                minutes=self.federation_config.get("entity_configuration_exp")
            ),
            "iat": iat_now(),
            "iss": self.entity_id,
            "sub": self.entity_id,
            "jwks": {"keys": self.pub_federation_jwks},
            "metadata": metadata,
            "authority_hints": self.federation_config.get("authority_hints", []),
        }
        trust_marks = self.federation_config.get("trust_marks") or []
        if trust_marks:
            ec_payload["trust_marks"] = trust_marks
        return ec_payload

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
                "alg": self.federation_config.get("default_sig_alg"),
                "kid": _jwk["kid"],
                "typ": "entity-statement+jwt",
            },
            plain_dict=data,
        )

    def endpoint(self, context: Context) -> Response:
        """
        Handle request to the metadata endpoint.

        Args:
            context (Context): The SATOSA context.
        Returns:
            A Response object.
        """

        is_json = context.qs_params.get("format", "") == "json"
        return Response(
            (
                json.dumps(self.entity_configuration_as_dict)
                if is_json
                else self.entity_configuration
            ),
            status="200",
            content=APPLICATION_JSON if is_json else ENTITY_STATEMENT_JWT,
        )

    def _validate_configs(self):
        credential_configuration = self.config_utils.get_credential_configurations()
        if not credential_configuration:
            self._validate_required_configs(
                [
                    ("credential_configurations", credential_configuration),
                ]
            )

        self.credential_configuration = credential_configuration
