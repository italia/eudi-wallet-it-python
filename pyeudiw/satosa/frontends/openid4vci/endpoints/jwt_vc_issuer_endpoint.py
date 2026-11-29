from satosa.context import Context

from pyeudiw.jwk.public import sanitize_jwks_for_publication
from pyeudiw.satosa.frontends.openid4vci.endpoints.vci_base_endpoint import (
    VCIBaseEndpoint,
)
from pyeudiw.satosa.utils.response import JsonResponse


class JwtVcIssuerMetadataHandler(VCIBaseEndpoint):

    def __init__(
        self,
        config: dict,
        internal_attributes: dict[str, dict[str, str | list[str]]],
        base_url: str,
        name: str,
        *args
    ):
        """
        Initialize the JWT-VC issuer metadata endpoint handler.

        Args:
            config (dict): The configuration dictionary.
            internal_attributes (dict): The internal attributes config.
            base_url (str): The base URL of the service.
            name (str): The name of the SATOSA module to append to the URL.
        """

        super().__init__(config, internal_attributes, base_url, name)

        if not self.config.get("metadata", {}).get("openid_credential_issuer"):
            raise ValueError(
                "Missing 'openid_credential_issuer' in metadata configuration."
            )

    @property
    def jwt_vc_issuer_metadata_as_dict(self) -> dict:
        """
        Returns the JWT-VC issuer metadata containing the JWK set.

        This endpoint is the target of openid_credential_issuer.jwks_uri and
        also serves SD-JWT VC JWT Issuer Metadata. Issuer jwks hold private
        keys; only public members may be served.
        """

        metadata = self.config.get("metadata", {})
        jwks = metadata.get("openid_credential_issuer", {}).get("jwks", [])
        sanitized = sanitize_jwks_for_publication(jwks)
        if isinstance(sanitized, list):
            jwks_obj = {"keys": sanitized}
        elif isinstance(sanitized, dict) and "keys" in sanitized:
            jwks_obj = sanitized
        else:
            jwks_obj = {"keys": []}
        return {
            "issuer": self.entity_id,
            "jwks": jwks_obj,
        }

    def endpoint(self, context: Context) -> JsonResponse:
        """
        Handle request to the JWT-VC issuer metadata endpoint.

        This endpoint serves the issuer's JWKS so external parties can
        verify signatures on credentials issued by this system.

        Args:
            context (Context): The SATOSA context.
        Returns:
            A Response object with status 200 and the JWKS metadata.
        """

        return JsonResponse(
            message=self.jwt_vc_issuer_metadata_as_dict,
            status="200",
        )
