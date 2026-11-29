from copy import deepcopy

from satosa.context import Context

from pyeudiw.jwk.public import sanitize_jwks_for_publication
from pyeudiw.satosa.frontends.openid4vci.endpoints.vci_base_endpoint import (
    VCIBaseEndpoint,
)
from pyeudiw.satosa.utils.response import JsonResponse


class OauthAuthorizationServerMetadataHandler(VCIBaseEndpoint):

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

        super().__init__(config, internal_attributes, base_url, name)

        if not self.config.get("metadata", {}).get("oauth_authorization_server"):
            raise ValueError(
                "Missing 'oauth_authorization_server' in metadata configuration."
            )

    @property
    def oauth_authorization_server_metadata_as_dict(self) -> dict:
        """Returns the OAuth authorization server metadata as a dictionary."""

        ec_payload = deepcopy(
            self.config.get("metadata", {}).get("oauth_authorization_server", {})
        )
        if "jwks" in ec_payload:
            # metadata jwks hold private keys; only public members may be served
            ec_payload["jwks"] = sanitize_jwks_for_publication(ec_payload["jwks"])
        return ec_payload

    def endpoint(self, context: Context) -> JsonResponse:
        """
        Handle request to the metadata endpoint.

        Args:
            context (Context): The SATOSA context.
        Returns:
            A Response object.
        """

        return JsonResponse(
            message=self.oauth_authorization_server_metadata_as_dict,
            status="200",
        )
