from copy import deepcopy

from satosa.context import Context

from pyeudiw.jwk.public import sanitize_jwks_for_publication
from pyeudiw.satosa.frontends.openid4vci.endpoints.vci_base_endpoint import (
    VCIBaseEndpoint,
)
from pyeudiw.satosa.utils.response import JsonResponse


class CredentialIssuerMetadataHandler(VCIBaseEndpoint):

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

        if not self.config.get("metadata", {}).get("openid_credential_issuer"):
            raise ValueError(
                "Missing 'openid_credential_issuer' in metadata configuration."
            )

    def _absolutize_metadata_url(self, value: str) -> str:
        """Prefix a relative path with the module base URL when no scheme is set."""
        if not isinstance(value, str) or not value or "http" in value:
            return value
        if value.startswith("/"):
            return f"{self._backend_url}{value}"
        return f"{self._backend_url}/{value}"

    @property
    def openid_credential_issuer_metadata_as_dict(self) -> dict:
        """Returns the credential issuer metadata as a dictionary."""

        ec_payload = deepcopy(
            self.config.get("metadata", {}).get("openid_credential_issuer", {})
        )
        if "jwks" in ec_payload:
            # metadata jwks hold private keys; only public members may be served
            ec_payload["jwks"] = sanitize_jwks_for_publication(ec_payload["jwks"])
        for k in ec_payload:
            if not isinstance(ec_payload[k], str):
                continue
            # path-only endpoint URLs and jwks_uri must be absolute when published
            if "endpoint" in k or k == "jwks_uri":
                ec_payload[k] = self._absolutize_metadata_url(ec_payload[k])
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
            message=self.openid_credential_issuer_metadata_as_dict,
            status="200",
        )
