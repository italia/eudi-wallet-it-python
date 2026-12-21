import base64
import io
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

import pyqrcode
from satosa.attribute_mapping import AttributeMapper
from satosa.context import Context
from satosa.internal import InternalData
from satosa.response import Redirect, Response

from pyeudiw.satosa.backends.openid4vp.authorization_request import (
    build_authorization_request_url,
    require_prefixed_client_id,
)
from pyeudiw.satosa.backends.openid4vp.endpoints.vp_base_endpoint import VPBaseEndpoint
from pyeudiw.satosa.backends.openid4vp.schemas.flow import RemoteFlowType
from pyeudiw.satosa.backends.openid4vp.utils import detect_flow_typ
from pyeudiw.satosa.utils.html_template import Jinja2TemplateHandler
from pyeudiw.trust.dynamic import CombinedTrustEvaluator


def _request_uri_with_id(base_url: str, request_id: str) -> str:
    parts = urlsplit(base_url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query["request_uri_id"] = request_id
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment)
    )


def _qr_svg_base64(text: str, color: str) -> str:
    code = pyqrcode.create(text, error="Q")
    buffer = io.BytesIO()
    code.svg(buffer, scale=4, module_color=color, xmldecl=False, omithw=False)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


class PreRequestHandler(VPBaseEndpoint):

    def __init__(
        self,
        config: dict,
        internal_attributes: dict[str, dict[str, str | list[str]]],
        base_url: str,
        name: str,
        auth_callback_func: Callable[[Context, InternalData], Response],
        converter: AttributeMapper,
        trust_evaluator: CombinedTrustEvaluator,
        db_engine=None,
    ) -> None:
        """
        Initialize the AuthorizationHandler with the given configuration, internal attributes, base URL, and name.

        :param config: Configuration dictionary for the handler.
        :param internal_attributes: Internal attributes mapping.
        :param base_url: Base URL for the handler.
        :param name: Name of the handler.

        :raises ValueError: If storage or QR code settings are not configured.
        """
        super().__init__(
            config,
            internal_attributes,
            base_url,
            name,
            auth_callback_func,
            converter,
            trust_evaluator,
            db_engine,
        )

        self.absolute_request_url = self.attested_https_uri(
            "request_uris", "request", "/request-uri"
        )
        self.absolute_status_url = self.attested_https_uri(
            "status_uris", "status", "/status"
        )

        self.qrcode_settings: dict[str, str] = self.config.get("qrcode") or {}
        if not self.qrcode_settings:
            raise ValueError(
                "QR code settings are not configured. Please check your configuration."
            )

        # HTML template loader
        self.template = Jinja2TemplateHandler(self.config["ui"])

        # This loads all the configured trust evaluation mechanisms
        self.config.get("trust", {})
        self.config.get("trust_caching_mode", "update_first")

        self.trust_evaluator = trust_evaluator
        self.force_same_device_flow_referer_criteria = self.config.get(
            "force_same_device_flow_referer_criteria"
        )

    def endpoint(self, context: Context) -> Response:
        """
        This endpoint is called by the User-Agent/Wallet Instance before calling the request endpoint.
        It initializes the session and returns the request_uri to be used by the User-Agent/Wallet Instance.

        :type context: the context of current request
        :param context: the request context
        :type internal_request: satosa.internal.InternalData
        :param internal_request: Information about the authorization request

        :return: a response containing the request_uri
        :rtype: satosa.response.Response
        """

        self._log_function_debug("pre_request_endpoint", context, "internal_request")

        if context.state is None or "SESSION_ID" not in context.state:
            self._log_error(
                context,
                "SESSION_ID not found in context.state or context.state is None",
            )
            return self._handle_400(context, "Session ID not found in request context.")

        session_id = context.state["SESSION_ID"]
        state = str(uuid4())
        request_id = str(uuid4())

        if not context.target_frontend:
            _msg = "Preventing session creation: context is not linked to any previous authn session."
            self._log_warning(context, _msg)
            return self._handle_400(
                context,
                "previous authn session not found. It seems that the flow did "
                "not started with a valid authn request to one of the configured frontend.",
            )

        flow_typ = detect_flow_typ(
            context, self.force_same_device_flow_referer_criteria
        )

        # Init session
        try:
            vp_document_id = self.db_engine.init_session(
                state=state, session_id=session_id, remote_flow_typ=flow_typ.value
            )
            self.db_engine.set_session_fields(
                vp_document_id, {"request_id": request_id}
            )
            pending_vci = self.db_engine.get_pending_openid4vci_by_session_id(session_id)
            if pending_vci and pending_vci.get("document_id"):
                self.db_engine.set_session_fields(
                    vp_document_id,
                    {"vci_document_id": pending_vci["document_id"]},
                )
        except Exception as e500:
            self._log_error(
                context,
                f"Error while initializing session with state {state} and {session_id}: {e500}",
            )
            return self._handle_500(
                context,
                "internal error: something went wrong when creating your authentication request",
                e500,
            )

        qs_params = getattr(context, "qs_params") or {}
        client_id_hint = qs_params.get("client_id_hint", None)
        has_client_id_hint = (
            client_id_hint is not None
            and self.trust_evaluator.has_client_id(client_id_hint)
        )

        client_id = client_id_hint if has_client_id_hint else self.client_id
        try:
            client_id = require_prefixed_client_id(client_id)
        except ValueError as e400:
            return self._handle_400(
                context,
                "request error: client_id must use the openid_federation or x509_hash prefix",
                e400,
            )

        payload = {
            "client_id": client_id,
            "request_uri": _request_uri_with_id(self.absolute_request_url, request_id),
            "request_uri_method": "get",
        }

        response_url = build_authorization_request_url(
            self.config["authorization"].get("url_scheme") or "haip-vp", payload
        )

        if flow_typ == RemoteFlowType.SAME_DEVICE:
            return self._same_device_http_response(response_url)
        if flow_typ == RemoteFlowType.SAME_DEVICE_CROSS_USER_AGENT:
            return self._same_device_cross_user_agent_http_response(
                response_url, state
            )
        if flow_typ == RemoteFlowType.CROSS_DEVICE:
            return self._cross_device_http_response(response_url, state)

        return self._handle_400(
            context,
            "Invalid flow type detected. Please check your configuration.",
        )

    @staticmethod
    def _same_device_http_response(response_url: str) -> Response:
        # Session-bound single UA (e.g. SPA wallet / issuance-style return path).
        return Redirect(response_url)

    def _same_device_cross_user_agent_http_response(
        self, response_url: str, state: str
    ) -> Response:
        context = {
            "response_url": response_url,
            "state": state,
            "status_endpoint": self.absolute_status_url,
        }
        if self.template.href_page is not None:
            result = self.template.href_page.render(context)
        else:
            result = (
                "<!DOCTYPE html><html><body>"
                f'<a href="{response_url}">Continue with IT-Wallet</a>'
                f'<div id="state" value="{state}"></div>'
                f'<div id="status-endpoint" value="{self.absolute_status_url}"></div>'
                "</body></html>"
            )
        return Response(result, content="text/html; charset=utf8", status="200")

    def _cross_device_http_response(self, response_url: str, state: str) -> Response:
        result = self.template.qrcode_page.render(
            {
                "qrcode_color": self.qrcode_settings["color"],
                "qrcode_text": response_url,
                "qrcode_base64": _qr_svg_base64(
                    response_url, self.qrcode_settings.get("color") or "#000000"
                ),
                "qrcode_size": self.qrcode_settings["size"],
                "qrcode_logo_path": self.qrcode_settings["logo_path"],
                "qrcode_expiration_time": self.qrcode_settings["expiration_time"],
                "state": state,
                "status_endpoint": self.absolute_status_url,
            }
        )
        return Response(result, content="text/html; charset=utf8", status="200")
