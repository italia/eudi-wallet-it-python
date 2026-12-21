import logging
import re
from typing import List, Optional

from satosa.context import Context

from pyeudiw.satosa.backends.openid4vp.schemas.flow import RemoteFlowType
from pyeudiw.tools.mobile import is_smartphone

logger = logging.getLogger(__name__)


def detect_flow_typ(
    context: Context,
    force_same_device_flow_referer_criteria: Optional[List[str]] = None,
) -> RemoteFlowType:
    """
    Identify or guess the remote flow type based on the authentication context.

    Order of evaluation:
    1. If sec-fetch-site == "cross-site" AND Referer matches force_same_device_flow_referer_criteria
       -> SAME_DEVICE (session-bound single user-agent / SPA wallet).
    2. Else if User-Agent indicates a smartphone
       -> SAME_DEVICE_CROSS_USER_AGENT (same physical device, distinct UA; href + status).
    3. Otherwise -> CROSS_DEVICE (QR + status).

    Parameters
    context: the context of the user authentication
    force_same_device_flow_referer_criteria: optional list of regex patterns (as strings)
    that, if matched against the HTTP_REFERER header, indicate a wallet-originated
    session-bound same-device request.

    Returns the detected remote flow type (RemoteFlowType).
    """

    if (
        context.http_headers.get("HTTP_SEC_FETCH_SITE", "").lower() == "cross-site"
        and force_same_device_flow_referer_criteria
    ):
        referer = context.http_headers.get("HTTP_REFERER", "")
        for pattern in force_same_device_flow_referer_criteria:
            if re.match(pattern, referer):
                logger.info(
                    f"Flow detected as SAME_DEVICE because Referer '{referer}' matched regex '{pattern}'."
                )
                return RemoteFlowType.SAME_DEVICE

    if is_smartphone(context.http_headers.get("HTTP_USER_AGENT", "")):
        logger.info(
            "Flow detected as SAME_DEVICE_CROSS_USER_AGENT because User-Agent indicates smartphone."
        )
        return RemoteFlowType.SAME_DEVICE_CROSS_USER_AGENT

    logger.info("Flow classified as CROSS_DEVICE by default.")
    return RemoteFlowType.CROSS_DEVICE
