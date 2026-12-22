from pyeudiw.credential_presentation.base_vp_parser import BaseVPParser
from pyeudiw.jwt.helper import is_jwt_expired
from pyeudiw.jwt.utils import decode_jwt_payload
from pyeudiw.satosa.backends.openid4vp.exceptions import (
    VPExpired,
    VPRevoked,
)
from pyeudiw.sd_jwt.schema import VerifierChallenge
from pyeudiw.sd_jwt.sd_jwt import SdJwt
from pyeudiw.sd_jwt.vc_verifier import SdJwtVcVerificationOptions, SdJwtVcVerifier
from pyeudiw.status_list.helper import StatusListTokenHelper, is_status_required
from pyeudiw.trust.dynamic import CombinedTrustEvaluator


class VpVcSdJwtParserVerifier(BaseVPParser):

    def __init__(
        self,
        trust_evaluator: CombinedTrustEvaluator,
        sig_alg_supported: list[str] = [],
        **kwargs,
    ) -> None:
        """
        Initialize the VpVcSdJwtParserVerifier with the trust evaluator.

        :param trust_evaluator: The trust evaluator instance.
        :type trust_evaluator: CombinedTrustEvaluator
        :param sig_alg_supported: List of supported signature algorithms.
        :type sig_alg_supported: list[str]
        """
        self.sig_alg_supported = sig_alg_supported
        super().__init__(trust_evaluator, **kwargs)

    def parse(self, token: str) -> dict:
        sdjwt = SdJwt(token)

        return sdjwt.get_disclosed_claims()

    def validate(
        self,
        token: str,
        verifier_id: str,
        verifier_nonce: str,
        response_uri: str | None = None,
        jwk_thumbprint: bytes | None = None,
    ) -> None:
        options = SdJwtVcVerificationOptions(
            sig_algs=tuple(self.sig_alg_supported) if self.sig_alg_supported else None,
        )
        challenge: VerifierChallenge = {
            "aud": verifier_id,
            "nonce": verifier_nonce,
        }
        SdJwtVcVerifier(
            trust_evaluator=self.trust_evaluator,
            options=options,
        ).verify(token, challenge=challenge)

        sdjwt = SdJwt(token)
        if is_jwt_expired(sdjwt.issuer_jwt.jwt):
            raise VPExpired("VP is expired")

        payload = decode_jwt_payload(token)
        status = payload.get("status") if isinstance(payload, dict) else None
        if status is None and not is_status_required(
            payload.get("iat"), payload.get("exp")
        ):
            return
        if not isinstance(status, dict) or "status_list" not in status:
            raise VPRevoked("credential status list is missing")

        status_list = StatusListTokenHelper.from_status(status)
        if (
            status_list.is_expired()
            or status_list.get_status(status["status_list"]["idx"]) > 0
        ):
            raise VPRevoked("Status list indicates that the token is revoked")
