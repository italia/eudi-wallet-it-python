"""Reusable SD-JWT VC verification with kid / x5c key resolution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from pyeudiw.sd_jwt.schema import VerifierChallenge, is_sd_jwt_kb_format
from pyeudiw.sd_jwt.sd_jwt import SdJwt

if TYPE_CHECKING:
    from pyeudiw.trust.dynamic import CombinedTrustEvaluator


class _IssuerKeyResolver(Protocol):
    def get_public_keys(
        self,
        issuer: str | None = None,
        static_trust_materials: dict | None = None,
        force_update: bool = False,
    ) -> list[dict]: ...


@dataclass(frozen=True)
class SdJwtVcVerificationOptions:
    """Profile-specific constraints for SD-JWT VC verification.

    Set ``require_kid`` / ``require_x5c`` to enforce IT-Wallet Credential Data
    Model header rules. Defaults are permissive for interop (e.g. Credo-TS).
    """

    require_kid: bool = False
    require_x5c: bool = False
    sig_algs: tuple[str, ...] | None = None


class SdJwtVcVerifier:
    """Verify an SD-JWT VC issuer signature and disclosed claims.

    Key material is obtained from either a trust evaluator exposing
    ``get_public_keys`` (using header ``x5c`` / ``trust_chain`` as static trust
    materials when present) or an explicit issuer JWKS list. Exactly one of the
    two must be provided.

    Key Binding JWT verification runs only when ``challenge`` is passed to
    ``verify``.
    """

    def __init__(
        self,
        *,
        trust_evaluator: CombinedTrustEvaluator | _IssuerKeyResolver | None = None,
        issuer_jwks: list[dict] | None = None,
        options: SdJwtVcVerificationOptions | None = None,
    ) -> None:
        if (trust_evaluator is None) == (issuer_jwks is None):
            raise ValueError(
                "exactly one of trust_evaluator or issuer_jwks must be provided"
            )
        self._trust_evaluator = trust_evaluator
        self._issuer_jwks = issuer_jwks
        self._options = options or SdJwtVcVerificationOptions()

    def verify(
        self,
        token: str,
        *,
        challenge: VerifierChallenge | None = None,
    ) -> dict:
        """Verify the issuer-signed JWT and return disclosed claims.

        :param token: Compact SD-JWT (with or without KB-JWT).
        :param challenge: When set, require and verify a Key Binding JWT
            against ``aud`` / ``nonce``. When unset, KB is not required.
        :returns: Disclosed claims from the SD-JWT.
        """
        if challenge is not None and not is_sd_jwt_kb_format(token):
            raise ValueError(
                "Token is not in the expected SD-JWT with Key Binding format"
            )

        sdjwt = SdJwt(token)
        header = sdjwt.get_issuer_jwt().header
        self._apply_profile_checks(header)

        keys = self._resolve_issuer_keys(sdjwt, header)
        sdjwt.verify_issuer_jwt_signature(keys)

        if challenge is not None:
            sdjwt.verify_holder_kb_jwt(challenge)

        return sdjwt.get_disclosed_claims()

    def _apply_profile_checks(self, header: dict) -> None:
        opts = self._options
        if opts.sig_algs is not None:
            alg = header.get("alg")
            if alg not in opts.sig_algs:
                raise ValueError(f"Unsupported algorithm: {alg}")
        if opts.require_kid and not header.get("kid"):
            raise ValueError(
                "header parameter [kid] is required by verification profile"
            )
        if opts.require_x5c and not header.get("x5c"):
            raise ValueError(
                "header parameter [x5c] is required by verification profile"
            )

    def _resolve_issuer_keys(self, sdjwt: SdJwt, header: dict) -> list[dict]:
        if self._issuer_jwks is not None:
            return self._issuer_jwks

        iss = sdjwt.get_issuer_jwt().payload.get("iss")
        if not iss:
            raise ValueError("missing required claim [iss] in issuer-signed JWT")

        static_trust_materials: dict = {}
        if "x5c" in header:
            static_trust_materials["x5c"] = header["x5c"]
        if "trust_chain" in header:
            static_trust_materials["trust_chain"] = header["trust_chain"]

        return self._trust_evaluator.get_public_keys(iss, static_trust_materials)
