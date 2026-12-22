import binascii
import hashlib
from base64 import urlsafe_b64decode
from datetime import datetime, timezone

import cbor2
from cryptography.hazmat.primitives import serialization
from pycose.keys import CoseKey
from pymdoccbor.mdoc.verifier import MdocCbor
from pymdoccbor.tools import cborlist2CoseSign1, thaw_cbor

from pyeudiw.credential_presentation.base_vp_parser import BaseVPParser
from pyeudiw.jwk import JWK
from pyeudiw.jwk.jwks import find_jwk_by_thumbprint
from pyeudiw.jwk.parse import parse_certificate
from pyeudiw.satosa.backends.openid4vp.exceptions import (
    MdocCborValidationError,
    VPRevoked,
)
from pyeudiw.status_list.helper import StatusListTokenHelper, is_status_required
from pyeudiw.x509.verify import get_issuer_from_x5c

def openid4vp_handover_info_hash(
    client_id: str,
    nonce: str,
    jwk_thumbprint: bytes | None,
    response_uri: str,
) -> bytes:
    """SHA-256 of the CBOR OpenID4VPHandoverInfo array."""
    encoded = cbor2.dumps([client_id, nonce, jwk_thumbprint, response_uri])
    return hashlib.sha256(encoded).digest()


def build_openid4vp_session_transcript(
    client_id: str,
    nonce: str,
    jwk_thumbprint: bytes | None,
    response_uri: str,
) -> list:
    """Build SessionTranscript from verifier request state (OpenID4VP B.2.6.1)."""
    return [
        None,
        None,
        [
            "OpenID4VPHandover",
            openid4vp_handover_info_hash(
                client_id, nonce, jwk_thumbprint, response_uri
            ),
        ],
    ]


def _load_mdoc(token: str) -> MdocCbor:
    """Load a DeviceResponse from OpenID4VP base64url or legacy hex encoding."""
    mdoc = MdocCbor()
    if not isinstance(token, str) or not token:
        raise MdocCborValidationError("mdoc token must be a non-empty string")
    try:
        raw = urlsafe_b64decode(token + "=" * (-len(token) % 4))
        mdoc.loads(data=binascii.hexlify(raw).decode())
        return mdoc
    except Exception:
        try:
            mdoc.loads(data=token)
            return mdoc
        except Exception as err:
            raise MdocCborValidationError(
                "mdoc token is neither valid base64url nor hex DeviceResponse"
            ) from err


def _unwrap_document(doc: object) -> dict:
    inner = doc.value if hasattr(doc, "value") else doc
    if not isinstance(inner, dict):
        raise MdocCborValidationError("invalid mdoc document")
    return thaw_cbor(inner)


def _device_signed_from_document(document: dict) -> dict:
    ds = document.get("deviceSigned", document.get(2))
    if not ds:
        raise MdocCborValidationError("deviceSigned is required for mdoc presentation")
    if isinstance(ds, (bytes, bytearray)):
        try:
            ds = cbor2.loads(ds)
        except cbor2.CBORDecodeError as err:
            raise MdocCborValidationError("invalid deviceSigned") from err
    if not isinstance(ds, dict):
        raise MdocCborValidationError("invalid deviceSigned")
    return thaw_cbor(ds)


def _device_namespaces(device_signed: dict) -> object:
    ns = device_signed.get("nameSpaces", device_signed.get(0))
    if ns is None:
        raise MdocCborValidationError("deviceSigned.nameSpaces is required")
    if isinstance(ns, (bytes, bytearray)):
        try:
            ns = cbor2.loads(ns)
        except cbor2.CBORDecodeError as err:
            raise MdocCborValidationError("invalid deviceSigned.nameSpaces") from err
    return ns


def _device_signature(device_signed: dict) -> list:
    device_auth = device_signed.get("deviceAuth", device_signed.get(1))
    if isinstance(device_auth, (bytes, bytearray)):
        try:
            device_auth = cbor2.loads(device_auth)
        except cbor2.CBORDecodeError as err:
            raise MdocCborValidationError("invalid deviceAuth") from err
    if not isinstance(device_auth, dict):
        raise MdocCborValidationError("deviceAuth is required for mdoc presentation")

    signature = device_auth.get("deviceSignature", device_auth.get(0))
    if signature is None:
        raise MdocCborValidationError(
            "deviceAuth.deviceSignature is required for mdoc presentation"
        )
    if isinstance(signature, (bytes, bytearray)):
        try:
            signature = cbor2.loads(signature)
        except cbor2.CBORDecodeError as err:
            raise MdocCborValidationError("invalid deviceSignature") from err
    if not isinstance(signature, (list, tuple)) or len(signature) != 4:
        raise MdocCborValidationError("invalid deviceSignature COSE_Sign1")
    return thaw_cbor(signature)


def _mso_device_key(document) -> dict:
    try:
        device_key = document.issuersigned.issuer_auth.payload_as_dict["deviceKeyInfo"][
            "deviceKey"
        ]
    except (AttributeError, KeyError, TypeError) as err:
        raise MdocCborValidationError(
            "MSO deviceKeyInfo.deviceKey is required for mdoc presentation"
        ) from err
    if not isinstance(device_key, dict):
        raise MdocCborValidationError("invalid MSO deviceKey")
    return thaw_cbor(device_key)


def _device_authentication_bytes(
    session_transcript: list, doctype: str, device_namespaces: object
) -> bytes:
    device_authentication = [
        "DeviceAuthentication",
        session_transcript,
        doctype,
        device_namespaces,
    ]
    return cbor2.dumps(cbor2.CBORTag(24, cbor2.dumps(device_authentication)))


def _verify_device_auth(
    mdoc: MdocCbor,
    session_transcript: list,
) -> None:
    """Verify DeviceAuth with the MSO deviceKey over the verifier SessionTranscript."""
    raw_docs = mdoc.data_as_cbor_dict.get("documents", [])
    if len(raw_docs) != len(mdoc.documents):
        raise MdocCborValidationError("mdoc documents mismatch after issuerAuth verify")

    for parsed_doc, raw_doc in zip(mdoc.documents, raw_docs):
        document = _unwrap_document(raw_doc)
        device_signed = _device_signed_from_document(document)
        namespaces = _device_namespaces(device_signed)
        signature = _device_signature(device_signed)
        doctype = document.get("docType", document.get(0))
        if not isinstance(doctype, str):
            raise MdocCborValidationError("invalid mdoc docType")

        payload = _device_authentication_bytes(session_transcript, doctype, namespaces)
        try:
            cose_msg = cborlist2CoseSign1(signature)
            cose_msg.payload = payload
            cose_msg.key = CoseKey.from_dict(_mso_device_key(parsed_doc))
            if not cose_msg.verify_signature():
                raise MdocCborValidationError("DeviceAuth signature is invalid")
        except MdocCborValidationError:
            raise
        except Exception as err:
            raise MdocCborValidationError(
                f"DeviceAuth signature is invalid: {err}"
            ) from err


def _assert_issuer_key_trusted(x5c: list[str], trusted_keys: list[dict]) -> None:
    """Reject when the mdoc leaf key is not among trust-evaluator keys."""
    leaf = parse_certificate(x5c[0])
    if find_jwk_by_thumbprint(trusted_keys, leaf.thumbprint) is None:
        trusted_fps = [JWK(key).thumbprint for key in trusted_keys]
        raise MdocCborValidationError(
            "mdoc issuer authentication key is not among trusted issuer keys "
            f"(leaf={leaf.thumbprint!r}, trusted={trusted_fps!r})"
        )


class VpMDocCbor(BaseVPParser):
    def _is_expired(self, mdoc: MdocCbor) -> bool:
        for document in mdoc.documents:
            try:
                if document.issuersigned.issuer_auth.payload_as_dict["validityInfo"][
                    "validUntil"
                ] < datetime.now(timezone.utc):
                    return True
            except KeyError:
                return True
        return False

    def validate(
        self,
        token: str,
        verifier_id: str,
        verifier_nonce: str,
        response_uri: str | None = None,
        jwk_thumbprint: bytes | None = None,
    ) -> None:
        if not response_uri:
            raise MdocCborValidationError(
                "response_uri is required to verify mdoc DeviceAuth"
            )

        mdoc = _load_mdoc(token)

        # Issuer chain trust is evaluated below by trust_evaluator; pymdoccbor
        # only checks COSE/MSO integrity and hashes here.
        if mdoc.verify(allow_untrusted_issuer=True) is False:
            raise MdocCborValidationError("Signature is invalid")

        session_transcript = build_openid4vp_session_transcript(
            verifier_id, verifier_nonce, jwk_thumbprint, response_uri
        )
        _verify_device_auth(mdoc, session_transcript)

        try:
            for document in mdoc.documents:
                x5c = [
                    cert.public_bytes(encoding=serialization.Encoding.PEM).decode()
                    for cert in document.issuersigned.issuer_auth.x509_certificates
                ]

                trusted_keys = self.trust_evaluator.get_public_keys(
                    get_issuer_from_x5c(x5c), {"x5c": x5c}
                )
                _assert_issuer_key_trusted(x5c, trusted_keys)
        except MdocCborValidationError:
            raise
        except Exception as e:
            raise MdocCborValidationError(f"Error validating keys: {e}")

        if self._is_expired(mdoc):
            raise MdocCborValidationError("Credential is expired")

        for document in mdoc.documents:
            mso = document.issuersigned.issuer_auth.payload_as_dict
            status = mso.get("status")
            validity = mso.get("validityInfo") or {}
            if status is None and not is_status_required(
                validity.get("validFrom"), validity.get("validUntil")
            ):
                continue
            if not isinstance(status, dict) or "status_list" not in status:
                raise VPRevoked("credential status list is missing")

            status_list = StatusListTokenHelper.from_status(status)
            if (
                status_list.is_expired()
                or status_list.get_status(status["status_list"]["idx"]) > 0
            ):
                raise VPRevoked("Status list indicates that the token is revoked")

    def parse(self, token: str) -> dict:
        mdoc = _load_mdoc(token)
        # Trust evaluation is owned by validate()/trust_evaluator.
        mdoc.verify(allow_untrusted_issuer=True)

        doctype = mdoc.documents[0].doctype if mdoc.documents else None
        return {"doctype": doctype, **mdoc.disclosure_map}
