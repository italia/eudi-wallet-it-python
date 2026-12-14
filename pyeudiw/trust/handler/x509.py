import base64
import hashlib
import logging
from pathlib import Path
from typing import Optional, Union

from cryptojwt.jwk.jwk import key_from_jwk_dict

from pyeudiw.jwk.parse import parse_certificate, parse_x5c_keys
from pyeudiw.tools.utils import timestamp_from_datetime
from pyeudiw.trust.handler.exceptions import InvalidTrustHandlerConfiguration
from pyeudiw.trust.handler.interface import TrustHandlerInterface
from pyeudiw.trust.model.trust_source import TrustEvaluationType, TrustSourceData
from pyeudiw.x509.crl_helper import CRLHelper
from pyeudiw.x509.exceptions import CRLParseError, CRLReadError
from pyeudiw.x509.verify import (
    PEM_cert_to_B64DER_cert,
    certificate_binds_entity_id,
    get_certificate_type,
    get_expiry_date_from_x5c,
    get_x509_info,
    to_DER_cert,
    to_der_list,
    to_pem_list,
    verify_x509_attestation_chain,
)

logger = logging.getLogger(__name__)

_X509_HASH_PREFIX = "x509_hash:"


def leaf_certificate_hash(cert: str | bytes) -> str:
    """base64url SHA-256 of the DER certificate, without padding."""
    digest = hashlib.sha256(to_DER_cert(cert)).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _strip_pem(cert: Union[bytes, str]) -> Union[bytes, str]:
    if isinstance(cert, str):
        return cert.strip()
    return cert


def load_certificate_authorities_from_dir(
    directory: Union[str, Path],
) -> dict[str, str]:
    """
    Load every ``.pem`` / ``.crt`` file in ``directory`` as a trusted CA.

    Keys are derived from ``get_x509_info`` (SAN DNS / CN). Multi-cert PEM
    bundles contribute one entry per certificate.
    """
    path = Path(directory)
    if not path.is_dir():
        raise InvalidTrustHandlerConfiguration(
            f"certificate_authorities_dir {directory!r} is not a directory"
        )

    authorities: dict[str, str] = {}
    for cert_file in sorted(path.iterdir()):
        if not cert_file.is_file():
            continue
        if cert_file.suffix.lower() not in {".pem", ".crt", ".cer"}:
            continue
        data = cert_file.read_text(encoding="utf-8")
        # Split PEM bundles into individual certificates
        chunks = [
            f"-----BEGIN CERTIFICATE-----{part}"
            for part in data.split("-----BEGIN CERTIFICATE-----")
            if "-----END CERTIFICATE-----" in part
        ]
        if not chunks and data.strip():
            chunks = [data]
        for chunk in chunks:
            pem = chunk.strip()
            if "-----END CERTIFICATE-----" not in pem:
                continue
            # Ensure PEM footer present once
            if not pem.startswith("-----BEGIN CERTIFICATE-----"):
                pem = "-----BEGIN CERTIFICATE-----\n" + pem
            try:
                key = get_x509_info(pem)
            except Exception as exc:
                logger.warning(
                    "Skipping unreadable certificate in %s: %s", cert_file, exc
                )
                continue
            authorities[key] = pem
            logger.debug("Loaded trusted CA %s from %s", key, cert_file)
    return authorities


def merge_certificate_authorities(
    from_dir: dict[str, Union[bytes, str]],
    inline: dict[str, Union[bytes, str]],
) -> dict[str, Union[bytes, str]]:
    """
    Merge directory-loaded and inline CAs. Both sources apply together;
    inline entries override the same key.
    """
    merged: dict[str, Union[bytes, str]] = dict(from_dir or {})
    for key, value in (inline or {}).items():
        merged[key] = value
    return merged


class X509Handler(TrustHandlerInterface):
    """
    X509Handler is a trust handler implementation that extracts trust material from x509 certificates.
    """

    _TRUST_TYPE = "x509"
    _TRUST_PARAMETER_NAME = "x5c"

    def __init__(
        self,
        client_id: str,
        leaf_certificate_chains_by_ca: dict[str, Union[list[bytes], list[str]]],
        private_keys: list[dict[str, str]],
        certificate_authorities: Optional[dict[str, Union[bytes, str]]] = None,
        certificate_authorities_dir: Optional[str] = None,
        include_issued_jwt_header_param: bool = False,
        **kwargs,
    ) -> None:
        self.client_id = client_id
        self.include_issued_jwt_header_param = include_issued_jwt_header_param

        dir_cas: dict[str, Union[bytes, str]] = {}
        if certificate_authorities_dir:
            dir_cas = load_certificate_authorities_from_dir(certificate_authorities_dir)
        inline_cas = certificate_authorities or {}
        self.certificate_authorities = merge_certificate_authorities(dir_cas, inline_cas)

        if not self.certificate_authorities:
            raise InvalidTrustHandlerConfiguration(
                "No certificate authorities configured. Provide certificate_authorities "
                "and/or certificate_authorities_dir (they may be used together)."
            )

        if not leaf_certificate_chains_by_ca:
            raise InvalidTrustHandlerConfiguration(
                "No x509 certificate chains provided in the configuration"
            )

        self.leaf_certificate_chains_by_ca = {}

        private_keys_thumbprints = [
            key_from_jwk_dict(priv_key, private=False).thumbprint("SHA-256")
            for priv_key in private_keys
        ]
        certificate_authorities_thumbprint = [
            parse_certificate(_strip_pem(ca_cert)).thumbprint
            for ca_cert in self.certificate_authorities.values()
        ]

        has_a_valid_chain = False
        expects_certificate_hash = self.client_id.startswith(_X509_HASH_PREFIX)
        expected_leaf_hash = (
            self.client_id[len(_X509_HASH_PREFIX) :]
            if expects_certificate_hash
            else None
        )
        client_id_dns = self.client_id.split(":")[-1].split("://")[-1].split("/")[0]
        failure_reasons: list[str] = []

        for ca_key, pem_chain in leaf_certificate_chains_by_ca.items():
            if not pem_chain:
                raise InvalidTrustHandlerConfiguration(
                    f"No certificates provided for CA {ca_key!r}."
                )
            pem_chain = [_strip_pem(cert_pem) for cert_pem in pem_chain]
            last_thumbprint = parse_certificate(pem_chain[-1]).thumbprint
            ca_cert = self.certificate_authorities.get(ca_key)
            if ca_cert is not None:
                ca_cert = _strip_pem(ca_cert)
                has_trusted_root = (
                    last_thumbprint in certificate_authorities_thumbprint
                    and get_x509_info(pem_chain[-1]) in ca_key
                )
                if not has_trusted_root:
                    pem_chain.append(ca_cert)
            elif last_thumbprint not in certificate_authorities_thumbprint:
                raise InvalidTrustHandlerConfiguration(
                    f"No certificate authority configured for CA {ca_key!r}."
                )
            root_dns_name = get_x509_info(pem_chain[-1])
            if root_dns_name not in ca_key:
                raise InvalidTrustHandlerConfiguration(
                    f"Invalid x509 certificate: expected root DNS name to match key {ca_key!r} but got {root_dns_name!r}. "
                    "Ensure the root CA SAN/CN matches the key."
                )

            root_cert_thumbprint = parse_certificate(pem_chain[-1]).thumbprint

            if root_cert_thumbprint not in certificate_authorities_thumbprint:
                reason = (
                    f"CA {ca_key!r}: root certificate thumbprint does not match any entry in certificate_authorities. "
                    "The chain's root cert must be the same as the cert in certificate_authorities for this CA."
                )
                failure_reasons.append(reason)
                logger.error(
                    "Invalid x509 leaf certificate using CA %s. Unmatching root certificate, the chain will be removed",
                    ca_key,
                )
                continue

            if expects_certificate_hash:
                found_client_id = (
                    leaf_certificate_hash(pem_chain[0]) == expected_leaf_hash
                )
            else:
                found_client_id = False
                for cert in pem_chain[:-1]:
                    if get_x509_info(cert) == client_id_dns:
                        found_client_id = True
                        break

            if not found_client_id:
                if expects_certificate_hash:
                    reason = (
                        f"CA {ca_key!r}: leaf certificate hash does not match client_id {self.client_id!r}."
                    )
                else:
                    try:
                        leaf_sans = [get_x509_info(cert_pem) for cert_pem in pem_chain[:-1]]
                    except Exception as err:
                        leaf_sans = [f"<parse error: {err}>"]
                    reason = (
                        f"CA {ca_key!r}: no certificate in the chain has SAN/CN matching client_id DNS {client_id_dns!r}. "
                        f"Leaf/intermediate SANs in chain: {leaf_sans}. "
                        f"Set client_id to x509_san_dns:<your-leaf-dns> (e.g. x509_san_dns:{client_id_dns}) or fix the leaf certificate SAN."
                    )
                failure_reasons.append(reason)
                logger.error(
                    "Invalid x509 leaf certificate using CA %s. Unmatching client id (%s); the chain will be removed",
                    ca_key,
                    self.client_id,
                )
                continue

            pem_type = get_certificate_type(pem_chain[0])
            if pem_type not in private_keys[0]["kty"]:
                raise InvalidTrustHandlerConfiguration(
                    f"Invalid x509 certificate: leaf certificate key type is {pem_type!r} but metadata_jwks[0] is {private_keys[0]['kty']!r}. "
                    "The leaf certificate must use the same key type as the first key in private_keys (metadata_jwks)."
                )

            relative_to_rp = False
            for cert in pem_chain[:-1]:
                cert_jwk = parse_certificate(cert)
                if cert_jwk.thumbprint == private_keys_thumbprints[0]:
                    relative_to_rp = True
                    break

            if not relative_to_rp:
                reason = (
                    f"CA {ca_key!r}: leaf certificate public key thumbprint does not match private_keys[0] (metadata_jwks[0]). "
                    "The leaf cert must be issued for the same key as the first key in metadata_jwks. "
                    "Regenerate the chain using the key that matches metadata_jwks[0], or ensure the chain was built with that key."
                )
                failure_reasons.append(reason)
                logger.error(
                    "Invalid x509 leaf certificate using CA %s. Unmatching private key, the chain will be removed",
                    ca_key,
                )
                continue

            chain = to_der_list(pem_chain)
            if verify_x509_attestation_chain(chain):
                self.leaf_certificate_chains_by_ca[ca_key] = chain
            else:
                reason = (
                    f"CA {ca_key!r}: chain verification failed (signature or validity). "
                    "Check that the chain order is [leaf, intermediate, root], each cert is signed by the next, and none are expired."
                )
                failure_reasons.append(reason)
                logger.error(
                    "Invalid x509 certificate chain using CA %s. Chain validation failed, the chain will be removed",
                    ca_key,
                )
                continue

            has_a_valid_chain = True

        if not has_a_valid_chain:
            reasons_text = (
                " | ".join(failure_reasons)
                if failure_reasons
                else " (no detailed reasons captured)"
            )
            if expects_certificate_hash:
                identity = (
                    "(1) client_id must be x509_hash:<base64url SHA-256 of the leaf DER>. "
                )
                expected = f"Expected leaf certificate hash: {expected_leaf_hash!r}. "
            else:
                identity = "(1) client_id must be x509_san_dns:<dns> matching leaf SAN. "
                expected = f"Expected leaf SAN DNS: {client_id_dns!r}. "
            guidance = (
                f"How to resolve: {identity}"
                "(2) Leaf cert must be issued for the same key as metadata_jwks[0]; regenerate chain with that key. "
                "(3) Chain order [leaf, intermediate, optional root]; root must match certificate_authorities. "
                "(4) All certs valid and signed by next in chain."
            )
            raise InvalidTrustHandlerConfiguration(
                f"No valid x509 certificate chains for client {self.client_id}. "
                f"{expected}"
                f"Chains checked: {list(leaf_certificate_chains_by_ca.keys())}. Failures: {reasons_text}. "
                f"{guidance}"
            )

        self.private_keys = private_keys

    def _trust_anchor_thumbprints(self) -> set:
        return {
            parse_certificate(to_DER_cert(cert)).thumbprint
            for cert in self.certificate_authorities.values()
        }

    def _is_trust_anchor(self, cert: str | bytes) -> bool:
        if not self.certificate_authorities:
            return False
        thumbprint = parse_certificate(to_DER_cert(cert)).thumbprint
        return thumbprint in self._trust_anchor_thumbprints()

    def _verify_chain(self, x5c: list[str], crls: list[CRLHelper]) -> bool:
        """
        Verify the x5c chain against the configured trust anchors.

        A chain that already ends with a configured trust anchor is verified as given.
        A chain that stops at the certificate signed by a configured trust anchor is
        verified with that anchor as an input. The anchor is not appended to ``x5c``.

        :param x5c: The x5c chain to verify.
        :type x5c: list[str]

        :return: True if the chain is valid, False otherwise.
        """
        if not x5c:
            logger.error("Invalid x509 certificate chain. Empty chain")
            return False

        der_chain = [to_DER_cert(cert) for cert in x5c]

        if self._is_trust_anchor(der_chain[-1]):
            if len(der_chain) > 1 and not verify_x509_attestation_chain(der_chain, crls):
                logger.error("Invalid x509 certificate chain. Chain validation failed")
                return False
            return True

        for anchor in self.certificate_authorities.values():
            anchor_der = to_DER_cert(anchor)
            if verify_x509_attestation_chain(der_chain + [anchor_der], crls):
                return True

        logger.error(
            "Invalid x509 certificate chain. Issuer not found in the list of trusted CAs"
        )
        return False

    def _without_trust_anchor(self, x5c: list[str]) -> list[str]:
        if x5c and self._is_trust_anchor(x5c[-1]):
            return x5c[:-1]
        return list(x5c)

    def _store_chain(
        self, trust_source: TrustSourceData, chain: list, ca_name: str
    ) -> bool:
        crls = self._extract_crls(trust_source, chain)
        if not self._verify_chain(chain, crls):
            logger.error(
                "Invalid x509 certificate chain using CA %s. Chain will be ignored",
                ca_name,
            )
            return False

        exp = get_expiry_date_from_x5c(chain)
        trust_source.add_trust_param(
            X509Handler._TRUST_TYPE,
            TrustEvaluationType(
                attribute_name="x5c",
                x5c=to_pem_list(chain),
                expiration_date=timestamp_from_datetime(exp),
                jwks=self.private_keys,
                trust_handler_name=self.name,
                crls=[crl.serialize() for crl in crls],
            ),
        )
        return True

    def extract_and_update_trust_materials(
        self, issuer: str, trust_source: TrustSourceData
    ) -> TrustSourceData:
        # Return the first valid chain
        if isinstance(issuer, str) and issuer.startswith(_X509_HASH_PREFIX):
            expected_hash = issuer[len(_X509_HASH_PREFIX) :]
            for ca_name, chain in self.leaf_certificate_chains_by_ca.items():
                if not chain or leaf_certificate_hash(chain[0]) != expected_hash:
                    continue
                if self._store_chain(trust_source, chain, ca_name):
                    return trust_source
            return trust_source

        if issuer.split("://")[-1].split("/")[0] == self.client_id.split(":", 1)[-1]:
            for ca_name, chain in self.leaf_certificate_chains_by_ca.items():
                if self._store_chain(trust_source, chain, ca_name):
                    return trust_source

        return trust_source

    def validate_trust_material(
        self,
        chain: list[str],
        trust_source: TrustSourceData,
    ) -> tuple[bool, TrustSourceData]:
        chain_jwks = parse_x5c_keys(chain)

        crls = self._extract_crls(trust_source, chain)
        valid = self._verify_chain(chain, crls)

        if not valid:
            return False, trust_source

        if not certificate_binds_entity_id(chain[0], trust_source.entity_id):
            logger.error(
                "x509 leaf certificate does not bind entity_id %s",
                trust_source.entity_id,
            )
            return False, trust_source

        exp = get_expiry_date_from_x5c(chain)

        trust_source.add_trust_param(
            "x509",
            TrustEvaluationType(
                attribute_name=self.get_handled_trust_material_name(),
                x5c=to_pem_list(chain),
                expiration_date=timestamp_from_datetime(exp),
                jwks=chain_jwks,
                trust_handler_name=self.name,
                crls=[crl.serialize() for crl in crls],
            ),
        )

        return True, trust_source

    def extract_jwt_header_trust_parameters(
        self, trust_source: TrustSourceData
    ) -> dict:
        tp: dict = trust_source.serialize().get(X509Handler._TRUST_TYPE, {})
        x5c_pem = tp.get(X509Handler._TRUST_PARAMETER_NAME, None)
        if not x5c_pem:
            return {}
        issued = self._without_trust_anchor(x5c_pem)
        if not issued:
            return {}
        return {"x5c": [PEM_cert_to_B64DER_cert(pem) for pem in issued]}

    def get_handled_trust_material_name(self) -> str:
        return X509Handler._TRUST_PARAMETER_NAME

    def get_metadata(
        self, issuer: str, trust_source: TrustSourceData
    ) -> TrustSourceData:
        return trust_source

    @staticmethod
    def _extract_crls(
        trust_source: TrustSourceData, chain: list[str]
    ) -> list[CRLHelper]:
        x509_param = trust_source.get_trust_param("x509")
        crls: list[CRLHelper] = []

        if x509_param and x509_param.crls:
            for crl in x509_param.crls:
                crl_hlper = CRLHelper.from_crl(
                    crl["pem"],
                    uri=crl["uri"],
                )

                if crl_hlper.is_crl_expired():
                    crl_hlper.update()

                crls.append(crl_hlper)
        else:
            for cert in chain:
                try:
                    crls = crls + CRLHelper.from_certificate(cert)
                except CRLParseError as err:
                    logger.error(
                        f"Invalid x509 certificate chain. CRL parsing failed: {err}"
                    )
                    continue
                except CRLReadError as err:
                    if (
                        "No CRL distribution points found in the certificate."
                        not in str(err)
                    ):
                        logger.error(
                            f"Invalid x509 certificate chain. CRL parsing failed: {err}"
                        )
                    continue
                except Exception as err:
                    logger.error(
                        f"Invalid x509 certificate chain. CRL parsing failed: {err}"
                    )
                    continue

        return crls
