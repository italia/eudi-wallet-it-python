import datetime
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from requests import Response

from pyeudiw.jwk.parse import parse_b64der, parse_certificate
from pyeudiw.tests.settings import DEFAULT_X509_LEAF_JWK, DEFAULT_X509_LEAF_PRIVATE_KEY
from pyeudiw.tests.x509.test_x509 import gen_chain
from pyeudiw.tools.utils import iat_now
from pyeudiw.storage.exceptions import EntryNotFound
from pyeudiw.trust.dynamic import CombinedTrustEvaluator
from pyeudiw.trust.handler.exceptions import InvalidTrustHandlerConfiguration
from pyeudiw.trust.handler.x509 import X509Handler, leaf_certificate_hash
from pyeudiw.trust.model.trust_source import TrustSourceData
from pyeudiw.x509.chain_builder import ChainBuilder
from pyeudiw.x509.crl_builder import CRLBuilder


def test_wrong_configuration_must_fail():
    try:
        X509Handler(
            client_id="https://test.com",
            leaf_certificate_chains_by_ca={},
            private_keys=[],
            certificate_authorities={},
        )
        assert False, "Should have raised InvalidTrustHandlerConfiguration"
    except InvalidTrustHandlerConfiguration as e:
        assert "No certificate authorities configured" in str(e)

    try:
        ca_only = gen_chain()[-1]
        X509Handler(
            client_id="https://test.com",
            leaf_certificate_chains_by_ca={},
            private_keys=[],
            certificate_authorities={"ca.example.com": ca_only},
        )
        assert False, "Should have raised InvalidTrustHandlerConfiguration"
    except InvalidTrustHandlerConfiguration as e:
        assert str(e) == "No x509 certificate chains provided in the configuration"

    try:
        X509Handler(
            client_id="https://test.com",
            leaf_certificate_chains_by_ca={
                "example.com": gen_chain(
                    ca_cn="wrong_example.com", ca_dns="wrong_example.com"
                )
            },
            private_keys=[],
            certificate_authorities={},
        )
        assert False, "Should have raised InvalidTrustHandlerConfiguration"
    except InvalidTrustHandlerConfiguration as e:
        assert "No certificate authorities configured" in str(e)


def test_extract_trust_material_from_x509_handler():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )

    trust_handler = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
    )
    trust_source = TrustSourceData.empty("example.com")

    trust_handler.extract_and_update_trust_materials("example.com", trust_source)
    serialized_object = trust_source.serialize()

    assert "x509" in serialized_object
    assert "x5c" in serialized_object["x509"]
    assert len(serialized_object["x509"]["x5c"]) == 3
    assert "expiration_date" in serialized_object["x509"]
    assert serialized_object["x509"]["expiration_date"] > iat_now()
    assert "jwks" in serialized_object["x509"]
    assert serialized_object["x509"]["jwks"][0]["kty"] == "EC"
    assert "x" in serialized_object["x509"]["jwks"][0]
    assert "y" in serialized_object["x509"]["jwks"][0]


def _handler_for_chain(chain: list[bytes]) -> X509Handler:
    return X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
    )


def test_issued_x5c_omits_trust_anchor():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    trust_handler = _handler_for_chain(chain)
    trust_source = TrustSourceData.empty("example.com")

    trust_handler.extract_and_update_trust_materials("example.com", trust_source)
    serialized_object = trust_source.serialize()

    assert len(serialized_object["x509"]["x5c"]) == 3

    header = trust_handler.extract_jwt_header_trust_parameters(trust_source)
    assert len(header["x5c"]) == 2
    issued_last = parse_b64der(header["x5c"][-1]).thumbprint
    assert issued_last == parse_certificate(chain[-2]).thumbprint
    assert issued_last != parse_certificate(chain[-1]).thumbprint


class _MemoryTrustDb:
    def __init__(self):
        self.sources = {}

    def get_trust_source(self, issuer):
        stored = self.sources.get(issuer)
        if not stored:
            raise EntryNotFound(issuer)
        return dict(stored)

    def add_trust_source(self, source):
        self.sources[source["entity_id"]] = dict(source)


def _example_chain() -> list:
    return gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )


def test_x509_hash_client_id_matches_leaf():
    chain = _example_chain()
    client_id = "x509_hash:" + leaf_certificate_hash(chain[0])
    trust_handler = X509Handler(
        client_id=client_id,
        leaf_certificate_chains_by_ca={"ca.example.com": chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
        include_issued_jwt_header_param=False,
    )
    trust_source = TrustSourceData.empty(client_id)
    trust_handler.extract_and_update_trust_materials(client_id, trust_source)
    header = trust_handler.extract_jwt_header_trust_parameters(trust_source)
    assert len(header["x5c"]) == 2
    assert parse_b64der(header["x5c"][-1]).thumbprint != parse_certificate(
        chain[-1]
    ).thumbprint


def test_x509_hash_client_id_rejects_wrong_hash():
    chain = _example_chain()
    with pytest.raises(InvalidTrustHandlerConfiguration, match="leaf certificate hash"):
        X509Handler(
            client_id="x509_hash:not-the-leaf",
            leaf_certificate_chains_by_ca={"ca.example.com": chain},
            private_keys=[DEFAULT_X509_LEAF_JWK],
            certificate_authorities={"ca.example.com": chain[-1]},
        )


def test_x509_hash_request_header_ignores_opt_in_flag():
    chain = _example_chain()
    trust_handler = X509Handler(
        client_id="x509_san_dns:example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
        include_issued_jwt_header_param=False,
    )
    issuer = "x509_hash:" + leaf_certificate_hash(chain[0])
    evaluator = CombinedTrustEvaluator(
        [trust_handler], _MemoryTrustDb(), mode="update_first"
    )
    header = evaluator.get_jwt_header_trust_parameters(issuer)
    assert len(header["x5c"]) == 2

    other = evaluator.get_jwt_header_trust_parameters("x509_hash:not-the-leaf")
    assert "x5c" not in other


def test_configured_chain_without_trust_anchor():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    configured_chain = chain[:-1]
    trust_handler = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": configured_chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
    )
    assert configured_chain == chain[:-1]
    assert trust_handler.leaf_certificate_chains_by_ca["ca.example.com"] == chain

    trust_source = TrustSourceData.empty("example.com")
    with patch.object(trust_handler, "_extract_crls", return_value=[]):
        trust_handler.extract_and_update_trust_materials("example.com", trust_source)
    header = trust_handler.extract_jwt_header_trust_parameters(trust_source)
    assert len(header["x5c"]) == 2
    assert parse_b64der(header["x5c"][-1]).thumbprint == parse_certificate(
        chain[-2]
    ).thumbprint


def test_configured_chain_without_trust_anchor_rejects_wrong_ca():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    unrelated_chain = gen_chain()
    with pytest.raises(InvalidTrustHandlerConfiguration):
        X509Handler(
            client_id="example.com",
            leaf_certificate_chains_by_ca={"ca.example.com": chain[:-1]},
            private_keys=[DEFAULT_X509_LEAF_JWK],
            certificate_authorities={"ca.example.com": unrelated_chain[-1]},
        )


def test_configured_leaf_directly_signed_by_ca():
    builder = ChainBuilder()
    builder.gen_certificate(
        cn="ca.example.com",
        organization_name="Example CA",
        country_name="IT",
        email_address="info@ca.example.com",
        dns="ca.example.com",
        uri="https://ca.example.com",
        ca=True,
        path_length=0,
    )
    builder.gen_certificate(
        cn="example.com",
        organization_name="Example Leaf",
        country_name="IT",
        email_address="info@example.com",
        dns="example.com",
        uri="https://example.com",
        ca=False,
        path_length=None,
        private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    chain = builder.get_chain("DER")
    handler = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": chain[:-1]},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
    )
    assert handler.leaf_certificate_chains_by_ca["ca.example.com"] == chain


def test_configured_chain_without_matching_ca_is_rejected():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    with pytest.raises(InvalidTrustHandlerConfiguration):
        X509Handler(
            client_id="example.com",
            leaf_certificate_chains_by_ca={"ca.example.com": chain[:-1]},
            private_keys=[DEFAULT_X509_LEAF_JWK],
            certificate_authorities={},
        )


def test_validate_chain_without_trust_anchor():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    trust_handler = _handler_for_chain(chain)
    trust_source = TrustSourceData.empty("example.com")

    valid, updated = trust_handler.validate_trust_material(chain[:-1], trust_source)

    assert valid
    stored = updated.serialize()["x509"]["x5c"]
    assert len(stored) == 2
    stored_last = parse_certificate(stored[-1]).thumbprint
    assert stored_last == parse_certificate(chain[-2]).thumbprint
    assert stored_last != parse_certificate(chain[-1]).thumbprint


def test_validate_trust_material_binds_entity_id_to_leaf_san():
    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    trust_handler = _handler_for_chain(chain)
    presented = chain[:-1]

    for entity_id in (
        "example.com",
        "EXAMPLE.COM",
        "https://example.com",
        "https://example.com/issuer",
    ):
        valid, _updated = trust_handler.validate_trust_material(
            presented, TrustSourceData.empty(entity_id)
        )
        assert valid, entity_id

    valid, updated = trust_handler.validate_trust_material(
        presented, TrustSourceData.empty("https://issuer-b.example.org")
    )
    assert not valid
    assert not updated.has_trust_param("x509")


def test_fail_if_all_chains_are_invalid():
    invalid_chain = gen_chain(
        leaf_cn="example.com", date=datetime.datetime.fromisoformat("1990-01-01")
    )
    try:
        X509Handler(
            client_id="https://example.com",
            leaf_certificate_chains_by_ca={"ca.example.com": invalid_chain},
            private_keys=[DEFAULT_X509_LEAF_JWK],
            certificate_authorities={"ca.example.com": invalid_chain[-1]},
        )
    except InvalidTrustHandlerConfiguration:
        assert True
    except Exception:
        assert (
            False
        ), "Should have raised InvalidTrustHandlerConfiguration due to invalid certificate chain"


def test_chain_crl_passing():
    resp = Response()
    resp.status_code = 200
    resp.headers.update({"Content-Type": "application/x509-crl"})
    resp._content = b"-----BEGIN X509 CRL-----MIIBcjCB+AIBATAKBggqhkjOPQQDAjBHMRwwGgYDVQQDDBMzU2hhcGUgS01TIFJvb3QgMDAxMRYwFAYDVQQLDA1Ob25wcm9kdWN0aW9uMQ8wDQYDVQQKDAYzU2hhcGUXDTIyMDkyMTE1NTA0OFoXDTI3MDkyMDE1NTA0OFowTjAlAhQbNlLUqfFJRnPUKF9NgTAsM4lFOBcNMjIwOTIxMTU0OTI1WjAlAhQbNlLUqfFJRnPUKF9NgTAsM4lFORcNMjIwOTIxMTU1MDQ4WqAwMC4wHwYDVR0jBBgwFoAUJlmqlqHSmhcu0m7aSgroirdgdWYwCwYDVR0UBAQCAhABMAoGCCqGSM49BAMCA2kAMGYCMQCDRejYgOYC8zC91vqm4D9X4H3IEjKQKfO3vQFd8iE4Q6ao+dBeIZ342nhosnePVxMCMQCHRXwB3eOkIv7u1gzDvu9bXlsWNG8cgR5coTd0re/zRqN7cXuDlkR+h2mQdb0p/Eg=-----END X509 CRL-----"

    chain = ChainBuilder()
    chain.gen_certificate(
        cn="ca.example.com",
        organization_name="Example CA",
        country_name="IT",
        dns="ca.example.com",
        uri="https://ca.example.com",
        crl_distr_point="http://ca.example.com/crl.pem",
        ca=True,
        path_length=1,
        email_address="info@ca.example.com",
    )
    chain.gen_certificate(
        cn="intermediate.example.com",
        organization_name="Example Intermediate",
        country_name="IT",
        dns="intermediate.example.com",
        uri="https://intermediate.example.com",
        ca=True,
        path_length=0,
        email_address="info@intermediate.example.com",
    )
    chain.gen_certificate(
        cn="example.com",
        organization_name="Example Leaf",
        country_name="IT",
        dns="example.com",
        uri="https://example.com",
        private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
        ca=False,
        path_length=None,
        email_address="info@example.com",
    )

    chain = chain.get_chain("DER")

    trust_handler = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={"ca.example.com": chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities={"ca.example.com": chain[-1]},
    )
    trust_source = TrustSourceData.empty("example.com")

    mock_staus_list_endpoint = patch(
        "pyeudiw.x509.crl_helper.http_get_sync",
        return_value=[resp],
    )

    mock_staus_list_endpoint.start()
    trust_handler.extract_and_update_trust_materials("example.com", trust_source)
    mock_staus_list_endpoint.stop()
    serialized_object = trust_source.serialize()

    assert "x509" in serialized_object
    assert "crls" in serialized_object["x509"]
    assert len(serialized_object["x509"]["crls"]) == 1


def test_chain_crl_fail():
    resp = Response()
    resp.status_code = 200
    resp.headers.update({"Content-Type": "application/x509-crl"})

    ca_key = ec.generate_private_key(
        ec.SECP256R1(),
    )

    crl = CRLBuilder(
        issuer="ca.example.com",
        private_key=ca_key,
    )
    crl.add_revoked_certificate(
        serial_number=44442,
        revocation_date=datetime.datetime.fromisoformat("2022-09-21T15:49:25"),
    )

    resp._content = crl.to_pem()

    chain = ChainBuilder()
    chain.gen_certificate(
        cn="ca.example.com",
        organization_name="Example CA",
        country_name="IT",
        dns="ca.example.com",
        uri="https://ca.example.com",
        crl_distr_point="http://ca.example.com/crl.pem",
        private_key=ca_key,
        ca=True,
        path_length=1,
        email_address="info@ca.example.com",
    )
    chain.gen_certificate(
        cn="intermediate.example.com",
        organization_name="Example Intermediate",
        country_name="IT",
        dns="intermediate.example.com",
        uri="https://intermediate.example.com",
        ca=True,
        path_length=0,
        serial_number=44442,
        email_address="info@intermediate.example.com",
    )
    chain.gen_certificate(
        cn="example.com",
        organization_name="Example Leaf",
        country_name="IT",
        dns="example.com",
        uri="https://example.com",
        private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
        ca=False,
        path_length=None,
        email_address="info@example.com",
    )

    chain = chain.get_chain("DER")

    try:
        X509Handler(
            client_id="https://example.com",
            leaf_certificate_chains_by_ca={"ca.example.com": chain},
            private_keys=[DEFAULT_X509_LEAF_JWK],
            certificate_authorities={"ca.example.com": chain[-1]},
        )
    except InvalidTrustHandlerConfiguration:
        assert True
    except Exception:
        assert (
            False
        ), "Should have raised InvalidTrustHandlerConfiguration due to revoked certificate"


def test_certificate_authorities_dir_and_inline_together(tmp_path):
    from ssl import DER_cert_to_PEM_cert

    from pyeudiw.x509.verify import get_x509_info, to_PEM_cert

    chain = gen_chain(
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    ca_pem = to_PEM_cert(chain[-1])
    ca_key = get_x509_info(ca_pem)

    ca_file = tmp_path / f"{ca_key}.pem"
    ca_file.write_text(ca_pem if isinstance(ca_pem, str) else DER_cert_to_PEM_cert(chain[-1]))

    # Directory only
    handler_dir = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={ca_key: chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities_dir=str(tmp_path),
    )
    assert ca_key in handler_dir.certificate_authorities

    # Directory + inline override (same key): inline wins
    other_chain = gen_chain(
        ca_cn="other-ca.example.com",
        ca_dns="other-ca.example.com",
        leaf_cn="example.com",
        leaf_dns="example.com",
        leaf_uri="https://example.com",
        leaf_private_key=DEFAULT_X509_LEAF_PRIVATE_KEY,
    )
    # Use directory CA together with an extra unused inline CA (both apply)
    extra_pem = to_PEM_cert(other_chain[-1])
    extra_key = get_x509_info(extra_pem)
    handler_both = X509Handler(
        client_id="example.com",
        leaf_certificate_chains_by_ca={ca_key: chain},
        private_keys=[DEFAULT_X509_LEAF_JWK],
        certificate_authorities_dir=str(tmp_path),
        certificate_authorities={extra_key: extra_pem},
    )
    assert ca_key in handler_both.certificate_authorities
    assert extra_key in handler_both.certificate_authorities
    assert len(handler_both.certificate_authorities) >= 2
