import json

import pytest

from pyeudiw.jwt.utils import base64_urlencode
from pyeudiw.sd_jwt.sd_jwt import SUPPORTED_SD_ALG_FN, _extract_claims_from_payload

sd_alg = SUPPORTED_SD_ALG_FN["sha-256"]


def _disclosure(*values) -> str:
    return base64_urlencode(json.dumps(list(values)).encode())


def test_extract_claims_from_array():
    disclosure = _disclosure("salt", "IT")
    payload = {"nationalities": [{"...": sd_alg(disclosure)}, "FR"]}

    claims = _extract_claims_from_payload(payload, [disclosure], sd_alg)

    assert claims == {"nationalities": ["IT", "FR"]}


def test_extract_claims_rejects_duplicate_digest_in_array():
    disclosure = _disclosure("salt", "IT")
    digest = sd_alg(disclosure)
    payload = {"nationalities": [{"...": digest}, {"...": digest}]}

    with pytest.raises(ValueError, match="duplicate hash"):
        _extract_claims_from_payload(payload, [disclosure], sd_alg)


def test_extract_claims_rejects_duplicate_undisclosed_digest_in_array():
    digest = sd_alg(_disclosure("salt", "IT"))
    payload = {"nationalities": [{"...": digest}, {"...": digest}]}

    with pytest.raises(ValueError, match="duplicate hash"):
        _extract_claims_from_payload(payload, [], sd_alg)


def test_extract_claims_rejects_digest_in_array_and_object():
    disclosure = _disclosure("salt", "IT")
    digest = sd_alg(disclosure)
    payload = {"_sd": [digest], "nationalities": [{"...": digest}]}

    with pytest.raises(ValueError, match="duplicate hash"):
        _extract_claims_from_payload(payload, [disclosure], sd_alg)
