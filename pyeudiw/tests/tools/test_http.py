import asyncio
import copy
from unittest.mock import AsyncMock, patch

import aiohttp

from pyeudiw.tools.http import DEFAULT_HTTPC_PARAMS, http_get_async


def test_http_get_async_does_not_mutate_httpc_params():
    """The caller's dict is reused for sync requests: it must keep a plain timeout."""
    httpc_params = {"connection": {"ssl": True}, "session": {"timeout": 6}}
    original = copy.deepcopy(httpc_params)

    with patch("pyeudiw.tools.http.fetch_all", new=AsyncMock(return_value=[])) as fetch_all:
        asyncio.run(http_get_async(["https://example.org"], httpc_params))

    assert httpc_params == original
    used_params = fetch_all.await_args.args[2]
    assert isinstance(used_params["session"]["timeout"], aiohttp.ClientTimeout)
    assert used_params["session"]["timeout"].total == 6


def test_http_get_async_does_not_mutate_default_httpc_params():
    original = copy.deepcopy(DEFAULT_HTTPC_PARAMS)

    with patch("pyeudiw.tools.http.fetch_all", new=AsyncMock(return_value=[])):
        asyncio.run(http_get_async(["https://example.org"]))

    assert DEFAULT_HTTPC_PARAMS == original
