import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from routers.evidence import bounded_capture


def test_body_timeout_returns_408():
    async def stalled():
        await asyncio.sleep(1)
        yield b"{}"
    request = SimpleNamespace(headers={"content-type":"application/json"}, stream=stalled)
    timeout = asyncio.timeout
    with patch("routers.evidence.asyncio.timeout", side_effect=lambda duration: timeout(0)), pytest.raises(HTTPException) as err:
        asyncio.run(bounded_capture(request))
    assert err.value.status_code == 408
