"""stdio_server() context manager facade."""
from __future__ import annotations

import contextlib


class _NullStream:
    async def __aiter__(self):
        return
        yield  # pragma: no cover


@contextlib.asynccontextmanager
async def stdio_server(stdin=None, stdout=None):
    yield (_NullStream(), _NullStream())
