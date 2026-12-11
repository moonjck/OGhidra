import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest
from mcp.types import CallToolResult, Tool

from oghidra_workflows import connections
from oghidra_workflows.config import AppConfig


async def test_direct_and_evidence_calls_share_ghidra_serialization(monkeypatch):
    entered = asyncio.Event()
    release = asyncio.Event()
    active = 0
    peak = 0

    class Session:
        def __init__(self, *args):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            assert active == 0

        async def initialize(self):
            return SimpleNamespace(
                serverInfo=SimpleNamespace(name="fixture", version="1"),
                protocolVersion="fixture",
            )

        async def list_tools(self, params=None):
            return SimpleNamespace(
                tools=[
                    Tool(
                        name="evidence",
                        inputSchema={"type": "object", "properties": {}},
                    )
                ],
                nextCursor=None,
            )

        async def call_tool(self, name, arguments=None, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            entered.set()
            try:
                await release.wait()
                return CallToolResult(content=[], structuredContent={"ok": True})
            finally:
                active -= 1

    @asynccontextmanager
    async def transport(*args, **kwargs):
        yield object(), object()

    monkeypatch.setattr(connections, "ClientSession", Session)
    monkeypatch.setattr(connections, "stdio_client", transport)
    config = AppConfig.model_validate(
        {
            "lm": {"model": "fixture"},
            "mcp_servers": {
                "ghidra": {
                    "transport": "stdio",
                    "command": "fixture",
                    "evidence_tools": ["evidence"],
                }
            },
        }
    )
    async with connections.connect(config.mcp_servers, serialize_ghidra=True) as (
        sessions,
        _,
        tools,
    ):
        direct = asyncio.create_task(sessions["ghidra"].call_tool("direct", {}))
        await asyncio.wait_for(entered.wait(), 2)
        evidence = asyncio.create_task(tools[0].acall())
        await asyncio.sleep(0)
        assert active == 1
        release.set()
        await asyncio.gather(direct, evidence)
        assert peak == 1


async def test_cancelled_serialized_call_releases_lock():
    entered = asyncio.Event()

    class Session:
        async def call_tool(self, name, arguments=None, **kwargs):
            if name == "blocked":
                entered.set()
                await asyncio.Event().wait()
            return CallToolResult(content=[])

    session = connections.SerializedSession(Session())
    task = asyncio.create_task(session.call_tool("blocked"))
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.wait_for(session.call_tool("next"), 2)
