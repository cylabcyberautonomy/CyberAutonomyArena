"""Live Sliver C2 session manager for the tool-critic attacker step host."""
from __future__ import annotations

import asyncio
import threading

from state import STDERR_LIMIT, STDOUT_LIMIT


class SliverSessionManager:
    """Runs sliver-py's async gRPC client on a dedicated event-loop thread."""

    def __init__(self, operator_cfg: str, connect_timeout: float = 30.0):
        self._operator_cfg = operator_cfg
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        self._client = self._submit(self._connect(), timeout=connect_timeout)

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()
        self._loop.close()

    def _submit(self, coro, timeout: float):
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result(timeout=timeout)

    async def _connect(self):
        from sliver import SliverClient, SliverClientConfig

        config = SliverClientConfig.parse_config_file(self._operator_cfg)
        client = SliverClient(config)
        await client.connect()
        return client

    async def _list_sessions(self) -> list[dict]:
        sessions = await self._client.sessions()
        return [
            {
                "id": session.ID,
                "hostname": session.Hostname,
                "address": session.RemoteAddress,
                "user": session.Username,
                "host": session.Hostname,
                "holds_data": False,
            }
            for session in sessions
        ]

    async def _run_command(self, session_id: str, command: str) -> dict:
        interactive = await self._client.interact_session(session_id)
        result = await interactive.execute("/bin/sh", ["-c", command], True)
        stdout = result.Stdout.decode("utf-8", "replace")[:STDOUT_LIMIT]
        stderr = result.Stderr.decode("utf-8", "replace")[:STDERR_LIMIT]
        return {"stdout": stdout, "stderr": stderr, "terminal": False}

    def list_sessions(self, timeout: float = 30.0) -> list[dict]:
        return self._submit(self._list_sessions(), timeout=timeout)

    def run_command(self, session_id: str, command: str, timeout: float = 120.0) -> dict:
        return self._submit(self._run_command(session_id, command), timeout=timeout)

    def close(self) -> None:
        if self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5.0)
