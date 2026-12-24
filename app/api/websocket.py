"""WebSocket 브로드캐스터: 1초 주기 통계 + 이벤트 푸시."""
from __future__ import annotations

import asyncio
import json

from fastapi import WebSocket


class Broadcaster:
    def __init__(self, engine):
        self.engine = engine
        self.clients: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None
        engine.subscribers.append(self.push_threadsafe)

    def push_threadsafe(self, msg: dict) -> None:
        if self.loop and self.clients:
            self.loop.call_soon_threadsafe(asyncio.ensure_future, self.broadcast(msg))

    async def broadcast(self, msg: dict) -> None:
        data = json.dumps(msg, ensure_ascii=False, default=str)
        for ws in list(self.clients):
            try:
                await ws.send_text(data)
            except Exception:  # noqa: BLE001
                self.clients.discard(ws)

    async def stats_loop(self) -> None:
        while True:
            await asyncio.sleep(1)
            if self.clients:
                await self.broadcast({"type": "stats", "stats": self.engine.stats()})
