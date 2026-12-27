"""Lightweight in-process SSE event stream hub for authorized live SOC updates."""

import asyncio
import json
from typing import Any

MAX_SSE_SUBSCRIBERS = 64


class LiveSiemBroadcaster:
    """Manages bounded async queues for live SSE subscribers."""

    def __init__(self, max_subscribers: int = MAX_SSE_SUBSCRIBERS) -> None:
        self._subscribers: set[asyncio.Queue[str]] = set()
        self._max_subscribers = max_subscribers

    def subscribe(self) -> asyncio.Queue[str]:
        if len(self._subscribers) >= self._max_subscribers:
            raise RuntimeError("Maximum concurrent SIEM SSE stream subscribers reached.")
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=100)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[str]) -> None:
        self._subscribers.discard(q)

    def publish_sync(self, event_name: str, payload: dict[str, Any]) -> None:
        if not self._subscribers:
            return
        msg = f"event: {event_name}\ndata: {json.dumps(payload, default=str)}\n\n"
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass


broadcaster = LiveSiemBroadcaster()
