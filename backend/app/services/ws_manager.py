"""Multi-client, org-scoped WebSocket alert connection manager (GAP-001)."""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)

VALID_WS_EVENT_TYPES = frozenset(
    {"alert", "incident_updated", "ioc_created", "evidence_verified", "heartbeat"}
)


class AlertConnectionManager:
    """Thread/async-safe WebSocket manager grouped by organization ID."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def register(self, websocket: WebSocket, *, org_id: str) -> None:
        async with self._lock:
            self._connections[org_id].add(websocket)

    async def unregister(self, websocket: WebSocket, *, org_id: str) -> None:
        async with self._lock:
            conns = self._connections.get(org_id)
            if conns:
                conns.discard(websocket)
                if not conns:
                    self._connections.pop(org_id, None)

    async def broadcast_event(
        self,
        *,
        event_type: str,
        payload: dict[str, Any],
        org_id: str = "default-org",
    ) -> int:
        """Validate event schema and broadcast to all connected clients in org_id."""
        if event_type not in VALID_WS_EVENT_TYPES:
            raise ValueError(f"Unsupported WS event_type: {event_type!r}")

        envelope = {
            "event_type": event_type,
            "org_id": org_id,
            "payload": payload,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        async with self._lock:
            targets = list(self._connections.get(org_id, ()))

        sent = 0
        stale: list[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(envelope)
                sent += 1
            except Exception:
                stale.append(ws)

        if stale:
            async with self._lock:
                conns = self._connections.get(org_id)
                if conns:
                    for ws in stale:
                        conns.discard(ws)
                    if not conns:
                        self._connections.pop(org_id, None)
        return sent

    def emit_sync(
        self,
        *,
        event_type: str,
        payload: dict[str, Any],
        org_id: str = "default-org",
    ) -> None:
        """Best-effort broadcast from synchronous FastAPI routes onto active event loop."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        if loop.is_running():
            loop.create_task(
                self.broadcast_event(event_type=event_type, payload=payload, org_id=org_id)
            )


ws_manager = AlertConnectionManager()
