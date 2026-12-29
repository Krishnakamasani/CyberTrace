"""Authenticated WebSocket alert stream endpoint (GAP-001).

Security: Never accepts JWT tokens in URL query parameters.
Supports either:
1. Subprotocol negotiation: Sec-WebSocket-Protocol: threatnexus.v1, bearer.<jwt>
2. First-message JSON auth: {"type": "auth", "token": "<jwt>"} within 5 seconds.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.security.authorization import has_permission
from app.security.jwt import decode_access_token
from app.services.ws_manager import ws_manager

router = APIRouter(tags=["Realtime Alerts"])

WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_FORBIDDEN = 4403
HEARTBEAT_INTERVAL_SEC = 25.0


def _extract_subprotocol_token(websocket: WebSocket) -> tuple[str | None, str | None]:
    raw_header = websocket.headers.get("sec-websocket-protocol", "")
    protocols = [p.strip() for p in raw_header.split(",") if p.strip()]
    accepted_subprotocol = "threatnexus.v1" if "threatnexus.v1" in protocols else None
    for proto in protocols:
        if proto.startswith("bearer.") and len(proto) > 7:
            return proto[7:], accepted_subprotocol
    return None, accepted_subprotocol


def _authenticate_ws_token(token: str, db: Session) -> tuple[User | None, int | None]:
    try:
        payload = decode_access_token(token)
        user_id = uuid.UUID(str(payload.get("sub")))
    except Exception:
        return None, WS_CLOSE_UNAUTHORIZED

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        return None, WS_CLOSE_UNAUTHORIZED
    if not has_permission(user.role, "iocs:read"):
        return None, WS_CLOSE_FORBIDDEN
    return user, None


@router.websocket("/api/ws/alerts")
async def alerts_websocket(websocket: WebSocket):
    """Real-time org-scoped SOC alert stream without URL-embedded tokens."""
    if "token" in websocket.query_params:
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Tokens in URL query strings are prohibited.")
        return

    subproto_token, accepted_subproto = _extract_subprotocol_token(websocket)
    await websocket.accept(subprotocol=accepted_subproto)

    token = subproto_token
    if not token:
        try:
            raw_msg = await asyncio.wait_for(websocket.receive_text(), timeout=5.0)
            msg = json.loads(raw_msg)
            if isinstance(msg, dict) and msg.get("type") == "auth" and isinstance(msg.get("token"), str):
                token = msg["token"].strip()
        except Exception:
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Authentication handshake required.")
            return

    if not token:
        await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Missing JWT token.")
        return

    db_provider = websocket.app.dependency_overrides.get(get_db, get_db)
    db_gen = db_provider()
    db = next(db_gen)
    try:
        user, err_code = _authenticate_ws_token(token, db)
    finally:
        try:
            next(db_gen)
        except StopIteration:
            pass

    if user is None or err_code is not None:
        await websocket.close(code=err_code or WS_CLOSE_UNAUTHORIZED, reason="Unauthorized WebSocket session.")
        return

    org_id = getattr(user, "org_id", "default-org") or "default-org"
    await ws_manager.register(websocket, org_id=org_id)
    try:
        await websocket.send_json(
            {
                "event_type": "auth_ok",
                "org_id": org_id,
                "payload": {"username": user.username, "role": user.role},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=HEARTBEAT_INTERVAL_SEC)
                if raw.strip() == "ping":
                    await websocket.send_json(
                        {
                            "event_type": "heartbeat",
                            "org_id": org_id,
                            "payload": {"pong": True},
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        }
                    )
            except asyncio.TimeoutError:
                await websocket.send_json(
                    {
                        "event_type": "heartbeat",
                        "org_id": org_id,
                        "payload": {"keepalive": True},
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                )
    except WebSocketDisconnect:
        pass
    finally:
        await ws_manager.unregister(websocket, org_id=org_id)
