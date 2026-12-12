"""7-Stage Incident Lifecycle Engine, Notes, and Safe Response Playbooks."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.models.incident import Incident, ResponseAction
from app.models.user import User
from app.services.audit_service import record_audit_log

INCIDENT_LIFECYCLE = (
    "NEW",
    "TRIAGED",
    "INVESTIGATING",
    "CONTAINED",
    "ERADICATED",
    "RECOVERED",
    "CLOSED",
)

_PLAYBOOKS_DIR = Path(__file__).resolve().parents[3] / "incident_response" / "playbooks"


def load_playbook_template(playbook_name: str) -> dict[str, Any] | None:
    """Load a safe JSON response playbook template by category name."""
    safe_name = Path(playbook_name).stem.lower()
    target = _PLAYBOOKS_DIR / f"{safe_name}.json"
    if not target.exists():
        return None
    return json.loads(target.read_text(encoding="utf-8"))


def resolve_incident(db: Session, identifier: str) -> Incident | None:
    """Resolve an incident by UUID or canonical incident_id (e.g. INC-2026-0042)."""
    try:
        inc_uuid = uuid.UUID(identifier)
        found = db.get(Incident, inc_uuid)
        if found is not None:
            return found
    except ValueError:
        pass
    return db.scalar(select(Incident).where(Incident.incident_id == identifier))


def transition_incident_status(
    db: Session,
    *,
    incident: Incident,
    next_status: str,
    actor: User,
    comment: str = "",
    reason: str = "",
) -> Incident:
    """Enforce the 7-stage lifecycle transition rules and audit every change."""
    target_status = next_status.strip().upper()
    if target_status not in INCIDENT_LIFECYCLE:
        raise ValueError(f"Unknown incident status '{next_status}'.")

    curr_status = incident.status.upper()
    if curr_status == "CLOSED" and target_status == "INVESTIGATING":
        if not reason.strip():
            raise ValueError("Reopening a CLOSED incident requires a written reason.")
    else:
        curr_idx = INCIDENT_LIFECYCLE.index(curr_status)
        next_idx = INCIDENT_LIFECYCLE.index(target_status)
        if next_idx != curr_idx + 1:
            raise ValueError(
                f"Invalid status transition from {curr_status} to {target_status}. "
                "Only one step forward is allowed."
            )

    now = utc_now()
    meta = dict(incident.extra_metadata or {})
    timeline = list(meta.get("timeline") or [])
    timeline.append(
        {
            "id": f"TL-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": now.isoformat(),
            "actor": actor.username,
            "action": f"Lifecycle Transition: {curr_status} -> {target_status}",
            "detail": reason.strip() or comment.strip() or f"Transitioned to {target_status}",
        }
    )
    meta["timeline"] = timeline
    incident.status = target_status
    incident.extra_metadata = meta
    incident.updated_at = now

    record_audit_log(
        db,
        action=f"INCIDENT_{target_status}",
        resource_type="incident",
        resource_id=incident.incident_id,
        actor=actor,
        detail=reason.strip() or comment.strip() or f"Transitioned {curr_status} -> {target_status}",
        commit=False,
    )
    db.commit()
    db.refresh(incident)
    return incident


def execute_safe_response_action(
    db: Session,
    *,
    incident: Incident,
    action_id: uuid.UUID,
    actor: User,
    target_status: str = "SIMULATED",
) -> ResponseAction:
    """Mark a containment/remediation ResponseAction as SIMULATED or DONE safely."""
    allowed = {"SIMULATED", "DONE"}
    status_norm = target_status.strip().upper()
    if status_norm not in allowed:
        raise ValueError(f"Invalid response action status '{target_status}'.")

    action = db.scalar(
        select(ResponseAction).where(
            ResponseAction.id == action_id,
            ResponseAction.incident_id == incident.id,
        )
    )
    if action is None:
        raise LookupError("Response action not found for incident.")

    action.status = status_norm
    now = utc_now()
    meta = dict(incident.extra_metadata or {})
    timeline = list(meta.get("timeline") or [])
    timeline.append(
        {
            "id": f"TL-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": now.isoformat(),
            "actor": actor.username,
            "action": f"Response Action {status_norm}",
            "detail": f"{action.action_type}: {action.description}",
        }
    )
    meta["timeline"] = timeline
    incident.extra_metadata = meta
    incident.updated_at = now

    record_audit_log(
        db,
        action=f"RESPONSE_ACTION_{status_norm}",
        resource_type="response_action",
        resource_id=str(action.id),
        actor=actor,
        detail=f"{incident.incident_id}: {action.action_type} marked {status_norm}",
        commit=False,
    )
    db.commit()
    db.refresh(action)
    return action


def add_incident_note(
    db: Session,
    *,
    incident: Incident,
    text: str,
    actor: User,
) -> Incident:
    """Append an analyst/responder investigation note to the incident."""
    clean_text = text.strip()
    if not clean_text:
        raise ValueError("Investigation note cannot be empty.")

    now = utc_now()
    meta = dict(incident.extra_metadata or {})
    notes = list(meta.get("notes") or [])
    notes.insert(
        0,
        {
            "id": f"NOTE-{uuid.uuid4().hex[:8].upper()}",
            "author_id": str(actor.id),
            "author_name": actor.full_name,
            "text": clean_text,
            "created_at": now.isoformat(),
        },
    )
    meta["notes"] = notes
    incident.extra_metadata = meta
    incident.updated_at = now

    record_audit_log(
        db,
        action="INCIDENT_NOTE_ADDED",
        resource_type="incident",
        resource_id=incident.incident_id,
        actor=actor,
        detail="Added investigation note",
        commit=False,
    )
    db.commit()
    db.refresh(incident)
    return incident
