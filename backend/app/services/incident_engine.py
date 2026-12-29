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


def patch_incident_fields(
    db: Session,
    *,
    incident: Incident,
    actor: User,
    priority: int | None = None,
    severity: str | None = None,
    assigned_to: uuid.UUID | None = None,
    assigned_to_provided: bool = False,
) -> Incident:
    """Update whitelisted editable incident metadata fields with before/after audit diff (GAP-004)."""
    changes: dict[str, dict[str, Any]] = {}
    if priority is not None and priority != incident.priority:
        changes["priority"] = {"before": incident.priority, "after": priority}
        incident.priority = priority

    if severity is not None:
        sev_norm = severity.strip().upper()
        if sev_norm not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError(f"Invalid severity '{severity}'.")
        if sev_norm != incident.severity:
            changes["severity"] = {"before": incident.severity, "after": sev_norm}
            incident.severity = sev_norm

    if assigned_to_provided:
        if assigned_to is None:
            if incident.assigned_to is not None:
                changes["assigned_to"] = {"before": str(incident.assigned_to), "after": None}
                incident.assigned_to = None
        else:
            assignee = db.get(User, assigned_to)
            actor_org = (getattr(actor, "org_id", None) or "default-org").strip()
            assignee_org = (getattr(assignee, "org_id", None) or "default-org").strip() if assignee else None
            if assignee is None or not assignee.is_active or assignee_org != actor_org:
                raise LookupError("Assigned analyst not found in organization.")
            if incident.assigned_to != assignee.id:
                changes["assigned_to"] = {
                    "before": str(incident.assigned_to) if incident.assigned_to else None,
                    "after": str(assignee.id),
                }
                incident.assigned_to = assignee.id

    if changes:
        incident.updated_at = utc_now()
        record_audit_log(
            db,
            action="INCIDENT_UPDATED",
            resource_type="incident",
            resource_id=incident.incident_id,
            actor=actor,
            detail=f"Updated fields: {', '.join(sorted(changes.keys()))}",
            metadata={"changes": changes},
            commit=False,
        )
        db.commit()
        db.refresh(incident)
    return incident


def update_incident_note(
    db: Session,
    *,
    incident: Incident,
    note_id: str,
    text: str,
    actor: User,
) -> Incident:
    """Edit an existing note (author or ADMIN only, scoped strictly to incident) (GAP-006)."""
    clean_text = text.strip()
    if not clean_text:
        raise ValueError("Investigation note cannot be empty.")

    meta = dict(incident.extra_metadata or {})
    notes = list(meta.get("notes") or [])
    target_idx = next((idx for idx, n in enumerate(notes) if str(n.get("id")) == note_id), None)
    if target_idx is None:
        raise LookupError("Note not found for this incident.")

    note = dict(notes[target_idx])
    if str(note.get("author_id")) != str(actor.id) and actor.role != "ADMIN":
        raise PermissionError("Only the note author or ADMIN may edit this note.")

    now = utc_now()
    note["text"] = clean_text
    note["updated_at"] = now.isoformat()
    notes[target_idx] = note
    meta["notes"] = notes
    incident.extra_metadata = meta
    incident.updated_at = now

    record_audit_log(
        db,
        action="INCIDENT_NOTE_UPDATED",
        resource_type="incident_note",
        resource_id=f"{incident.incident_id}:{note_id}",
        actor=actor,
        detail="Updated investigation note",
        commit=False,
    )
    db.commit()
    db.refresh(incident)
    return incident


def delete_incident_note(
    db: Session,
    *,
    incident: Incident,
    note_id: str,
    actor: User,
) -> Incident:
    """Delete an existing note (author or ADMIN only, scoped strictly to incident) (GAP-006)."""
    meta = dict(incident.extra_metadata or {})
    notes = list(meta.get("notes") or [])
    target = next((n for n in notes if str(n.get("id")) == note_id), None)
    if target is None:
        raise LookupError("Note not found for this incident.")

    if str(target.get("author_id")) != str(actor.id) and actor.role != "ADMIN":
        raise PermissionError("Only the note author or ADMIN may delete this note.")

    meta["notes"] = [n for n in notes if str(n.get("id")) != note_id]
    incident.extra_metadata = meta
    incident.updated_at = utc_now()

    record_audit_log(
        db,
        action="INCIDENT_NOTE_DELETED",
        resource_type="incident_note",
        resource_id=f"{incident.incident_id}:{note_id}",
        actor=actor,
        detail="Deleted investigation note",
        commit=False,
    )
    db.commit()
    db.refresh(incident)
    return incident


def toggle_playbook_step(
    db: Session,
    *,
    incident: Incident,
    step_id: str,
    completed: bool,
    actor: User,
) -> Incident:
    """Persist playbook step toggle inside incident.extra_metadata (GAP-006)."""
    meta = dict(incident.extra_metadata or {})
    steps = [dict(s) for s in (meta.get("playbook_steps") or [])]
    found = False
    for step in steps:
        if str(step.get("id")) == step_id:
            step["completed"] = bool(completed)
            step["updated_by"] = actor.username
            step["updated_at"] = utc_now().isoformat()
            found = True
            break

    if not found:
        # Persist explicit toggle record even if step came from template
        steps.append(
            {
                "id": step_id,
                "label": step_id,
                "completed": bool(completed),
                "updated_by": actor.username,
                "updated_at": utc_now().isoformat(),
            }
        )

    meta["playbook_steps"] = steps
    incident.extra_metadata = meta
    incident.updated_at = utc_now()

    record_audit_log(
        db,
        action="PLAYBOOK_STEP_UPDATED",
        resource_type="incident",
        resource_id=f"{incident.incident_id}:{step_id}",
        actor=actor,
        detail=f"Playbook step '{step_id}' set completed={bool(completed)}",
        commit=False,
    )
    db.commit()
    db.refresh(incident)
    return incident
