"""Incident Management, Correlation, Playbooks, Search/Patch (GAP-004), Notes & Lifecycle (GAP-006)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.incident import Incident, ResponseAction
from app.models.ioc import IOC
from app.models.user import User
from app.schemas.incident import (
    IncidentNoteRequest,
    IncidentNoteUpdateRequest,
    IncidentOut,
    IncidentPatchRequest,
    IncidentTransitionRequest,
    PlaybookStepToggleRequest,
    ResponseActionOut,
    ResponseActionUpdateRequest,
)
from app.security.authorization import assert_same_org, require_permission
from app.services.correlation_engine import correlate_ioc_events
from app.services.incident_engine import (
    add_incident_note,
    delete_incident_note,
    execute_safe_response_action,
    load_playbook_template,
    patch_incident_fields,
    resolve_incident,
    toggle_playbook_step,
    transition_incident_status,
    update_incident_note,
)
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/incidents", tags=["Incidents & Response"])

_INCIDENT_SORT_COLUMNS = {
    "created_at": Incident.created_at,
    "updated_at": Incident.updated_at,
    "priority": Incident.priority,
    "risk_score": Incident.risk_score,
    "severity": Incident.severity,
    "status": Incident.status,
    "incident_id": Incident.incident_id,
}


@router.get("")
def list_incidents(
    q: str = Query(default="", max_length=255),
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    priority: int | None = Query(default=None, ge=1, le=4),
    assigned_to: uuid.UUID | None = Query(default=None),
    sort_by: str = Query(default="priority"),
    sort_dir: str = Query(default="asc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """List correlated incidents with search, filtering, whitelisted sorting, and pagination (GAP-004)."""
    sort_key = sort_by.strip().lower()
    if sort_key not in _INCIDENT_SORT_COLUMNS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid sort_by column {sort_by!r}; allowed: {sorted(_INCIDENT_SORT_COLUMNS)}",
        )
    sort_dir_norm = sort_dir.strip().lower()
    if sort_dir_norm not in {"asc", "desc"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid sort_dir; allowed: 'asc' or 'desc'.",
        )

    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    stmt = select(Incident).where(Incident.org_id == org_id)
    count_stmt = select(func.count(Incident.id)).where(Incident.org_id == org_id)

    search = q.strip().lower()
    if search:
        like_pat = f"%{search}%"
        search_expr = or_(
            func.lower(Incident.incident_id).like(like_pat),
            func.lower(Incident.title).like(like_pat),
            func.lower(func.coalesce(Incident.description, "")).like(like_pat),
        )
        stmt = stmt.where(search_expr)
        count_stmt = count_stmt.where(search_expr)

    if status_filter:
        statuses = [s.strip().upper() for s in status_filter.split(",") if s.strip()]
        stmt = stmt.where(Incident.status.in_(statuses))
        count_stmt = count_stmt.where(Incident.status.in_(statuses))

    if severity:
        sevs = [s.strip().upper() for s in severity.split(",") if s.strip()]
        stmt = stmt.where(Incident.severity.in_(sevs))
        count_stmt = count_stmt.where(Incident.severity.in_(sevs))

    if priority is not None:
        stmt = stmt.where(Incident.priority == priority)
        count_stmt = count_stmt.where(Incident.priority == priority)

    if assigned_to is not None:
        stmt = stmt.where(Incident.assigned_to == assigned_to)
        count_stmt = count_stmt.where(Incident.assigned_to == assigned_to)

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * page_size
    sort_col = _INCIDENT_SORT_COLUMNS[sort_key]
    primary_order = asc(sort_col) if sort_dir_norm == "asc" else desc(sort_col)

    rows = db.scalars(
        stmt.order_by(primary_order, Incident.created_at.desc())
        .offset(offset)
        .limit(page_size)
    ).all()
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "rows": [IncidentOut.model_validate(r) for r in rows],
    }


@router.get("/playbooks/{name}")
def get_playbook(
    name: str,
    _user: User = Depends(require_permission("incidents:read")),
):
    """Load a safe JSON response playbook template."""
    pb = load_playbook_template(name)
    if pb is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Playbook not found.")
    return pb


@router.get("/{identifier}")
def get_incident(
    identifier: str,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Fetch an incident and its response actions by UUID or incident_id."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    actions = db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == inc.id)
    ).all()
    return {
        "incident": IncidentOut.model_validate(inc),
        "response_actions": [ResponseActionOut.model_validate(a) for a in actions],
    }


@router.patch("/{identifier}", response_model=IncidentOut)
def patch_incident_endpoint(
    identifier: str,
    payload: IncidentPatchRequest,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Update editable incident triage metadata (priority, severity, assignee) (GAP-004)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    assigned_provided = "assigned_to" in payload.model_fields_set
    try:
        updated = patch_incident_fields(
            db,
            incident=inc,
            actor=current_user,
            priority=payload.priority,
            severity=payload.severity,
            assigned_to=payload.assigned_to,
            assigned_to_provided=assigned_provided,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    ws_manager.emit_sync(
        event_type="incident_updated",
        org_id=inc.org_id,
        payload={"incident_id": updated.incident_id, "status": updated.status, "severity": updated.severity},
    )
    return IncidentOut.model_validate(updated)


@router.post("/correlate/{ioc_id}")
def correlate_ioc_endpoint(
    ioc_id: uuid.UUID,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Run plane-grouped Noisy-OR correlation for an IOC and auto-create Incident if >= 75."""
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found.")
    return correlate_ioc_events(db, ioc=ioc, actor=current_user, auto_create_incident=True)


@router.post("/{identifier}/transition", response_model=IncidentOut)
def transition_incident_endpoint(
    identifier: str,
    payload: IncidentTransitionRequest,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Advance incident one stage along the 7-stage lifecycle or reopen CLOSED with reason."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    try:
        updated = transition_incident_status(
            db,
            incident=inc,
            next_status=payload.next_status,
            actor=current_user,
            comment=payload.comment,
            reason=payload.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    ws_manager.emit_sync(
        event_type="incident_updated",
        org_id=inc.org_id,
        payload={"incident_id": updated.incident_id, "status": updated.status, "severity": updated.severity},
    )
    return IncidentOut.model_validate(updated)


@router.post("/{identifier}/actions/{action_id}", response_model=ResponseActionOut)
def update_response_action_endpoint(
    identifier: str,
    action_id: uuid.UUID,
    payload: ResponseActionUpdateRequest,
    current_user: User = Depends(require_permission("incidents:respond")),
    db: Session = Depends(get_db),
):
    """Mark a containment/remediation action SIMULATED or DONE (RESPONDER / ADMIN only)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    try:
        updated = execute_safe_response_action(
            db,
            incident=inc,
            action_id=action_id,
            actor=current_user,
            target_status=payload.status,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return ResponseActionOut.model_validate(updated)


@router.post("/{identifier}/notes", response_model=IncidentOut)
def add_note_endpoint(
    identifier: str,
    payload: IncidentNoteRequest,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Append an investigation note to an incident."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    try:
        updated = add_incident_note(db, incident=inc, text=payload.text, actor=current_user)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return IncidentOut.model_validate(updated)


@router.patch("/{identifier}/notes/{note_id}", response_model=IncidentOut)
def update_note_endpoint(
    identifier: str,
    note_id: str,
    payload: IncidentNoteUpdateRequest,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Edit an existing note (author or ADMIN only; strictly scoped to incident) (GAP-006)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    try:
        updated = update_incident_note(
            db, incident=inc, note_id=note_id, text=payload.text, actor=current_user
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return IncidentOut.model_validate(updated)


@router.delete("/{identifier}/notes/{note_id}", response_model=IncidentOut)
def delete_note_endpoint(
    identifier: str,
    note_id: str,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Delete an existing note (author or ADMIN only; strictly scoped to incident) (GAP-006)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    try:
        updated = delete_incident_note(db, incident=inc, note_id=note_id, actor=current_user)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    return IncidentOut.model_validate(updated)


@router.patch("/{identifier}/playbooks/{step_id}", response_model=IncidentOut)
def toggle_playbook_step_endpoint(
    identifier: str,
    step_id: str,
    payload: PlaybookStepToggleRequest,
    current_user: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    """Persist playbook step completion toggle on the incident (GAP-006)."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    assert_same_org(
        current_user, inc.org_id, db=db, resource_type="incident", resource_id=inc.incident_id
    )
    updated = toggle_playbook_step(
        db, incident=inc, step_id=step_id, completed=payload.completed, actor=current_user
    )
    return IncidentOut.model_validate(updated)
