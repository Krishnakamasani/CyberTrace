"""Incident Management, Correlation, Playbooks & 7-Stage Lifecycle API routes."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.incident import Incident, ResponseAction
from app.models.ioc import IOC
from app.models.user import User
from app.schemas.incident import (
    IncidentNoteRequest,
    IncidentOut,
    IncidentTransitionRequest,
    ResponseActionOut,
    ResponseActionUpdateRequest,
)
from app.security.authorization import require_permission
from app.services.correlation_engine import correlate_ioc_events
from app.services.incident_engine import (
    add_incident_note,
    execute_safe_response_action,
    load_playbook_template,
    resolve_incident,
    transition_incident_status,
)

router = APIRouter(prefix="/api/incidents", tags=["Incidents & Response"])


@router.get("")
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    _user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """List correlated incidents ordered by priority and recency."""
    stmt = select(Incident)
    if status_filter:
        stmt = stmt.where(Incident.status == status_filter.strip().upper())
    if severity:
        stmt = stmt.where(Incident.severity == severity.strip().upper())
    rows = db.scalars(
        stmt.order_by(Incident.priority.asc(), Incident.created_at.desc())
    ).all()
    return {"total": len(rows), "rows": [IncidentOut.model_validate(r) for r in rows]}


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
    _user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    """Fetch an incident and its response actions by UUID or incident_id."""
    inc = resolve_incident(db, identifier)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    actions = db.scalars(
        select(ResponseAction).where(ResponseAction.incident_id == inc.id)
    ).all()
    return {
        "incident": IncidentOut.model_validate(inc),
        "response_actions": [ResponseActionOut.model_validate(a) for a in actions],
    }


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
    try:
        updated = add_incident_note(db, incident=inc, text=payload.text, actor=current_user)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return IncidentOut.model_validate(updated)
