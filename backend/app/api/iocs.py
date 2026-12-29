"""IOC detection, normalization, filtering (GAP-005), events, and relationship graph (GAP-003)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, func, or_, select
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.asset import Asset
from app.models.event import Event
from app.models.evidence import Evidence
from app.models.incident import Incident
from app.models.ioc import IOC
from app.models.threat_intel import ThreatIntelligence
from app.models.user import User
from app.schemas.ioc import (
    IOCCreateRequest,
    IOCDetectTextRequest,
    IOCNormalizeRequest,
    IOCOut,
    IOCUpsertResponse,
)
from app.security.authorization import require_permission
from app.services.ioc_engine import (
    detect_iocs_in_text,
    normalize_and_validate_ioc,
    upsert_ioc,
)
from app.services.ws_manager import ws_manager

router = APIRouter(prefix="/api/iocs", tags=["IOC Engine"])
graph_router = APIRouter(prefix="/api/graph", tags=["Correlation Graph"])

_ALLOWED_IOC_TYPES = frozenset(
    {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"}
)
_ALLOWED_RISK_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
_IOC_SORT_COLUMNS = {
    "risk_score": IOC.risk_score,
    "confidence": IOC.confidence,
    "sighting_count": IOC.sighting_count,
    "first_seen": IOC.first_seen,
    "last_seen": IOC.last_seen,
    "normalized_value": IOC.normalized_value,
    "type": IOC.type,
}


def _parse_multi_param(single: str | None, multi: list[str] | None) -> list[str]:
    values: list[str] = []
    if single:
        values.extend(part.strip() for part in single.split(",") if part.strip())
    for item in multi or []:
        values.extend(part.strip() for part in item.split(",") if part.strip())
    return list(dict.fromkeys(values))


@router.get("")
def list_iocs(
    q: str = Query(default="", max_length=255),
    ioc_type: str | None = Query(default=None),
    types: list[str] | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    risk_levels: list[str] | None = Query(default=None),
    category: str | None = Query(default=None, max_length=128),
    sort_by: str = Query(default="risk_score"),
    sort_dir: str = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """List and search normalized IOCs with multi-value filters and whitelisted sorting."""
    norm_types = [t.lower() for t in _parse_multi_param(ioc_type, types)]
    invalid_types = [t for t in norm_types if t not in _ALLOWED_IOC_TYPES]
    if invalid_types:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported IOC type(s): {invalid_types}",
        )

    norm_levels = [lvl.upper() for lvl in _parse_multi_param(risk_level, risk_levels)]
    invalid_levels = [lvl for lvl in norm_levels if lvl not in _ALLOWED_RISK_LEVELS]
    if invalid_levels:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unsupported risk_level(s): {invalid_levels}",
        )

    sort_key = sort_by.strip().lower()
    if sort_key not in _IOC_SORT_COLUMNS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid sort_by column {sort_by!r}; allowed: {sorted(_IOC_SORT_COLUMNS)}",
        )
    sort_dir_norm = sort_dir.strip().lower()
    if sort_dir_norm not in {"asc", "desc"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid sort_dir; allowed: 'asc' or 'desc'.",
        )

    stmt = select(IOC)
    count_stmt = select(func.count(IOC.id))

    search = q.strip().lower()
    if search:
        like_pat = f"%{search}%"
        filter_expr = or_(
            func.lower(IOC.normalized_value).like(like_pat),
            func.lower(IOC.value).like(like_pat),
            func.lower(func.coalesce(IOC.threat_category, "")).like(like_pat),
        )
        stmt = stmt.where(filter_expr)
        count_stmt = count_stmt.where(filter_expr)

    if norm_types:
        stmt = stmt.where(IOC.type.in_(norm_types))
        count_stmt = count_stmt.where(IOC.type.in_(norm_types))

    if norm_levels:
        stmt = stmt.where(IOC.risk_level.in_(norm_levels))
        count_stmt = count_stmt.where(IOC.risk_level.in_(norm_levels))

    if category and category.strip():
        cat_val = category.strip()
        stmt = stmt.where(IOC.threat_category == cat_val)
        count_stmt = count_stmt.where(IOC.threat_category == cat_val)

    total = db.scalar(count_stmt) or 0
    offset = (page - 1) * page_size
    sort_col = _IOC_SORT_COLUMNS[sort_key]
    order_clause = asc(sort_col) if sort_dir_norm == "asc" else desc(sort_col)

    rows = db.scalars(
        stmt.order_by(order_clause, IOC.last_seen.desc())
        .offset(offset)
        .limit(page_size)
    ).all()

    categories = sorted(
        {
            c
            for c in db.scalars(
                select(IOC.threat_category).where(IOC.threat_category.is_not(None)).distinct()
            ).all()
            if c
        }
    )

    return {
        "rows": [IOCOut.model_validate(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "categories": categories,
    }


@router.get("/{ioc_id}", response_model=IOCOut)
def get_ioc(
    ioc_id: uuid.UUID,
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Fetch a single IOC by UUID."""
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found.")
    return IOCOut.model_validate(ioc)


@router.get("/{ioc_id}/events")
def get_ioc_events(
    ioc_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    _user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Paginated correlated events observed for a specific IOC (GAP-003)."""
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found.")

    total = db.scalar(select(func.count(Event.id)).where(Event.ioc_id == ioc.id)) or 0
    offset = (page - 1) * page_size
    events = db.scalars(
        select(Event)
        .where(Event.ioc_id == ioc.id)
        .order_by(Event.timestamp.desc())
        .offset(offset)
        .limit(page_size)
    ).all()

    asset_ids = {e.asset_id for e in events if e.asset_id}
    user_ids = {e.user_id for e in events if e.user_id}
    assets_map = {
        a.id: a for a in db.scalars(select(Asset).where(Asset.id.in_(asset_ids))).all()
    } if asset_ids else {}
    users_map = {
        u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()
    } if user_ids else {}

    rows = []
    for ev in events:
        ast = assets_map.get(ev.asset_id) if ev.asset_id else None
        usr = users_map.get(ev.user_id) if ev.user_id else None
        rows.append(
            {
                "id": str(ev.id),
                "event_code": ev.event_code,
                "event_type": ev.event_type,
                "timestamp": ev.timestamp.isoformat(),
                "severity": ev.severity,
                "source": ev.source,
                "message": ev.message,
                "plane": ev.plane,
                "signal_prob": ev.signal_prob,
                "ioc_id": str(ev.ioc_id) if ev.ioc_id else None,
                "asset": {
                    "id": str(ast.id),
                    "hostname": ast.hostname,
                    "ip_address": ast.ip_address,
                    "criticality": ast.criticality,
                }
                if ast
                else None,
                "user": {
                    "id": str(usr.id),
                    "username": usr.username,
                    "full_name": usr.full_name,
                }
                if usr
                else None,
                "metadata": ev.extra_metadata or {},
            }
        )

    return {
        "ioc_id": str(ioc.id),
        "total": total,
        "page": page,
        "page_size": page_size,
        "rows": rows,
    }


@graph_router.get("/ioc/{ioc_id}")
def get_ioc_relationship_graph(
    ioc_id: uuid.UUID,
    depth: int = Query(default=2, ge=1, le=2),
    max_nodes: int = Query(default=50, ge=5, le=100),
    current_user: User = Depends(require_permission("iocs:read")),
    db: Session = Depends(get_db),
):
    """Build bounded entity-relationship graph strictly from real DB records (GAP-003)."""
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="IOC not found.")

    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges_raw: list[dict[str, str]] = []

    def add_node(node_id: str, entity_type: str, label: str, sublabel: str, severity: str, details: dict[str, Any]) -> bool:
        if node_id in nodes_by_id:
            return True
        if len(nodes_by_id) >= max_nodes:
            return False
        nodes_by_id[node_id] = {
            "id": node_id,
            "entity_type": entity_type,
            "label": label,
            "sublabel": sublabel,
            "severity": severity,
            "details": details,
        }
        return True

    def add_edge(source: str, target: str, label: str) -> None:
        if source in nodes_by_id and target in nodes_by_id:
            edge_id = f"e-{source}-{target}-{label}"
            if not any(e["id"] == edge_id for e in edges_raw):
                edges_raw.append({"id": edge_id, "source": source, "target": target, "label": label})

    ioc_node_id = str(ioc.id)
    add_node(
        ioc_node_id,
        "IOC",
        ioc.normalized_value,
        f"{ioc.type.upper()} • Risk {ioc.risk_score} {ioc.risk_level}",
        ioc.risk_level,
        {
            "Type": ioc.type,
            "Risk": f"{ioc.risk_score} ({ioc.risk_level})",
            "Confidence": f"{round(ioc.confidence * 100)}%",
            "Sightings": ioc.sighting_count,
        },
    )

    intel_rows = db.scalars(
        select(ThreatIntelligence).where(ThreatIntelligence.ioc_id == ioc.id).limit(10)
    ).all()
    for ti in intel_rows:
        ti_id = str(ti.id)
        if add_node(
            ti_id,
            "ThreatIntel",
            ti.threat_actor or ti.provider,
            f"{ti.malware_family or 'Unattributed'} • {round(ti.confidence * 100)}%",
            "HIGH",
            {"Provider": ti.provider, "Campaign": ti.campaign, "TLP": ti.tlp, "Synthetic": ti.is_synthetic},
        ):
            add_edge(ioc_node_id, ti_id, "enriched_by")

    events = db.scalars(
        select(Event).where(Event.ioc_id == ioc.id).order_by(Event.timestamp.desc()).limit(25)
    ).all()
    if events:
        ev_grp_id = f"EVTGRP-{ioc.id}"
        if add_node(
            ev_grp_id,
            "Event",
            f"{len(events)} Correlated Event(s)",
            events[0].event_type,
            events[0].severity,
            {"Count": len(events), "Latest": events[0].timestamp.isoformat(), "Sample": events[0].message},
        ):
            add_edge(ev_grp_id, ioc_node_id, "beaconed_to")

        if depth >= 2:
            for aid in {e.asset_id for e in events if e.asset_id}:
                ast = db.get(Asset, aid)
                if ast and add_node(
                    str(ast.id),
                    "Asset",
                    ast.hostname,
                    f"Crit {ast.criticality} • {ast.ip_address or 'N/A'}",
                    "CRITICAL" if ast.criticality >= 1.7 else "HIGH",
                    {"OS": ast.os, "Owner": ast.owner, "Department": ast.department, "Status": ast.status},
                ):
                    add_edge(str(ast.id), ev_grp_id, "observed_on")

            for uid in {e.user_id for e in events if e.user_id}:
                usr = db.get(User, uid)
                if usr and usr.org_id == org_id and add_node(
                    str(usr.id),
                    "User",
                    usr.username,
                    f"{usr.role} • {usr.department or 'SOC'}",
                    "MEDIUM",
                    {"Name": usr.full_name, "Email": usr.email, "Role": usr.role},
                ):
                    add_edge(str(usr.id), ev_grp_id, "performed_by")

    incidents = db.scalars(select(Incident).where(Incident.org_id == org_id)).all()
    for inc in incidents:
        meta = inc.extra_metadata or {}
        linked_iocs = {str(x) for x in (meta.get("ioc_ids") or [])}
        if str(ioc.id) in linked_iocs:
            inc_node_id = str(inc.id)
            if add_node(
                inc_node_id,
                "Incident",
                inc.incident_id,
                f"{inc.status} • {inc.severity}",
                inc.severity,
                {"Title": inc.title, "Status": inc.status, "Priority": f"P{inc.priority}", "Risk": inc.risk_score},
            ):
                add_edge(ioc_node_id, inc_node_id, "part_of")
                if depth >= 2:
                    evds = db.scalars(
                        select(Evidence).where(Evidence.incident_id == inc.id, Evidence.org_id == org_id).limit(5)
                    ).all()
                    for evd in evds:
                        if add_node(
                            str(evd.id),
                            "Evidence",
                            evd.filename,
                            evd.integrity_status,
                            "LOW" if evd.integrity_status == "VERIFIED" else "CRITICAL",
                            {"Code": evd.evidence_code, "SHA-256": evd.sha256[:20] + "...", "Status": evd.integrity_status},
                        ):
                            add_edge(inc_node_id, str(evd.id), "supported_by")

    return {
        "ioc_id": str(ioc.id),
        "normalized_value": ioc.normalized_value,
        "depth": depth,
        "nodes": list(nodes_by_id.values()),
        "edges": edges_raw,
    }


@router.post("/normalize")
def normalize_ioc_endpoint(
    payload: IOCNormalizeRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Detect, refang, normalize, and validate a single IOC without persisting."""
    return normalize_and_validate_ioc(
        payload.value, expected_type=payload.type
    ).to_dict()


@router.post("/detect")
def detect_iocs_endpoint(
    payload: IOCDetectTextRequest,
    _user: User = Depends(require_permission("iocs:read")),
):
    """Extract, normalize, and deduplicate IOCs from unstructured text or logs."""
    detected = detect_iocs_in_text(payload.text)
    return {
        "count": len(detected),
        "iocs": [item.to_dict() for item in detected],
    }


@router.post("", response_model=IOCUpsertResponse, status_code=status.HTTP_201_CREATED)
def create_or_upsert_ioc(
    payload: IOCCreateRequest,
    current_user: User = Depends(require_permission("iocs:write")),
    db: Session = Depends(get_db),
):
    """Normalize and atomically upsert an IOC (ON CONFLICT DO UPDATE) + child IOCs."""
    try:
        ioc_row, norm, created = upsert_ioc(
            db,
            raw_value=payload.value,
            expected_type=payload.type,
            confidence=payload.confidence,
            risk_score=payload.risk_score,
            threat_category=payload.threat_category,
            tags=payload.tags,
            metadata=payload.metadata,
            actor=current_user,
            commit=False,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    for child in norm.child_iocs:
        try:
            upsert_ioc(
                db,
                raw_value=child["value"],
                expected_type=child["type"],
                confidence=max(0.5, payload.confidence - 0.1),
                risk_score=max(25, payload.risk_score - 10),
                threat_category=payload.threat_category or "Extracted Child IOC",
                tags=sorted(set(payload.tags + ["extracted-child"])),
                metadata={"parent_ioc_normalized": ioc_row.normalized_value},
                actor=current_user,
                source_action="IOC_CHILD_EXTRACTED",
                commit=False,
            )
        except ValueError:
            pass

    db.commit()
    db.refresh(ioc_row)

    org_id = getattr(current_user, "org_id", "default-org") or "default-org"
    ws_manager.emit_sync(
        event_type="ioc_created" if created else "alert",
        org_id=org_id,
        payload={
            "id": str(ioc_row.id),
            "normalized_value": ioc_row.normalized_value,
            "type": ioc_row.type,
            "risk_score": ioc_row.risk_score,
            "risk_level": ioc_row.risk_level,
        },
    )

    return IOCUpsertResponse(
        ioc=IOCOut.model_validate(ioc_row),
        created=created,
        normalization=norm.to_dict(),
    )
