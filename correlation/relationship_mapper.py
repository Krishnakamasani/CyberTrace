"""Entity relationship graph mapper for IOC-Asset-User-Event-Incident traceability."""

from typing import Any


def build_traceability_graph(
    *,
    ioc: dict[str, Any],
    events: list[dict[str, Any]] | None = None,
    assets: list[dict[str, Any]] | None = None,
    users: list[dict[str, Any]] | None = None,
    intel: list[dict[str, Any]] | None = None,
    incidents: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build node-link graph representation matching ThreatGraph traceability."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    ioc_id = str(ioc.get("id") or ioc.get("ioc_code") or ioc.get("normalized_value"))

    nodes.append(
        {
            "id": ioc_id,
            "entity_type": "IOC",
            "label": ioc.get("normalized_value"),
            "risk_score": ioc.get("risk_score", 0),
            "severity": ioc.get("risk_level", "LOW"),
        }
    )

    for ti in intel or []:
        ti_id = str(ti.get("id"))
        nodes.append(
            {
                "id": ti_id,
                "entity_type": "ThreatIntel",
                "label": ti.get("threat_actor") or ti.get("provider"),
                "malware_family": ti.get("malware_family"),
            }
        )
        edges.append({"source": ioc_id, "target": ti_id, "label": "enriched_by"})

    for ev in events or []:
        ev_id = str(ev.get("id"))
        nodes.append(
            {
                "id": ev_id,
                "entity_type": "Event",
                "label": ev.get("event_type"),
                "severity": ev.get("severity", "LOW"),
            }
        )
        edges.append({"source": ev_id, "target": ioc_id, "label": "matched_in"})
        if ev.get("asset_id"):
            edges.append({"source": str(ev["asset_id"]), "target": ev_id, "label": "observed_on"})
        if ev.get("user_id"):
            edges.append({"source": str(ev["user_id"]), "target": ev_id, "label": "performed_by"})

    for ast in assets or []:
        nodes.append(
            {
                "id": str(ast.get("id")),
                "entity_type": "Asset",
                "label": ast.get("hostname"),
                "criticality": ast.get("criticality", 1.0),
            }
        )

    for usr in users or []:
        nodes.append(
            {
                "id": str(usr.get("id")),
                "entity_type": "User",
                "label": usr.get("username"),
                "role": usr.get("role"),
            }
        )

    for inc in incidents or []:
        inc_id = str(inc.get("id") or inc.get("incident_id"))
        nodes.append(
            {
                "id": inc_id,
                "entity_type": "Incident",
                "label": inc.get("incident_id"),
                "severity": inc.get("severity", "MEDIUM"),
            }
        )
        edges.append({"source": ioc_id, "target": inc_id, "label": "correlates"})

    return {"nodes": nodes, "edges": edges}
