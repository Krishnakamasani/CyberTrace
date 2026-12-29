"""Auto-generated RBAC authorization matrix across every OpenAPI route."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app
from tests.conftest import login_and_get_headers

# Map every (METHOD, /path) in OpenAPI to its allowed roles and sample payload/params.
# Any new route added to FastAPI without an entry here fails the completeness check.
ROUTE_SPECS: dict[tuple[str, str], dict] = {
    ("GET", "/api/health"): {"public": True, "roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("POST", "/api/auth/login"): {"public": True, "roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"email": "viewer@threatnexus.demo", "password": "Viewer#Test123"}},
    ("POST", "/api/auth/logout"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/auth/me"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/auth/users"): {"roles": {"ADMIN"}},
    ("POST", "/api/auth/users"): {"roles": {"ADMIN"}, "json": {"username": "newuser", "email": "new@threatnexus.demo", "full_name": "New User", "password": "NewUser#123", "role": "VIEWER"}},
    ("PATCH", "/api/auth/users/{user_id}/role"): {"roles": {"ADMIN"}, "params": {"user_id": str(uuid.uuid4())}, "json": {"role": "ANALYST"}},
    ("GET", "/api/audit-logs"): {"roles": {"ADMIN"}},
    ("GET", "/api/iocs"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("POST", "/api/iocs"): {"roles": {"ADMIN", "ANALYST"}, "json": {"value": "198.51.100.91"}},
    ("GET", "/api/iocs/{ioc_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"ioc_id": str(uuid.uuid4())}},
    ("GET", "/api/iocs/{ioc_id}/events"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"ioc_id": str(uuid.uuid4())}},
    ("GET", "/api/graph/ioc/{ioc_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"ioc_id": str(uuid.uuid4())}},
    ("POST", "/api/iocs/normalize"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"value": "198.51.100.91"}},
    ("POST", "/api/iocs/detect"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"text": "beacon 198.51.100.91"}},
    ("GET", "/api/intelligence"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("POST", "/api/intelligence/sync"): {"roles": {"ADMIN", "ANALYST"}, "json": {"sources": ["feed"]}},
    ("GET", "/api/intelligence/feeds"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/intelligence/actors"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/intelligence/malware"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/intelligence/campaigns"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/incidents"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/incidents/playbooks/{name}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"name": "malware"}},
    ("GET", "/api/incidents/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "INC-NONEXISTENT"}},
    ("PATCH", "/api/incidents/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT"}, "json": {"priority": 2}},
    ("POST", "/api/incidents/correlate/{ioc_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"ioc_id": str(uuid.uuid4())}},
    ("POST", "/api/incidents/{identifier}/transition"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT"}, "json": {"next_status": "TRIAGED"}},
    ("POST", "/api/incidents/{identifier}/actions/{action_id}"): {"roles": {"ADMIN", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT", "action_id": str(uuid.uuid4())}, "json": {"status": "SIMULATED"}},
    ("POST", "/api/incidents/{identifier}/notes"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT"}, "json": {"text": "test note"}},
    ("PATCH", "/api/incidents/{identifier}/notes/{note_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT", "note_id": "NOTE-1"}, "json": {"text": "edited note"}},
    ("DELETE", "/api/incidents/{identifier}/notes/{note_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT", "note_id": "NOTE-1"}},
    ("PATCH", "/api/incidents/{identifier}/playbooks/{step_id}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT", "step_id": "PB-01"}, "json": {"completed": True}},
    ("GET", "/api/evidence"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/evidence/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "EVD-NONEXISTENT"}},
    ("POST", "/api/evidence/upload"): {"roles": {"ADMIN", "RESPONDER"}, "data": {"incident_id": "INC-NONEXISTENT", "evidence_type": "LOG", "source": "test"}, "files": {"file": ("note.txt", b"hello", "text/plain")}},
    ("POST", "/api/evidence/{identifier}/verify"): {"roles": {"ADMIN", "RESPONDER"}, "params": {"identifier": "EVD-NONEXISTENT"}},
    ("POST", "/api/forensics/parse"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"raw_text": "test log 185.234.72.19", "parser_hint": "auto"}},
    ("POST", "/api/forensics/inspect/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "EVD-NONEXISTENT"}},
    ("GET", "/api/forensics/timeline/{incident_identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"incident_identifier": "INC-NONEXISTENT"}},
    ("GET", "/api/investigation/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "INC-NONEXISTENT"}},
    ("POST", "/api/investigation/{identifier}/orchestrate"): {"roles": {"ADMIN", "ANALYST", "RESPONDER"}, "params": {"identifier": "INC-NONEXISTENT"}, "json": {"advisory_text": "test"}},
    ("GET", "/api/mitre/matrix"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("POST", "/api/mitre/map"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"text": "powershell encodedcommand"}},
    ("GET", "/api/reports"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/reports/{identifier}/download"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "RPT-NONEXISTENT"}},
    ("POST", "/api/reports/incident/{identifier}"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "params": {"identifier": "INC-NONEXISTENT"}},
    ("GET", "/api/analytics/overview"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("GET", "/api/analytics/trends"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("POST", "/api/analytics/risk-evaluate"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"ioc_type": "ipv4", "confidence": 0.5}},
    ("GET", "/api/settings"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}},
    ("PUT", "/api/settings"): {"roles": {"ADMIN", "ANALYST", "RESPONDER", "VIEWER"}, "json": {"user_settings": {"theme": "dark", "utc_timestamps": False, "notifications": {}}}},
    ("POST", "/api/settings/api-keys/rotate"): {"roles": {"ADMIN"}, "json": {"name": "primary"}},
    ("DELETE", "/api/settings/api-keys/{key_id}"): {"roles": {"ADMIN"}, "params": {"key_id": str(uuid.uuid4())}},
}


def _discover_openapi_operations() -> list[tuple[str, str]]:
    schema = app.openapi()
    ops: list[tuple[str, str]] = []
    for path, methods in schema.get("paths", {}).items():
        for method in methods:
            if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                ops.append((method.upper(), path))
    return sorted(ops)


def test_every_openapi_route_has_authz_spec():
    discovered = set(_discover_openapi_operations())
    missing = discovered - set(ROUTE_SPECS.keys())
    assert not missing, f"Routes missing from RBAC matrix ROUTE_SPECS: {sorted(missing)}"


@pytest.mark.parametrize("method,path", _discover_openapi_operations())
def test_authz_matrix_per_route(pg_client: TestClient, pg_seeded_users, method: str, path: str):
    spec = ROUTE_SPECS[(method, path)]
    resolved = path
    for k, v in (spec.get("params") or {}).items():
        resolved = resolved.replace(f"{{{k}}}", v)

    kwargs: dict = {}
    if "json" in spec:
        kwargs["json"] = spec["json"]
    if "data" in spec:
        kwargs["data"] = spec["data"]
    if "files" in spec:
        kwargs["files"] = spec["files"]

    # 1. Anonymous request -> 401 on protected routes
    anon_resp = pg_client.request(method, resolved, **kwargs)
    if spec.get("public"):
        assert anon_resp.status_code != 401
        return
    assert anon_resp.status_code == 401, f"Expected 401 for anonymous {method} {resolved}, got {anon_resp.status_code}"

    # 2. Check all 4 roles
    role_creds = {
        "ADMIN": ("admin@threatnexus.demo", "Admin#Test123"),
        "ANALYST": ("analyst@threatnexus.demo", "Analyst#Test123"),
        "RESPONDER": ("responder@threatnexus.demo", "Responder#Test123"),
        "VIEWER": ("viewer@threatnexus.demo", "Viewer#Test123"),
    }
    for role, (email, pw) in role_creds.items():
        hdr = login_and_get_headers(pg_client, email, pw)
        resp = pg_client.request(method, resolved, headers=hdr, **kwargs)
        if role in spec["roles"]:
            assert resp.status_code not in {401, 403}, (
                f"Allowed role {role} got {resp.status_code} on {method} {resolved}: {resp.text}"
            )
        else:
            assert resp.status_code == 403, (
                f"Unauthorized role {role} expected 403 on {method} {resolved}, got {resp.status_code}"
            )
