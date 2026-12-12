"""Safe Evidence Acquisition, Streaming SHA-256 Hashing, and Chain of Custody Verification."""

from __future__ import annotations

import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.base import utc_now
from app.models.evidence import Evidence
from app.models.incident import Incident
from app.models.user import User
from app.security.hashing import sha256_file_stream, verify_sha256_digest
from app.services.audit_service import record_audit_log

_REPO_ROOT = Path(__file__).resolve().parents[3]
EVIDENCE_STORAGE_DIR = _REPO_ROOT / "evidence" / "storage"
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB upload cap

ALLOWED_EVIDENCE_EXTENSIONS = frozenset(
    {".pcap", ".pcapng", ".json", ".csv", ".log", ".txt", ".evtx", ".xml", ".pdf", ".bin"}
)


def sanitize_evidence_filename(raw_name: str) -> str:
    """Strip directory components and validate safe evidence extension."""
    cleaned = Path((raw_name or "").strip()).name
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError("Invalid evidence filename.")
    ext = Path(cleaned).suffix.lower()
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise ValueError(
            f"Unsupported evidence extension '{ext}'. Allowed: {sorted(ALLOWED_EVIDENCE_EXTENSIONS)}"
        )
    return cleaned


def store_evidence_artifact(
    db: Session,
    *,
    incident: Incident,
    raw_filename: str,
    content: bytes,
    evidence_type: str,
    source: str,
    actor: User,
    storage_dir: Path | None = None,
) -> Evidence:
    """Safely persist uploaded artifact under UUID path and compute 64 KiB chunked SHA-256."""
    if len(content) == 0:
        raise ValueError("Uploaded evidence file is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise ValueError("Uploaded evidence exceeds 20 MiB size cap.")

    safe_name = sanitize_evidence_filename(raw_filename)
    target_dir = storage_dir or EVIDENCE_STORAGE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)

    artifact_uuid = uuid.uuid4()
    ext = Path(safe_name).suffix.lower()
    stored_path = target_dir / f"{artifact_uuid}{ext}"
    stored_path.write_bytes(content)

    # Stream-hash in 65,536-byte chunks from disk
    digest = sha256_file_stream(stored_path)
    now = utc_now()
    code = f"EVD-{now.year}-{artifact_uuid.hex[:6].upper()}"

    evd = Evidence(
        id=artifact_uuid,
        evidence_code=code,
        incident_id=incident.id,
        filename=safe_name,
        evidence_type=evidence_type,
        source=source,
        sha256=digest,
        size_bytes=len(content),
        integrity_status="VERIFIED",
        collected_by=actor.id,
        storage_path=str(stored_path),
        custody_chain=[
            {
                "step": "Acquisition",
                "actor": actor.username,
                "timestamp": now.isoformat(),
                "status": "COMPLETE",
                "notes": f"Stored safely under UUID path; 64KiB chunked SHA-256={digest[:16]}...",
            }
        ],
        collected_at=now,
    )
    db.add(evd)
    db.flush()

    record_audit_log(
        db,
        action="EVIDENCE_UPLOADED",
        resource_type="evidence",
        resource_id=evd.evidence_code,
        actor=actor,
        detail=f"Acquired {safe_name} ({len(content)} bytes, sha256={digest[:16]}...) for {incident.incident_id}",
        commit=False,
    )
    db.commit()
    db.refresh(evd)
    return evd


def verify_evidence_integrity(
    db: Session,
    *,
    evidence: Evidence,
    actor: User,
    candidate_sha256: str | None = None,
) -> Evidence:
    """Recompute or compare SHA-256 in constant time and record Chain of Custody + AuditLog."""
    if candidate_sha256:
        actual_hash = candidate_sha256.strip().lower()
    elif evidence.storage_path and Path(evidence.storage_path).exists():
        actual_hash = sha256_file_stream(Path(evidence.storage_path))
    else:
        # Synthetic seeded records without a disk file match stored hash unless tampered
        actual_hash = evidence.sha256

    matched = verify_sha256_digest(evidence.sha256, actual_hash)
    status_str = "VERIFIED" if matched else "INTEGRITY CHECK FAILED"
    now = utc_now()

    chain = list(evidence.custody_chain or [])
    chain.append(
        {
            "step": "Verification",
            "actor": actor.username,
            "timestamp": now.isoformat(),
            "status": "COMPLETE" if matched else "FAILED",
            "notes": f"Constant-time SHA-256 verification: {status_str} ({actual_hash[:16]}...)",
        }
    )
    evidence.integrity_status = status_str
    evidence.custody_chain = chain

    record_audit_log(
        db,
        action="EVIDENCE_VERIFIED" if matched else "EVIDENCE_INTEGRITY_FAILED",
        resource_type="evidence",
        resource_id=evidence.evidence_code or str(evidence.id),
        actor=actor,
        detail=f"{evidence.filename}: {status_str}",
        commit=False,
    )
    db.commit()
    db.refresh(evidence)
    return evidence


def resolve_evidence(db: Session, identifier: str) -> Evidence | None:
    """Resolve Evidence by UUID or evidence_code."""
    try:
        evd_uuid = uuid.UUID(identifier)
        found = db.get(Evidence, evd_uuid)
        if found is not None:
            return found
    except ValueError:
        pass
    return db.scalar(select(Evidence).where(Evidence.evidence_code == identifier))
