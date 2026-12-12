"""Streaming SHA-256 hashing and constant-time digest verification."""

import hashlib
import hmac
from pathlib import Path

CHUNK_SIZE = 65536


def sha256_bytes(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file_stream(path: Path) -> str:
    """Stream-hash a file in 64 KiB chunks to prevent memory spikes."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256_digest(expected_hex: str, actual_hex: str) -> bool:
    """Compare two SHA-256 hex strings in constant time."""
    return hmac.compare_digest(expected_hex.strip().lower(), actual_hex.strip().lower())
