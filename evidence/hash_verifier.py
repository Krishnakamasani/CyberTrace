"""SHA-256 streaming & constant-time verification wrapper."""

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.security.hashing import (  # noqa: E402
    sha256_bytes,
    sha256_file_stream,
    verify_sha256_digest,
)

__all__ = ["sha256_bytes", "sha256_file_stream", "verify_sha256_digest"]
