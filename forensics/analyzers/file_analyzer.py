"""Public static file analyzer delegating to YARA & SHA-256 verification helpers."""

from __future__ import annotations

import sys
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.integrations.yara import scan_bytes_with_yara  # noqa: E402, F401
from app.security.hashing import sha256_file_stream  # noqa: E402, F401
