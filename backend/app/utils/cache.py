"""
Local SQLite cache for VirusTotal lookups.

Purpose:
    1. Respect VT's free-tier rate limits (4 req/min, 500 req/day).
    2. Survive process restarts so development and evaluation do not
       accidentally burn the daily quota.
    3. Keep all network-sensitive state in one well-documented module
       so auditors can verify the no-unnecessary-upload posture.

Keys are SHA-256 lowercase hex. Values are the full VT response JSON
plus metadata (status code, timestamp). Nothing else lives in this DB.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CACHE_PATH = Path(__file__).resolve().parents[2] / "app" / "utils" / "cache.sqlite"


@dataclass(frozen=True)
class CachedVtResponse:
    sha256: str
    status_code: int
    body: dict[str, Any]
    fetched_at: int  # unix timestamp seconds


class VtCache:
    """Thin wrapper around a single SQLite file."""

    def __init__(self, path: Path | str = DEFAULT_CACHE_PATH) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vt_cache (
                sha256      TEXT PRIMARY KEY,
                status_code INTEGER NOT NULL,
                body_json   TEXT NOT NULL,
                fetched_at  INTEGER NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def get(self, sha256: str) -> CachedVtResponse | None:
        row = self._conn.execute(
            "SELECT sha256, status_code, body_json, fetched_at FROM vt_cache WHERE sha256=?",
            (sha256,),
        ).fetchone()
        if not row:
            return None
        return CachedVtResponse(
            sha256=row[0],
            status_code=row[1],
            body=json.loads(row[2]),
            fetched_at=row[3],
        )

    def put(self, sha256: str, status_code: int, body: dict[str, Any]) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO vt_cache(sha256, status_code, body_json, fetched_at)"
            " VALUES (?, ?, ?, ?)",
            (sha256, status_code, json.dumps(body), int(time.time())),
        )
        self._conn.commit()

    def clear(self) -> None:
        self._conn.execute("DELETE FROM vt_cache")
        self._conn.commit()
