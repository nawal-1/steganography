"""
VirusTotal client (Dynamic pipeline).

Hash-only by default: only submits the file's SHA-256 to VirusTotal. Full
file upload is a separate method (`upload_file`) that callers must gate
behind an explicit consent check.

Respects VirusTotal API v3 rate limits:
    * On HTTP 429, honours the `Retry-After` header if present, else
      falls back to exponential back-off (1s, 2s, 4s, capped at 16s).
    * All responses are cached locally in a SQLite DB so repeated
      scans of the same SHA-256 do not re-hit the API.

When `VT_API_KEY` is unset or empty the client is "disabled" and emits
a single info-level finding so the combined report can make that
state visible to the user instead of failing silently.

Reference: VirusTotal API v3 documentation, Google 2024.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import asyncio
import hashlib
import os
from typing import Any

import httpx

from backend.app.models.finding import Finding
from backend.app.utils.cache import VtCache

VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_DEFAULT_TIMEOUT = 20.0
VT_RATE_LIMIT_BACKOFF = (1, 2, 4, 8, 16)


class VtDisabled(Exception):
    """Raised when no API key is configured."""


class VirusTotalClient:
    def __init__(
        self,
        api_key: str | None = None,
        cache: VtCache | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.environ.get("VT_API_KEY", "")
        self.cache = cache or VtCache()
        self._transport = transport

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    # --------------------------------------------------------------- lookup

    async def lookup_hash(self, sha256: str) -> list[Finding]:
        """Look up a SHA-256 in VirusTotal. Returns a list of Findings."""
        if not self.enabled:
            return [
                Finding.from_ref(
                    pipeline="dynamic",
                    signal="vt_unknown",
                    severity="info",
                    evidence={"sha256": sha256, "reason": "api_key_not_set"},
                )
            ]

        cached = self.cache.get(sha256)
        if cached is not None:
            return self._findings_from_response(sha256, cached.status_code, cached.body, from_cache=True)

        async with httpx.AsyncClient(
            base_url=VT_BASE_URL,
            timeout=VT_DEFAULT_TIMEOUT,
            transport=self._transport,
            headers={"x-apikey": self.api_key},
        ) as client:
            for attempt, sleep in enumerate(VT_RATE_LIMIT_BACKOFF):
                resp = await client.get(f"/files/{sha256}")
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("Retry-After", sleep))
                    await asyncio.sleep(retry_after)
                    continue
                break
            else:
                # Exhausted retries
                return [
                    Finding.from_ref(
                        pipeline="dynamic",
                        signal="vt_unknown",
                        severity="info",
                        evidence={"sha256": sha256, "reason": "rate_limited_exhausted"},
                    )
                ]

        try:
            body = resp.json()
        except Exception:
            body = {"raw": resp.text[:500]}

        self.cache.put(sha256, resp.status_code, body)
        return self._findings_from_response(sha256, resp.status_code, body, from_cache=False)

    @staticmethod
    def sha256_of(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    # ------------------------------------------------------------ response

    def _findings_from_response(
        self,
        sha256: str,
        status_code: int,
        body: dict[str, Any],
        *,
        from_cache: bool,
    ) -> list[Finding]:
        if status_code == 404:
            return [
                Finding.from_ref(
                    pipeline="dynamic",
                    signal="vt_unknown",
                    severity="info",
                    evidence={"sha256": sha256, "from_cache": from_cache},
                )
            ]
        if status_code != 200:
            return [
                Finding.from_ref(
                    pipeline="dynamic",
                    signal="vt_unknown",
                    severity="info",
                    evidence={"sha256": sha256, "http_status": status_code, "from_cache": from_cache},
                )
            ]

        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        total = sum(int(v) for v in stats.values())
        flagged = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        severity = "info"
        if flagged > 0:
            severity = "critical" if total and flagged >= max(1, total // 2) else "warning"
        # Names of engines that flagged, truncated for report legibility.
        results = attrs.get("last_analysis_results") or {}
        flagged_engines = [
            name for name, r in results.items() if (r or {}).get("category") in {"malicious", "suspicious"}
        ][:10]

        findings: list[Finding] = [
            Finding.from_ref(
                pipeline="dynamic",
                signal="vt_reputation",
                severity=severity,
                evidence={
                    "sha256": sha256,
                    "engines_flagged": flagged,
                    "engines_total": total,
                    "engines_preview": flagged_engines,
                    "from_cache": from_cache,
                },
            )
        ]
        if from_cache:
            findings.append(
                Finding.from_ref(
                    pipeline="dynamic",
                    signal="vt_cached",
                    severity="info",
                    evidence={"sha256": sha256},
                )
            )
        return findings
