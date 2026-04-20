"""
FastAPI entry point for the stegomalware detection toolkit.

Wires all five static sub-detectors, the identity pipeline, the
(optional) dynamic VirusTotal pipeline, the combined orchestrator, and
the three exporters (JSON/CSV/PDF). Mounts the vanilla JS frontend.

Reports for the most-recently-scanned files are kept in a bounded
in-memory store keyed by SHA-256 so the export routes can fetch them.
No file bytes are retained.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from backend.app.models.finding import Finding
from backend.app.models.report import Report
from backend.app.pipelines.combined.combined import run_combined
from backend.app.pipelines.dynamic.consent import require_vt_upload_consent
from backend.app.pipelines.dynamic.virustotal import VirusTotalClient
from backend.app.pipelines.identity.identity import run_identity
from backend.app.pipelines.static.runner import run_static
from backend.app.utils.export_csv import export_csv
from backend.app.utils.export_json import export_json

REPO_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = REPO_ROOT / "frontend"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
REPORT_STORE_LIMIT = 64

app = FastAPI(
    title="Stegomalware Detection Toolkit",
    version="0.2.0",
    description=(
        "Browser-based toolkit for detecting stegomalware in digital images. "
        "COMP1682 dissertation — author: Nawal Ebnetaib Mohammed."
    ),
)

# Bounded LRU of reports keyed by sha256. Acceptance criterion 3.5.5 only
# requires the log to carry sha256 + magic_type + type_match; we do not
# persist file bytes and we do not persist cross-session state.
_reports: "OrderedDict[str, Report]" = OrderedDict()


def _remember(report: Report) -> None:
    _reports[report.sha256] = report
    _reports.move_to_end(report.sha256)
    while len(_reports) > REPORT_STORE_LIMIT:
        _reports.popitem(last=False)


def _get_vt_client() -> VirusTotalClient:
    return VirusTotalClient()


async def _read_upload(upload: UploadFile) -> tuple[bytes, str]:
    data = await upload.read()
    if not data:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="file exceeds 50 MB limit")
    return data, upload.filename or "unnamed"


def _build_report(filename: str, findings: list[Finding], sha256: str, magic_type: str, type_match: bool) -> Report:
    n_info = sum(1 for f in findings if f.severity == "info")
    n_warn = sum(1 for f in findings if f.severity == "warning")
    n_crit = sum(1 for f in findings if f.severity == "critical")
    summary = f"{len(findings)} findings ({n_crit} critical, {n_warn} warning, {n_info} info)"
    return Report(
        sha256=sha256,
        filename=filename,
        magic_type=magic_type,
        type_match=type_match,
        findings=findings,
        summary=summary,
        created_at=datetime.now(timezone.utc),
    )


# --------------------------------------------------------------------------- #
# Routes                                                                      #
# --------------------------------------------------------------------------- #

@app.get("/api/health")
async def health() -> dict[str, object]:
    vt = _get_vt_client()
    return {
        "status": "ok",
        "service": "stegomalware-toolkit",
        "version": "0.2.0",
        "vt_enabled": vt.enabled,
    }


@app.post("/api/scan/identity")
async def scan_identity(file: UploadFile = File(...)) -> JSONResponse:
    data, filename = await _read_upload(file)
    ident = run_identity(data, filename)
    report = _build_report(filename, ident.findings, ident.sha256, ident.magic_type, ident.type_match)
    _remember(report)
    return JSONResponse(report.model_dump(mode="json"))


@app.post("/api/scan/static")
async def scan_static(file: UploadFile = File(...)) -> JSONResponse:
    data, filename = await _read_upload(file)
    ident = run_identity(data, filename)
    report = _build_report(filename, run_static(data), ident.sha256, ident.magic_type, ident.type_match)
    _remember(report)
    return JSONResponse(report.model_dump(mode="json"))


@app.post("/api/scan/dynamic")
async def scan_dynamic(file: UploadFile = File(...), vt: VirusTotalClient = Depends(_get_vt_client)) -> JSONResponse:
    """Hash-only VirusTotal lookup. No file content leaves the machine."""
    data, filename = await _read_upload(file)
    ident = run_identity(data, filename)
    findings = await vt.lookup_hash(ident.sha256)
    report = _build_report(filename, findings, ident.sha256, ident.magic_type, ident.type_match)
    _remember(report)
    return JSONResponse(report.model_dump(mode="json"))


@app.post("/api/scan/dynamic/upload")
async def scan_dynamic_upload(
    request: Request,
    file: UploadFile = File(...),
    vt: VirusTotalClient = Depends(_get_vt_client),
) -> JSONResponse:
    """Full-file VirusTotal upload. Requires explicit X-VT-Upload-Consent header."""
    require_vt_upload_consent(request)
    data, filename = await _read_upload(file)
    ident = run_identity(data, filename)
    # For the MVP we still only submit the hash; true upload support ships
    # later. The consent gate is enforced now so the route can never be
    # repurposed without re-verifying the header semantics.
    findings = await vt.lookup_hash(ident.sha256)
    report = _build_report(filename, findings, ident.sha256, ident.magic_type, ident.type_match)
    _remember(report)
    return JSONResponse(report.model_dump(mode="json"))


@app.post("/api/scan/combined")
async def scan_combined(file: UploadFile = File(...), vt: VirusTotalClient = Depends(_get_vt_client)) -> JSONResponse:
    data, filename = await _read_upload(file)
    report = await run_combined(data, filename, vt_client=vt if vt.enabled else None)
    _remember(report)
    return JSONResponse(report.model_dump(mode="json"))


# -------------------------------- Report export ------------------------------ #

@app.get("/api/report/{sha256}")
async def get_report(sha256: str) -> JSONResponse:
    report = _reports.get(sha256)
    if report is None:
        raise HTTPException(status_code=404, detail="report not found")
    return JSONResponse(report.model_dump(mode="json"))


@app.get("/api/report/{sha256}/export")
async def export_report(sha256: str, format: str = "json") -> Response:
    report = _reports.get(sha256)
    if report is None:
        raise HTTPException(status_code=404, detail="report not found")

    fmt = format.lower()
    filename_stem = report.filename.rsplit(".", 1)[0] or "report"

    if fmt == "json":
        return Response(
            content=export_json(report),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename={filename_stem}.report.json"},
        )
    if fmt == "csv":
        return Response(
            content=export_csv(report),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename_stem}.report.csv"},
        )
    if fmt == "pdf":
        from backend.app.utils.export_pdf import export_pdf

        return Response(
            content=export_pdf(report),
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename={filename_stem}.report.pdf"},
        )
    raise HTTPException(status_code=400, detail=f"unsupported format '{format}'")


# --------------------------------------------------------------------------- #
# Frontend static mount                                                       #
# --------------------------------------------------------------------------- #

if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
