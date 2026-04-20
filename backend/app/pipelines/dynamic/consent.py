"""
Consent gate for the VirusTotal file-upload route.

Proposal §6 and acceptance criterion 3.5.6 require that full-file
upload to VirusTotal only happen when the user explicitly opts in.
The FastAPI route for `/api/scan/dynamic/upload` calls
``require_vt_upload_consent(request)`` which raises HTTP 403 unless
the caller provides the ``X-VT-Upload-Consent: true`` header.

The frontend's consent checkbox controls whether this header is sent.

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

from fastapi import HTTPException, Request

CONSENT_HEADER = "X-VT-Upload-Consent"
CONSENT_VALUE = "true"


def require_vt_upload_consent(request: Request) -> None:
    """Raise HTTP 403 unless the consent header is present and truthy."""
    value = request.headers.get(CONSENT_HEADER, "").strip().lower()
    if value != CONSENT_VALUE:
        raise HTTPException(
            status_code=403,
            detail=(
                f"VirusTotal upload requires explicit consent. Set the "
                f"'{CONSENT_HEADER}: {CONSENT_VALUE}' header to proceed."
            ),
        )
