"""
Tiny synthetic image factories used by unit tests.

Produces JPEG / PNG bytes in-memory so tests are hermetic: they do not read
from ``datasets/benign`` and do not leave files on disk unless the test
writes them itself.
"""
from __future__ import annotations

import io


def tiny_jpeg(color: tuple[int, int, int] = (120, 80, 200)) -> bytes:
    """Return the raw bytes of a 4x4 solid-colour JPEG."""
    from PIL import Image

    img = Image.new("RGB", (4, 4), color)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    return buf.getvalue()


def tiny_png(color: tuple[int, int, int] = (50, 200, 100)) -> bytes:
    """Return the raw bytes of a 4x4 solid-colour PNG."""
    from PIL import Image

    img = Image.new("RGB", (4, 4), color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
