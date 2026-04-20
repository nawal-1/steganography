"""
Entropy anomaly detector (Static pipeline).

Design notes
------------
Compressed image carriers (JPEG, PNG) already sit at ~7.75-7.98 bits/symbol
across almost every byte window. A fixed absolute threshold (e.g. "flag if
entropy > 7.5") therefore either flags every image or flags none of them,
and is not a useful discriminator on its own.

This detector instead uses a RELATIVE criterion: it computes per-window
Shannon entropy, takes the file median as a baseline, and flags any window
whose entropy deviates from that baseline by more than ``deviation``
bits/symbol (default 1.0). Empirically this catches:

  * plaintext inserted into compressed carriers (EXIF UserComment, appended
    ZIP local file headers with their structured bytes), which produce a
    LOCALISED low-entropy island in an otherwise high-entropy sea;
  * uncompressed blobs inserted into otherwise compressed files.

LSB-in-PNG and PNG-custom-chunk attacks do NOT meaningfully perturb byte
entropy and are intentionally caught by the dedicated detectors
(`lief_parser`, `strings_scanner`, and the identity-pipeline
extension/magic comparison) rather than by this module.

Reference: Westfeld & Pfitzmann, 2000; Fridrich et al., 2001.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import math
import statistics
from collections import Counter

from backend.app.models.finding import Finding

DEFAULT_WINDOW_SIZE = 1024
DEFAULT_DEVIATION = 1.5  # bits/symbol; windows further than this from the
                          # file median are flagged. Tunable during benchmark.
                          # Empirical sweep on the generated embedded set (see
                          # DVLOG Phase C step 3): 1.5 gives ~9% benign FP with
                          # reasonable recall on exif/appended_zip/png_chunk;
                          # lsb_stegano is intentionally under-covered here and
                          # remains the weakest case for the Combined pipeline.
MIN_WINDOWS_FOR_BASELINE = 3  # Need at least this many windows to trust the
                               # median as a baseline; below this the detector
                               # silently returns no findings rather than
                               # fabricating an anomaly from thin statistics.


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of a byte string, in bits per symbol.

    Returns 0.0 for empty input and for any input whose distribution is a
    single symbol. Upper bound is 8.0 (uniform over 256 byte values).
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _windows(file_bytes: bytes, size: int) -> list[tuple[int, int, float]]:
    """Return a list of (start, end, entropy) tuples over non-overlapping windows."""
    out: list[tuple[int, int, float]] = []
    length = len(file_bytes)
    step = max(1, size)
    for start in range(0, length, step):
        end = min(start + step, length)
        out.append((start, end, shannon_entropy(file_bytes[start:end])))
    return out


def run_entropy(
    file_bytes: bytes,
    *,
    window_size: int = DEFAULT_WINDOW_SIZE,
    deviation: float = DEFAULT_DEVIATION,
) -> list[Finding]:
    """Scan the file with a sliding window; flag windows whose entropy deviates
    from the file median by more than ``deviation`` bits/symbol.

    Deviation works in BOTH directions: a structured-text insert inside a
    compressed carrier shows as a low-entropy dip; an encrypted blob inserted
    into an otherwise low-entropy file shows as a high-entropy spike.
    """
    if not file_bytes:
        return []

    windows = _windows(file_bytes, window_size)
    if len(windows) < MIN_WINDOWS_FOR_BASELINE:
        return []

    entropies = [w[2] for w in windows]
    median = statistics.median(entropies)

    findings: list[Finding] = []
    for start, end, local in windows:
        delta = local - median
        if abs(delta) > deviation:
            findings.append(
                Finding.from_ref(
                    pipeline="static",
                    signal="entropy_anomaly",
                    severity="warning",
                    location=f"{start}-{end}",
                    evidence={
                        "local_entropy": round(local, 4),
                        "file_median": round(median, 4),
                        "deviation": round(delta, 4),
                        "window_start": start,
                        "window_end": end,
                        "window_size": end - start,
                        "deviation_threshold": deviation,
                        "direction": "high" if delta > 0 else "low",
                    },
                )
            )

    return findings
