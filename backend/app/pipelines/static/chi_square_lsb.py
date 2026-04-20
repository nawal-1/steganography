"""
Chi-square LSB steganalysis detector (Static pipeline).

Implements the Westfeld & Pfitzmann (2000) chi-square attack on
least-significant-bit steganography. The detector works on the
**decoded pixel plane**, not on the compressed byte stream, which is
why the other structural/entropy detectors cannot catch LSB.

Algorithm:
    1. Decode the image into raw pixel values (one channel at a time).
    2. Group adjacent pixel value pairs: (2k, 2k+1) for k = 0..127.
       In a natural image, each pair has a characteristic frequency
       ratio. LSB embedding forces the pair frequencies to converge
       because flipping the LSB swaps values within the pair.
    3. Compute the chi-square statistic comparing observed pair
       frequencies against the "expected if LSB-modified" hypothesis
       (equal frequencies within each pair).
    4. Convert the chi-square to a p-value. A LOW p-value means the
       observed distribution is unlikely under the LSB hypothesis,
       i.e. the image is probably clean. A HIGH p-value means the
       distribution is consistent with LSB modification.

The detector scans the file in blocks (default 1024 pixels) and
flags if ANY block has p-value above the threshold (default 0.95).

Reference: Westfeld & Pfitzmann, 2000 — Attacks on Steganographic Systems.
Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import io
import math
from collections import Counter

from backend.app.models.finding import Finding

DEFAULT_BLOCK_SIZE = 1024  # pixels per block
DEFAULT_P_THRESHOLD = 0.95  # per-block p-value above which the block is "LSB-consistent"
DEFAULT_COVERAGE_THRESHOLD = 0.30  # fraction of blocks that must be LSB-consistent before we flag


def _chi_square_p_value(observed: list[int], expected: list[float]) -> float:
    """Compute chi-square statistic and approximate p-value.

    Uses the incomplete gamma function approximation for the
    chi-square CDF. Returns the p-value (probability of observing
    this statistic or more extreme under H0).
    """
    if len(observed) != len(expected):
        return 0.0

    chi2 = 0.0
    dof = 0
    for obs, exp in zip(observed, expected):
        if exp > 0:
            chi2 += (obs - exp) ** 2 / exp
            dof += 1
    dof = max(dof - 1, 1)

    # Approximate p-value using the regularized incomplete gamma function.
    # For large DOF, use Wilson-Hilferty normal approximation.
    if dof > 100:
        z = ((chi2 / dof) ** (1 / 3) - (1 - 2 / (9 * dof))) / math.sqrt(2 / (9 * dof))
        p = 0.5 * (1 + math.erf(z / math.sqrt(2)))
    else:
        p = _regularized_gamma(dof / 2, chi2 / 2)

    return 1.0 - p  # p-value


def _regularized_gamma(a: float, x: float) -> float:
    """Lower regularized incomplete gamma function P(a, x).

    Uses a series expansion for x < a+1 and a Lentz-method continued
    fraction for x >= a+1. Translated from Numerical Recipes in C
    (Press et al., 2nd ed., §6.2). Clamped to [0, 1] as a safety net
    against tiny floating-point drift — the algorithm is otherwise
    exact enough for steganalysis p-value decisions.
    """
    if x < 0 or a <= 0:
        return 0.0
    if x == 0:
        return 0.0

    FPMIN = 1e-300
    gln = math.lgamma(a)

    if x < a + 1.0:
        # Series: P(a,x) = (x^a e^-x / Γ(a)) * Σ_{n=0}^∞ x^n / (a*(a+1)*...*(a+n))
        ap = a
        term = 1.0 / a
        total = term
        for _ in range(200):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) < abs(total) * 1e-14:
                break
        p = total * math.exp(-x + a * math.log(x) - gln)
    else:
        # Continued fraction for Q(a,x); then P(a,x) = 1 - Q(a,x).
        b = x + 1.0 - a
        c = 1.0 / FPMIN
        d = 1.0 / b
        h = d
        for i in range(1, 201):
            an = -i * (i - a)
            b += 2.0
            d = an * d + b
            if abs(d) < FPMIN:
                d = FPMIN
            c = b + an / c
            if abs(c) < FPMIN:
                c = FPMIN
            d = 1.0 / d
            delta = d * c
            h *= delta
            if abs(delta - 1.0) < 1e-14:
                break
        q = math.exp(-x + a * math.log(x) - gln) * h
        p = 1.0 - q

    # Floating-point defence in depth.
    if p < 0.0:
        return 0.0
    if p > 1.0:
        return 1.0
    return p


def _analyze_block(pixel_values: list[int]) -> float:
    """Run chi-square PoV analysis on a block of pixel values.

    Groups values into pairs (2k, 2k+1). Under LSB steganography,
    the frequencies of each pair member should be approximately equal
    because the LSB flip randomly swaps between them.

    Returns the p-value for the LSB hypothesis.
    """
    counts = Counter(pixel_values)

    observed = []
    expected = []
    for k in range(128):
        v_even = counts.get(2 * k, 0)
        v_odd = counts.get(2 * k + 1, 0)
        pair_total = v_even + v_odd
        if pair_total > 0:
            observed.append(v_even)
            expected.append(pair_total / 2.0)

    if len(observed) < 5:
        return 0.0  # not enough data

    return _chi_square_p_value(observed, expected)


def _is_png(data: bytes) -> bool:
    return data[:8] == b"\x89PNG\r\n\x1a\n"


def _is_jpeg(data: bytes) -> bool:
    return len(data) >= 3 and data[:3] == b"\xff\xd8\xff"


def run_chi_square_lsb(
    file_bytes: bytes,
    *,
    block_size: int = DEFAULT_BLOCK_SIZE,
    p_threshold: float = DEFAULT_P_THRESHOLD,
    coverage_threshold: float = DEFAULT_COVERAGE_THRESHOLD,
) -> list[Finding]:
    """Run chi-square LSB analysis on a raster image's pixel plane.

    Scope:
        Only PNG files are analysed. The Westfeld & Pfitzmann (2000)
        attack targets raster (uncompressed) bitmaps; on JPEG the LSB
        plane is dominated by DCT-quantisation / decompression noise,
        which flattens pair frequencies regardless of steganography
        and produces an unacceptable false-positive rate. Restricting
        to PNG keeps the detector honest with the literature. JPEG
        LSB-in-DCT would need a different detector (e.g. sample pairs
        or calibrated histogram), out of scope here.

    Flagging rule:
        A block is "LSB-consistent" when its p-value > ``p_threshold``.
        The image is flagged only when the *fraction* of LSB-consistent
        blocks (coverage) exceeds ``coverage_threshold``. Requiring
        coverage — not just a single suspicious block — gives a large
        separation between clean and embedded images and resists
        isolated textured regions that can give high p-values by chance.
    """
    if not _is_png(file_bytes):
        return []

    try:
        from PIL import Image
    except ImportError:
        return []

    try:
        img = Image.open(io.BytesIO(file_bytes))
        img = img.convert("RGB")
    except Exception:
        return []

    pixels = list(img.getdata())  # list of (R, G, B) tuples

    if len(pixels) < block_size:
        return []

    max_p = 0.0
    flagged_blocks = 0
    total_blocks = 0

    # Analyze each color channel independently
    for channel_idx in range(3):
        channel_values = [p[channel_idx] for p in pixels]

        for block_start in range(0, len(channel_values), block_size):
            block = channel_values[block_start : block_start + block_size]
            if len(block) < block_size // 2:
                continue  # skip tiny tail blocks

            total_blocks += 1
            p_value = _analyze_block(block)
            max_p = max(max_p, p_value)

            if p_value > p_threshold:
                flagged_blocks += 1

    if total_blocks == 0:
        return []

    coverage = flagged_blocks / total_blocks
    if coverage < coverage_threshold:
        return []

    # Higher coverage -> more of the image shows an LSB-modified
    # signature -> higher confidence -> bump severity to critical.
    severity = "critical" if coverage > 0.5 else "warning"

    return [
        Finding.from_ref(
            pipeline="static",
            signal="chi_square_lsb",
            severity=severity,
            location="pixel-plane",
            evidence={
                "max_p_value": round(max_p, 6),
                "flagged_blocks": flagged_blocks,
                "total_blocks": total_blocks,
                "coverage": round(coverage, 4),
                "p_threshold": p_threshold,
                "coverage_threshold": coverage_threshold,
                "block_size": block_size,
            },
        )
    ]
