"""
run_benchmark.py — evaluate all four pipeline modes across the full
benign + embedded sets and produce results CSV + matplotlib plots.

Outputs (under `benchmark_results/`):
    results.csv                       one row per (file, pipeline_mode)
    summary.csv                       one row per (pipeline_mode, label[, technique])
    detection_rate_by_pipeline.png    bar chart
    detection_rate_by_technique.png   grouped bar chart
    ttfs_histogram.png                time-to-first-signal histogram

Usage:
    .venv/bin/python scripts/run_benchmark.py
    (or `make benchmark` inside the Docker container)

Author: Nawal Ebnetaib Mohammed (COMP1682).
"""
from __future__ import annotations

import csv
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.app.models.finding import Finding  # noqa: E402
from backend.app.pipelines.identity.identity import run_identity  # noqa: E402
from backend.app.pipelines.static.runner import run_static  # noqa: E402

BENIGN_DIR = REPO_ROOT / "datasets" / "benign" / "selected"
EMBEDDED_DIR = REPO_ROOT / "datasets" / "embedded"
GROUND_TRUTH = EMBEDDED_DIR / "ground_truth.csv"
OUT_DIR = REPO_ROOT / "benchmark_results"
RESULTS_CSV = OUT_DIR / "results.csv"
SUMMARY_CSV = OUT_DIR / "summary.csv"

PIPELINES = ("identity", "static", "combined")
TECHNIQUES = ("lsb_stegano", "exif_embed", "appended_zip", "png_custom_chunk")

FIELDS = (
    "filename",
    "label",
    "technique",
    "pipeline",
    "n_findings",
    "flagged",
    "time_to_first_signal_ms",
    "wall_ms",
)


@dataclass
class PipelineResult:
    n_findings: int
    flagged: bool
    ttfs_ms: int | None
    wall_ms: int


def _flagged(findings: list[Finding]) -> bool:
    return any(f.severity in ("warning", "critical") for f in findings)


def run_pipeline(mode: str, data: bytes, filename: str) -> PipelineResult:
    t0 = time.perf_counter()
    first_signal_ts: float | None = None
    findings: list[Finding] = []

    if mode == "identity":
        ident = run_identity(data, filename)
        findings = ident.findings
        if _flagged(findings) and first_signal_ts is None:
            first_signal_ts = time.perf_counter()
    elif mode == "static":
        static_findings = run_static(data)
        findings = static_findings
        if _flagged(findings) and first_signal_ts is None:
            first_signal_ts = time.perf_counter()
    elif mode == "combined":
        ident = run_identity(data, filename)
        findings = list(ident.findings)
        if _flagged(ident.findings) and first_signal_ts is None:
            first_signal_ts = time.perf_counter()
        static_findings = run_static(data)
        findings.extend(static_findings)
        if _flagged(findings) and first_signal_ts is None:
            first_signal_ts = time.perf_counter()
        # Dynamic (VT) skipped during benchmark to keep runs deterministic
        # and avoid hammering the rate limit.
    else:
        raise ValueError(f"unknown pipeline mode {mode}")

    wall_ms = int((time.perf_counter() - t0) * 1000)
    ttfs_ms = int((first_signal_ts - t0) * 1000) if first_signal_ts is not None else None
    return PipelineResult(
        n_findings=len(findings),
        flagged=_flagged(findings),
        ttfs_ms=ttfs_ms,
        wall_ms=wall_ms,
    )


def _label_for_embedded(filename: str) -> str:
    for t in TECHNIQUES:
        if filename.startswith(t):
            return t
    return "unknown"


def _collect_inputs() -> list[tuple[Path, str, str]]:
    inputs: list[tuple[Path, str, str]] = []
    for p in sorted(BENIGN_DIR.iterdir()):
        if p.suffix.lower() in {".jpg", ".jpeg"}:
            inputs.append((p, "benign", ""))
    for p in sorted(EMBEDDED_DIR.iterdir()):
        if p.suffix.lower() in {".jpg", ".jpeg", ".png"} and p.name != "ground_truth.csv":
            inputs.append((p, "embedded", _label_for_embedded(p.name)))
    return inputs


# --------------------------------------------------------------------------- #
# Plotting                                                                    #
# --------------------------------------------------------------------------- #

def _write_plots(rows: list[dict]) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    def rate_for(pipeline: str, filter_fn) -> float:
        subset = [r for r in rows if r["pipeline"] == pipeline and filter_fn(r)]
        if not subset:
            return 0.0
        flagged = sum(1 for r in subset if r["flagged"])
        return 100.0 * flagged / len(subset)

    # detection_rate_by_pipeline
    fig, ax = plt.subplots(figsize=(7, 4))
    detection = [rate_for(p, lambda r: r["label"] == "embedded") for p in PIPELINES]
    fp = [rate_for(p, lambda r: r["label"] == "benign") for p in PIPELINES]
    x = list(range(len(PIPELINES)))
    w = 0.35
    ax.bar([i - w / 2 for i in x], detection, width=w, label="TP (embedded flagged)", color="#3b82f6")
    ax.bar([i + w / 2 for i in x], fp, width=w, label="FP (benign flagged)", color="#ef4444")
    ax.set_xticks(x)
    ax.set_xticklabels(PIPELINES)
    ax.set_ylabel("% flagged")
    ax.set_ylim(0, 100)
    ax.axhline(80, color="#10b981", linestyle="--", linewidth=1, label="80% target")
    ax.set_title("Detection rate by pipeline")
    ax.legend(loc="upper left", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "detection_rate_by_pipeline.png", dpi=160)
    plt.close(fig)

    # detection_rate_by_technique (combined mode)
    fig, ax = plt.subplots(figsize=(7, 4))
    per_t = [
        rate_for("combined", lambda r, t=t: r["label"] == "embedded" and r["technique"] == t)
        for t in TECHNIQUES
    ]
    ax.bar(TECHNIQUES, per_t, color="#3b82f6")
    ax.set_ylim(0, 105)
    ax.set_ylabel("% flagged (combined pipeline)")
    ax.axhline(80, color="#10b981", linestyle="--", linewidth=1, label="80% target")
    ax.set_title("Detection rate by technique (combined)")
    for i, v in enumerate(per_t):
        ax.text(i, v + 2.0, f"{v:.0f}%", ha="center", fontsize=9)
    ax.legend(loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "detection_rate_by_technique.png", dpi=160)
    plt.close(fig)

    # ttfs histogram
    fig, ax = plt.subplots(figsize=(7, 4))
    ttfs = [r["time_to_first_signal_ms"] for r in rows if r["pipeline"] == "combined" and r["time_to_first_signal_ms"] is not None]
    if ttfs:
        ax.hist(ttfs, bins=40, color="#6366f1", edgecolor="#1e1b4b")
        median = sorted(ttfs)[len(ttfs) // 2]
        ax.axvline(median, color="#10b981", linestyle="--", linewidth=1, label=f"median {median} ms")
        ax.set_xlabel("time to first signal (ms)")
        ax.set_ylabel("files")
        ax.set_title("Time-to-first-signal distribution (combined)")
        ax.legend(loc="upper right", fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "ttfs_histogram.png", dpi=160)
    plt.close(fig)


# --------------------------------------------------------------------------- #
# Summary + CSV                                                               #
# --------------------------------------------------------------------------- #

def _write_summary(rows: list[dict]) -> None:
    summary_rows: list[dict] = []
    for p in PIPELINES:
        for label in ("benign", "embedded"):
            subset = [r for r in rows if r["pipeline"] == p and r["label"] == label]
            if not subset:
                continue
            flagged = sum(1 for r in subset if r["flagged"])
            ttfs_values = [r["time_to_first_signal_ms"] for r in subset if r["time_to_first_signal_ms"] is not None]
            median_ttfs = sorted(ttfs_values)[len(ttfs_values) // 2] if ttfs_values else None
            summary_rows.append(
                {
                    "pipeline": p,
                    "label": label,
                    "technique": "",
                    "n": len(subset),
                    "flagged": flagged,
                    "flag_rate_pct": round(100 * flagged / len(subset), 2),
                    "median_ttfs_ms": median_ttfs,
                }
            )
    for t in TECHNIQUES:
        subset = [r for r in rows if r["pipeline"] == "combined" and r["technique"] == t]
        if not subset:
            continue
        flagged = sum(1 for r in subset if r["flagged"])
        summary_rows.append(
            {
                "pipeline": "combined",
                "label": "embedded",
                "technique": t,
                "n": len(subset),
                "flagged": flagged,
                "flag_rate_pct": round(100 * flagged / len(subset), 2),
                "median_ttfs_ms": None,
            }
        )
    with SUMMARY_CSV.open("w", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=["pipeline", "label", "technique", "n", "flagged", "flag_rate_pct", "median_ttfs_ms"]
        )
        w.writeheader()
        w.writerows(summary_rows)


def _print_summary(rows: list[dict]) -> None:
    print("\n=== SUMMARY ===")
    for p in PIPELINES:
        for label in ("benign", "embedded"):
            subset = [r for r in rows if r["pipeline"] == p and r["label"] == label]
            if not subset:
                continue
            flagged = sum(1 for r in subset if r["flagged"])
            ttfs = [r["time_to_first_signal_ms"] for r in subset if r["time_to_first_signal_ms"] is not None]
            median = sorted(ttfs)[len(ttfs) // 2] if ttfs else None
            ttfs_note = f"  median ttfs {median} ms" if median is not None else ""
            print(f"  {p:9s} {label:9s}: {flagged}/{len(subset)} flagged ({100*flagged/len(subset):.1f}%){ttfs_note}")
    print("  --- per technique (combined) ---")
    for t in TECHNIQUES:
        subset = [r for r in rows if r["pipeline"] == "combined" and r["technique"] == t]
        if subset:
            flagged = sum(1 for r in subset if r["flagged"])
            print(f"  {t:20s}: {flagged}/{len(subset)} ({100*flagged/len(subset):.1f}%)")


# --------------------------------------------------------------------------- #
# Main                                                                        #
# --------------------------------------------------------------------------- #

def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    inputs = _collect_inputs()
    n_total = len(inputs)
    print(f"Benchmarking {n_total} files × {len(PIPELINES)} pipelines ...", flush=True)

    rows: list[dict] = []
    for i, (path, label, technique) in enumerate(inputs, start=1):
        data = path.read_bytes()
        for mode in PIPELINES:
            res = run_pipeline(mode, data, path.name)
            rows.append(
                {
                    "filename": path.name,
                    "label": label,
                    "technique": technique,
                    "pipeline": mode,
                    "n_findings": res.n_findings,
                    "flagged": res.flagged,
                    "time_to_first_signal_ms": res.ttfs_ms,
                    "wall_ms": res.wall_ms,
                }
            )
        if i % 100 == 0 or i == n_total:
            print(f"  {i}/{n_total} files scanned", flush=True)

    with RESULTS_CSV.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)

    _write_summary(rows)
    _write_plots(rows)
    _print_summary(rows)
    print(f"\nResults: {RESULTS_CSV.relative_to(REPO_ROOT)}")
    print(f"Summary: {SUMMARY_CSV.relative_to(REPO_ROOT)}")
    print(f"Plots:   {OUT_DIR.relative_to(REPO_ROOT)}/*.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
