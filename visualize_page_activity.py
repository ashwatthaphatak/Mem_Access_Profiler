#!/usr/bin/env python3
"""
Convert memprofd page activity dumps (NDJSON/JSON) into a heatmap.

The input file is expected to contain one snapshot per line (NDJSON) or a JSON
array, where each snapshot includes a `timestamp_ns` field and a `pages` array
with per-page counters such as `fault_count` and `sample_count`.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Tuple


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Visualize page access activity captured by memprofd."
    )
    parser.add_argument(
        "input_path",
        nargs="?",
        default="out/page_activity.ndjson",
        help="Path to page_activity.{ndjson,json} (default: out/page_activity.ndjson).",
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help=(
            "Where to save the visualization (e.g. out/page_activity.png). "
            "If omitted, the plot is shown interactively."
        ),
    )
    parser.add_argument(
        "--metric",
        "-m",
        choices=("fault_count", "sample_count", "combined"),
        default="combined",
        help="Which per-page counter to visualize in single-view mode (default: combined).",
    )
    parser.add_argument(
        "--view",
        choices=("split", "single", "scatter"),
        default="scatter",
        help=(
            "Visualization style: 'scatter' (default) plots discrete fault vs. sample "
            "hits in one chart; 'split' shows separate heatmaps; 'single' renders one "
            "heatmap using --metric."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("absolute", "delta"),
        default="delta",
        help="Use raw counters or per-snapshot deltas (default: delta).",
    )
    parser.add_argument(
        "--time-scale",
        choices=("ns", "us", "ms", "s"),
        default="ms",
        help="Display timestamps relative to the first sample in this unit.",
    )
    parser.add_argument(
        "--top-pages",
        type=int,
        default=None,
        help="Restrict the plot to the N most active pages (after aggregation).",
    )
    parser.add_argument(
        "--min-activity",
        type=float,
        default=None,
        help="Ignore pages whose aggregated metric is below this threshold.",
    )
    return parser.parse_args()


def load_snapshots(path: Path) -> List[dict]:
    if not path.exists():
        raise FileNotFoundError(f"Input file {path} does not exist.")

    def _parse_line_stream(stream: Iterable[str]) -> List[dict]:
        records: List[dict] = []
        for raw_line in stream:
            line = raw_line.strip()
            if not line:
                continue
            records.append(json.loads(line))
        return records

    with path.open("r", encoding="utf-8") as handle:
        first = handle.read(1)
        handle.seek(0)

        if first == "[":
            loaded = json.load(handle)
            if isinstance(loaded, dict):
                # Allow a wrapper object in case future versions add metadata.
                snapshots = loaded.get("snapshots")
                if not isinstance(snapshots, list):
                    raise ValueError(
                        "JSON file must contain a list or an object with 'snapshots'."
                    )
                return snapshots
            if not isinstance(loaded, list):
                raise ValueError("JSON file must contain a list of snapshots.")
            return loaded

        return _parse_line_stream(handle)


def metric_label(metric: str, mode: str) -> str:
    base = {
        "faults": "page faults",
        "samples": "heat samples",
        "combined": "faults + samples",
    }[metric]
    if mode == "delta":
        return f"Δ {base}"
    return base


def prepare_matrices(
    snapshots: List[dict],
    mode: str,
    top_pages: int | None,
    min_activity: float | None,
) -> Tuple[List[float], List[int], Dict[str, List[List[float]]]]:
    if not snapshots:
        raise ValueError("Input file does not contain any snapshots.")

    snapshots = sorted(snapshots, key=lambda snap: snap.get("timestamp_ns", 0))
    timestamps = [float(snap.get("timestamp_ns", 0)) for snap in snapshots]

    totals: Dict[int, Dict[str, float]] = {}
    for snap in snapshots:
        for page in snap.get("pages", []):
            base = int(page.get("bucket_base", 0))
            entry = totals.setdefault(base, {"faults": 0.0, "samples": 0.0})
            entry["faults"] += float(page.get("fault_count", 0))
            entry["samples"] += float(page.get("sample_count", 0))

    if not totals:
        raise ValueError("No page activity recorded in the input.")

    def aggregate(base: int) -> float:
        entry = totals.get(base, {"faults": 0.0, "samples": 0.0})
        return entry["faults"] + entry["samples"]

    candidate_pages: List[int] = list(totals.keys())

    if min_activity is not None:
        candidate_pages = [
            base for base in candidate_pages if aggregate(base) >= min_activity
        ]

    if top_pages is not None:
        if top_pages <= 0:
            raise ValueError("--top-pages must be positive.")
        ranked = sorted(candidate_pages, key=aggregate, reverse=True)
        candidate_pages = ranked[:top_pages]

    if not candidate_pages:
        raise ValueError("No pages left after filtering; relax filters and retry.")

    candidate_pages.sort()
    page_index = {base: idx for idx, base in enumerate(candidate_pages)}
    num_cols = len(timestamps)

    matrices: Dict[str, List[List[float]]] = {
        "faults": [[0.0 for _ in range(num_cols)] for _ in range(len(candidate_pages))],
        "samples": [[0.0 for _ in range(num_cols)] for _ in range(len(candidate_pages))],
    }

    last_seen: Dict[str, Dict[int, float]] = {"faults": {}, "samples": {}}
    for col, snap in enumerate(snapshots):
        for page in snap.get("pages", []):
            base = int(page.get("bucket_base", 0))
            if base not in page_index:
                continue
            idx = page_index[base]
            values = {
                "faults": float(page.get("fault_count", 0)),
                "samples": float(page.get("sample_count", 0)),
            }
            for metric, value in values.items():
                if mode == "delta":
                    previous = last_seen[metric].get(base, 0.0)
                    delta = value - previous
                    last_seen[metric][base] = value
                    value = max(delta, 0.0)
                else:
                    last_seen[metric][base] = value
                matrices[metric][idx][col] = value

    faults_matrix = matrices["faults"]
    samples_matrix = matrices["samples"]
    combined_matrix: List[List[float]] = [
        [
            faults_matrix[row][col] + samples_matrix[row][col]
            for col in range(num_cols)
        ]
        for row in range(len(candidate_pages))
    ]
    matrices["combined"] = combined_matrix

    return timestamps, candidate_pages, matrices


def build_plot(
    timestamps: List[float],
    pages: List[int],
    matrices: Dict[str, List[List[float]]],
    args: argparse.Namespace,
) -> None:
    try:
        import numpy as np
        import matplotlib.pyplot as plt
    except ModuleNotFoundError as exc:
        missing = "numpy/matplotlib"
        raise SystemExit(
            f"Unable to import plotting dependencies ({exc}). "
            "Install matplotlib (and numpy) to generate the visualization."
        ) from exc

    scale_map = {"ns": 1e9, "us": 1e6, "ms": 1e3, "s": 1.0}
    scale = scale_map[args.time_scale]
    base_time = timestamps[0]
    rel_times = (np.array(timestamps) - base_time) / scale
    num_cols = len(rel_times)
    num_rows = len(pages)

    def choose_time_ticks(times: np.ndarray, max_ticks: int = 12) -> Tuple[np.ndarray, List[str]]:
        if times.size == 0:
            return np.array([], dtype=int), []
        if times.size <= max_ticks:
            indices = np.arange(times.size, dtype=int)
        else:
            positions = np.linspace(0, times.size - 1, num=max_ticks)
            indices = np.unique(np.round(positions).astype(int))
        if indices[0] != 0:
            indices = np.insert(indices, 0, 0)
        if indices[-1] != times.size - 1:
            indices = np.append(indices, times.size - 1)
        labels = [f"{times[i]:.3f}" for i in indices]
        return indices, labels

    x_tick_indices, x_tick_labels = choose_time_ticks(rel_times, max_ticks=12)
    x_tick_positions_idx = x_tick_indices.astype(float)
    x_tick_positions_time = rel_times[x_tick_indices] if rel_times.size else np.array([])

    if num_rows <= 40:
        y_ticks = np.arange(num_rows)
    else:
        step = max(1, int(math.ceil(num_rows / 40)))
        y_ticks = np.arange(0, num_rows, step)
    y_tick_labels = [hex(pages[i]) if i < len(pages) else "" for i in y_ticks]

    view = args.view
    if view == "split":
        fig_height = max(6.0, min(18.0, 0.3 * len(pages)))
        fig_width = max(6.0, min(18.0, 0.5 * len(rel_times)))
        fig, axes = plt.subplots(
            2, 1, sharex=True, sharey=True, figsize=(fig_width, fig_height)
        )
        subplot_cfg = [
            ("faults", "Page faults", "YlOrRd"),
            ("samples", "Heat samples", "PuBu"),
        ]
        for ax, (metric_key, title, cmap) in zip(axes, subplot_cfg):
            data = np.array(matrices[metric_key], dtype=float)
            if not np.any(data):
                print(
                    f"Warning: {metric_key} matrix is all zeros; {title.lower()} plot may appear blank.",
                    file=sys.stderr,
                )
            image = ax.imshow(
                data,
                aspect="auto",
                interpolation="nearest",
                origin="lower",
                cmap=cmap,
            )
            cbar = fig.colorbar(image, ax=ax, fraction=0.046, pad=0.02)
            cbar.set_label(metric_label(metric_key, args.mode))
            ax.set_title(title)
            ax.set_ylabel("Page bucket (base address)")
        axes[0].tick_params(labelbottom=False)
        axes[1].set_xlabel(f"Time ({args.time_scale})")
        axes[1].set_xticks(x_tick_positions_idx)
        axes[1].set_xticklabels(x_tick_labels, rotation=45, ha="right")
        axes[1].set_yticks(y_ticks)
        axes[1].set_yticklabels(y_tick_labels)
        axes[0].set_yticks(y_ticks)
        axes[0].set_yticklabels([])
        fig.suptitle("memprofd Page Activity")
        fig.tight_layout(rect=[0, 0, 1, 0.96])
    elif view == "scatter":
        faults = np.array(matrices["faults"], dtype=float)
        samples = np.array(matrices["samples"], dtype=float)

        fig_height = max(5.0, min(14.0, 0.18 * len(pages) + 4.0))
        fig_width = max(9.0, min(24.0, 0.9 * len(rel_times) + 6.0))
        fig, ax = plt.subplots(figsize=(fig_width, fig_height))

        def gather_points(matrix: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
            coords = np.argwhere(matrix > 0)
            if coords.size == 0:
                return np.array([]), np.array([]), np.array([])
            rows = coords[:, 0]
            cols = coords[:, 1]
            return rel_times[cols], rows, matrix[rows, cols]

        fault_x, fault_y_raw, fault_w = gather_points(faults)
        sample_x, sample_y_raw, sample_w = gather_points(samples)

        if fault_x.size == 0 and sample_x.size == 0:
            print(
                "Warning: no non-zero deltas for faults or samples; scatter plot will be empty.",
                file=sys.stderr,
            )

        fault_y = fault_y_raw.astype(float) + 0.18
        sample_y = sample_y_raw.astype(float) - 0.18

        size_scale = 70.0
        if fault_x.size:
            ax.scatter(
                fault_x,
                fault_y,
                s=size_scale * np.clip(fault_w, 0.5, None),
                c="tab:red",
                marker="s",
                alpha=0.85,
                edgecolors="none",
                label="Faults",
            )
        if sample_x.size:
            ax.scatter(
                sample_x,
                sample_y,
                s=size_scale * np.clip(sample_w, 0.5, None),
                facecolors="none",
                edgecolors="tab:blue",
                marker="o",
                linewidths=1.2,
                alpha=0.9,
                label="Heat hits",
            )

        ax.set_xlabel(f"Time ({args.time_scale})")
        ax.set_ylabel("Page index (sorted by base)")
        ax.set_xticks(x_tick_positions_idx)
        ax.set_xticklabels(x_tick_labels, rotation=45, ha="right")
        ax.set_ylim(-0.75, len(pages) - 0.25)
        ax.set_yticks(y_ticks)
        ax.set_yticklabels(y_tick_labels)

        if rel_times.size:
            time_span = rel_times[-1] - rel_times[0]
            padding = 0.02 * time_span if time_span > 0 else 0.5
            ax.set_xlim(rel_times[0] - padding, rel_times[-1] + padding)

        ax.tick_params(axis="both", which="major", labelsize=9)
        ax.grid(True, which="major", linestyle="--", linewidth=0.6, alpha=0.35)
        ax.grid(True, which="minor", linestyle=":", linewidth=0.4, alpha=0.2)
        for spine in ("top", "right"):
            ax.spines[spine].set_visible(False)
        ax.legend(loc="upper right", frameon=False)
        ax.set_title("memprofd Page Activity (scatter)")
        fig.tight_layout()
    else:
        metric_map = {
            "fault_count": ("faults", "YlOrRd"),
            "sample_count": ("samples", "PuBu"),
            "combined": ("combined", "viridis"),
        }
        metric_key, cmap = metric_map[args.metric]
        data = np.array(matrices[metric_key], dtype=float)
        if not np.any(data):
            print(
                "Warning: matrix is all zeros; plot may appear blank.",
                file=sys.stderr,
            )
        fig_height = max(4.0, min(12.0, 0.2 * len(pages)))
        fig_width = max(6.0, min(18.0, 0.5 * len(rel_times)))
        fig, ax = plt.subplots(figsize=(fig_width, fig_height))
        image = ax.imshow(
            data,
            aspect="auto",
            interpolation="nearest",
            origin="lower",
            cmap=cmap,
        )
        ax.set_xlabel(f"Time ({args.time_scale})")
        ax.set_ylabel("Page bucket (base address)")
        ax.set_xticks(x_tick_positions_time)
        ax.set_xticklabels(x_tick_labels, rotation=45, ha="right")
        ax.set_yticks(y_ticks)
        ax.set_yticklabels(y_tick_labels)
        cbar = fig.colorbar(image, ax=ax)
        cbar.set_label(metric_label(metric_key, args.mode))
        ax.set_title("memprofd Page Activity")
        fig.tight_layout()

    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fig.savefig(output_path, dpi=200)
        except PermissionError as exc:
            raise SystemExit(
                f"Unable to write to {output_path}: {exc}. "
                "Pick an output path you can write to or adjust directory permissions."
            ) from exc
        else:
            print(f"Wrote visualization to {output_path}")
    else:
        plt.show()


def main() -> None:
    args = parse_args()
    input_path = Path(args.input_path)
    snapshots = load_snapshots(input_path)
    timestamps, pages, matrices = prepare_matrices(
        snapshots,
        mode=args.mode,
        top_pages=args.top_pages,
        min_activity=args.min_activity,
    )
    build_plot(timestamps, pages, matrices, args)


if __name__ == "__main__":
    main()
