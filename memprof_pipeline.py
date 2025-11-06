#!/usr/bin/env python3
"""
End-to-end helper for profiling C/C++ workloads with memprofd.

Given one or more source files (or directories), this script:
  • runs memprofd with --source to build and profile each target
  • collects the per-target NDJSON snapshot emitted by memprofd
  • renders a timeline heatmap via visualize_page_activity.py

Designed for instructors to batch benchmark student submissions and
produce comparable visualizations of page access behaviour.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Iterable, List, Sequence


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compile, profile, and plot page activity for source files."
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        help="Source files or directories containing .c/.cc/.cxx/.cpp submissions.",
    )
    parser.add_argument(
        "--memprofd",
        default="./memprofd",
        help="Path to the memprofd binary (default: ./memprofd).",
    )
    parser.add_argument(
        "--visualizer",
        default="visualize_page_activity.py",
        help="Path to visualize_page_activity.py (default: visualize_page_activity.py).",
    )
    parser.add_argument(
        "--python",
        default=sys.executable,
        help=f"Python interpreter to use (default: {sys.executable}).",
    )
    parser.add_argument(
        "--output-dir",
        default="out",
        help="Directory where memprofd should emit page_activity_*.ndjson (default: out).",
    )
    parser.add_argument(
        "--plots-dir",
        default="plots",
        help="Directory for generated PNG heatmaps (default: plots).",
    )
    parser.add_argument(
        "--sample-interval-ms",
        type=int,
        default=25,
        help="memprofd sampling/export interval in milliseconds (default: 25).",
    )
    parser.add_argument(
        "--page-bucket-size",
        type=int,
        default=4096,
        help="memprofd page bucket size in bytes (default: 4096).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=131072,
        help="Maximum aggregated pages per run (default: 131072).",
    )
    parser.add_argument(
        "--sudo",
        dest="use_sudo",
        action="store_true",
        default=True,
        help="Prefix memprofd invocation with sudo (default: enabled).",
    )
    parser.add_argument(
        "--no-sudo",
        dest="use_sudo",
        action="store_false",
        help="Do not prefix memprofd with sudo.",
    )
    parser.add_argument(
        "--recursive",
        action="store_true",
        help="When inputs include directories, recurse into subdirectories.",
    )
    parser.add_argument(
        "--memprofd-arg",
        dest="memprofd_args",
        action="append",
        default=[],
        help="Extra argument to pass to memprofd (repeatable).",
    )
    parser.add_argument(
        "--visualizer-arg",
        dest="visualizer_args",
        action="append",
        default=[],
        help="Extra argument to pass to the visualizer (repeatable).",
    )
    parser.add_argument(
        "--top-pages",
        type=int,
        default=512,
        help="Limit the heatmap to the busiest N pages (default: 512).",
    )
    parser.add_argument(
        "--view",
        choices=("split", "single", "scatter"),
        default="scatter",
        help=(
            "Visualization style for the renderer "
            "(scatter=single plot with discrete events, split=dual heatmaps, single=one heatmap)."
        ),
    )
    return parser.parse_args()


def log(msg: str) -> None:
    print(f"[pipeline] {msg}")


def sanitize_tag(value: str) -> str:
    out_chars: List[str] = []
    prev_underscore = False
    for ch in value:
        if ch.isalnum():
            out_chars.append(ch.lower())
            prev_underscore = False
        else:
            if not prev_underscore:
                out_chars.append("_")
                prev_underscore = True
    while out_chars and out_chars[-1] == "_":
        out_chars.pop()
    if not out_chars:
        return "run"
    return "".join(out_chars)


def derive_tag(source: Path) -> str:
    stem = source.stem
    if stem:
        return sanitize_tag(stem)
    return sanitize_tag(source.name)


def collect_sources(inputs: Sequence[str], recursive: bool) -> List[Path]:
    exts = {".c", ".cc", ".cxx", ".cpp", ".C"}
    sources: List[Path] = []
    for item in inputs:
        path = Path(item).resolve()
        if path.is_dir():
            iterator: Iterable[Path]
            if recursive:
                iterator = path.rglob("*")
            else:
                iterator = path.iterdir()
            for candidate in iterator:
                if candidate.is_file() and candidate.suffix in exts:
                    sources.append(candidate)
        elif path.is_file():
            if path.suffix in exts:
                sources.append(path)
            else:
                log(f"Skipping non-C/C++ file: {path}")
        else:
            log(f"Warning: {path} does not exist and will be ignored.")
    return sorted({src for src in sources})


def ensure_executable(path: Path, description: str) -> None:
    if not path.exists():
        sys.exit(f"{description} not found at {path}")
    if not path.is_file():
        sys.exit(f"{description} at {path} is not a file")
    if not os_access(path, "x") and path.suffix != ".py":
        sys.exit(f"{description} at {path} is not executable")


def os_access(path: Path, mode: str) -> bool:
    import os

    flags = 0
    if "r" in mode:
        flags |= os.R_OK
    if "w" in mode:
        flags |= os.W_OK
    if "x" in mode:
        flags |= os.X_OK
    return os.access(path, flags)


def run_command(command: Sequence[str], cwd: Path | None = None) -> None:
    pretty = " ".join(shlex_quote(arg) for arg in command)
    log(f"Running: {pretty}")
    run_kwargs = {}
    if cwd is not None:
        run_kwargs["cwd"] = str(cwd)
    subprocess.run(command, check=True, **run_kwargs)


def shlex_quote(arg: str) -> str:
    import shlex

    return shlex.quote(arg)


def main() -> None:
    args = parse_args()

    memprofd_path = Path(args.memprofd).resolve()
    ensure_executable(memprofd_path, "memprofd binary")

    repo_root = memprofd_path.parent

    visualizer_path = Path(args.visualizer).resolve()
    if not visualizer_path.exists():
        sys.exit(f"Visualizer script not found at {visualizer_path}")

    python_path = Path(args.python)
    if not python_path.exists():
        sys.exit(f"Python interpreter not found at {python_path}")

    sources = collect_sources(args.inputs, args.recursive)
    if not sources:
        sys.exit("No source files found.")

    output_dir = Path(args.output_dir).resolve()
    plots_dir = Path(args.plots_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    plots_dir.mkdir(parents=True, exist_ok=True)

    for source in sources:
        tag = derive_tag(source)
        ndjson_name = f"page_activity_{tag}.ndjson"
        ndjson_path = output_dir / ndjson_name
        plot_path = plots_dir / f"{tag}.png"

        if ndjson_path.exists():
            ndjson_path.unlink()

        memprofd_cmd: List[str] = []
        if args.use_sudo:
            memprofd_cmd.append("sudo")
        memprofd_cmd.extend(
            [
                str(memprofd_path),
                "--source",
                str(source),
                "--sample-interval-ms",
                str(args.sample_interval_ms),
                "--output-format",
                "ndjson",
                "--output-dir",
                str(output_dir),
                "--page-bucket-size",
                str(args.page_bucket_size),
                "--max-pages",
                str(args.max_pages),
            ]
        )
        memprofd_cmd.extend(args.memprofd_args)

        run_command(memprofd_cmd, cwd=repo_root)

        if not ndjson_path.exists():
            sys.exit(
                f"Expected output {ndjson_path} was not produced. "
                "Check memprofd logs for errors."
            )

        viz_cmd: List[str] = [
            str(python_path),
            str(visualizer_path),
            str(ndjson_path),
            "--output",
            str(plot_path),
            "--top-pages",
            str(args.top_pages),
            "--view",
            args.view,
        ]
        viz_cmd.extend(args.visualizer_args)

        run_command(viz_cmd, cwd=repo_root)
        log(f"Generated {plot_path}")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)
