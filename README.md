# MemProf Classroom Pipeline

MemProf pairs an eBPF-based sampler (`memprofd`) with a Python visualizer to turn
Linux page activity into a timeline heatmap. This repository bundles a turnkey
workflow aimed at grading or benchmarking multiple student submissions: build
each program, profile it, and emit a per-page access visualization that makes
sequential versus scattered memory behaviour obvious at a glance.

## Prerequisites

- A Linux machine with a recent kernel (5.15+) and root access for eBPF.
- Toolchain/libraries required by `memprofd`: `g++`, `clang`, `libbpf`,
  `libelf`, `libz`, and their headers.
- Python 3.8+ with `numpy` and `matplotlib` installed in the environment you use:
  ```
  python3 -m pip install --user numpy matplotlib
  ```

## Build `memprofd`

If you do not already have the `memprofd` binary, compile it along with the
supporting BPF object files. The commands below assume an aarch64 host; adjust
`BPF_TARGET`/`SYSROOT` for other architectures.

```bash
g++ -O2 memprofd.cpp -o memprofd -lbpf -lelf -lz -pthread

# Build the BPF objects used by memprofd (required once per architecture).
# -g ensures BTF metadata is embedded so libbpf can apply CO-RE relocations.
BPF_TARGET=__TARGET_ARCH_arm64
SYSROOT=$(gcc -print-multiarch 2>/dev/null)
clang -g -O2 -target bpf -I/usr/include/${SYSROOT:-x86_64-linux-gnu} -I./ebpf/include \
  -D${BPF_TARGET} \
  ebpf/pagefault.bpf.c -c -o ebpf/pagefault.bpf.o
```

If `libbpf` reports `BTF is required, but is missing or corrupted`, verify that
`/sys/kernel/btf/vmlinux` exists for your kernel and rebuild `pagefault.bpf.o`
with the `clang -g` command above.

*(Existing binaries in the repository remain usable; rebuild only if you modify
the sources.)*

## One-Shot Profiling Pipeline

`memprof_pipeline.py` automates the full loop for one or more `.c/.cc/.cpp`
inputs:

1. Invoke `memprofd --source <file>` (using `sudo` by default) to compile and
   profile the program with a 25 ms sampling/export window.
2. Collect the resulting NDJSON snapshot in `out/page_activity_<tag>.ndjson`.
3. Render a timeline visualization via `visualize_page_activity.py`, saving
   `plots/<tag>.png`. The default view is a single scatter plot overlaying
   page faults and heat hits across time.

Run it directly:

```bash
python3 memprof_pipeline.py path/to/student.c
```

Useful flags:

- `--no-sudo` if your environment already grants `memprofd` the needed BPF
  capabilities.
- `--sample-interval-ms`, `--page-bucket-size`, `--max-pages` to tune the
  profiler.
- `--top-pages` (default 512) to cap the visualized rows.
- `--memprofd-arg` / `--visualizer-arg` to forward custom flags to either tool.
- `--view scatter` (default) produces one chart with discrete markers for faults
  and heat hits.
- `--view single` if you prefer the legacy single-heatmap layout (pair with
  `--visualizer-arg --metric=fault_count` or `sample_count` as needed).
- `--view split` to fall back to dual heatmaps.

Pass a directory (optionally with `--recursive`) to batch-files automatically.

## Batch Mode with `make`

The included `Makefile` wraps the pipeline for convenience. Provide the set of
sources you want to grade and call `make plots`:

```bash
make plots SOURCES="submissions/*.c"
```

Artifacts land in `out/` (raw NDJSON) and `plots/` (PNG heatmaps). Remove them
with `make clean`.

You can override defaults as needed:

```bash
make plots \
  PYTHON=python3.12 \
  PIPELINE=memprof_pipeline.py \
  SOURCES="assignments/week1/*.c"
```

## Reading the Visualization

The default scatter view encodes both events on one set of axes:

- **Red squares** – page faults recorded within each sampling window (`Δ` if
  `--mode delta`).
- **Blue outlined circles** – heat-sampler hits (recent references).
- **X-axis** – timestamps relative to the first export (sampling window = 25 ms
  by default).
- **Y-axis** – page buckets sorted by base address so rows stay consistent.

Sequential algorithms form sweeping diagonals; random access lights up scattered
dots. Because many programs fault all pages immediately, keep the sampling
window short or add a brief pause (e.g., `usleep(10000)`) inside tight loops to
capture the order of touches. Switch to `--view split` for dual heatmaps or
`--view single` for a single heatmap if preferred.

Switch to a single heatmap view with:

```bash
python3 visualize_page_activity.py out/page_activity_example.ndjson \
  --view single --metric combined --mode delta --time-scale ms
```

Or stick with the scatter view explicitly:

```bash
python3 visualize_page_activity.py out/page_activity_example.ndjson \
  --view scatter \
  --mode delta \
  --time-scale ms \
  --top-pages 512
```

Invoke the visualizer independently for further tweaks (passing `--view single`
if you prefer one panel):

```bash
python3 visualize_page_activity.py out/page_activity_example.ndjson \
  --output plots/example.png \
  --view split \
  --mode delta \
  --time-scale ms \
  --top-pages 512
```

## Repository Layout

- `memprofd.cpp`, `ebpf/` – core BPF sampler that produces page activity dumps.
- `memprof_pipeline.py` – high-level automation script described above.
- `visualize_page_activity.py` – heatmap renderer used by the pipeline.
- `examples/` – sample workloads (`sequential_pages.c`, `random_pages.c`) useful
  for testing or demonstrating the pipeline.
- `Makefile` – convenience targets (`make plots`, `make clean`).

Legacy utilities (`memcli`, `memtest`, `pagesnoop`, `v2p_monitor`) remain in the
tree for reference but are not required for the classroom workflow.

## Troubleshooting

- **Permission errors writing `out/...`** – ensure the directory is owned by the
  user running the pipeline or specify a different `--output-dir`.
- **`memprofd` fails to attach** – confirm you are running the script with sudo
  (default) or that your user has `CAP_BPF`/`CAP_PERFMON`.
- **Blank heatmaps** – increase runtime, reduce `--sample-interval-ms`, or add
  artificial pauses so multiple snapshots capture meaningful deltas.
