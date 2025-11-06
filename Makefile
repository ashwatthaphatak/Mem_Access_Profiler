PYTHON ?= python3
MEMPROFD ?= ./memprofd
VISUALIZER ?= visualize_page_activity.py
PIPELINE ?= memprof_pipeline.py
OUTPUT_DIR ?= out
PLOTS_DIR ?= plots
# Default sample sources; override with `make plots SOURCES="path/*.c"`.
SOURCES ?= examples/sequential_pages.c examples/random_pages.c

.PHONY: plots clean

plots:
	$(PYTHON) $(PIPELINE) --memprofd $(MEMPROFD) --visualizer $(VISUALIZER) --output-dir $(OUTPUT_DIR) --plots-dir $(PLOTS_DIR) $(SOURCES)

clean:
	rm -rf $(OUTPUT_DIR) $(PLOTS_DIR)
