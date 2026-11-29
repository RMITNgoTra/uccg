# Pre-computed Results for Anonymous Review

This directory contains reviewer-facing outputs that support quick verification of the paper's core claims without running the full pipeline.

## Included files
- `main_table.json`: key aggregate numbers referenced in the paper.
- `sample_outputs/zephyr_graph_summary.json`: representative graph summary for Zephyr.
- `sample_outputs/uboot_graph_summary.json`: representative graph summary for U-Boot.
- `sample_outputs/zephyr37_CVE_coverage.json`: representative CVE path-coverage report.

## Usage
- Use these files to confirm output format and core metrics.
- For full reproduction, run `bash scripts/reproduce.sh` from repository root.

## Scope note
These are selected snapshots. Full raw outputs are much larger and may be omitted from the review package to keep artifact size manageable.
