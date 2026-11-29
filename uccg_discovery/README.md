# UCCG Discovery Module

This directory contains the copy-sink discovery stage used after graph construction.
The main script finds `ConfigParam -> ... -> COPY_SINK` paths, applies sanitizer-based triage, and writes per-hop JSON outputs for analysis.

## Core Files

- `run_copy_sink_discovery_v2.py`: main entrypoint for discovery + sanitizer triage + reporting.
- `copy_sink_sanitizer_v2.py`: sanitizer pattern logic (P1/P2/P3) and argument parsing helpers.
- `discovery_json_summary.py`: per-pattern summary statistics.
- `summarize_copy_sink_hop_outputs.py`: merges hop outputs into one summary file.

## Prerequisites

- Python 3.10+
- Neo4j 5.x running locally
- Graph data already loaded (for example by `pipeline/main.py`)

Environment variables (optional):
- `NEO4J_URI` (default: `bolt://localhost:7687`)
- `NEO4J_USER` (default: `neo4j`)
- `NEO4J_PASSWORD` (default: `12345678`)
- `NEO4J_DATABASE` (graph name, for example `zephyr`, `uboot`, `latest`)

## Installation

From repository root:

```bash
uv venv .venv
source .venv/bin/activate
uv pip install -r uccg_discovery/requirements.txt
```

## Quick Run

From repository root:

```bash
python3 uccg_discovery/run_copy_sink_discovery_v2.py \
  --graph-name zephyr \
  --sink-type COPY_SINK \
  --max-hops 3 \
  --limit 0
```

## Useful Variants

Run without ground-truth filtering:

```bash
python3 uccg_discovery/run_copy_sink_discovery_v2.py \
  --graph-name zephyr \
  --max-hops 3 \
  --no-gt-filter
```

Run sanitizer ablation tables:

```bash
python3 uccg_discovery/run_copy_sink_discovery_v2.py \
  --graph-name zephyr \
  --max-hops 3 \
  --sanitizer-ablation-table \
  --sanitizer-ablation-disabled-table
```

Run in per-config query mode (lower peak query scope):

```bash
python3 uccg_discovery/run_copy_sink_discovery_v2.py \
  --graph-name zephyr \
  --max-hops 3 \
  --query-mode per_config
```

## Inputs Used by Default

- `output/ground_truth.json`: used for ground-truth filter and accuracy filling when present.
- `test_cases/copy_sink_zephyr_maxhop5_regression.json`: default regression test case file.

## Output Files

Generated under `uccg_discovery/output/`:
- `v2_<timestamp>_<...>_hop1.json`, `hop2.json`, ...: per-hop candidate rows and summary.
- `*_hops_summary.json`: aggregated hop-level summary.
- Optional sanitizer ablation outputs (`*.json`, `*.tsv`) when ablation flags are enabled.

## Minimal Package for Running This Module

If you only want to keep files required by `run_copy_sink_discovery_v2.py`, keep:
- `run_copy_sink_discovery_v2.py`
- `copy_sink_sanitizer_v2.py`
- `discovery_json_summary.py`
- `summarize_copy_sink_hop_outputs.py`
- `requirements.txt`
- `test_cases/` and `output/ground_truth.json` if you need regression and labeled evaluation.
