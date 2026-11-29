# Analysis Module

This directory keeps only the evaluation scripts needed for Zephyr CVE path checks in the artifact.

## Files

- `config.py`: shared Neo4j connection defaults (`NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_DATABASE`).
- `evaluate_cve_paths_zephyr.py`: main script to evaluate CVE path coverage and export JSON results.
- `query_graph_cve_anchors.py`: helper queries for inspecting CVE anchors and validating graph evidence.

## Prerequisites

- Python 3.10+
- Neo4j 5.x running locally
- Python package: `neo4j`

Optional environment variables:
- `NEO4J_URI` (default: `bolt://localhost:7687`)
- `NEO4J_USER` (default: `neo4j`)
- `NEO4J_PASSWORD` (default: `12345678`)
- `NEO4J_DATABASE` (example: `zephyr`, `zephyr36`, `zephyr37`)

## Quick Start

Run CVE path coverage evaluation:

```bash
python3 analysis/evaluate_cve_paths_zephyr.py -d zephyr37
```

Run anchor inspection helper:

```bash
python3 analysis/query_graph_cve_anchors.py -d zephyr37
```

## Output

- `analysis/output/`: generated JSON outputs from evaluation scripts.

The output folder is reproducible and can be removed/regenerated as needed.
