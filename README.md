# UCCG: Unified Config-aware Call Graph

## Overview
UCCG is a research artifact for building a unified graph that links configuration options to code-level entities and data/control-flow relationships. The pipeline parses Kconfig-style configuration models and C code, then stores the integrated representation in Neo4j for downstream analyses. The artifact includes scripts for graph construction, vulnerability-path exploration, and evaluation on multiple codebases. It also provides pre-computed outputs so reviewers can inspect core results without running the full pipeline.

## Requirements
- OS: Linux or macOS (tested on recent Ubuntu and macOS)
- Python: 3.10+ (3.11 recommended)
- Package manager: `uv` (used by the reproduction script to optionally align packages)
- Database: Neo4j 5.x (running locally and reachable)
- System tools: `bash`, `unzip`, `git`

Python dependencies are pinned in `requirements.txt` (exact versions). The one-command script checks that the `python3` you run matches those pins.

## Installation
```bash
# from repository root
uv venv .venv
source .venv/bin/activate
uv pip install -r requirements.txt
```

Activate the same environment before `bash scripts/reproduce.sh` so `python3` resolves to that interpreter (the script uses `uv pip install --python "$(command -v python3)"` when you opt into a reinstall).

## Quick Reproduction (Main Results)

`scripts/reproduce.sh` runs the **Zephyr** end-to-end path by default: it clears the configured Neo4j graph data for this workflow, ensures the sample app under `zephyr/samples/uccg`, runs `pipeline/main.py zephyr -d zephyr`, then copy-sink discovery to hop 3. It writes `results/output/run_summary.json` when the run completes.

From a terminal at the repository root:

```bash
bash scripts/reproduce.sh
```

Interactive behavior:

1. **Confirm Zephyr run** — the script asks whether to continue. Answer `y` or `yes` to proceed; anything else exits without running the pipeline.
2. **Zephyr RTOS tree** — after you confirm, if `./zephyr` is not a Git checkout, the script clones [zephyrproject-rtos/zephyr](https://github.com/zephyrproject-rtos/zephyr) into `./zephyr` (large download). If `./zephyr` exists but is not a repository, the script exits with an error so it does not overwrite your files.
3. **Dependency pins** — it verifies every package in `requirements.txt` against `python3`. If something is missing or the wrong version, it asks whether to run `uv pip install --python "$(command -v python3)" --reinstall -r requirements.txt`, then re-checks. Declining exits with an error.

Non-interactive use (no TTY, for example in automation): set `REPRODUCE_ASSUME_YES=1` to auto-answer **yes** to both the Zephyr confirmation and the optional `uv` reinstall when pins fail. Example:

```bash
REPRODUCE_ASSUME_YES=1 bash scripts/reproduce.sh
```

## Artifact Structure
| Path | Description |
|------|-------------|
| `src/` | Core source tree if present in your local checkout. |
| `data/` | Optional inputs and intermediate datasets if provided. |
| `results/` | Pre-computed outputs and summary tables for reviewers. |
| `scripts/` | Reproduction scripts (see `scripts/reproduce.sh` for Zephyr default). |
| `zephyr/` | Zephyr RTOS checkout used when you run the default reproduction (cloned by the script if missing). |
| `evaluation/` | Evaluation utilities if present in your local checkout. |
| `pipeline/` | Graph construction pipeline (config + code parsing + DB load). |
| `uccg_discovery/` | Copy-sink discovery and triage pipeline. |
| `analysis/` | Evaluation scripts and generated analysis reports. |
| `documents/summary/` | Snapshot summaries used for paper-facing numbers. |

## Reproducing Individual Results
Run these from the repository root unless you adjust paths. The first argument to `pipeline/main.py` is the **source tree path**; `-d` sets the Neo4j database name.

- `python3 pipeline/main.py zephyr -d zephyr` reproduces the Zephyr graph-construction metrics used in graph summary tables (expects a Zephyr checkout at `./zephyr`, as with `scripts/reproduce.sh`).
- `python3 pipeline/main.py u-boot -d uboot` reproduces the U-Boot graph-construction metrics used in graph summary tables (expects a U-Boot checkout at `./u-boot`; use another path if your tree lives elsewhere).
- `python3 uccg_discovery/run_copy_sink_discovery_v2.py --graph-name zephyr --sink-type COPY_SINK --max-hops 3` reproduces Zephyr copy-sink discovery outputs.
- `python3 uccg_discovery/run_copy_sink_discovery_v2.py --graph-name uboot --sink-type COPY_SINK --max-hops 3` reproduces U-Boot copy-sink discovery outputs.
- `python3 analysis/evaluate_cve_paths_zephyr.py` reproduces Zephyr CVE path-coverage evaluation used for paper comparison tables.

## Pre-computed Results
The `results/` folder includes pre-computed summaries and representative outputs. Reviewers can verify key numbers and file formats directly from these files when full execution is not feasible due to runtime or environment constraints.

## Notes on Partial Artifact
Some datasets and large raw outputs may be reduced, redacted, or omitted to keep the artifact review-friendly and aligned with responsible disclosure constraints. The included outputs are sufficient to verify pipeline behavior, expected schema, and key aggregate metrics reported in the paper.

## Anonymous Access for Review
- This repository is prepared for double-blind evaluation.
- During submission, reviewers should access the artifact via the anonymous repository link provided in the paper's Open Science appendix.
- If temporary credentials or tokens are needed, they should be provided only through the submission system and must not contain author-identifying metadata.

## Open Science Checklist (for Appendix Alignment)
- **Core artifacts required by claims:** code (`pipeline/`, `uccg_discovery/`, `analysis/`, `joernRun/`), run script (`scripts/reproduce.sh`), dependency files (`requirements.txt`, `pyproject.toml`), and reviewer-facing outputs (`results/`).
- **How to access during review:** anonymous repository URL and instructions in this README and the paper appendix.
- **What is partially shared:** selected pre-computed outputs are included under `results/`; very large intermediate/raw outputs may be omitted.
- **Why partial sharing is used:** to keep the review artifact lightweight and practical while preserving verifiable core metrics and executable methodology.
- **What reviewers can still verify:** end-to-end execution flow, output schema, key aggregate numbers, and per-component scripts.

## Citation

Luong Thanh Tra Ngo, Huo-Chong Ling, Ke Deng, and Tran Tri Dang. 2027.
UCCG: A Unified Config-Code Graph for Discovering Configuration-Dependent
Vulnerabilities. In *22nd ACM Asia Conference on Computer and Communications
Security (ASIA CCS '27), July 12–16, 2027, Macau, Macao*. ACM, New York, NY,
USA. https://doi.org/10.1145/3862624.3872441

## Scope of this repository

This repository holds the materials the paper's Open Science appendix
describes: the construction pipeline, the discovery queries for both rooting
edges, the sanitizer implementation, the synthetic suites, the candidate sets
for Zephyr and U-Boot with their per-candidate triage labels, and the
ground-truth CVE labels used in the comparison with Joern.

Per-finding reports for vulnerabilities that upstream maintainers have not yet
fixed are deliberately not included, as stated in the paper's Ethical
Considerations.

## License

The code in this repository is released under the MIT License; see `LICENSE`.
The paper itself is published open access under CC-BY 4.0.
