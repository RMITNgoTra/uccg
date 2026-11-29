# Joern Baseline Runner

This directory contains scripts to run Joern-based baseline analysis and compare Joern findings with UCCG ground truth.

## Purpose

- Build a Joern CPG from a target source tree.
- Run a fair copy-sink query baseline in Joern.
- Validate exported findings format.
- Compare Joern findings with the ground-truth report used in the artifact.

## Main Files

- `install_joern.py`: download and set up Joern CLI.
- `build_cpg.py`: build `cpg.bin.zip` from a source tree.
- `fair_comparison_query.sc`: Joern query script for fair baseline extraction.
- `run_fair_comparison.py`: execute the Joern query and export results.
- `test_copysink_findings_json.py`: validate exported findings JSON schema/basic quality.
- `compare_config_related_with_ground_truth.py`: compare Joern findings against ground truth.

## Prerequisites

- Python 3.10+
- Java runtime required by Joern
- Internet access for first-time Joern installation (if using `--auto-install`)

## Quick Run

From repository root:

```bash
export PROJECT_ROOT="$(pwd)"
cd joernRun
python3 build_cpg.py ../zephyr --auto-install --heap 16 -o workspace
# Optional: include wall-clock runtime in log
time python3 build_cpg.py ../zephyr --auto-install --heap 16 -o workspace
python3 run_fair_comparison.py "$PROJECT_ROOT/joernRun/joern_install/joern-cli/workspace/cpg.bin.zip" \
  --commit-hash "8bb2b52f" \
  --joern-cli "$PROJECT_ROOT/joernRun/joern_install/joern-cli" \
  --build-time-seconds 1194 \
  --output-dir "$PROJECT_ROOT/joernRun/output"
python3 test_copysink_findings_json.py --json output/joern_copysink_all_findings.json
```

Then run comparison:

```bash
python3 compare_config_related_with_ground_truth.py \
  --joern-grep-report "$PROJECT_ROOT/joernRun/output/20260416_2304_copysink_findings_test.json" \
  --joern-raw-findings "$PROJECT_ROOT/joernRun/output/joern_copysink_all_findings.json" \
  --ground-truth "$PROJECT_ROOT/joernRun/output/zephyr_ground_truth.json" \
  --report-dir "$PROJECT_ROOT/joernRun/output"
```

## Output

- `output/`: Joern findings, validation reports, and comparison summaries.
- `workspace/`: generated Joern workspace and CPG artifacts.

Generated outputs can be removed and reproduced by rerunning the commands in this README.
