#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS_DIR="$PROJECT_ROOT/results/output"
EXPECTED_MAIN_TABLE="$PROJECT_ROOT/results/main_table.json"

mkdir -p "$RESULTS_DIR"

for cmd in python3 uv; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[ERROR] Missing required command: $cmd"
    exit 1
  fi
done

cd "$PROJECT_ROOT"

echo "[INFO] Default workflow: Zephyr (pipeline zephyr graph, copy-sink discovery)."
if [ -t 0 ]; then
  read -r -p "Continue with Zephyr reproduction? [y/N] " zephyr_confirm
else
  if [ "${REPRODUCE_ASSUME_YES:-}" = "1" ]; then
    zephyr_confirm="y"
    echo "[INFO] Non-interactive stdin: REPRODUCE_ASSUME_YES=1, continuing."
  else
    echo "[ERROR] No TTY on stdin. Open a terminal to confirm, or set REPRODUCE_ASSUME_YES=1."
    exit 1
  fi
fi
case "$(printf '%s' "${zephyr_confirm:-}" | tr '[:upper:]' '[:lower:]')" in
  y|yes) ;;
  *)
    echo "[INFO] Exiting without running the pipeline."
    exit 0
    ;;
esac

ZEPHYR_DIR="$PROJECT_ROOT/zephyr"
if [ ! -d "$ZEPHYR_DIR/.git" ]; then
  if [ -e "$ZEPHYR_DIR" ]; then
    echo "[ERROR] Path exists but is not a git repository: $ZEPHYR_DIR"
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    echo "[ERROR] git not found; install git or place a Zephyr checkout at $ZEPHYR_DIR"
    exit 1
  fi
  echo "[INFO] Zephyr tree not found; cloning https://github.com/zephyrproject-rtos/zephyr"
  git clone https://github.com/zephyrproject-rtos/zephyr "$ZEPHYR_DIR"
fi

check_python_pins() {
  env PROJECT_ROOT="$PROJECT_ROOT" python3 - <<'PY'
import importlib.metadata
import importlib.util
import os
import sys
from pathlib import Path

def dist_to_import(dist: str) -> str:
    if dist == "PyYAML":
        return "yaml"
    return dist.replace("-", "_")

root = Path(os.environ["PROJECT_ROOT"])
req_path = root / "requirements.txt"
if not req_path.is_file():
    print("[ERROR] requirements.txt not found:", req_path)
    sys.exit(1)

pins = []
for raw in req_path.read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if "===" not in line:
        print("[ERROR] Invalid requirement line (expected name===version):", repr(raw))
        sys.exit(1)
    dist, ver = line.split("===", 1)
    pins.append((dist.strip(), ver.strip()))

failed = False
for dist, want in pins:
    imp = dist_to_import(dist)
    if importlib.util.find_spec(imp) is None:
        print(f"[ERROR] Missing Python module for {dist!r} (import {imp!r})")
        failed = True
        continue
    try:
        got = importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        print(f"[ERROR] Installed import {imp!r} but distribution metadata not found: {dist!r}")
        failed = True
        continue
    if got != want:
        print(f"[ERROR] Version mismatch for {dist}: expected {want}, found {got}")
        failed = True

if failed:
    sys.exit(2)
print("[INFO] Python dependencies match requirements.txt pins")
PY
}

set +e
check_python_pins
pin_st=$?
set -e
if [ "$pin_st" -eq 0 ]; then
  :
elif [ "$pin_st" -eq 2 ]; then
  echo "[WARN] python3 does not satisfy pins in requirements.txt."
  if [ -t 0 ]; then
    read -r -p "Reinstall those packages into this python3 with uv (may upgrade/downgrade)? [y/N] " pin_fix_confirm
  elif [ "${REPRODUCE_ASSUME_YES:-}" = "1" ]; then
    pin_fix_confirm="y"
    echo "[INFO] Non-interactive: REPRODUCE_ASSUME_YES=1, running uv reinstall."
  else
    echo "[ERROR] Declined or no TTY. Align the environment manually or set REPRODUCE_ASSUME_YES=1."
    exit 1
  fi
  case "$(printf '%s' "${pin_fix_confirm:-}" | tr '[:upper:]' '[:lower:]')" in
    y|yes)
      echo "[INFO] uv pip install --reinstall -r requirements.txt (python: $(command -v python3))"
      uv pip install --python "$(command -v python3)" --reinstall -r "$PROJECT_ROOT/requirements.txt"
      set +e
      check_python_pins
      pin_st=$?
      set -e
      if [ "$pin_st" -ne 0 ]; then
        echo "[ERROR] Pin check still failing after uv (exit $pin_st)."
        exit 1
      fi
      ;;
    *)
      echo "[ERROR] Exiting without changing the environment."
      exit 1
      ;;
  esac
else
  exit "$pin_st"
fi

python3 delete_db.py

SAMPLE_SRC="$PROJECT_ROOT/documents/zephyr-sample-uccg"
SAMPLE_DST="$PROJECT_ROOT/zephyr/samples/uccg"
if [ ! -d "$SAMPLE_DST" ]; then
  if [ -d "$SAMPLE_SRC" ]; then
    cp -R "$SAMPLE_SRC" "$SAMPLE_DST"
    echo "[INFO] Copied sample project to $SAMPLE_DST"
  else
    echo "[WARN] Sample source not found: $SAMPLE_SRC"
  fi
fi

python3 pipeline/main.py zephyr -d zephyr
python3 uccg_discovery/run_copy_sink_discovery_v2.py --graph-name zephyr --sink-type COPY_SINK --max-hops 5

python3 - <<'PY'
import json
from datetime import datetime
from pathlib import Path
root = Path.cwd()
out = root / "results" / "output" / "run_summary.json"
out.write_text(json.dumps({
    "generated_at": datetime.utcnow().isoformat() + "Z",
    "status": "completed",
    "steps": [
        "delete_db",
        "prepare_zephyr_sample_directory",
        "pipeline_zephyr_full",
        "discovery_zephyr_copy_sink_hop3"
    ]
}, indent=2), encoding="utf-8")
print(f"[INFO] Wrote {out}")
PY

python3 - <<'PY'
import json
from pathlib import Path
root = Path.cwd()
expected_path = root / "results" / "main_table.json"
if not expected_path.exists():
    print("[WARN] Expected table not found at results/main_table.json")
    raise SystemExit(0)
expected = json.loads(expected_path.read_text(encoding="utf-8"))
print("[INFO] Expected key metrics (paper-facing):")
for row in expected.get("main_results", []):
    dataset = str(row.get("dataset", "")).lower()
    if "zephyr" not in dataset:
        continue
    name = row.get("dataset", "unknown")
    metric = row.get("metric", "metric")
    value = row.get("value", "n/a")
    print(f"  - {name}: {metric} = {value}")
print("[INFO] Reproduction run complete. Inspect results/output/ and source summaries for detailed comparisons.")
PY
