import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime
from typing import Dict, List, Optional, Tuple


DEFAULT_SINKS = ["memcpy", "memmove", "strcpy", "strncpy", "memset", "sprintf", "vsprintf", "snprintf", "vsnprintf"]
DEFAULT_KNOWN_VULNS = [
    {
        "vuln_id": "UCCG-ZEPHYR-01",
        "config": "CONFIG_WIFI_CREDENTIALS_STATIC_SSID",
        "sink_file": "subsys/net/l2/wifi/wifi_mgmt.c",
        "sink_line": 1814,
        "reason": "CONFIG macro substituted to literal before CPG construction",
    }
]


def parse_key_values(lines: List[str]) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for line in lines:
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        result[key.strip()] = value.strip()
    return result


def parse_sink_findings(lines: List[str]) -> List[dict]:
    findings: List[dict] = []
    for line in lines:
        if not line.startswith("FINDING|"):
            continue
        parts = line.split("|", 5)
        if len(parts) != 6:
            continue
        _, sink_name, file_path, line_number_text, method_name, code_text = parts
        try:
            line_number = int(line_number_text)
        except ValueError:
            line_number = -1
        findings.append(
            {
                "sink": sink_name,
                "file": file_path,
                "line": line_number,
                "method": method_name,
                "code": code_text.replace("\\|", "|").replace("\\n", "\n").replace("\\r", "\r"),
            }
        )
    return findings


def find_joern_executable(joern_cli_dir: Optional[str]) -> str:
    candidates: List[str] = []
    if joern_cli_dir:
        candidates.extend(
            [
                os.path.join(joern_cli_dir, "joern"),
                os.path.join(joern_cli_dir, "joern-cli", "joern"),
            ]
        )
    candidates.append(os.path.join(os.path.dirname(__file__), "joern_install", "joern-cli", "joern"))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    raise FileNotFoundError(
        "Cannot find joern executable. Provide --joern-cli or place joern under joernRun/joern_install/joern-cli."
    )


def get_joern_version(joern_bin: str) -> str:
    version_pattern = re.compile(r"Version:\s*([^\s]+)")
    fallback_pattern = re.compile(r"\b(v?\d+\.\d+(?:\.\d+)*)\b")

    def _extract(text: str) -> str:
        if not text:
            return ""
        direct = version_pattern.search(text)
        if direct:
            return direct.group(1).strip()
        fallback = fallback_pattern.search(text)
        if fallback:
            return fallback.group(1).strip()
        return ""

    candidates = [
        [joern_bin, "--help"],
        [joern_bin, "--version"],
    ]
    try:
        for cmd in candidates:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            text = f"{proc.stdout}\n{proc.stderr}"
            extracted = _extract(text)
            if extracted:
                return extracted
    except (subprocess.TimeoutExpired, OSError):
        pass
    return "unknown"


def load_known_vulns(path: Optional[str]) -> List[dict]:
    if not path:
        return DEFAULT_KNOWN_VULNS
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("--known-vulns-json must be a JSON array")
    normalized: List[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        vuln_id = str(item.get("vuln_id", "")).strip()
        config = str(item.get("config", "")).strip()
        sink_file = str(item.get("sink_file", "")).strip()
        sink_line = int(item.get("sink_line", -1))
        reason = str(item.get("reason", "CONFIG macro substituted to literal before CPG construction")).strip()
        if vuln_id and config and sink_file and sink_line > 0:
            normalized.append(
                {
                    "vuln_id": vuln_id,
                    "config": config,
                    "sink_file": sink_file,
                    "sink_line": sink_line,
                    "reason": reason,
                }
            )
    return normalized


def build_known_vuln_spec(vulns: List[dict]) -> str:
    entries = []
    for v in vulns:
        entries.append(f"{v['vuln_id']}|{v['config']}|{v['sink_file']}|{v['sink_line']}")
    return ";".join(entries)


def normalize_vuln_key(vuln_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", vuln_id).strip("_")


def run_query(
    joern_bin: str,
    query_script: str,
    cpg_path: str,
    sink_spec: str,
    known_vuln_spec: str,
    heap_gb: int,
) -> Tuple[int, List[str]]:
    cmd = [
        joern_bin,
        f"-J-Xmx{heap_gb}g",
        "--script",
        query_script,
        "--param",
        f"cpgPath={cpg_path}",
        "--param",
        f"sinkSpec={sink_spec}",
        "--param",
        f"knownVulnSpec={known_vuln_spec}",
    ]
    print("[run_query] Starting Joern query execution...")
    print(f"[run_query] Script: {query_script}")
    print(f"[run_query] CPG: {cpg_path}")
    print(f"[run_query] Heap: {heap_gb}g")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
    lines = (proc.stdout + "\n" + proc.stderr).splitlines()
    print(f"[run_query] Joern finished with return code: {proc.returncode}")
    return proc.returncode, lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare fair-comparison Joern outputs for UCCG vs Joern.")
    parser.add_argument("cpg_file", help="Path to cpg.bin.zip")
    parser.add_argument("--joern-cli", default=None, help="Path to Joern CLI directory")
    parser.add_argument("--heap", type=int, default=8, help="Java heap in GB")
    parser.add_argument("--target", default="zephyr", help="Target project label")
    parser.add_argument("--commit-hash", required=True, help="Zephyr commit hash used by both UCCG and Joern")
    parser.add_argument("--build-time-seconds", type=float, default=0.0, help="CPG build time in seconds")
    parser.add_argument("--output-dir", default=os.path.join(os.path.dirname(__file__), "output"), help="Output directory")
    parser.add_argument("--known-vulns-json", default=None, help="JSON file with known vuln cases")
    args = parser.parse_args()
    print("[main] Parsed arguments")

    cpg_path = os.path.abspath(args.cpg_file)
    print(f"[main] Checking CPG path: {cpg_path}")
    if not os.path.isfile(cpg_path):
        print(f"CPG file not found: {cpg_path}", file=sys.stderr)
        return 1

    output_dir = os.path.abspath(args.output_dir)
    os.makedirs(output_dir, exist_ok=True)
    print(f"[main] Output directory ready: {output_dir}")

    print("[main] Resolving Joern executable...")
    joern_bin = find_joern_executable(args.joern_cli)
    print(f"[main] Joern executable: {joern_bin}")
    joern_version = get_joern_version(joern_bin)
    print(f"[main] Joern version detected: {joern_version}")

    print("[main] Loading known vulnerability specs...")
    known_vulns = load_known_vulns(args.known_vulns_json)
    print(f"[main] Known vulns loaded: {len(known_vulns)}")
    known_vuln_spec = build_known_vuln_spec(known_vulns)
    sink_spec = ",".join(DEFAULT_SINKS)
    query_script = os.path.join(os.path.dirname(__file__), "fair_comparison_query.sc")
    print(f"[main] Query script: {query_script}")
    print(f"[main] Sink set: {sink_spec}")

    print("[main] Running Joern query script...")
    t0 = time.perf_counter()
    returncode, raw_lines = run_query(
        joern_bin=joern_bin,
        query_script=query_script,
        cpg_path=cpg_path,
        sink_spec=sink_spec,
        known_vuln_spec=known_vuln_spec,
        heap_gb=args.heap,
    )
    query_time_seconds = time.perf_counter() - t0
    print(f"[main] Query elapsed seconds: {round(query_time_seconds, 2)}")
    print("[main] Parsing Joern output key-values...")
    kv = parse_key_values(raw_lines)
    sink_findings = parse_sink_findings(raw_lines)
    print(f"[main] Parsed sink findings: {len(sink_findings)}")

    def get_int(key: str, default: int = 0) -> int:
        value = kv.get(key)
        if value is None:
            return default
        try:
            return int(value)
        except ValueError:
            return default

    def get_bool(key: str, default: bool = False) -> bool:
        value = kv.get(key)
        if value is None:
            return default
        return str(value).strip().lower() == "true"

    query_timestamp = datetime.now().isoformat()
    config_param_node_count = get_int("BUILD_CONFIG_PARAM_NODE_COUNT")
    config_identifier_count = get_int("BUILD_CONFIG_IDENTIFIER_COUNT")
    build_summary = {
        "tool": "Joern",
        "version": joern_version,
        "target": args.target,
        "commit_hash": args.commit_hash,
        "build_time_seconds": args.build_time_seconds,
        "query_time_seconds": round(query_time_seconds, 2),
        "query_timestamp": query_timestamp,
        "nodes": {
            "Method": get_int("BUILD_METHOD_COUNT"),
            "Call": get_int("BUILD_CALL_COUNT"),
            "Identifier": get_int("BUILD_IDENTIFIER_COUNT"),
            "total": get_int("BUILD_TOTAL_COUNT"),
        },
        "has_config_param_nodes": get_bool("BUILD_HAS_CONFIG_PARAM_NODES"),
        "config_param_count": config_param_node_count,
        "config_identifier_count": config_identifier_count,
    }

    sink_breakdown = {name: get_int(f"COPYSINK_BREAKDOWN_{name.upper()}") for name in DEFAULT_SINKS}
    copysink_all_findings = {
        "tool": "Joern",
        "version": joern_version,
        "target": args.target,
        "commit_hash": args.commit_hash,
        "query_timestamp": query_timestamp,
        "config_param_node_count": config_param_node_count,
        "config_identifier_count": config_identifier_count,
        "query": "cpg.call.nameExact(\"memcpy\",\"memmove\",\"strcpy\",\"strncpy\",\"sprintf\",\"vsprintf\",\"snprintf\").l",
        "total_findings": get_int("COPYSINK_TOTAL_FINDINGS"),
        "exported_findings": get_int("COPYSINK_FINDINGS_EXPORTED"),
        "sink_breakdown": sink_breakdown,
        "findings": sink_findings,
    }

    findings_containing_known_vulns: Dict[str, bool] = {}
    expressibility_cases: List[dict] = []
    for vuln in known_vulns:
        vuln_key = normalize_vuln_key(vuln["vuln_id"])
        config_node_count = get_int(f"VULN_{vuln_key}_CONFIG_NODE_COUNT")
        config_to_sink_link_count = get_int(f"VULN_{vuln_key}_CONFIG_TO_SINK_LINK_COUNT")
        taint_hit = get_bool(f"VULN_{vuln_key}_TAINT_HIT")
        findings_containing_known_vulns[vuln_key] = taint_hit
        expressibility_cases.append(
            {
                "vuln_id": vuln["vuln_id"],
                "config": vuln["config"],
                "sink": f"{vuln['sink_file']}:{vuln['sink_line']}",
                "joern_can_find_config_node": config_node_count > 0,
                "joern_can_link_config_to_sink": config_to_sink_link_count > 0,
                "reason": vuln["reason"],
            }
        )

    taint_findings = {
        "query": "cpg.call.nameExact(\"memcpy\",\"memmove\",\"strcpy\",\"strncpy\",\"sprintf\",\"vsprintf\",\"snprintf\").reachableByFlows(cpg.method.parameter).l",
        "total_findings": get_int("TAINT_TOTAL_FINDINGS"),
        "findings_containing_known_vulns": findings_containing_known_vulns,
    }

    config_expressibility_test = {"test_cases": expressibility_cases}

    files_to_write = {
        "joern_build_summary.json": build_summary,
        "joern_copysink_all_findings.json": copysink_all_findings,
        "joern_taint_findings.json": taint_findings,
        "joern_config_expressibility_test.json": config_expressibility_test,
    }

    print("[main] Writing JSON outputs...")
    for filename, payload in files_to_write.items():
        out_path = os.path.join(output_dir, filename)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        print(f"[main] Wrote file: {out_path}")

    print(f"Joern command return code: {returncode}")
    print(f"Joern version: {joern_version}")
    print(f"Output directory: {output_dir}")
    for filename in files_to_write:
        print(f"Wrote: {os.path.join(output_dir, filename)}")

    if returncode != 0:
        print("Joern query returned non-zero exit code. Inspect logs above.", file=sys.stderr)
        return returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
