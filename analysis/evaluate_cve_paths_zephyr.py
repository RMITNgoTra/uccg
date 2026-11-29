"""
Validate UCCG Zephyr graph against CVE analysis reports.

Each CVE check now uses only start and end anchors:
- start: ConfigParam by exact name
- end: target node label + optional text/file constraints

Intermediate nodes and relationship types are not fixed.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

_analysis_dir = Path(__file__).resolve().parent
_repo_root = _analysis_dir.parent
sys.path.insert(0, str(_repo_root))

try:
    from neo4j import GraphDatabase
except ImportError:
    GraphDatabase = None

NEO4J_URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.environ.get("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("NEO4J_PASSWORD", "12345678")
def _parse_args():
    g = (os.environ.get("NEO4J_DATABASE") or "zephyr").strip()
    argv = sys.argv[1:]
    for i, a in enumerate(argv):
        if a in ("-d", "--neo4j-database", "-g", "--graph") and i + 1 < len(argv):
            g = argv[i + 1].strip()
            break
    else:
        for a in argv:
            if a and not a.startswith("-"):
                g = a.strip()
                break
    return g


GRAPH_NAME = _parse_args()
PATH_MAX_HOPS = int(os.environ.get("UCCG_PATH_MAX_HOPS", "10"))


@dataclass
class CVECase:
    cve_id: str
    path_steps: list[dict[str, Any]]


CVE_CASES = [
    CVECase(
        cve_id="CVE-2020-10059",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_UPDATEHUB_DTLS"},
            {"compressed_text_contains": "verify = TLS_PEER_VERIFY"},
        ],
    ),
    CVECase(
        cve_id="CVE-2020-10072",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_NET_SOCKETS"},
            {"file_contains": "sockets"},
        ],
    ),
    CVECase(
        cve_id="CVE-2020-13598",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_FS_FATFS_LFN"},
            {"file_contains": "fat"},
        ],
    ),
    CVECase(
        cve_id="CVE-2021-3861",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_USB_REQUEST_BUFFER_SIZE"},
            {"file_contains": "function_rndis"},
        ],
    ),
    CVECase(
        cve_id="CVE-2023-4265",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_USB_REQUEST_BUFFER_SIZE"},
            {"file_contains": "function_rndis"},
        ],
    ),
    CVECase(
        cve_id="CVE-2023-5563",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_CAN_AUTO_BUS_OFF_RECOVERY"},
            {"compressed_text_contains": "can_sja1000_leave_reset_mode_nowait"},
        ],
    ),
    CVECase(
        cve_id="CVE-2024-3332",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_BT_SMP"},
            {"file_contains": "bluetooth/host"},
        ],
    ),
    CVECase(
        cve_id="CVE-2024-5931",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_BT_BAP_BASS_MAX_SUBGROUPS"},
            {"compressed_text_contains": "if (recv_state->num_subgroups > CONFIG_BT_BAP_BASS_MAX_SUBGROUPS)"},
        ],
    ),
    CVECase(
        cve_id="CVE-2025-12899",
        path_steps=[
            {"label": "ConfigParam", "name": "CONFIG_NET_IPV4"},
            {"file_contains": "icmp"},
        ],
    ),
]


def _get_driver():
    if not GraphDatabase:
        raise RuntimeError("neo4j not installed. Install with: uv add neo4j")
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))


def _build_path_cypher(steps: list[dict], g: str) -> tuple[str, dict]:
    """
    Build Cypher and params from path steps. First step: start node (label + name).
    Last step: end node label with optional compressed_text_contains / file_contains.
    Intermediate graph path is unconstrained in relationship type and node labels.
    Returns (cypher, params) for session.run(cypher, **params). Query RETURN path LIMIT 1.
    """
    if not steps:
        return "RETURN NULL AS path LIMIT 0", {}
    params: dict[str, Any] = {"g": g}
    s0 = steps[0]
    label0 = s0.get("label", "ConfigParam")
    name0 = s0.get("name")
    if name0 is None:
        raise ValueError(f"First path step must have 'name' (ConfigParam): {s0}")
    params["name0"] = name0
    chain = f"(n0:{label0} {{graph_name: $g, name: $name0}})"
    where_parts: list[str] = []
    for i in range(1, len(steps)):
        s = steps[i]
        label = s.get("label")
        if label:
            chain += f"-[*1..{PATH_MAX_HOPS}]->(n{i}:{label} {{graph_name: $g}})"
        else:
            chain += f"-[*1..{PATH_MAX_HOPS}]->(n{i} {{graph_name: $g}})"
        if "compressed_text_contains" in s:
            key = f"contains_{i}"
            params[key] = s["compressed_text_contains"]
            where_parts.append(f"n{i}.compressed_text CONTAINS ${key}")
        if "file_contains" in s:
            key = f"file_{i}"
            params[key] = s["file_contains"]
            where_parts.append(f"(n{i}.file CONTAINS ${key} OR n{i}.id CONTAINS ${key})")
    cypher = "MATCH path = " + chain
    if where_parts:
        cypher += " WHERE " + " AND ".join(where_parts)
    cypher += " RETURN path LIMIT 1"
    return cypher, params


def _cypher_to_runnable(cypher: str, params: dict[str, Any]) -> str:
    """
    Substitute $param_name with literal values so the query can be run in Neo4j Browser.
    Strings are wrapped in single quotes; single quotes in value escaped as ''.
    """
    out = cypher
    for key, val in params.items():
        placeholder = "$" + key
        if isinstance(val, str):
            escaped = val.replace("\\", "\\\\").replace("'", "''")
            out = out.replace(placeholder, "'" + escaped + "'")
        else:
            out = out.replace(placeholder, str(val))
    return out


def _verify_path(session, g: str, steps: list[dict]) -> tuple[bool, str, str, dict[str, Any]]:
    """
    Run path query from steps. Returns (ok, message, cypher_used, params_used).
    """
    try:
        cypher, params = _build_path_cypher(steps, g)
        r = session.run(cypher, **params)
        rec = r.single()
        if rec and rec.get("path") is not None:
            path = rec["path"]
            n_nodes = len(path.nodes) if hasattr(path, "nodes") else 0
            return True, f"Path exists ({n_nodes} nodes)", cypher, params
        return False, "Path not found", cypher, params
    except Exception as e:
        return False, str(e), "", {}


def _run_cve_checks(session, g: str, case: CVECase) -> list[tuple[str, bool, str, str, dict]]:
    results = []
    ok, msg, cypher, params = _verify_path(session, g, case.path_steps)
    results.append((f"{case.cve_id}: path exists", ok, msg, cypher, params))
    return results


def _get_path_hops(steps: list[dict]) -> int:
    return len(steps)


def _cypher_path_config_to_vuln(case: CVECase, g: str, _config_name: str | None = None) -> str:
    cypher, _ = _build_path_cypher(case.path_steps, g)
    return cypher


def run_all_cve_checks(driver):
    g = GRAPH_NAME
    all_results = []
    cve_coverage = {}
    path_hops = {}
    with driver.session() as session:
        for case in CVE_CASES:
            case_results = _run_cve_checks(session, g, case)
            all_results.extend(case_results)
            path_ok = any(r[1] for r in case_results)
            cve_coverage[case.cve_id] = path_ok
            path_hops[case.cve_id] = _get_path_hops(case.path_steps) if path_ok else None
    return all_results, cve_coverage, path_hops


def main():
    if not GraphDatabase:
        print("Install neo4j: uv add neo4j")
        sys.exit(1)
    driver = _get_driver()
    try:
        results, cve_coverage, path_hops = run_all_cve_checks(driver)
        passed = sum(1 for _, ok, _, _, _ in results if ok)
        total = len(results)
        covered = sum(1 for v in cve_coverage.values() if v)
        n_cves = len(cve_coverage)
        single_hop = [cve for cve, h in path_hops.items() if h == 1]
        multi_hop = [cve for cve, h in path_hops.items() if h is not None and h > 1]

        for i, (name, ok, msg, cypher, params) in enumerate(results, 1):
            status = "PASS" if ok else "FAIL"
            print("=" * 60)
            print(f"Check {i}: {name}")
            print(f"Result: {status}")
            print(f"Detail: {msg}")
            print()

        print("=" * 60)
        print(f"CVE path coverage: {covered}/{n_cves} CVEs have config->code path in graph")
        for cve_id, ok in cve_coverage.items():
            hops = path_hops.get(cve_id)
            hop_str = f" ({hops} hop{'s' if hops != 1 else ''})" if hops is not None else ""
            print(f"  {cve_id}: {'PASS' if ok else 'FAIL'}{hop_str}")
        print()
        print(f"Path hops: single-hop {len(single_hop)} {single_hop}; multi-hop {len(multi_hop)} {multi_hop}")
        print(f"Total checks: {passed}/{total} passed")
        all_ok = passed == total

        cve_cypher = {c.cve_id: _cypher_path_config_to_vuln(c, GRAPH_NAME) for c in CVE_CASES}
        cypher_for_manual_check = {}
        results_with_cypher = []
        for n, ok, msg, cypher, params in results:
            cve_id = n.split(":")[0] if ":" in n else n
            runnable = _cypher_to_runnable(cypher, params) if cypher and params else ""
            if cve_id.startswith("CVE-"):
                cypher_for_manual_check[cve_id] = {
                    "cypher": cypher,
                    "params": params,
                    "cypher_runnable": runnable,
                }
            results_with_cypher.append({
                "name": n,
                "status": "PASS" if ok else "FAIL",
                "detail": msg,
                "cypher": cypher,
                "params": params,
                "cypher_runnable": runnable,
            })
        out_data = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "graph_name": GRAPH_NAME,
            "cve_coverage": {k: "PASS" if v else "FAIL" for k, v in cve_coverage.items()},
            "cve_coverage_count": f"{covered}/{n_cves}",
            "total_checks_passed": f"{passed}/{total}",
            "all_passed": all_ok,
            "path_hops": path_hops,
            "single_hop_cves": single_hop,
            "multi_hop_cves": multi_hop,
            "results": results_with_cypher,
            "cypher_path_config_to_vuln": cve_cypher,
            "cypher_for_manual_check": cypher_for_manual_check,
        }
        out_dir = _analysis_dir / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M")
        out_path = out_dir / f"{ts}_evaluate_cve_paths_output.json"
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(out_data, f, indent=2, ensure_ascii=False)
        print(f"Results written to: {out_path}")
        print()
        print("=" * 60)
        print("Cypher: one per CVE (path verify), copy-paste to get path")
        print("-" * 60)
        for case in CVE_CASES:
            cypher = _cypher_path_config_to_vuln(case, GRAPH_NAME)
            start_name = case.path_steps[0].get("name", "N/A") if case.path_steps else "N/A"
            print(f"-- {case.cve_id} (start: {start_name})")
            print(cypher)
            print()

        sys.exit(0 if all_ok else 1)
    finally:
        driver.close()


if __name__ == "__main__":
    main()
