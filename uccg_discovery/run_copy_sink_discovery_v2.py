# Run from repo root or uccg_discovery/: python3 run_copy_sink_discovery.py --graph-name latest --sink-type COPY_SINK --max-hops 3 --value-types int,string,hex --file-prefix subsys/ --limit 0

# python3 run_copy_sink_discovery_v2.py --graph-name latest --sink-type COPY_SINK --max-hops 3 --limit 0
"""
Step 1: Run existing config→sink query. Step 2: For each sink, query 2-hop neighborhood
and check sanitizer patterns. Remaining candidates = vulnerability candidates.
After saving output, scans output/db.json to fill triage by (file, line).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from collections import defaultdict
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from neo4j import GraphDatabase

try:
    from uccg_discovery.copy_sink_sanitizer_v2 import (
        COPY_SINK_PATTERN_P_INDEX,
        COPY_SINK_REPORT_PATTERN_ORDER,
        PATTERN_P1_SIZEOF,
        PATTERN_P2_CONFIG_SIZE_NAMING,
        PATTERN_P3_BOUNDED_FORMAT,
        check_sanitized,
        get_dst_and_len_def_nodes,
        parse_arguments,
        sink_arg_indices,
    )
    from uccg_discovery.discovery_json_summary import compute_per_pattern_stats
except ImportError:
    from copy_sink_sanitizer_v2 import (
        COPY_SINK_PATTERN_P_INDEX,
        COPY_SINK_REPORT_PATTERN_ORDER,
        PATTERN_P1_SIZEOF,
        PATTERN_P2_CONFIG_SIZE_NAMING,
        PATTERN_P3_BOUNDED_FORMAT,
        check_sanitized,
        get_dst_and_len_def_nodes,
        parse_arguments,
        sink_arg_indices,
    )
    from discovery_json_summary import compute_per_pattern_stats

OUTPUT_DIR = Path(__file__).resolve().parent / "output"
GROUND_TRUTH_JSON_PATH = Path(__file__).resolve().parent / "output" / "ground_truth.json"
DEFAULT_TEST_CASE_PATH = Path(__file__).resolve().parent / "test_cases" / "copy_sink_zephyr_maxhop5_regression.json"

SINK_USES_VARS_CYPHER = """
MATCH (sink:Operation {graph_name: $graph_name, id: $sink_id})
OPTIONAL MATCH (sink)-[:USES]->(var:Variable)
RETURN sink.arguments AS sink_args, sink.name AS sink_name, sink.line AS sink_line,
       var.id AS var_id, var.name AS name, var.scope AS scope,
       var.variable_type AS var_type, var.initialization AS init
"""

DEFINES_VAR_CYPHER = """
MATCH (def:Statement)-[:DEFINES]->(var:Variable {id: $var_id, graph_name: $graph_name})
RETURN def.compressed_text AS text, def.initializer AS init, def.line AS line
"""

VAR_NODE_FALLBACK_CYPHER = """
MATCH (var:Variable {id: $var_id, graph_name: $graph_name})
RETURN var.name AS name, var.variable_type AS var_type, var.initialization AS init,
       var.line AS line, coalesce(var.source_file, var.file) AS file
LIMIT 1
"""

CALLER_VAR_VIA_DATA_FLOW_CYPHER = """
MATCH (caller_var:Variable)-[u:USES]->(op:Operation)-[df:DATA_FLOW]->(param:Variable {id: $var_id, graph_name: $graph_name})
WHERE df.transformation_type = 'callee_param_inflow'
  AND coalesce(u.arg_index, -1) = df.arg_index
RETURN caller_var.id AS caller_var_id
LIMIT 1
"""

# The neighbour scan is per sink, so it dominates runtime. Matching (neighbor)
# without a label forces an all-node scan; the labelled UNION below hits
# idx_{statement,operation,variable}_file_line instead. source_file is never
# populated by the pipeline, so coalescing it away preserves the node set.
NEIGHBORS_IN_FUNC_CYPHER = """
MATCH (sink:Operation {graph_name: $graph_name, id: $sink_id})
OPTIONAL MATCH (sink)-[:CONTAINED_IN]->(func:Function)
WITH sink, func, coalesce(sink.file, sink.source_file) AS sink_file,
     sink.line - $line_window AS lo, sink.line + $line_window AS hi
CALL {
    WITH sink_file, lo, hi
    MATCH (n:Statement {graph_name: $graph_name}) WHERE n.file = sink_file AND n.line >= lo AND n.line <= hi
    RETURN n
  UNION
    WITH sink_file, lo, hi
    MATCH (n:Operation {graph_name: $graph_name}) WHERE n.file = sink_file AND n.line >= lo AND n.line <= hi
    RETURN n
  UNION
    WITH sink_file, lo, hi
    MATCH (n:Variable {graph_name: $graph_name}) WHERE n.file = sink_file AND n.line >= lo AND n.line <= hi
    RETURN n
}
RETURN collect(DISTINCT { type: labels(n)[0], text: coalesce(n.compressed_text, ''), init: coalesce(n.initializer, n.initialization, ''), args: coalesce(n.arguments, ''), name: coalesce(n.name, ''), line: n.line, var_type: coalesce(n.variable_type, ''), file: coalesce(n.source_file, n.file, '') }) AS neighbors,
       func.parameters AS func_parameters,
       func.line AS func_line
"""


def _get_env_or_default(name: str, default: Optional[str] = None) -> Optional[str]:
    value = os.environ.get(name)
    if value is not None and value.strip() != "":
        return value.strip()
    return default


def build_driver(
    uri: Optional[str] = None,
    user: Optional[str] = None,
    password: Optional[str] = None,
):
    uri = uri or _get_env_or_default("NEO4J_URI", "bolt://localhost:7687")
    user = user or _get_env_or_default("NEO4J_USER", "neo4j")
    password = password or "12345678"
    return GraphDatabase.driver(uri, auth=(user, password))


def _node_to_dict(node) -> Dict[str, Any]:
    if node is None:
        return {}
    d = {k: node[k] for k in node.keys()} if hasattr(node, "keys") else dict(node)
    if hasattr(node, "labels"):
        d["_labels"] = list(node.labels)
    return d


def _safe_file_component(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", (text or "").strip()).strip("_") or "unknown"


def _path_row_from_record(record) -> Dict[str, Any]:
    c_node = record["c"]
    sink_node = record["sink"]
    path = record["p"]
    path_nodes = [_node_to_dict(n) for n in path.nodes] if path else []
    path_rels = [
        {
            "type": r.type,
            "start_node_id": r.start_node.get("id") if r.start_node else None,
            "end_node_id": r.end_node.get("id") if r.end_node else None,
        }
        for r in (path.relationships if path else [])
    ]
    return {
        "config": _node_to_dict(c_node),
        "sink": _node_to_dict(sink_node),
        "path_node_count": len(path_nodes),
        "path_rel_count": len(path_rels),
        "path_nodes": path_nodes,
        "path_rels": path_rels,
    }


def _rel_connects_nodes(
    rel: Dict[str, Any], id_a: Optional[str], id_b: Optional[str]
) -> bool:
    if not rel or id_a is None or id_b is None:
        return False
    s, e = rel.get("start_node_id"), rel.get("end_node_id")
    return (s == id_a and e == id_b) or (s == id_b and e == id_a)


def _is_spurious_stmt_func_backward_op(row: Dict[str, Any]) -> bool:
    """
    Drop paths that only link through one Function: ConfigBranch or Statement into F, then to a
    sink Operation via CALLS/CONTAINED_IN from F. ConfigBranch same file: shortest paths only
    (three rels / four nodes), or any length when sink line is strictly above branch line.
    Statement: dropped when sink line is strictly above anchor line.
    Operation triples: second loop, backward line only.
    """
    nodes = row.get("path_nodes") or []
    rels = row.get("path_rels") or []
    if len(rels) < 2 or len(nodes) != len(rels) + 1:
        return False
    for i in range(len(rels) - 1):
        if i + 2 >= len(nodes):
            continue
        anchor = nodes[i]
        func = nodes[i + 1]
        op = nodes[i + 2]
        labels_a = anchor.get("_labels") or []
        if "Statement" not in labels_a and "ConfigBranch" not in labels_a:
            continue
        if "Function" not in (func.get("_labels") or []):
            continue
        if "Operation" not in (op.get("_labels") or []):
            continue
        aid = anchor.get("id")
        fid = func.get("id")
        oid = op.get("id")
        r0, r1 = rels[i], rels[i + 1]
        if (r0 or {}).get("type") != "CONTAINED_IN":
            continue
        if not _rel_connects_nodes(r0, aid, fid):
            continue
        t1 = (r1 or {}).get("type")
        if t1 == "CALLS":
            if not _rel_connects_nodes(r1, fid, oid):
                continue
        elif t1 == "CONTAINED_IN":
            if not _rel_connects_nodes(r1, fid, oid):
                continue
        else:
            continue
        af = (anchor.get("file") or "").strip()
        of = (op.get("file") or "").strip()
        if not af or af != of:
            continue
        al = int(anchor.get("line") or 0)
        ol = int(op.get("line") or 0)
        if "ConfigBranch" in labels_a:
            if len(rels) == 3:
                return True
            if al > 0 and ol > 0 and ol < al:
                return True
            continue
        if "Statement" in labels_a and al > 0 and ol > 0 and ol < al:
            return True
    for i in range(len(rels) - 1):
        if i + 2 >= len(nodes):
            continue
        op_a = nodes[i]
        func = nodes[i + 1]
        op_b = nodes[i + 2]
        if "Operation" not in (op_a.get("_labels") or []):
            continue
        if "Function" not in (func.get("_labels") or []):
            continue
        if "Operation" not in (op_b.get("_labels") or []):
            continue
        r0, r1 = rels[i], rels[i + 1]
        t0 = (r0 or {}).get("type")
        t1 = (r1 or {}).get("type")
        if t0 not in ("CALLS", "CONTAINED_IN") or t1 not in ("CALLS", "CONTAINED_IN"):
            continue
        fid = func.get("id")
        if not _rel_connects_nodes(r0, fid, op_a.get("id")):
            continue
        if not _rel_connects_nodes(r1, fid, op_b.get("id")):
            continue
        fa = (op_a.get("file") or "").strip()
        fb = (op_b.get("file") or "").strip()
        if not fa or fa != fb:
            continue
        la = int(op_a.get("line") or 0)
        lb = int(op_b.get("line") or 0)
        if la > 0 and lb > 0 and lb < la:
            return True
    return False


_STMT_TYPES_CONTROL_BRANCH = frozenset({"if", "for", "while", "switch"})


def _graph_has_control_statement_between_lines(
    session,
    graph_name: str,
    func_id: str,
    file_path: str,
    line_a: int,
    line_b: int,
) -> bool:
    if not func_id or not file_path or line_a <= 0 or line_b <= 0 or line_b <= line_a:
        return False
    try:
        rec = session.run(
            """
            MATCH (f:Function {graph_name: $g, id: $fid})
            WHERE f.file = $file
            WITH f, f.line AS f0, coalesce(f.end_line, f.line) AS f1
            MATCH (s:Statement {graph_name: $g, file: $file})
            WHERE s.line > $la AND s.line < $lb
              AND s.line >= f0 AND s.line <= f1
              AND s.statement_type IN $types
            RETURN true AS hit
            LIMIT 1
            """,
            {
                "g": graph_name,
                "fid": func_id,
                "file": file_path,
                "la": int(line_a),
                "lb": int(line_b),
                "types": list(_STMT_TYPES_CONTROL_BRANCH),
            },
        ).single()
        return bool(rec and rec.get("hit"))
    except Exception:
        return False


def _is_spurious_dual_calls_skipping_control(
    row: Dict[str, Any],
    session,
    graph_name: str,
    cache: Dict[Tuple[str, str, str, int, int], bool],
) -> bool:
    """
    Same Function links two Operations (CALLS and/or CONTAINED_IN), sink line after first op line,
    but a control Statement (if/for/while/switch) lies between those lines in the same function.
    """
    nodes = row.get("path_nodes") or []
    rels = row.get("path_rels") or []
    if len(rels) < 2 or len(nodes) != len(rels) + 1:
        return False
    for i in range(len(rels) - 1):
        if i + 2 >= len(nodes):
            continue
        op_a = nodes[i]
        func = nodes[i + 1]
        op_b = nodes[i + 2]
        if "Operation" not in (op_a.get("_labels") or []):
            continue
        if "Function" not in (func.get("_labels") or []):
            continue
        if "Operation" not in (op_b.get("_labels") or []):
            continue
        r0, r1 = rels[i], rels[i + 1]
        t0 = (r0 or {}).get("type")
        t1 = (r1 or {}).get("type")
        if t0 not in ("CALLS", "CONTAINED_IN") or t1 not in ("CALLS", "CONTAINED_IN"):
            continue
        fid = func.get("id")
        if not _rel_connects_nodes(r0, fid, op_a.get("id")):
            continue
        if not _rel_connects_nodes(r1, fid, op_b.get("id")):
            continue
        fa = (op_a.get("file") or "").strip()
        fb = (op_b.get("file") or "").strip()
        if not fa or fa != fb:
            continue
        la = int(op_a.get("line") or 0)
        lb = int(op_b.get("line") or 0)
        if la <= 0 or lb <= 0 or lb <= la:
            continue
        key = (graph_name, fid or "", fa, la, lb)
        if key not in cache:
            cache[key] = _graph_has_control_statement_between_lines(
                session, graph_name, fid or "", fa, la, lb
            )
        if cache[key]:
            return True
    return False


def _violates_operation_hop_whitelist(row: Dict[str, Any]) -> bool:
    """
    For non-sink Operation nodes in the path, only allow:
    - Operation -> Function via CONTAINED_IN
    - Operation -> Variable via RESULT_FLOWS_TO, then Variable -> ... via DATA_FLOW
    - Operation -> Variable via DATA_FLOW (callee_param_inflow: call site -> callee parameter)
    """
    nodes = row.get("path_nodes") or []
    rels = row.get("path_rels") or []
    if len(rels) < 1 or len(nodes) != len(rels) + 1:
        return False
    for i in range(len(rels)):
        if i >= len(nodes) - 1:
            break
        cur = nodes[i]
        nxt = nodes[i + 1]
        if "Operation" not in (cur.get("_labels") or []):
            continue
        if i == len(nodes) - 1:
            continue
        rel_t = (rels[i] or {}).get("type")
        nxt_labels = set(nxt.get("_labels") or [])
        allowed_to_function = rel_t == "CONTAINED_IN" and "Function" in nxt_labels
        allowed_to_var_result = rel_t == "RESULT_FLOWS_TO" and "Variable" in nxt_labels
        allowed_to_var_param = rel_t == "DATA_FLOW" and "Variable" in nxt_labels
        if not (allowed_to_function or allowed_to_var_result or allowed_to_var_param):
            return True
        if allowed_to_var_result and (i + 1) < len(rels):
            next_rel_t = (rels[i + 1] or {}).get("type")
            if next_rel_t != "DATA_FLOW":
                return True
        if allowed_to_var_param and (i + 1) < len(rels):
            next_rel_t = (rels[i + 1] or {}).get("type")
            if next_rel_t not in ("USES", "DATA_FLOW", "RESULT_FLOWS_TO"):
                return True
    return False


def _should_drop_spurious_path_row(
    row: Dict[str, Any],
    session,
    graph_name: str,
    ctrl_gap_cache: Dict[Tuple[str, str, str, int, int], bool],
) -> bool:
    """
    Drop paths with backward edges or known spurious patterns.
    USES(read) O->V and cross-file INSTANCE_OF shadowing are handled by pipeline
    (step6 only creates forward USES(used_by) V->O/S, and _resolve_type_targets
    returns local types first).
    """
    nodes = row.get("path_nodes") or []
    rels = row.get("path_rels") or []
    if len(nodes) == len(rels) + 1 and rels:
        for i, rel in enumerate(rels):
            nid_a = (nodes[i] or {}).get("id")
            nid_b = (nodes[i + 1] or {}).get("id")
            if not nid_a or not nid_b:
                continue
            if (rel or {}).get("start_node_id") != nid_a or (rel or {}).get("end_node_id") != nid_b:
                return True
    if _is_spurious_stmt_func_backward_op(row):
        return True
    return _is_spurious_dual_calls_skipping_control(row, session, graph_name, ctrl_gap_cache)


def run_config_to_sink_query(
    session,
    graph_name: str,
    sink_type: str,
    max_hops: int,
    value_types: List[str],
    file_prefix: Optional[str],
    limit: Optional[int],
    per_config_output_dir: Optional[Path] = None,
    query_mode: str = "single",
    first_edge: str = "AFFECTS",
) -> List[Dict[str, Any]]:
    """
    Run config→sink query with the first hop fixed to one cross-layer edge type
    (AFFECTS for value propagation, CONTROLS for configuration gating). Everything
    after that first edge — traversal, spurious-path filtering, dedup — is identical
    for both, so the two edge types are evaluated by the same procedure.
    query_mode: per_config (one query per ConfigParam) or single (one query for all configs).
    Returns list of { config, sink, path_nodes, path_rels, ... }.
    """
    trailing_hops = max(0, int(max_hops) - 1)

    if query_mode == "single":
        print("Discovery query: single batch (all configs in one query)")
        cypher = f"""
        MATCH (c:ConfigParam {{graph_name: $graph_name}})
        MATCH (sink:Operation {{graph_name: $graph_name, operation_type: $sink_type}})
        """
        if file_prefix:
            cypher += "WHERE sink.file STARTS WITH $file_prefix\n"
        cypher += f"""
        MATCH p = (c)-[:{first_edge}]->()-[*0..{trailing_hops}]-(sink)
        RETURN c, sink, p
        """
        if limit is not None and int(limit) > 0:
            cypher += "\nLIMIT $limit"
        params: Dict[str, Any] = {"graph_name": graph_name, "sink_type": sink_type}
        if file_prefix:
            params["file_prefix"] = file_prefix
        if limit is not None and int(limit) > 0:
            params["limit"] = int(limit)
        rows: List[Dict[str, Any]] = []
        ctrl_gap_cache: Dict[Tuple[str, str, str, int, int], bool] = {}
        timer_start = time.perf_counter()
        next_timer_at = timer_start + 60.0
        result = session.run(cypher, params)
        for record in result:
            row = _path_row_from_record(record)
            if _should_drop_spurious_path_row(
                row, session, graph_name, ctrl_gap_cache
            ):
                continue
            rows.append(row)
            now = time.perf_counter()
            if now >= next_timer_at:
                elapsed = round(now - timer_start, 2)
                current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(
                    f"[timer {current_time}] discovery query running {elapsed}s | "
                    f"rows_collected={len(rows)}"
                )
                next_timer_at = now + 60.0
        print(f"Discovery query done: {len(rows)} path rows.")
        return rows

    config_names = [
        r["config_name"]
        for r in session.run(
            """
            MATCH (c:ConfigParam {graph_name: $graph_name})
            RETURN c.name AS config_name
            ORDER BY config_name ASC
            """,
            {"graph_name": graph_name},
        )
        if r.get("config_name")
    ]
    total_configs = len(config_names)

    print(f"Discovery query: running per-config scan ({total_configs} configs)")
    rows: List[Dict[str, Any]] = []
    ctrl_gap_cache: Dict[Tuple[str, str, str, int, int], bool] = {}
    timer_start = time.perf_counter()
    next_timer_at = timer_start + 60.0
    for idx, config_name in enumerate(config_names, start=1):
        print(f"[config {idx}/{total_configs}] start: {config_name}")
        remaining = None
        if limit is not None and int(limit) > 0:
            remaining = int(limit) - len(rows)
            if remaining <= 0:
                break

        cypher = f"""
        MATCH (c:ConfigParam {{graph_name: $graph_name, name: $config_name}})
        MATCH (sink:Operation {{graph_name: $graph_name, operation_type: $sink_type}})
        """
        if file_prefix:
            cypher += "WHERE sink.file STARTS WITH $file_prefix\n"
        cypher += f"""
        MATCH p = (c)-[:{first_edge}]->()-[*0..{trailing_hops}]-(sink)
        RETURN c, sink, p, length(p) AS hops
        """
        if remaining is not None:
            cypher += "\nLIMIT $limit"

        params: Dict[str, Any] = {
            "graph_name": graph_name,
            "config_name": config_name,
            "sink_type": sink_type,
        }
        if file_prefix:
            params["file_prefix"] = file_prefix
        if remaining is not None:
            params["limit"] = int(remaining)

        result = session.run(cypher, params)
        config_rows: List[Dict[str, Any]] = []
        for record in result:
            row = _path_row_from_record(record)
            if _should_drop_spurious_path_row(
                row, session, graph_name, ctrl_gap_cache
            ):
                continue
            config_rows.append(row)
        rows.extend(config_rows)

        if per_config_output_dir is not None:
            per_config_output_dir.mkdir(parents=True, exist_ok=True)
            cfg_file = per_config_output_dir / f"{idx:05d}_{_safe_file_component(config_name)}.json"
            with open(cfg_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "config_name": config_name,
                        "graph_name": graph_name,
                        "sink_type": sink_type,
                        "max_hops": max_hops,
                        "row_count": len(config_rows),
                        "rows": config_rows,
                    },
                    f,
                    indent=2,
                    ensure_ascii=False,
                )
            print(f"[config {idx}/{total_configs}] done: {config_name} | rows={len(config_rows)} | file={cfg_file}")
        else:
            print(f"[config {idx}/{total_configs}] done: {config_name} | rows={len(config_rows)}")

        now = time.perf_counter()
        if now >= next_timer_at:
            elapsed = round(now - timer_start, 2)
            current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"[timer {current_time}] discovery query running {elapsed}s | "
                f"configs={idx}/{total_configs} | rows_collected={len(rows)}"
            )
            next_timer_at = now + 60.0
    print(f"Discovery query done: {len(rows)} path rows.")
    return rows


def build_raw_candidates(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Deduplicate by (config_name, sink_id, path_rel_count) so we keep one row per
    (config, sink, hop). Ensures hop1, hop2, hop3 each get rows when paths exist.
    """
    seen: Set[Tuple[Optional[str], Optional[str], Any]] = set()
    candidates: List[Dict[str, Any]] = []
    for r in rows:
        config = r.get("config") or {}
        sink = r.get("sink") or {}
        config_name = config.get("name")
        sink_id = sink.get("id")
        hop = r.get("path_rel_count")
        key = (config_name, sink_id, hop)
        if key in seen:
            continue
        seen.add(key)
        candidates.append(dict(r))
    return candidates


def _make_id(file_path: Optional[str], line: Any) -> str:
    line = int(line) if line is not None else 0
    return f"{file_path or ''}:{line}"


def _norm_rel_path(p: str) -> str:
    if not p:
        return ""
    s = p.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _rel_path_suffix_match(path_a: str, path_b: str) -> bool:
    s = _norm_rel_path(path_a)
    t = _norm_rel_path(path_b)
    if not s and not t:
        return True
    if not s or not t:
        return False
    if s == t:
        return True
    if s.endswith("/" + t):
        return True
    if t.endswith("/" + s):
        return True
    return False


def _parse_sink_file_line_name(text: Any) -> Tuple[str, int]:
    value = str(text or "").strip()
    if not value:
        return "", 0
    if ":" not in value:
        return value, 0
    file_part, _, rest = value.rpartition(":")
    if ":" in file_part:
        file_part, _, maybe_line = file_part.rpartition(":")
        try:
            return file_part, int(maybe_line)
        except (TypeError, ValueError):
            try:
                return file_part, int(rest)
            except (TypeError, ValueError):
                return file_part, 0
    try:
        return file_part, int(rest)
    except (TypeError, ValueError):
        return file_part, 0


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def load_ground_truth_entries(path: Path) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    if not path.exists():
        return entries
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw_entries = data.get("entries") or []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            sink_name = entry.get("sink_file_line_name")
            sink_file, sink_line = _parse_sink_file_line_name(sink_name)
            config_name = str(entry.get("config_name") or "")
            path_node = entry.get("path_node")
            entries.append(
                {
                    "ground_truth": str(entry.get("ground_truth") or "pending"),
                    "correctness": bool(entry.get("correctness") is True),
                    "config_name": config_name,
                    "sink_file": sink_file,
                    "sink_line": int(sink_line),
                    "sink_file_line_name": str(sink_name or ""),
                    "path_node_canonical": _canonical_json(path_node),
                }
            )
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        return []
    return entries


def filter_candidates_by_ground_truth_entries(
    candidates: List[Dict[str, Any]], gt_entries: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """
    Keep discovery rows whose (config_name, sink file, sink line) appears in ground_truth entries.
    """
    if not gt_entries:
        return list(candidates)
    out: List[Dict[str, Any]] = []
    for c in candidates:
        cfg = str((c.get("config") or {}).get("name") or "")
        sink = c.get("sink") or {}
        sf = str(sink.get("file") or "")
        try:
            sl = int(sink.get("line") or 0)
        except (TypeError, ValueError):
            sl = 0
        if not cfg or not sf or not sl:
            continue
        for e in gt_entries:
            if not isinstance(e, dict):
                continue
            if str(e.get("config_name") or "") != cfg:
                continue
            if int(e.get("sink_line") or 0) != sl:
                continue
            ef = str(e.get("sink_file") or "")
            if _rel_path_suffix_match(ef, sf):
                out.append(c)
                break
    return out


def dedupe_candidates_min_hop_per_config_sink(
    candidates: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    One row per (config_name, sink file, sink line), preferring the smallest path_rel_count.
    """
    best: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    for c in candidates:
        cfg = str((c.get("config") or {}).get("name") or "")
        sink = c.get("sink") or {}
        sf = _norm_rel_path(str(sink.get("file") or ""))
        try:
            sl = int(sink.get("line") or 0)
        except (TypeError, ValueError):
            sl = 0
        if not cfg or not sf or not sl:
            continue
        key = (cfg, sf, sl)
        hop = int(c.get("path_rel_count") or 999)
        prev = best.get(key)
        if prev is None or hop < int(prev.get("path_rel_count") or 999):
            best[key] = c
    return list(best.values())


def _find_ground_truth_by_sink_file_line(
    sink_file: str,
    sink_line: int,
    gt_entries: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    candidates: List[Tuple[int, Dict[str, Any]]] = []
    for entry in gt_entries:
        if int(entry.get("sink_line") or 0) != sink_line:
            continue
        entry_file = str(entry.get("sink_file") or "")
        if not _rel_path_suffix_match(sink_file, entry_file):
            continue
        candidates.append((len(_norm_rel_path(entry_file)), entry))
    if not candidates:
        return None
    candidates.sort(key=lambda x: -x[0])
    return candidates[0][1]


def _find_correctness_full_match(
    config_name: str,
    sink_file: str,
    sink_line: int,
    path_nodes: Any,
    gt_entries: List[Dict[str, Any]],
) -> Optional[bool]:
    path_node_canonical = _canonical_json(path_nodes)
    candidates: List[Tuple[int, bool]] = []
    for entry in gt_entries:
        if str(entry.get("config_name") or "") != config_name:
            continue
        if int(entry.get("sink_line") or 0) != sink_line:
            continue
        entry_file = str(entry.get("sink_file") or "")
        if not _rel_path_suffix_match(sink_file, entry_file):
            continue
        if str(entry.get("path_node_canonical") or "") != path_node_canonical:
            continue
        candidates.append((len(_norm_rel_path(entry_file)), bool(entry.get("correctness") is True)))
    if not candidates:
        return None
    candidates.sort(key=lambda x: -x[0])
    return candidates[0][1]


def compute_accuracy_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Rows must have triage (prediction from sanitizer: safe/vuln) and ground_truth (from db.json).
    Accuracy is over rows where ground_truth in ("safe", "vuln"). Returns counts and accuracy.

    Confusion matrix (positive class = vulnerable): triage/pred vuln means no sanitizer matched;
    triage safe means sanitizer classified as safe. TP/FP/TN/FN are only over labeled rows.
    """

    def _norm_label(value: Any) -> str:
        s = (value or "").strip().lower()
        if s.startswith("vuln"):
            return "vuln"
        if s.startswith("safe"):
            return "safe"
        return "pending"

    labeled = [r for r in rows if _norm_label(r.get("ground_truth")) in ("safe", "vuln")]
    n_labeled = len(labeled)
    if n_labeled == 0:
        return {
            "labeled_count": 0,
            "correct": 0,
            "accuracy": None,
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
            "precision_vuln": None,
            "recall_vuln": None,
        }
    correct = 0
    tp = fp = tn = fn = 0
    for r in labeled:
        gt = _norm_label(r.get("ground_truth"))
        pred = _norm_label(r.get("triage"))
        if gt in ("safe", "vuln") and pred == gt:
            correct += 1
        if gt == "vuln" and pred == "vuln":
            tp += 1
        elif gt == "safe" and pred == "vuln":
            fp += 1
        elif gt == "safe" and pred == "safe":
            tn += 1
        elif gt == "vuln" and pred == "safe":
            fn += 1
    pr_denom = tp + fp
    rc_denom = tp + fn
    precision_vuln = round(tp / pr_denom, 4) if pr_denom else None
    recall_vuln = round(tp / rc_denom, 4) if rc_denom else None
    return {
        "labeled_count": n_labeled,
        "correct": correct,
        "accuracy": round(correct / n_labeled, 4) if n_labeled else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision_vuln": precision_vuln,
        "recall_vuln": recall_vuln,
    }


def parse_sanitizer_ablation_spec(spec: str) -> List[Tuple[str, Optional[FrozenSet[str]]]]:
    """
    Parse scenarios for --sanitizer-ablation-spec.
    Semicolon-separated items; each NAME=* (all patterns) or NAME=P1,P2 (subset of pattern ids).
    """
    known = frozenset(COPY_SINK_REPORT_PATTERN_ORDER)
    out: List[Tuple[str, Optional[FrozenSet[str]]]] = []
    for part in spec.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        label, rhs = part.split("=", 1)
        label = label.strip()
        rhs = rhs.strip()
        if not label:
            continue
        if rhs == "*":
            out.append((label, None))
            continue
        pats = frozenset(p.strip() for p in rhs.split(",") if p.strip())
        unknown = sorted(pats - known)
        if unknown:
            raise SystemExit(
                f"--sanitizer-ablation-spec: unknown pattern id(s) {unknown}; "
                f"expected subset of {sorted(known)}"
            )
        if not pats:
            raise SystemExit(f"--sanitizer-ablation-spec: empty pattern list for label {label!r}")
        out.append((label, pats))
    if not out:
        raise SystemExit("--sanitizer-ablation-spec: no valid scenarios after parse")
    return out


def build_sanitizer_ablation_disabled_scenarios() -> List[Tuple[str, Optional[FrozenSet[str]]]]:
    """
    CCS-style leave-one-out: all patterns, each all-Pk (disable pattern at index k), then none.
    Labels all-Pk use COPY_SINK_PATTERN_P_INDEX (same as per_pattern_stats p_index).
    """
    order = list(COPY_SINK_REPORT_PATTERN_ORDER)
    full = frozenset(order)
    out: List[Tuple[str, Optional[FrozenSet[str]]]] = [("all", None)]
    for pat in sorted(order, key=lambda p: COPY_SINK_PATTERN_P_INDEX.get(p, 99)):
        idx = COPY_SINK_PATTERN_P_INDEX[pat]
        out.append((f"all-P{idx}", frozenset(full - {pat})))
    out.append(("none", frozenset()))
    return out


def _pattern_id_for_p_index(idx: int) -> Optional[str]:
    for pid, j in COPY_SINK_PATTERN_P_INDEX.items():
        if j == idx:
            return pid
    return None


def _disabled_meta_for_scenario(label: str) -> Tuple[Optional[int], Optional[str]]:
    if label == "all" or label == "none":
        return None, None
    prefix = "all-P"
    if not label.startswith(prefix):
        return None, None
    rest = label[len(prefix) :].strip()
    if not rest.isdigit():
        return None, None
    k = int(rest)
    return k, _pattern_id_for_p_index(k)


def compute_sanitizer_ablation_disabled_table(
    rows: Sequence[Dict[str, Any]],
    scenario_labels: Sequence[str],
    graph_name: str,
    hop: int,
) -> List[Dict[str, Any]]:
    n = len(rows)
    table: List[Dict[str, Any]] = []
    for label in scenario_labels:
        safe_rows = sum(1 for r in rows if (r.get("_ablation_disabled") or {}).get(label))
        unsafe_rows = n - safe_rows
        triage_reduction = round(safe_rows / n, 6) if n else None
        saved_triage = [r.get("triage") for r in rows]
        for r in rows:
            r["triage"] = "safe" if (r.get("_ablation_disabled") or {}).get(label) else "vuln"
        m = compute_accuracy_metrics(rows)
        for r, t in zip(rows, saved_triage):
            r["triage"] = t
        p_idx, pat_id = _disabled_meta_for_scenario(label)
        table.append(
            {
                "graph_name": graph_name,
                "hop": hop,
                "scenario": label,
                "disabled_p_index": p_idx,
                "disabled_pattern": pat_id,
                "safe_rows": safe_rows,
                "unsafe_rows": unsafe_rows,
                "recall_vuln": m["recall_vuln"],
                "triage_reduction": triage_reduction,
            }
        )
    safe_all = sum(1 for r in rows if (r.get("_ablation_disabled") or {}).get("all"))
    for row in table:
        row["safe_rows_delta_vs_all"] = int(safe_all) - int(row["safe_rows"])
    return table


def compute_sanitizer_ablation_disabled_table_total(
    rows: Sequence[Dict[str, Any]],
    scenario_labels: Sequence[str],
    graph_name: str,
) -> List[Dict[str, Any]]:
    n = len(rows)
    table: List[Dict[str, Any]] = []
    for label in scenario_labels:
        safe_rows = sum(1 for r in rows if (r.get("_ablation_disabled") or {}).get(label))
        unsafe_rows = n - safe_rows
        triage_reduction = round(safe_rows / n, 6) if n else None
        saved_triage = [r.get("triage") for r in rows]
        for r in rows:
            r["triage"] = "safe" if (r.get("_ablation_disabled") or {}).get(label) else "vuln"
        m = compute_accuracy_metrics(rows)
        for r, t in zip(rows, saved_triage):
            r["triage"] = t
        p_idx, pat_id = _disabled_meta_for_scenario(label)
        table.append(
            {
                "graph_name": graph_name,
                "scenario": label,
                "disabled_p_index": p_idx,
                "disabled_pattern": pat_id,
                "safe_rows": safe_rows,
                "unsafe_rows": unsafe_rows,
                "recall_vuln": m["recall_vuln"],
                "triage_reduction": triage_reduction,
            }
        )
    safe_all = sum(1 for r in rows if (r.get("_ablation_disabled") or {}).get("all"))
    for row in table:
        row["safe_rows_delta_vs_all"] = int(safe_all) - int(row["safe_rows"])
    return table


def compute_sanitizer_ablation_table(
    rows: Sequence[Dict[str, Any]],
    scenario_labels: Sequence[str],
    graph_name: str,
    hop: int,
) -> List[Dict[str, Any]]:
    """
    Rows must carry _ablation[label] -> pattern id or None (vuln). ground_truth must be set.
    recall_vuln from compute_accuracy_metrics; triage_reduction = safe_rows / total_rows.
    """
    n = len(rows)
    table: List[Dict[str, Any]] = []
    for label in scenario_labels:
        safe_rows = sum(1 for r in rows if (r.get("_ablation") or {}).get(label))
        unsafe_rows = n - safe_rows
        triage_reduction = round(safe_rows / n, 6) if n else None
        saved_triage = [r.get("triage") for r in rows]
        for r in rows:
            r["triage"] = "safe" if (r.get("_ablation") or {}).get(label) else "vuln"
        m = compute_accuracy_metrics(rows)
        for r, t in zip(rows, saved_triage):
            r["triage"] = t
        table.append(
            {
                "graph_name": graph_name,
                "hop": hop,
                "scenario": label,
                "safe_rows": safe_rows,
                "unsafe_rows": unsafe_rows,
                "recall_vuln": m["recall_vuln"],
                "triage_reduction": triage_reduction,
            }
        )
    return table


def compute_sanitizer_ablation_table_total(
    rows: Sequence[Dict[str, Any]],
    scenario_labels: Sequence[str],
    graph_name: str,
) -> List[Dict[str, Any]]:
    n = len(rows)
    table: List[Dict[str, Any]] = []
    for label in scenario_labels:
        safe_rows = sum(1 for r in rows if (r.get("_ablation") or {}).get(label))
        unsafe_rows = n - safe_rows
        triage_reduction = round(safe_rows / n, 6) if n else None
        saved_triage = [r.get("triage") for r in rows]
        for r in rows:
            r["triage"] = "safe" if (r.get("_ablation") or {}).get(label) else "vuln"
        m = compute_accuracy_metrics(rows)
        for r, t in zip(rows, saved_triage):
            r["triage"] = t
        table.append(
            {
                "graph_name": graph_name,
                "scenario": label,
                "safe_rows": safe_rows,
                "unsafe_rows": unsafe_rows,
                "recall_vuln": m["recall_vuln"],
                "triage_reduction": triage_reduction,
            }
        )
    return table


def fill_ground_truth_from_json(
    rows: List[Dict[str, Any]], ground_truth_path: Optional[Path] = None
) -> None:
    """
    Mutate each row:
    - row["ground_truth"]: from ground_truth.json when sink file+line matches; otherwise pending
    - row["correctness"]: from ground_truth.json when config + sink file+line + path_node matches; otherwise false
    - row["triage"]: prediction from sanitizer (safe if has sanitizer else vuln)
    """
    gt_entries = load_ground_truth_entries(ground_truth_path or GROUND_TRUTH_JSON_PATH)
    for row in rows:
        sink = row.get("sink") or {}
        config = row.get("config") or {}
        sink_file = str(sink.get("file") or "")
        try:
            sink_line = int(sink.get("line") or 0)
        except (TypeError, ValueError):
            sink_line = 0
        gt_match = _find_ground_truth_by_sink_file_line(sink_file, sink_line, gt_entries)
        if gt_match is None:
            row["ground_truth"] = "pending"
            row["correctness"] = False
        else:
            row["ground_truth"] = gt_match.get("ground_truth") or "pending"
            full_match_correctness = _find_correctness_full_match(
                config_name=str(config.get("name") or ""),
                sink_file=sink_file,
                sink_line=sink_line,
                path_nodes=row.get("path_nodes") or [],
                gt_entries=gt_entries,
            )
            row["correctness"] = bool(full_match_correctness is True)
        row["triage"] = "safe" if row.get("sanitizer") else "vuln"


STRLEN_MACRO_RE = re.compile(r"strlen\s*\(\s*([A-Z][A-Z0-9_]*)\s*\)", re.IGNORECASE)


def _strlen_macro(len_arg: str) -> Optional[str]:
    """
    If len_arg is strlen(MACRO), return MACRO; else None.
    """
    if not len_arg or not len_arg.strip():
        return None
    m = STRLEN_MACRO_RE.match(len_arg.strip())
    return m.group(1) if m else None


def _is_macro_like(s: str) -> bool:
    if not s or not s.strip():
        return False
    s = s.strip()
    return s[0].isupper() and all(c.isupper() or c.isdigit() or c == "_" for c in s)


def row_with_key_order(row: Dict[str, Any]) -> Dict[str, Any]:
    """
    Return row dict with keys ordered: triage (from P), ground_truth (from db), sanitizer, ...
    """
    return {
        "triage": row.get("triage", "vuln"),
        "ground_truth": row.get("ground_truth", "pending"),
        "correctness": row.get("correctness", False),
        "sanitizer": row.get("sanitizer"),
        "sanitizer_node": row.get("sanitizer_node"),
        "sanitizer_evidence": row.get("sanitizer_evidence"),
        "config": row.get("config"),
        "sink": row.get("sink"),
        "dst_def_node": row.get("dst_def_node"),
        "len_def_node": row.get("len_def_node"),
        "len_source": row.get("len_source"),
        "len_macro_name": row.get("len_macro_name"),
        "path_node_count": row.get("path_node_count"),
        "path_rel_count": row.get("path_rel_count"),
        "path_nodes": row.get("path_nodes"),
        "path_rels": row.get("path_rels"),
    }


def load_test_case(path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def build_hop_signature(by_hop: Dict[int, List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    signature: Dict[str, Dict[str, Any]] = {}
    for hop, rows in by_hop.items():
        sink_ids: List[str] = []
        sink_file_lines: List[Tuple[str, int]] = []
        for row in rows:
            sink = row.get("sink") or {}
            sink_id = sink.get("id")
            sink_file = str(sink.get("file") or "")
            sink_line = int(sink.get("line") or 0)
            if sink_id and sink_id not in sink_ids:
                sink_ids.append(sink_id)
            pair = (sink_file, sink_line)
            if sink_file and pair not in sink_file_lines:
                sink_file_lines.append(pair)
        signature[str(hop)] = {
            "row_count": len(rows),
            "sink_ids": sorted(sink_ids),
            "sink_file_lines": sorted(sink_file_lines),
        }
    return signature


def _parse_sink_reference(ref: str) -> Tuple[str, int]:
    text = (ref or "").strip()
    m = re.match(r"^O:(.*):(\d+):[^:]*$", text)
    if m:
        return m.group(1), int(m.group(2))
    m = re.match(r"^(.*):(\d+)$", text)
    if m:
        return m.group(1), int(m.group(2))
    return text, 0


def _file_suffix_match(expected_file: str, actual_file: str) -> bool:
    e = (expected_file or "").strip()
    a = (actual_file or "").strip()
    if not e or not a:
        return False
    return a.endswith(e) or e.endswith(a)


def validate_test_case(
    test_case: Dict[str, Any],
    graph_name: str,
    sink_type: str,
    max_hops: int,
    raw_candidate_count: int,
    all_candidates: List[Dict[str, Any]],
    by_hop: Dict[int, List[Dict[str, Any]]],
) -> List[str]:
    errors: List[str] = []
    meta = test_case.get("meta") or {}
    expected = test_case.get("expected") or {}
    if meta.get("graph_name") and meta.get("graph_name") != graph_name:
        errors.append(f"graph_name mismatch: expected {meta.get('graph_name')}, got {graph_name}")
    if meta.get("sink_type") and meta.get("sink_type") != sink_type:
        errors.append(f"sink_type mismatch: expected {meta.get('sink_type')}, got {sink_type}")
    count = expected.get("count")
    if count is not None and len(all_candidates) < int(count):
        errors.append(f"count too small: expected >= {count}, got {len(all_candidates)}")
    required_file_lines = list(expected.get("required_file_lines") or [])
    actual_file_lines: List[Tuple[str, int]] = []
    for row in all_candidates:
        sink = row.get("sink") or {}
        sink_file = str(sink.get("file") or "")
        sink_line = int(sink.get("line") or 0)
        pair = (sink_file, sink_line)
        if sink_file and pair not in actual_file_lines:
            actual_file_lines.append(pair)
    missing_file_lines: List[str] = []
    for required_ref in required_file_lines:
        req_file, req_line = _parse_sink_reference(required_ref)
        matched = any(_file_suffix_match(req_file, act_file) and req_line == act_line for act_file, act_line in actual_file_lines)
        if not matched:
            missing_file_lines.append(required_ref)
    if missing_file_lines:
        errors.append(f"missing required file:line (suffix+line match): {missing_file_lines}")
    forbidden_file_lines = list(expected.get("forbidden_file_lines") or [])
    found_forbidden: List[str] = []
    for forbidden_ref in forbidden_file_lines:
        fb_file, fb_line = _parse_sink_reference(forbidden_ref)
        matched = any(_file_suffix_match(fb_file, act_file) and fb_line == act_line for act_file, act_line in actual_file_lines)
        if matched:
            found_forbidden.append(forbidden_ref)
    if found_forbidden:
        errors.append(f"forbidden file:line found in results (false positives): {found_forbidden}")
    return errors


def validate_ground_truth(
    all_candidates: List[Dict[str, Any]],
    ground_truth_path: Optional[Path] = None,
) -> List[str]:
    """
    Validate that every entry with correctness=true in ground_truth.json
    appears in discovery results (matched by config_name + sink file suffix + sink line).
    Entries with correctness=false are skipped.
    """
    gt_path = ground_truth_path or GROUND_TRUTH_JSON_PATH
    if not gt_path.exists():
        return [f"ground_truth file not found: {gt_path}"]
    try:
        with open(gt_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"ground_truth file read error: {exc}"]

    required_entries = [
        e for e in (data.get("entries") or [])
        if isinstance(e, dict) and e.get("correctness") is True
    ]
    if not required_entries:
        return []

    actual_keys: Set[Tuple[str, str, int]] = set()
    for row in all_candidates:
        config = row.get("config") or {}
        sink = row.get("sink") or {}
        cname = str(config.get("name") or "")
        sfile = _norm_rel_path(str(sink.get("file") or ""))
        try:
            sline = int(sink.get("line") or 0)
        except (TypeError, ValueError):
            sline = 0
        if cname and sfile and sline:
            actual_keys.add((cname, sfile, sline))

    errors: List[str] = []
    missing: List[str] = []
    for entry in required_entries:
        cname = str(entry.get("config_name") or "")
        sink_ref = str(entry.get("sink_file_line_name") or "")
        sf, sl = _parse_sink_file_line_name(sink_ref)
        sf = _norm_rel_path(sf)
        if not cname or not sf or not sl:
            continue
        found = any(
            k[0] == cname and k[2] == sl and _rel_path_suffix_match(sf, k[1])
            for k in actual_keys
        )
        if not found:
            missing.append(f"{cname} -> {sink_ref}")
    if missing:
        errors.append(
            f"ground_truth correctness=true missing from results ({len(missing)}/{len(required_entries)}): "
            + "; ".join(missing)
        )
    return errors


def _get_def_node(
    session, graph_name: str, var_id: str, scope: Optional[str]
) -> Optional[Dict[str, Any]]:
    """
    Return the Statement node that defines the variable (as dict with text, init, line, type).
    If scope != 'parameter': match (def:Statement)-[:DEFINES]->(var). If scope == 'parameter':
    follow (caller_var)-[DATA_FLOW]->(param) then (def)-[:DEFINES]->(caller_var).
    """
    if scope != "parameter":
        rec = session.run(
            DEFINES_VAR_CYPHER,
            {"graph_name": graph_name, "var_id": var_id},
        ).single()
    else:
        rec_caller = session.run(
            CALLER_VAR_VIA_DATA_FLOW_CYPHER,
            {"graph_name": graph_name, "var_id": var_id},
        ).single()
        if not rec_caller or not rec_caller.get("caller_var_id"):
            return None
        rec = session.run(
            DEFINES_VAR_CYPHER,
            {"graph_name": graph_name, "var_id": rec_caller["caller_var_id"]},
        ).single()
    if not rec or rec.get("line") is None:
        rec_var = session.run(
            VAR_NODE_FALLBACK_CYPHER,
            {"graph_name": graph_name, "var_id": var_id},
        ).single()
        if not rec_var or rec_var.get("line") is None:
            return None
        vtype = (rec_var.get("var_type") or "").strip()
        vname = (rec_var.get("name") or "").strip()
        vinit = (rec_var.get("init") or "").strip()
        text = " ".join(x for x in [vtype, vname] if x).strip()
        return {
            "text": text,
            "init": vinit,
            "line": rec_var.get("line"),
            "type": "Variable",
            "args": "",
            "name": vname,
            "file": rec_var.get("file"),
            "var_type": vtype,
        }
    return {
        "text": (rec.get("text") or "").strip(),
        "init": (rec.get("init") or "").strip(),
        "line": rec.get("line"),
        "type": "Statement",
        "args": "",
        "name": "",
    }


def query_neighborhood(
    session, graph_name: str, sink_id: str, line_window: int = 160
) -> Optional[Dict[str, Any]]:
    """
    Run 2-hop neighborhood for one sink. Query 1: sink USES vars. For each var:
    Query 2a (def by var_id) or Query 2b + 2a (parameter → caller_var_id then def).
    Query 3: neighbors in same function. Returns sink_args, sink_name, sink_line,
    used_variables, variable_definitions, neighbors.
    """
    params = {"graph_name": graph_name, "sink_id": sink_id}
    rows = list(session.run(SINK_USES_VARS_CYPHER, params))
    if not rows:
        return None
    first = rows[0]
    sink_args = first.get("sink_args")
    sink_name = first.get("sink_name")
    sink_line = first.get("sink_line")
    used_vars: List[Dict[str, Any]] = []
    var_defs: List[Dict[str, Any]] = []
    for r in rows:
        var_id = r.get("var_id")
        name = r.get("name")
        if var_id is None or name is None:
            continue
        scope = r.get("scope")
        var_type = (r.get("var_type") or "").strip()
        init = (r.get("init") or "").strip()
        defn = _get_def_node(session, graph_name, var_id, scope)
        if defn:
            used_vars.append({"name": name, "init": init, "type": var_type})
            var_defs.append(defn)
    rec2 = session.run(
        NEIGHBORS_IN_FUNC_CYPHER,
        {"graph_name": graph_name, "sink_id": sink_id, "line_window": line_window},
    ).single()
    neighbors = list(rec2["neighbors"]) if rec2 and rec2.get("neighbors") else []
    return {
        "sink_args": sink_args,
        "sink_name": sink_name,
        "sink_line": sink_line,
        "neighbors": neighbors,
        "used_variables": used_vars,
        "variable_definitions": var_defs,
        "func_parameters": rec2.get("func_parameters") if rec2 else None,
        "func_line": rec2.get("func_line") if rec2 else None,
    }


def run_discovery(
    driver,
    graph_name: str,
    sink_type: str = "COPY_SINK",
    max_hops: int = 5,
    value_types: Optional[List[str]] = None,
    file_prefix: Optional[str] = None,
    limit: Optional[int] = None,
    database: str = "neo4j",
    per_config_output_dir: Optional[Path] = None,
    query_mode: str = "single",
    first_edge: str = "AFFECTS",
    skip_sanitizer: bool = False,
    ground_truth_filter_path: Optional[Path] = None,
    ignore_test_failures: bool = False,
    ablation_scenarios: Optional[List[Tuple[str, Optional[FrozenSet[str]]]]] = None,
    ablation_scenarios_disabled: Optional[List[Tuple[str, Optional[FrozenSet[str]]]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int], int, int]:
    """
    Step 1: run config→sink query. Step 2+3: for each candidate, query 2-hop neighborhood
    and check_sanitized. Returns (all_candidates_with_sanitizer_field, safe_count_by_pattern).
    Each row has "sanitizer" = pattern string if safe (e.g. P1_sizeof), else null.
    When ablation_scenarios is set, each row also gets _ablation[scenario_label] = pattern or null.
    When ablation_scenarios_disabled is set, each row gets _ablation_disabled (leave-one-out / none).
    """
    value_types = value_types or ["int", "string", "hex"]
    raw_candidates: List[Dict[str, Any]] = []
    safe_count: Dict[str, int] = {
        PATTERN_P1_SIZEOF: 0,
        PATTERN_P2_CONFIG_SIZE_NAMING: 0,
        PATTERN_P3_BOUNDED_FORMAT: 0,
    }
    all_tagged: List[Dict[str, Any]] = []

    with driver.session(database=database) as session:
        rows = run_config_to_sink_query(
            session,
            graph_name,
            sink_type,
            max_hops,
            value_types,
            file_prefix,
            limit,
            per_config_output_dir=per_config_output_dir,
            query_mode=query_mode,
            first_edge=first_edge,
        )
        rows.sort(
            key=lambda r: (
                int(r.get("path_rel_count") or 0),
                ((r.get("config") or {}).get("name") or ""),
            )
        )
        raw_candidates = build_raw_candidates(rows)

    raw_candidate_count = len(raw_candidates)
    print(f"Raw candidates (config+sink+hop dedup): {raw_candidate_count}")

    if ground_truth_filter_path is not None:
        pre_gt_errors = validate_ground_truth(
            raw_candidates, ground_truth_filter_path
        )
        if pre_gt_errors:
            print("\n[pre-sanitizer] Ground truth (correctness=true) coverage: FAIL")
            for err in pre_gt_errors:
                print(f"  - {err}")
            if not ignore_test_failures:
                raise SystemExit(1)
            print(
                "[pre-sanitizer] Continuing to sanitizer (--ignore-test-failures)."
            )
        else:
            print("[pre-sanitizer] Ground truth (correctness=true) coverage: OK")

        gt_entries = load_ground_truth_entries(ground_truth_filter_path)
        if not gt_entries:
            print(
                f"Ground-truth filter skipped: no entries in {ground_truth_filter_path}"
            )
        else:
            before_gt = len(raw_candidates)
            raw_candidates = filter_candidates_by_ground_truth_entries(
                raw_candidates, gt_entries
            )
            after_gt = len(raw_candidates)
            raw_candidates = dedupe_candidates_min_hop_per_config_sink(raw_candidates)
            after_dedup = len(raw_candidates)
            print(
                f"Ground-truth filter ({ground_truth_filter_path.name}): "
                f"{before_gt} -> {after_gt} matching rows -> {after_dedup} after min-hop dedup"
            )

    sanitizer_candidate_count = len(raw_candidates)
    print(f"Sanitizer candidates: {sanitizer_candidate_count}")

    seen_sink_id: Set[str] = set()
    neighborhood_cache: Dict[str, Optional[Dict[str, Any]]] = {}

    with driver.session(database=database) as session:
        timer_start = time.perf_counter()
        next_timer_at = timer_start + 60.0
        for candidate in raw_candidates:
            row = dict(candidate)
            sink_node = row.get("sink") or {}
            sink_id = sink_node.get("id")
            # --skip-sanitizer keeps every deduplicated candidate and leaves the
            # verdict unset, for runs whose output is triaged by hand anyway.
            # The per-hop files are otherwise identical.
            if skip_sanitizer or sink_id is None:
                row["sanitizer"] = None
                row["sanitizer_node"] = None
                row["sanitizer_evidence"] = None
                row["dst_def_node"] = None
                row["len_def_node"] = None
                row["len_source"] = None
                row["len_macro_name"] = None
                all_tagged.append(row)
                continue
            if sink_id not in seen_sink_id:
                seen_sink_id.add(sink_id)
                neighborhood_cache[sink_id] = query_neighborhood(session, graph_name, sink_id)

            neighborhood = neighborhood_cache.get(sink_id)

            config_node = row.get("config") or {}
            sink_line = sink_node.get("line")

            # Resolve sink_args: prefer neighborhood (has parsed args from DB USES query),
            # fall back to step-1 sink node arguments so P1_sizeof/P2_config_size_naming/P3_bounded_format can still fire
            # even when the sink has no USES edges (neighborhood is None or sink_args is empty).
            step1_sink_args = sink_node.get("arguments") or ""
            if isinstance(step1_sink_args, list):
                step1_sink_args = json.dumps(step1_sink_args)

            if neighborhood is None:
                effective_sink_args = step1_sink_args
                effective_sink_name = sink_node.get("name")
                effective_neighbors: List[Dict[str, Any]] = []
                effective_used_vars: List[Dict[str, Any]] = []
                effective_var_defs: List[Dict[str, Any]] = []
                effective_func_params = None
                effective_func_line = None
                dst_def_node = None
                len_def_node = None
            else:
                sink_line = sink_line or neighborhood.get("sink_line")
                nb_sink_args = neighborhood.get("sink_args") or ""
                if isinstance(nb_sink_args, list):
                    nb_sink_args = json.dumps(nb_sink_args)
                effective_sink_args = nb_sink_args or step1_sink_args
                effective_sink_name = neighborhood.get("sink_name") or sink_node.get("name")
                effective_neighbors = neighborhood.get("neighbors", [])
                effective_used_vars = neighborhood.get("used_variables", [])
                effective_var_defs = neighborhood.get("variable_definitions", [])
                effective_func_params = neighborhood.get("func_parameters")
                effective_func_line = neighborhood.get("func_line")
                dst_def_node, len_def_node = get_dst_and_len_def_nodes(
                    sink_args=effective_sink_args,
                    used_variables=effective_used_vars,
                    variable_definitions=effective_var_defs,
                    neighbors=effective_neighbors,
                    sink_line=sink_line,
                    func_parameters=effective_func_params,
                    func_line=effective_func_line,
                    sink_name=effective_sink_name,
                )

            args_list = parse_arguments(effective_sink_args)
            _dst_i, _len_i = sink_arg_indices(effective_sink_name)
            len_arg = (
                args_list[_len_i].strip()
                if _len_i is not None
                and _dst_i < len(args_list)
                and _len_i < len(args_list)
                else ""
            )
            if len_def_node is None and config_node and len_arg:
                config_name = config_node.get("name")
                if len_arg == config_name:
                    len_def_node = dict(config_node)
                else:
                    strlen_inner = _strlen_macro(len_arg)
                    if strlen_inner and strlen_inner == config_name:
                        len_def_node = dict(config_node)

            len_source = None
            len_macro_name = None
            if len_arg:
                strlen_inner = _strlen_macro(len_arg)
                if strlen_inner:
                    len_source = "macro"
                    len_macro_name = strlen_inner
                elif len_def_node is None and _is_macro_like(len_arg):
                    len_source = "macro"
                    len_macro_name = len_arg
                elif len_def_node is None:
                    tokens = re.findall(r"[A-Z][A-Z0-9_]{2,}", len_arg)
                    if tokens:
                        len_source = "macro_expression"
                        len_macro_name = tokens[0]

            san_kw: Dict[str, Any] = {
                "sink_args": effective_sink_args,
                "sink_name": effective_sink_name,
                "neighbors": effective_neighbors,
                "used_variables": effective_used_vars,
                "variable_definitions": effective_var_defs,
                "config_name": config_node.get("name"),
                "sink_line": sink_line,
                "dst_def_node": dst_def_node,
                "len_def_node": len_def_node,
            }
            result = check_sanitized(**san_kw)
            is_safe, pattern, sanitizer_node = result[0], result[1], result[2]
            sanitizer_evidence = result[3] if len(result) > 3 else None
            if ablation_scenarios:
                ab: Dict[str, Optional[str]] = {}
                for label, allowed in ablation_scenarios:
                    ar = check_sanitized(**san_kw, allowed_patterns=allowed)
                    ab[label] = ar[1] if (ar[0] and ar[1]) else None
                row["_ablation"] = ab
            if ablation_scenarios_disabled:
                abd: Dict[str, Optional[str]] = {}
                for label, allowed in ablation_scenarios_disabled:
                    ar = check_sanitized(**san_kw, allowed_patterns=allowed)
                    abd[label] = ar[1] if (ar[0] and ar[1]) else None
                row["_ablation_disabled"] = abd

            if is_safe and pattern and pattern in safe_count:
                safe_count[pattern] += 1
                row["sanitizer"] = pattern
                row["sanitizer_node"] = sanitizer_node
                row["sanitizer_evidence"] = sanitizer_evidence
            else:
                row["sanitizer"] = None
                row["sanitizer_node"] = None
                row["sanitizer_evidence"] = None
            row["dst_def_node"] = dst_def_node
            row["len_def_node"] = len_def_node
            row["len_source"] = len_source
            row["len_macro_name"] = len_macro_name
            all_tagged.append(row)
            now = time.perf_counter()
            if now >= next_timer_at:
                elapsed = round(now - timer_start, 2)
                current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                print(
                    f"[timer {current_time}] sanitizer running {elapsed}s | "
                    f"processed={len(all_tagged)}/{sanitizer_candidate_count}"
                )
                next_timer_at = now + 60.0

    vuln_count = sum(1 for r in all_tagged if r.get("sanitizer") is None)
    print("\nSanitizer filter results:")
    for pattern, count in safe_count.items():
        print(f"  {pattern}: {count} filtered")
    print(f"\nSafe (stored): {sum(safe_count.values())}, Vuln candidates: {vuln_count}")

    return all_tagged, safe_count, raw_candidate_count, sanitizer_candidate_count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Config→sink then 2-hop sanitizer filter; output vulnerability candidates."
    )
    parser.add_argument(
        "--graph-name",
        default=_get_env_or_default("NEO4J_DATABASE", "latest"),
        help="Neo4j graph_name",
    )
    parser.add_argument(
        "--database",
        default=_get_env_or_default("NEO4J_DATABASE", "neo4j"),
        help="Neo4j database",
    )
    parser.add_argument(
        "--skip-sanitizer",
        action="store_true",
        help="emit every deduplicated candidate with an unset sanitizer verdict; "
             "skips the per-sink neighbourhood queries, which dominate runtime",
    )
    parser.add_argument(
        "--first-edge",
        default="AFFECTS",
        choices=["AFFECTS", "CONTROLS"],
        help="cross-layer edge the discovery path starts with: AFFECTS for value "
             "propagation, CONTROLS for configuration gating. All later stages are "
             "identical, so both edge types run through the same procedure.",
    )
    parser.add_argument(
        "--sink-type",
        default="COPY_SINK",
        help="Sink type (default: COPY_SINK)",
    )
    parser.add_argument(
        "--max-hops",
        type=int,
        default=5,
        help="Max path hops config→sink (default: 5)",
    )
    parser.add_argument(
        "--value-types",
        default="int,string,hex",
        help="Comma-separated value_types (default: int,string,hex)",
    )
    parser.add_argument(
        "--file-prefix",
        default="",
        help="Only sinks whose file STARTS WITH this prefix",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Limit discovery paths (0 = no limit)",
    )
    parser.add_argument(
        "--query-mode",
        choices=("per_config", "single"),
        default="single",
        help="single: one query for all configs (default; heavy memory). "
        "per_config: one Neo4j query per ConfigParam (writes chunk files).",
    )
    parser.add_argument(
        "--neo4j-uri",
        default=None,
        help="Neo4j URI",
    )
    parser.add_argument(
        "--neo4j-user",
        default=None,
        help="Neo4j user",
    )
    parser.add_argument(
        "--neo4j-password",
        default=None,
        help="Neo4j password",
    )
    parser.add_argument(
        "--test-case",
        default=str(DEFAULT_TEST_CASE_PATH),
        help="Path to discovery regression test case JSON",
    )
    parser.add_argument(
        "--skip-test-case",
        action="store_true",
        help="Skip regression validation against test case",
    )
    parser.add_argument(
        "--no-gt-filter",
        action="store_true",
        help="Disable ground-truth filter: run sanitizer on the full discovery candidate set "
        f"(default is ON when {GROUND_TRUTH_JSON_PATH.name} exists and has entries).",
    )
    parser.add_argument(
        "--ground-truth-path",
        type=Path,
        default=GROUND_TRUTH_JSON_PATH,
        help="Path to ground_truth.json (filter, pre-sanitizer validate, accuracy fill)",
    )
    parser.add_argument(
        "--ignore-test-failures",
        action="store_true",
        help="Do not abort before the sanitizer when pre-GT coverage fails; after run, do not "
        "exit non-zero when regression or ground-truth tests fail (outputs are still written).",
    )
    parser.add_argument(
        "--sanitizer-ablation-table",
        action="store_true",
        help="X_only ablation: re-run check_sanitized per row for --sanitizer-ablation-spec; "
        "writes sanitizer_ablation_table* and hop summary (recall needs labeled ground_truth). "
        "Optional: also pass --sanitizer-ablation-disabled-table for leave-one-out.",
    )
    parser.add_argument(
        "--sanitizer-ablation-spec",
        default="all=*;P1_only=P1_sizeof;P2_only=P2_config_size_naming;P3_only=P3_bounded_format",
        help="With --sanitizer-ablation-table: semicolon-separated scenarios NAME=* or NAME=P1,P2 (pattern ids).",
    )
    parser.add_argument(
        "--sanitizer-ablation-disabled-table",
        action="store_true",
        help="Leave-one-out ablation: all, all-P1..all-PN (disable one pattern by p_index), none; "
        "safe_rows_delta_vs_all = safe_rows(all) - safe_rows(scenario). Combine with "
        "--sanitizer-ablation-table for X_only and X_disabled in one run.",
    )

    args = parser.parse_args()
    run_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    limit_value: Optional[int] = args.limit if (args.limit and args.limit > 0) else None
    file_prefix_value: Optional[str] = args.file_prefix.strip() or None
    value_types_list = [x.strip() for x in args.value_types.split(",") if x.strip()]
    if not value_types_list:
        value_types_list = ["int", "string", "hex"]

    driver = build_driver(args.neo4j_uri, args.neo4j_user, args.neo4j_password)
    per_config_output_dir: Optional[Path] = None
    if args.query_mode == "per_config":
        per_config_output_dir = OUTPUT_DIR / f"config_chunks_{run_ts}_{args.graph_name or 'graph'}"
        print(f"Per-config chunks dir: {per_config_output_dir}")
    else:
        print("Query mode single: no per-config chunk directory")

    t_start = time.perf_counter()
    ablation_scenarios: Optional[List[Tuple[str, Optional[FrozenSet[str]]]]] = None
    ablation_scenarios_disabled: Optional[List[Tuple[str, Optional[FrozenSet[str]]]]] = None
    if args.sanitizer_ablation_table:
        ablation_scenarios = parse_sanitizer_ablation_spec(args.sanitizer_ablation_spec)
    if args.sanitizer_ablation_disabled_table:
        ablation_scenarios_disabled = build_sanitizer_ablation_disabled_scenarios()
    gt_entries_preview = load_ground_truth_entries(args.ground_truth_path)
    use_gt_filter = (
        not args.no_gt_filter
        and args.ground_truth_path.exists()
        and bool(gt_entries_preview)
    )
    gt_filter_path = args.ground_truth_path if use_gt_filter else None
    if use_gt_filter:
        print(
            f"Ground-truth filter: ON ({args.ground_truth_path}, {len(gt_entries_preview)} entries)"
        )
    else:
        print(
            "Ground-truth filter: OFF (--no-gt-filter, missing file, or empty entries)"
        )
    run_regression = not args.skip_test_case and not use_gt_filter
    if use_gt_filter and not args.skip_test_case:
        print(
            "Regression test case skipped (ground-truth filter uses labeled subset only). "
            "Use --no-gt-filter to run the toy regression on the full candidate set."
        )
    all_candidates, safe_count, raw_candidate_count, sanitizer_candidate_count = run_discovery(
        driver,
        args.graph_name,
        sink_type=args.sink_type,
        max_hops=args.max_hops,
        value_types=value_types_list,
        file_prefix=file_prefix_value,
        limit=limit_value,
        database=args.database,
        per_config_output_dir=per_config_output_dir,
        query_mode=args.query_mode,
        first_edge=args.first_edge,
        skip_sanitizer=args.skip_sanitizer,
        ground_truth_filter_path=gt_filter_path,
        ignore_test_failures=args.ignore_test_failures,
        ablation_scenarios=ablation_scenarios,
        ablation_scenarios_disabled=ablation_scenarios_disabled,
    )
    driver.close()

    fill_ground_truth_from_json(all_candidates, args.ground_truth_path)

    metrics_all = compute_accuracy_metrics(all_candidates)
    print("\nAccuracy (sanitizer vs ground_truth.json):")
    print(f"  Labeled rows (ground_truth safe/vuln): {metrics_all['labeled_count']}")
    if metrics_all["accuracy"] is not None:
        print(f"  Correct: {metrics_all['correct']}, Accuracy: {metrics_all['accuracy']}")
        print(
            "  Confusion (positive=vuln): "
            f"TP={metrics_all['tp']} FP={metrics_all['fp']} "
            f"TN={metrics_all['tn']} FN={metrics_all['fn']}"
        )
        pv = metrics_all["precision_vuln"]
        rv = metrics_all["recall_vuln"]
        if pv is not None and rv is not None:
            print(f"  Precision (pred vuln): {pv}, Recall (catch vuln): {rv}")
    else:
        print("  No labeled rows in ground_truth.json for this run.")

    by_hop: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for r in all_candidates:
        hop = r.get("path_rel_count")
        if hop is not None:
            by_hop[hop].append(r)
        else:
            by_hop[0].append(r)

    seen_sink_locations: Set[str] = set()
    for hop in range(1, args.max_hops + 1):
        hop_rows = by_hop.get(hop, [])
        unique_rows: List[Dict[str, Any]] = []
        for r in hop_rows:
            sink = r.get("sink") or {}
            loc_id = _make_id(sink.get("file"), sink.get("line"))
            if loc_id in seen_sink_locations:
                continue
            seen_sink_locations.add(loc_id)
            unique_rows.append(r)
        by_hop[hop] = unique_rows

    discovery_elapsed = round(time.perf_counter() - t_start, 2)
    print(f"\nDiscovery elapsed: {discovery_elapsed}s")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    safe_prefix = (file_prefix_value or "anyfile").replace("/", "_").rstrip("_") or "anyfile"
    limit_tag = "nolimit" if limit_value is None else f"limit{limit_value}"
    base_name = f"v2_{ts}_{args.sink_type}_maxhop{args.max_hops}_{safe_prefix}__{args.graph_name or 'graph'}_{limit_tag}"

    written: List[Tuple[int, Path, int]] = []
    ablation_rows_all_hops: List[Dict[str, Any]] = []
    ablation_rows_all_hops_disabled: List[Dict[str, Any]] = []
    ablation_total_table: List[Dict[str, Any]] = []
    ablation_total_table_disabled: List[Dict[str, Any]] = []
    for hop in range(1, args.max_hops + 1):
        hop_rows = by_hop.get(hop, [])
        hop_rows_sorted = sorted(
            hop_rows,
            key=lambda r: (0 if r.get("sanitizer") is None else 1),
        )
        safe_in_hop = sum(1 for r in hop_rows if r.get("sanitizer") is not None)
        unsafe_in_hop = len(hop_rows) - safe_in_hop
        distinct_config_count = len({(r.get("config") or {}).get("id") for r in hop_rows if (r.get("config") or {}).get("id")})
        distinct_sink_count = len({(r.get("sink") or {}).get("id") for r in hop_rows if (r.get("sink") or {}).get("id")})
        ground_truth_vuln = sum(
            1
            for r in hop_rows
            if (r.get("ground_truth") or "").strip().lower().startswith("vuln")
        )
        ground_truth_safe = sum(
            1
            for r in hop_rows
            if (r.get("ground_truth") or "").strip().lower().startswith("safe")
        )
        ground_truth_pending = sum(
            1
            for r in hop_rows
            if not (r.get("ground_truth") or "").strip().lower().startswith("vuln")
            and not (r.get("ground_truth") or "").strip().lower().startswith("safe")
        )
        metrics_hop = compute_accuracy_metrics(hop_rows)
        per_pattern = compute_per_pattern_stats(hop_rows, drop_zero_fire=False)
        ablation_table: Optional[List[Dict[str, Any]]] = None
        if ablation_scenarios is not None:
            ablation_table = compute_sanitizer_ablation_table(
                hop_rows,
                [x[0] for x in ablation_scenarios],
                str(args.graph_name or ""),
                hop,
            )
            print(f"\n[sanitizer ablation] hop={hop} graph={args.graph_name}")
            print(
                "graph_name\thop\tscenario\tsafe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction"
            )
            for br in ablation_table:
                rv = br["recall_vuln"]
                rv_s = "" if rv is None else str(rv)
                tr = br["triage_reduction"]
                tr_s = "" if tr is None else str(tr)
                print(
                    f"{br['graph_name']}\t{br['hop']}\t{br['scenario']}\t"
                    f"{br['safe_rows']}\t{br['unsafe_rows']}\t{rv_s}\t{tr_s}"
                )
        ablation_table_disabled: Optional[List[Dict[str, Any]]] = None
        if ablation_scenarios_disabled is not None:
            ablation_table_disabled = compute_sanitizer_ablation_disabled_table(
                hop_rows,
                [x[0] for x in ablation_scenarios_disabled],
                str(args.graph_name or ""),
                hop,
            )
            print(f"\n[sanitizer ablation disabled] hop={hop} graph={args.graph_name}")
            print(
                "graph_name\thop\tscenario\tdisabled_p_index\tdisabled_pattern\t"
                "safe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\tsafe_rows_delta_vs_all"
            )
            for br in ablation_table_disabled:
                rv = br["recall_vuln"]
                rv_s = "" if rv is None else str(rv)
                tr = br["triage_reduction"]
                tr_s = "" if tr is None else str(tr)
                dpi = br.get("disabled_p_index")
                dpi_s = "" if dpi is None else str(dpi)
                dpat = br.get("disabled_pattern") or ""
                dlt = br.get("safe_rows_delta_vs_all")
                print(
                    f"{br['graph_name']}\t{br['hop']}\t{br['scenario']}\t{dpi_s}\t{dpat}\t"
                    f"{br['safe_rows']}\t{br['unsafe_rows']}\t{rv_s}\t{tr_s}\t{dlt}"
                )
        summary = {
            "graph_name": args.graph_name,
            "database": args.database,
            "sink_type": args.sink_type,
            "max_hop_allow": args.max_hops,
            "hop": hop,
            "file_prefix": file_prefix_value,
            "limit": limit_value,
            "ground_truth_filter_enabled": use_gt_filter,
            "raw_candidate_count": raw_candidate_count,
            "sanitizer_candidate_count": sanitizer_candidate_count,
            "post_sanitizer_count": len(all_candidates),
            "post_dedup_count": len(hop_rows),
            "total_rows": len(hop_rows),
            "safe_rows": safe_in_hop,
            "ground_truth_safe_count": ground_truth_safe,
            "unsafe_rows": unsafe_in_hop,
            "ground_truth_vuln_count": ground_truth_vuln,
            "ground_truth_pending_count": ground_truth_pending,
            "distinct_config_count": distinct_config_count,
            "distinct_sink_count": distinct_sink_count,
            "accuracy_labeled_count": metrics_hop["labeled_count"],
            "accuracy_correct": metrics_hop["correct"],
            "accuracy": metrics_hop["accuracy"],
            "confusion_tp": metrics_hop["tp"],
            "confusion_fp": metrics_hop["fp"],
            "confusion_tn": metrics_hop["tn"],
            "confusion_fn": metrics_hop["fn"],
            "precision_vuln": metrics_hop["precision_vuln"],
            "recall_vuln": metrics_hop["recall_vuln"],
            "discovery_elapsed_seconds": discovery_elapsed,
            "per_pattern_stats": per_pattern,
        }
        if ablation_table is not None:
            summary["sanitizer_ablation_table"] = ablation_table
            ablation_rows_all_hops.extend(ablation_table)
        if ablation_table_disabled is not None:
            summary["sanitizer_ablation_table_disabled"] = ablation_table_disabled
            ablation_rows_all_hops_disabled.extend(ablation_table_disabled)
        ordered_rows = [row_with_key_order(r) for r in hop_rows_sorted]
        output_path = OUTPUT_DIR / f"{base_name}_hop{hop}.json"
        payload = {"summary": summary, "rows": ordered_rows}
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        written.append((hop, output_path, len(hop_rows)))
        print(f"Saved: {output_path} ({len(hop_rows)} rows)")

    print(f"\nOutput saved: {len(written)} file(s) by hop")

    if ablation_scenarios is not None:
        all_rows_for_total: List[Dict[str, Any]] = []
        for hop in range(1, args.max_hops + 1):
            all_rows_for_total.extend(by_hop.get(hop, []))
        ablation_total_table = compute_sanitizer_ablation_table_total(
            all_rows_for_total,
            [x[0] for x in ablation_scenarios],
            str(args.graph_name or ""),
        )
        print(f"\n[sanitizer ablation total] graph={args.graph_name}")
        print("graph_name\tscenario\tsafe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction")
        for br in ablation_total_table:
            rv = br["recall_vuln"]
            rv_s = "" if rv is None else str(rv)
            tr = br["triage_reduction"]
            tr_s = "" if tr is None else str(tr)
            print(
                f"{br['graph_name']}\t{br['scenario']}\t{br['safe_rows']}\t"
                f"{br['unsafe_rows']}\t{rv_s}\t{tr_s}"
            )

    if ablation_scenarios_disabled is not None:
        all_rows_d: List[Dict[str, Any]] = []
        for hop in range(1, args.max_hops + 1):
            all_rows_d.extend(by_hop.get(hop, []))
        ablation_total_table_disabled = compute_sanitizer_ablation_disabled_table_total(
            all_rows_d,
            [x[0] for x in ablation_scenarios_disabled],
            str(args.graph_name or ""),
        )
        print(f"\n[sanitizer ablation disabled total] graph={args.graph_name}")
        print(
            "graph_name\tscenario\tdisabled_p_index\tdisabled_pattern\t"
            "safe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\tsafe_rows_delta_vs_all"
        )
        for br in ablation_total_table_disabled:
            rv = br["recall_vuln"]
            rv_s = "" if rv is None else str(rv)
            tr = br["triage_reduction"]
            tr_s = "" if tr is None else str(tr)
            dpi = br.get("disabled_p_index")
            dpi_s = "" if dpi is None else str(dpi)
            dpat = br.get("disabled_pattern") or ""
            dlt = br.get("safe_rows_delta_vs_all")
            print(
                f"{br['graph_name']}\t{br['scenario']}\t{dpi_s}\t{dpat}\t"
                f"{br['safe_rows']}\t{br['unsafe_rows']}\t{rv_s}\t{tr_s}\t{dlt}"
            )

    if ablation_scenarios is not None and ablation_rows_all_hops:
        ablation_json_path = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_table.json"
        ablation_tsv_path = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_table.tsv"
        ablation_total_json_path = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_table_total.json"
        ablation_total_tsv_path = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_table_total.tsv"
        with open(ablation_json_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "kind": "copy_sink_sanitizer_ablation_table",
                    "generated_at": datetime.now().isoformat(),
                    "graph_name": args.graph_name,
                    "sink_type": args.sink_type,
                    "max_hop_allow": args.max_hops,
                    "rows": ablation_rows_all_hops,
                    "total_table": ablation_total_table,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        with open(ablation_tsv_path, "w", encoding="utf-8") as f:
            f.write(
                "graph_name\thop\tscenario\tsafe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\n"
            )
            for row in ablation_rows_all_hops:
                rv = row.get("recall_vuln")
                tr = row.get("triage_reduction")
                rv_s = "" if rv is None else str(rv)
                tr_s = "" if tr is None else str(tr)
                f.write(
                    f"{row.get('graph_name', '')}\t{row.get('hop', '')}\t{row.get('scenario', '')}\t"
                    f"{row.get('safe_rows', '')}\t{row.get('unsafe_rows', '')}\t{rv_s}\t{tr_s}\n"
                )
        with open(ablation_total_json_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "kind": "copy_sink_sanitizer_ablation_table_total",
                    "generated_at": datetime.now().isoformat(),
                    "graph_name": args.graph_name,
                    "sink_type": args.sink_type,
                    "max_hop_allow": args.max_hops,
                    "rows": ablation_total_table,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        with open(ablation_total_tsv_path, "w", encoding="utf-8") as f:
            f.write("graph_name\tscenario\tsafe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\n")
            for row in ablation_total_table:
                rv = row.get("recall_vuln")
                tr = row.get("triage_reduction")
                rv_s = "" if rv is None else str(rv)
                tr_s = "" if tr is None else str(tr)
                f.write(
                    f"{row.get('graph_name', '')}\t{row.get('scenario', '')}\t"
                    f"{row.get('safe_rows', '')}\t{row.get('unsafe_rows', '')}\t{rv_s}\t{tr_s}\n"
                )
        print(f"Saved sanitizer ablation JSON: {ablation_json_path}")
        print(f"Saved sanitizer ablation TSV: {ablation_tsv_path}")
        print(f"Saved sanitizer ablation total JSON: {ablation_total_json_path}")
        print(f"Saved sanitizer ablation total TSV: {ablation_total_tsv_path}")

    if ablation_scenarios_disabled is not None:
        abd_json = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_disabled_table.json"
        abd_tsv = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_disabled_table.tsv"
        abd_total_json = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_disabled_table_total.json"
        abd_total_tsv = OUTPUT_DIR / f"{base_name}_sanitizer_ablation_disabled_table_total.tsv"
        with open(abd_json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "kind": "copy_sink_sanitizer_ablation_disabled_table",
                    "generated_at": datetime.now().isoformat(),
                    "graph_name": args.graph_name,
                    "sink_type": args.sink_type,
                    "max_hop_allow": args.max_hops,
                    "rows": ablation_rows_all_hops_disabled,
                    "total_table": ablation_total_table_disabled,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        with open(abd_tsv, "w", encoding="utf-8") as f:
            f.write(
                "graph_name\thop\tscenario\tdisabled_p_index\tdisabled_pattern\t"
                "safe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\tsafe_rows_delta_vs_all\n"
            )
            for row in ablation_rows_all_hops_disabled:
                rv = row.get("recall_vuln")
                tr = row.get("triage_reduction")
                rv_s = "" if rv is None else str(rv)
                tr_s = "" if tr is None else str(tr)
                dpi = row.get("disabled_p_index")
                dpi_s = "" if dpi is None else str(dpi)
                dpat = row.get("disabled_pattern") or ""
                dlt = row.get("safe_rows_delta_vs_all")
                f.write(
                    f"{row.get('graph_name', '')}\t{row.get('hop', '')}\t{row.get('scenario', '')}\t"
                    f"{dpi_s}\t{dpat}\t{row.get('safe_rows', '')}\t{row.get('unsafe_rows', '')}\t"
                    f"{rv_s}\t{tr_s}\t{dlt}\n"
                )
        with open(abd_total_json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "kind": "copy_sink_sanitizer_ablation_disabled_table_total",
                    "generated_at": datetime.now().isoformat(),
                    "graph_name": args.graph_name,
                    "sink_type": args.sink_type,
                    "max_hop_allow": args.max_hops,
                    "rows": ablation_total_table_disabled,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        with open(abd_total_tsv, "w", encoding="utf-8") as f:
            f.write(
                "graph_name\tscenario\tdisabled_p_index\tdisabled_pattern\t"
                "safe_rows\tunsafe_rows\trecall_vuln\ttriage_reduction\tsafe_rows_delta_vs_all\n"
            )
            for row in ablation_total_table_disabled:
                rv = row.get("recall_vuln")
                tr = row.get("triage_reduction")
                rv_s = "" if rv is None else str(rv)
                tr_s = "" if tr is None else str(tr)
                dpi = row.get("disabled_p_index")
                dpi_s = "" if dpi is None else str(dpi)
                dpat = row.get("disabled_pattern") or ""
                dlt = row.get("safe_rows_delta_vs_all")
                f.write(
                    f"{row.get('graph_name', '')}\t{row.get('scenario', '')}\t{dpi_s}\t{dpat}\t"
                    f"{row.get('safe_rows', '')}\t{row.get('unsafe_rows', '')}\t{rv_s}\t{tr_s}\t{dlt}\n"
                )
        print(f"Saved sanitizer ablation disabled JSON: {abd_json}")
        print(f"Saved sanitizer ablation disabled TSV: {abd_tsv}")
        print(f"Saved sanitizer ablation disabled total JSON: {abd_total_json}")
        print(f"Saved sanitizer ablation disabled total TSV: {abd_total_tsv}")

    if written:
        try:
            from uccg_discovery.summarize_copy_sink_hop_outputs import (
                default_output_path,
                write_hops_summary,
            )
        except ImportError:
            from summarize_copy_sink_hop_outputs import (
                default_output_path,
                write_hops_summary,
            )
        hop_paths = [p for _, p, _ in written]
        hops_summary_path = default_output_path(hop_paths)
        write_hops_summary(hop_paths, hops_summary_path)
        print(f"Saved hops summary: {hops_summary_path}")

    if not args.skip_test_case:
        all_test_errors: List[str] = []

        if run_regression:
            test_case = load_test_case(args.test_case)
            if test_case:
                tc_errors = validate_test_case(
                    test_case=test_case,
                    graph_name=args.graph_name,
                    sink_type=args.sink_type,
                    max_hops=args.max_hops,
                    raw_candidate_count=raw_candidate_count,
                    all_candidates=all_candidates,
                    by_hop=by_hop,
                )
                if tc_errors:
                    print("\n[Test 1/2] Regression test: FAIL")
                    for e in tc_errors:
                        print(f"  - {e}")
                    all_test_errors.extend(tc_errors)
                else:
                    print("\n[Test 1/2] Regression test: PASS")
            else:
                print(f"\n[Test 1/2] Regression test skipped: not found ({args.test_case})")

        gt_errors = validate_ground_truth(all_candidates, args.ground_truth_path)
        if gt_errors:
            print("\n[Test 2/2] Ground truth (correctness=true) test: FAIL")
            for e in gt_errors:
                print(f"  - {e}")
            all_test_errors.extend(gt_errors)
        else:
            print("\n[Test 2/2] Ground truth (correctness=true) test: PASS")

        if all_test_errors:
            print(f"\nOverall: FAIL ({len(all_test_errors)} error(s)). Output files were saved.")
            if not args.ignore_test_failures:
                sys.exit(1)
            print("Exit code 0 (--ignore-test-failures).")
        else:
            print("\nOverall: ALL TESTS PASSED")


if __name__ == "__main__":
    main()
