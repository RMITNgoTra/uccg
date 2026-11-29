"""
Export the CONTROLS-rooted candidate set as a triage worklist.

Mirrors the candidate stage of run_copy_sink_discovery_v2 (same first-edge
traversal, same per-hop dedup on (config, sink)) but stops before the sanitizer,
because the sanitizer verdict is advisory here: every candidate is meant to be
read by hand, as the AFFECTS candidates were.

Each row carries what a reviewer needs to decide the case without opening the
graph: the gating condition as written in the source, whether that condition is
negated, the sink's arguments, and the length expression.

Usage:
    python uccg_discovery/export_controls_triage.py --graph-name zephyr \
        --out results/output/controls_triage_zephyr.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))

import copy_sink_sanitizer_v2 as san  # noqa: E402

try:
    from neo4j import GraphDatabase
except ImportError:  # pragma: no cover
    print("neo4j driver not installed. Run: pip install neo4j")
    raise SystemExit(1)


# hop k = the CONTROLS edge plus k-1 further edges, so a hop bound means the
# same traversal depth here as it does for the AFFECTS query
HOP_QUERY = """
MATCH (c:ConfigParam {graph_name: $g})-[:CONTROLS]->(b:ConfigBranch)%s(sink:Operation)
WHERE sink.sink_type = $sink
OPTIONAL MATCH (f:Function {graph_name: $g})-[:CALLS]->(sink)
  WHERE f.file = sink.file AND f.line <= sink.line AND f.end_line >= sink.line
RETURN c.name              AS config,
       c.value_type        AS config_type,
       b.file              AS branch_file,
       b.line              AS branch_line,
       b.branch            AS branch_kind,
       b.negated           AS negated,
       b.condition         AS condition,
       b.config_parameters AS branch_params,
       b.block_start       AS block_start,
       b.block_end         AS block_end,
       sink.id             AS sink_id,
       sink.file           AS file,
       sink.line           AS line,
       sink.name           AS sink_name,
       sink.arguments      AS arguments,
       f.name              AS function
"""

TRAILING = {1: "-[*0]->", 2: "-[*1]->", 3: "-[*2]->"}


def _len_expr(sink_name: str, arguments: str) -> str:
    args = san.parse_arguments(arguments)
    _, len_ix = san.sink_arg_indices(sink_name)
    if len_ix is None or len_ix >= len(args):
        return ""
    return args[len_ix].strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--graph-name", required=True)
    ap.add_argument("--sink-type", default="COPY_SINK")
    ap.add_argument("--max-hops", type=int, default=3)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    driver = GraphDatabase.driver(
        os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
        auth=(os.environ.get("NEO4J_USER", "neo4j"),
              os.environ.get("NEO4J_PASSWORD", "12345678")),
    )

    candidates: List[Dict[str, Any]] = []
    per_hop: Dict[str, int] = {}
    seen_any: set = set()

    with driver.session() as session:
        for hop in range(1, args.max_hops + 1):
            pattern = TRAILING.get(hop)
            if pattern is None:
                continue
            rows = session.run(HOP_QUERY % pattern, g=args.graph_name,
                               sink=args.sink_type).data()
            # per-hop dedup on (config, sink), as the discovery script does
            seen_hop: set = set()
            kept = 0
            for r in rows:
                key = (r["config"], r["sink_id"])
                if key in seen_hop:
                    continue
                seen_hop.add(key)
                kept += 1
                seen_any.add(key)
                candidates.append({
                    "hop": hop,
                    "config": r["config"],
                    "config_type": r["config_type"],
                    "gate": {
                        "condition": r["condition"],
                        "negated": bool(r["negated"]) if r["negated"] is not None else None,
                        "kind": r["branch_kind"],
                        "params": r["branch_params"] or [],
                        "at": f'{r["branch_file"]}:{r["branch_line"]}',
                        "region": [r["block_start"], r["block_end"]],
                    },
                    "sink": {
                        "at": f'{r["file"]}:{r["line"]}',
                        "file": r["file"],
                        "line": r["line"],
                        "name": r["sink_name"],
                        "arguments": san.parse_arguments(r["arguments"]),
                        "len_expr": _len_expr(r["sink_name"], r["arguments"]),
                    },
                    "function": r["function"],
                    # to be filled during manual review
                    "verdict": None,
                    "note": "",
                })
            per_hop[f"hop{hop}"] = kept
            print(f"  hop {hop}: {kept:>7,} candidates")

    driver.close()

    incomplete = sum(1 for c in candidates if not c["gate"]["condition"])
    payload = {
        "graph_name": args.graph_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "first_edge": "CONTROLS",
        "sink_type": args.sink_type,
        "max_hops": args.max_hops,
        "counts": {
            **per_hop,
            "rows_total": len(candidates),
            "distinct_config_sink_pairs": len(seen_any),
            "rows_without_condition": incomplete,
        },
        "verdict_values": ["vulnerable", "safe", "unclear"],
        "candidates": candidates,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n  rows                       : {len(candidates):,}")
    print(f"  distinct (config,sink)     : {len(seen_any):,}")
    print(f"  rows missing a condition   : {incomplete:,}")
    print(f"  wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
