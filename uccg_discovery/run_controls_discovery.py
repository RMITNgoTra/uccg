"""
CONTROLS-based discovery over UCCG: asymmetric gating.

A CONTROLS edge alone is not a vulnerability signal. Every #ifdef region that
happens to contain a memcpy would qualify, and configuration gating by itself
only decides whether code is compiled, not whether it is safe. Such a query is
also trivially decomposable into "find the sink, then find the option that gates
it", which does not need an integrated config-code graph at all.

The predicate implemented here is asymmetric gating. A region R controlled by
parameter c is a candidate when:

  (1) R contains an unsafe copy sink, and
  (2) the bounds check protecting that sink lies outside R, or inside a region
      controlled by a different parameter c'.

That is: a valid assignment enables the sink while leaving its guard out, or
removes the guard while the sink remains. Deciding this requires evaluating c
and c' jointly against the region structure, so it cannot be decomposed into two
independent queries.

Usage:
    python uccg_discovery/run_controls_discovery.py --graph-name zephyr
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from controls_regions import Region, enclosing_regions, region_for  # noqa: E402
import copy_sink_sanitizer_v2 as san  # noqa: E402
import run_copy_sink_discovery_v2 as disc  # noqa: E402

try:
    from neo4j import GraphDatabase
except ImportError:  # pragma: no cover
    print("neo4j driver not installed. Run: pip install neo4j")
    raise SystemExit(1)


# Classification of a gated sink with respect to where its guard lives.
SAFE_BY_CONSTRUCTION = "safe_by_construction"   # guarded, but the guard has no line (sizeof-style)
GUARD_INSIDE = "guard_inside_region"
GUARD_OUTSIDE = "guard_outside_region"
GUARD_CROSS_PARAM = "guard_cross_param"
UNGUARDED = "unguarded_gated_sink"              # no sanitizer pattern matched at all

ASYMMETRIC = (GUARD_OUTSIDE, GUARD_CROSS_PARAM)
VERDICT_ORDER = (SAFE_BY_CONSTRUCTION, GUARD_INSIDE, GUARD_OUTSIDE,
                 GUARD_CROSS_PARAM, UNGUARDED)

CANDIDATE_QUERY = """
MATCH (c:ConfigParam {graph_name: $g})-[:CONTROLS]->(b:ConfigBranch)-[:CONTAINS]->(o:Operation)
WHERE o.sink_type = $sink
OPTIONAL MATCH (f:Function {graph_name: $g})-[:CALLS]->(o)
WHERE f.file = o.file AND f.line <= o.line AND f.end_line >= o.line
RETURN c.name        AS param,
       c.value_type  AS value_type,
       b.line        AS branch_line,
       b.branch      AS branch_kind,
       o.id          AS sink_id,
       o.file        AS file,
       o.line        AS sink_line,
       o.name        AS sink_name,
       o.arguments   AS sink_args,
       f.name        AS func,
       f.line        AS func_line,
       f.end_line    AS func_end
"""

# The neighbourhood query in run_copy_sink_discovery_v2 matches (neighbor) with no
# label, so the planner cannot use the file+line indexes and scans all 1.2M nodes
# once per sink. The same node set is fetched here in one label-scoped pass per
# file, then sliced by line window in Python.
NEIGHBOR_PREFETCH_QUERY = """
MATCH (n {graph_name: $g})
WHERE (n:Statement OR n:Operation OR n:Variable) AND n.file IN $files
RETURN labels(n)[0]                     AS type,
       n.file                           AS file,
       n.line                           AS line,
       coalesce(n.compressed_text, '')  AS text,
       coalesce(n.initializer, '')      AS init,
       coalesce(n.arguments, '')        AS args,
       coalesce(n.name, '')             AS name,
       coalesce(n.variable_type, '')    AS var_type
"""


def _guard_lines(
    stmts: List[Dict[str, Any]],
    sink_line: int,
    len_var: Optional[str],
    config_name: Optional[str],
) -> List[int]:
    """Lines of statements before the sink that bound the copy length.

    Reuses the sanitizer's comparison predicates so the notion of "guard" is the
    same one the AFFECTS pipeline already uses; the sanitizer returns only a
    boolean, and the asymmetric-gating test needs the location.
    """
    if not len_var and not config_name:
        return []
    hits: List[int] = []
    empty: set = set()
    for st in stmts:
        line = st.get("line")
        if line is None or line >= sink_line:
            continue
        text = (st.get("compressed_text") or "") + " " + (st.get("initializer") or "")
        if not text.strip():
            continue
        if not ((len_var and len_var in text) or (config_name and config_name in text)):
            continue
        ts = text.strip()
        cond = san.extract_if_condition(text) if ts.startswith(("if ", "if(")) else text
        if not len_var or len_var not in cond:
            continue
        if san._p1_safe_compare_in_condition(cond, len_var, empty, config_name):
            if not san._p1_unsafe_compare_in_condition(cond, len_var, empty, config_name):
                hits.append(int(line))
    return hits


def san_gating(root: Path, row: Dict[str, Any]) -> List[str]:
    """Every CONFIG_ parameter gating the sink, recovered from the source."""
    from controls_regions import gating_params
    try:
        return gating_params(str(root / row["file"]), row["sink_line"])
    except Exception:
        return []


def _evidence_lines(*nodes: Optional[Dict[str, Any]]) -> List[int]:
    """Line numbers carried by the sanitizer's matched node / evidence, if any."""
    out: List[int] = []
    for n in nodes:
        if not isinstance(n, dict):
            continue
        ln = n.get("line")
        if isinstance(ln, int) and ln not in out:
            out.append(ln)
    return sorted(out)


def _classify(
    src_path: str,
    param: str,
    sink_line: int,
    guard_lines: List[int],
) -> tuple[str, Dict[str, Any]]:
    """Locate each guard relative to the region gating the sink."""
    region = region_for(src_path, sink_line, param)
    detail: Dict[str, Any] = {
        "region": None if region is None else {
            "start": region.start, "end": region.end,
            "kind": region.kind, "negated": region.negated, "depth": region.depth,
        },
        "guard_lines": guard_lines,
    }
    if not guard_lines:
        return UNGUARDED, detail
    if region is None:
        # graph says gated, source scan disagrees: treat conservatively
        detail["note"] = "region not recovered from source"
        return GUARD_INSIDE, detail

    inside = [ln for ln in guard_lines if region.contains(ln)]
    if inside:
        detail["guard_inside"] = inside
        return GUARD_INSIDE, detail

    # every guard sits outside the gated arm; check whether some other
    # configuration parameter gates the guard itself
    cross: List[Dict[str, Any]] = []
    for ln in guard_lines:
        for r in enclosing_regions(src_path, ln):
            others = [p for p in r.params if p != param]
            if others:
                cross.append({"guard_line": ln, "gated_by": others,
                              "region": [r.start, r.end]})
    if cross:
        detail["cross"] = cross
        return GUARD_CROSS_PARAM, detail
    return GUARD_OUTSIDE, detail


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--graph-name", required=True)
    ap.add_argument("--sink-type", default="COPY_SINK")
    ap.add_argument("--source-root", default=None,
                    help="tree the graph was built from (default: --graph-name)")
    ap.add_argument("--bool-only", action="store_true",
                    help="restrict to boolean ConfigParams (true CONTROLS gating)")
    ap.add_argument("--line-window", type=int, default=160,
                    help="neighbourhood half-window in lines (pipeline default: 160)")
    ap.add_argument("--out", default=None, help="write findings JSON here")
    ap.add_argument("--limit-print", type=int, default=25)
    args = ap.parse_args()

    root = Path(args.source_root or args.graph_name)
    uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    user = os.environ.get("NEO4J_USER", "neo4j")
    password = os.environ.get("NEO4J_PASSWORD", "12345678")

    verdicts: Counter = Counter()
    patterns: Counter = Counter()
    findings: List[Dict[str, Any]] = []
    triage: List[Dict[str, Any]] = []

    driver = GraphDatabase.driver(uri, auth=(user, password))
    with driver.session() as session:
        rows = [r.data() for r in session.run(
            CANDIDATE_QUERY, g=args.graph_name, sink=args.sink_type)]

        # a sink can be gated by several parameters; keep one row per (param, sink)
        seen: set = set()
        rows = [r for r in rows
                if not ((r["param"], r["sink_id"]) in seen
                        or seen.add((r["param"], r["sink_id"])))]
        if args.bool_only:
            rows = [r for r in rows if r.get("value_type") == "bool"]

        files = sorted({r["file"] for r in rows if r.get("file")})
        print(f"candidates (param,sink) pairs : {len(rows):,}")
        print(f"distinct sinks                : {len({r['sink_id'] for r in rows}):,}")
        print(f"source files involved         : {len(files):,}")

        nodes_by_file: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for rec in session.run(NEIGHBOR_PREFETCH_QUERY, g=args.graph_name, files=files):
            nodes_by_file[rec["file"]].append(dict(rec))
        print(f"neighbourhood nodes prefetched: "
              f"{sum(len(v) for v in nodes_by_file.values()):,}\n")

        # the 2-hop neighbourhood depends only on the sink, not on the gating param
        ctx_cache: Dict[str, Optional[Dict[str, Any]]] = {}

        for i, r in enumerate(rows, 1):
            if i % 250 == 0:
                print(f"  ... {i:,}/{len(rows):,}")
            sink_id = r["sink_id"]
            if sink_id not in ctx_cache:
                try:
                    ctx = disc.query_neighborhood(
                        session, args.graph_name, sink_id, line_window=0)
                except Exception:
                    ctx = None
                if ctx is not None:
                    lo = r["sink_line"] - args.line_window
                    hi = r["sink_line"] + args.line_window
                    ctx["neighbors"] = [
                        n for n in nodes_by_file.get(r["file"], ())
                        if n["line"] is not None and lo <= n["line"] <= hi
                    ]
                    ctx.setdefault("func_line", r.get("func_line"))
                ctx_cache[sink_id] = ctx
            nb = ctx_cache[sink_id]

            args_list = san.parse_arguments(r["sink_args"])
            di, li = san.sink_arg_indices(r["sink_name"])
            len_expr = (args_list[li].strip()
                        if (li is not None and li < len(args_list)) else "")

            # Same sanitizer, same context assembly as the AFFECTS pipeline, so
            # "guarded" means the same thing in both halves of the evaluation.
            if nb:
                dst_def, len_def = san.get_dst_and_len_def_nodes(
                    sink_args=r["sink_args"],
                    sink_name=r["sink_name"],
                    used_variables=nb.get("used_variables", []),
                    variable_definitions=nb.get("variable_definitions", []),
                    neighbors=nb.get("neighbors", []),
                    sink_line=r["sink_line"],
                    func_parameters=nb.get("func_parameters"),
                    func_line=nb.get("func_line"),
                )
                safe, pattern, san_node, evidence = san.check_sanitized(
                    sink_args=r["sink_args"],
                    sink_name=r["sink_name"],
                    neighbors=nb.get("neighbors", []),
                    used_variables=nb.get("used_variables", []),
                    variable_definitions=nb.get("variable_definitions", []),
                    config_name=r["param"],
                    sink_line=r["sink_line"],
                    dst_def_node=dst_def,
                    len_def_node=len_def,
                )
            else:
                safe, pattern, san_node, evidence = (False, None, None, None)

            if not safe:
                verdicts[UNGUARDED] += 1
                triage.append({
                    "verdict": UNGUARDED,
                    "param": r["param"],
                    "value_type": r["value_type"],
                    "file": r["file"],
                    "sink_name": r["sink_name"],
                    "sink_line": r["sink_line"],
                    "func": r["func"],
                    "len_expr": len_expr,
                    "args": r["sink_args"],
                    "gating_params": san_gating(root, r),
                })
                continue

            patterns[pattern or "?"] += 1
            guard_lines = _evidence_lines(evidence, san_node)
            if not guard_lines:
                # guard is structural (sizeof / same-macro): it has no line to
                # locate, so the gate cannot separate it from the sink
                verdicts[SAFE_BY_CONSTRUCTION] += 1
                continue

            src_path = str(root / r["file"])
            verdict, detail = _classify(
                src_path, r["param"], r["sink_line"], guard_lines)
            verdicts[verdict] += 1

            if verdict in ASYMMETRIC:
                findings.append({
                    "verdict": verdict,
                    "param": r["param"],
                    "value_type": r["value_type"],
                    "file": r["file"],
                    "sink": f'{r["sink_name"]}@{r["sink_line"]}',
                    "sink_line": r["sink_line"],
                    "func": r["func"],
                    "len_expr": len_expr,
                    "sanitizer_pattern": pattern,
                    **detail,
                })
    driver.close()

    total = sum(verdicts.values())
    print("\n== verdicts ==")
    for k in VERDICT_ORDER:
        n = verdicts.get(k, 0)
        pct = (100.0 * n / total) if total else 0.0
        print(f"  {k:24} {n:>7,}  {pct:5.1f}%")
    print(f"  {'TOTAL':24} {total:>7,}")
    if patterns:
        print("\n== sanitizer patterns matched ==")
        for k, n in patterns.most_common():
            print(f"  {k:34} {n:>7,}")
    print(f"\nasymmetric-gating candidates : {len(findings):,}")

    if findings:
        print(f"\n== first {min(args.limit_print, len(findings))} asymmetric candidates ==")
        for f in findings[: args.limit_print]:
            reg = f.get("region") or {}
            print(f"  [{f['verdict']}] {f['param']}")
            print(f"      {f['file']}:{f['sink_line']}  {f['sink']}  in {f['func']}")
            print(f"      region {reg.get('start')}-{reg.get('end')}  guards {f['guard_lines']}")
            for c in (f.get("cross") or [])[:2]:
                print(f"      guard@{c['guard_line']} gated by {c['gated_by']}")

    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps({
            "graph_name": args.graph_name,
            "sink_type": args.sink_type,
            "bool_only": args.bool_only,
            "candidate_pairs": len(rows),
            "verdicts": dict(verdicts),
            "patterns": dict(patterns),
            "findings": findings,
            "triage": triage,
        }, indent=2), encoding="utf-8")
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
