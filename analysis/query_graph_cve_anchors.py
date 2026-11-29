"""
Run Cypher against the Neo4j unified graph (never scans the repo filesystem).

Environment (same as analysis/config.py):
  NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, NEO4J_DATABASE (graph_name on nodes)

Examples:
  python query_graph_cve_anchors.py
  python query_graph_cve_anchors.py --graph-name linux
  python query_graph_cve_anchors.py --graph-name linux -o graph_cve_anchors_linux.json
  python query_graph_cve_anchors.py --graph-name linux --linux-src /path/to/linux \\
      --linux-commit faeab166167f -o report.json
  python query_graph_cve_anchors.py --graph-name linux --cve CVE-2022-0995
  python query_graph_cve_anchors.py --graph-name linux --function-name legacy_parse_param --file-contains fs_context.c
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

_analysis_dir = Path(__file__).resolve().parent
if str(_analysis_dir) not in sys.path:
    sys.path.insert(0, str(_analysis_dir))

from config import AUTH, GRAPH_NAME, URI

DEFAULT_LINUX_SOURCE_COMMIT = "faeab166167f"

try:
    from neo4j import GraphDatabase
except ImportError:
    GraphDatabase = None


def _driver():
    if GraphDatabase is None:
        raise RuntimeError("neo4j package missing; install with: uv add neo4j")
    return GraphDatabase.driver(URI, auth=AUTH)


def search_functions(
    session,
    graph_name: str,
    *,
    name_contains: str | None,
    file_contains: str | None,
    limit: int,
):
    """Return Function rows matching optional substrings on name and file."""
    conds = ["f.graph_name = $graph_name"]
    params: dict = {"graph_name": graph_name, "limit": limit}
    if name_contains:
        conds.append("f.name CONTAINS $name_contains")
        params["name_contains"] = name_contains
    if file_contains:
        conds.append("f.file CONTAINS $file_contains")
        params["file_contains"] = file_contains
    if len(conds) == 1:
        raise ValueError("pass at least one of name_contains or file_contains")
    where_clause = " AND ".join(conds)
    cypher = f"""
        MATCH (f:Function)
        WHERE {where_clause}
        RETURN f.name AS name, f.file AS file, f.line AS line
        ORDER BY f.file, f.line
        LIMIT $limit
    """
    return [dict(r) for r in session.run(cypher, **params)]


def linux_cve_anchor_queries():
    """Predefined anchor queries for Linux kernel CVE write-ups (presence checks)."""
    return [
        {
            "cve": "CVE-2017-7533",
            "cypher": """
                OPTIONAL MATCH (f:Function {graph_name: $graph_name})
                WHERE f.name CONTAINS 'inotify_handle_event'
                   OR (f.file CONTAINS 'fs/notify' AND (f.name CONTAINS 'inotify' OR f.name CONTAINS 'fsnotify'))
                WITH count(f) AS function_hits
                OPTIONAL MATCH (c:ConfigParam {graph_name: $graph_name})
                WHERE c.name = 'CONFIG_FSNOTIFY'
                RETURN function_hits, count(c) AS config_fsnotify
            """,
        },
        {
            "cve": "CVE-2020-28097",
            "cypher": """
                OPTIONAL MATCH (f:Function {graph_name: $graph_name})
                WHERE f.name CONTAINS 'vgacon_scrolldelta'
                   OR f.file CONTAINS 'drivers/video/console/vgacon.c'
                WITH count(f) AS function_or_file_hits
                OPTIONAL MATCH (c:ConfigParam {graph_name: $graph_name})
                WHERE c.name IN ['CONFIG_VGACON_SOFT_SCROLLBACK', 'CONFIG_VGACON_SOFT_SCROLLBACK_SIZE']
                RETURN function_or_file_hits, count(c) AS config_hits
            """,
        },
        {
            "cve": "CVE-2022-0185",
            "cypher": """
                OPTIONAL MATCH (f:Function {graph_name: $graph_name})
                WHERE f.name = 'legacy_parse_param'
                   OR (f.file CONTAINS 'fs_context.c' AND f.name CONTAINS 'legacy_parse')
                RETURN count(f) AS legacy_parse_hits
            """,
        },
        {
            "cve": "CVE-2022-0995",
            "cypher": """
                OPTIONAL MATCH (f:Function {graph_name: $graph_name})
                WHERE f.name CONTAINS 'watch_queue_set_filter'
                   OR f.file CONTAINS 'kernel/watch_queue.c'
                WITH count(f) AS function_or_file_hits
                OPTIONAL MATCH (c:ConfigParam {graph_name: $graph_name})
                WHERE c.name = 'CONFIG_WATCH_QUEUE'
                RETURN function_or_file_hits, count(c) AS config_watch_queue
            """,
        },
        {
            "cve": "CVE-2022-33909",
            "cypher": """
                OPTIONAL MATCH (f:Function {graph_name: $graph_name})
                WHERE f.name = 'seq_buf_alloc'
                   OR (f.file CONTAINS 'fs/seq_file.c' AND f.name CONTAINS 'seq_buf')
                RETURN count(f) AS seq_buf_alloc_hits
            """,
        },
    ]


def run_anchor_checks(session, graph_name: str, cve_filter: str | None):
    """Execute anchor queries; optional single CVE id filter."""
    out = []
    for block in linux_cve_anchor_queries():
        cve = block["cve"]
        if cve_filter and cve != cve_filter:
            continue
        row = session.run(block["cypher"], graph_name=graph_name).single()
        out.append({"cve": cve, "result": dict(row) if row else {}})
    return out


def evaluate_anchor_row(cve: str, result: dict) -> dict:
    """Map raw Cypher counts to PASS/FAIL and per-check breakdown."""
    checks: list[dict] = []
    if cve == "CVE-2017-7533":
        fh = int(result.get("function_hits") or 0)
        cfg = int(result.get("config_fsnotify") or 0)
        c1 = fh > 0
        c2 = cfg > 0
        checks = [
            {
                "id": "fsnotify_related_functions",
                "status": "PASS" if c1 else "FAIL",
                "detail": f"function_hits={fh}",
            },
            {
                "id": "config_fsnotify",
                "status": "PASS" if c2 else "FAIL",
                "detail": f"config_fsnotify={cfg}",
            },
        ]
        ok = c1 and c2
    elif cve == "CVE-2020-28097":
        fn = int(result.get("function_or_file_hits") or 0)
        cfg = int(result.get("config_hits") or 0)
        c1 = fn > 0
        checks = [
            {
                "id": "vgacon_code_or_file",
                "status": "PASS" if c1 else "FAIL",
                "detail": f"function_or_file_hits={fn}",
            },
            {
                "id": "scrollback_kconfig_symbols",
                "status": "PASS" if cfg > 0 else "FAIL",
                "detail": f"config_hits={cfg} (often 0 after upstream removal)",
                "required_for_pass": False,
            },
        ]
        ok = c1
    elif cve == "CVE-2022-0185":
        h = int(result.get("legacy_parse_hits") or 0)
        c1 = h > 0
        checks = [
            {
                "id": "legacy_parse_param_function_node",
                "status": "PASS" if c1 else "FAIL",
                "detail": f"legacy_parse_hits={h}",
            },
        ]
        ok = c1
    elif cve == "CVE-2022-0995":
        fn = int(result.get("function_or_file_hits") or 0)
        cfg = int(result.get("config_watch_queue") or 0)
        c1 = fn > 0
        c2 = cfg > 0
        checks = [
            {
                "id": "watch_queue_code_or_file",
                "status": "PASS" if c1 else "FAIL",
                "detail": f"function_or_file_hits={fn}",
            },
            {
                "id": "config_watch_queue",
                "status": "PASS" if c2 else "FAIL",
                "detail": f"config_watch_queue={cfg}",
            },
        ]
        ok = c1 and c2
    elif cve == "CVE-2022-33909":
        h = int(result.get("seq_buf_alloc_hits") or 0)
        c1 = h > 0
        checks = [
            {
                "id": "seq_buf_alloc_function_node",
                "status": "PASS" if c1 else "FAIL",
                "detail": f"seq_buf_alloc_hits={h}",
            },
        ]
        ok = c1
    else:
        checks = [{"id": "unknown_cve", "status": "FAIL", "detail": "no rules"}]
        ok = False
    return {"status": "PASS" if ok else "FAIL", "checks": checks}


def enrich_anchors_with_status(anchors: list) -> list:
    """Attach status and checks to each anchor dict (mutates copies)."""
    enriched = []
    for item in anchors:
        row = dict(item)
        ev = evaluate_anchor_row(row["cve"], row.get("result") or {})
        row["status"] = ev["status"]
        row["checks"] = ev["checks"]
        enriched.append(row)
    return enriched


def linux_src_probe_specs():
    """Per-CVE relative paths under a Linux tree and substrings that must appear (grep-style)."""
    return {
        "CVE-2017-7533": {
            "paths": ["fs/notify/fsnotify.c"],
            "needles": ["take_dentry_name_snapshot"],
        },
        "CVE-2020-28097": {
            "paths": ["drivers/video/console/vgacon.c"],
            "needles": ["vgacon_scrolldelta"],
        },
        "CVE-2022-0185": {
            "paths": ["fs/fs_context.c"],
            "needles": ["legacy_parse_param"],
        },
        "CVE-2022-0995": {
            "paths": ["kernel/watch_queue.c"],
            "needles": ["watch_queue_set_filter"],
        },
        "CVE-2022-33909": {
            "paths": ["fs/seq_file.c"],
            "needles": ["seq_buf_alloc"],
        },
    }


def probe_linux_tree_for_cve(linux_root: Path, cve: str) -> dict:
    """Return file_pass, file_status PASS/FAIL, and per-path needle hits for one CVE."""
    specs = linux_src_probe_specs()
    if cve not in specs:
        return {
            "file_status": "FAIL",
            "file_pass": False,
            "detail": "no probe spec for cve",
            "checked": [],
        }
    spec = specs[cve]
    checked = []
    chosen_content = None
    chosen_rel = None
    for rel in spec["paths"]:
        p = (linux_root / rel).resolve()
        exists = p.is_file()
        entry = {"path": rel, "absolute": str(p), "exists": exists, "needles": {}}
        if exists and chosen_content is None:
            try:
                chosen_content = p.read_text(encoding="utf-8", errors="replace")
                chosen_rel = rel
            except OSError as e:
                entry["read_error"] = str(e)
        checked.append(entry)

    if chosen_content is None:
        return {
            "file_status": "FAIL",
            "file_pass": False,
            "detail": "no probe file found or unreadable",
            "checked": checked,
        }

    needles_ok = {}
    for needle in spec["needles"]:
        hit = needle in chosen_content
        needles_ok[needle] = hit
    for entry in checked:
        if entry.get("path") == chosen_rel:
            entry["needles"] = {k: needles_ok.get(k, False) for k in spec["needles"]}

    file_pass = all(needles_ok.values())
    return {
        "file_status": "PASS" if file_pass else "FAIL",
        "file_pass": file_pass,
        "detail": f"probed {chosen_rel}",
        "checked": checked,
        "needles": needles_ok,
    }


def combined_alignment_status(graph_pass: bool, file_pass: bool | None) -> str:
    """PASS when graph and file agree both ways; SKIP when file_pass unknown."""
    if file_pass is None:
        return "SKIP"
    if graph_pass and file_pass:
        return "PASS"
    if (not graph_pass) and (not file_pass):
        return "PASS"
    return "FAIL"


def attach_linux_source_alignment(anchors_eval: list, linux_root: Path | None) -> list:
    """Add file-side probe and combined_status to each enriched anchor."""
    out = []
    for row in anchors_eval:
        item = dict(row)
        graph_pass = item.get("status") == "PASS"
        if linux_root is None:
            item["file_status"] = "SKIP"
            item["file_pass"] = None
            item["linux_source_probe"] = {"skipped": True, "reason": "no --linux-src"}
            item["combined_status"] = "SKIP"
        else:
            root = linux_root.resolve()
            probe = probe_linux_tree_for_cve(root, item["cve"])
            item["linux_source_probe"] = probe
            item["file_pass"] = probe["file_pass"]
            item["file_status"] = probe["file_status"]
            item["combined_status"] = combined_alignment_status(graph_pass, probe["file_pass"])
        out.append(item)
    return out


def build_summary_combined(anchors_aligned: list) -> dict:
    """Roll up combined_status (graph vs tree alignment); ignores SKIP rows."""
    rows = [a for a in anchors_aligned if a.get("combined_status") not in (None, "SKIP")]
    statuses = [a["combined_status"] for a in rows]
    passed = sum(1 for s in statuses if s == "PASS")
    failed = sum(1 for s in statuses if s == "FAIL")
    total = len(statuses)
    overall = "PASS" if total > 0 and failed == 0 else ("FAIL" if total else "UNKNOWN")
    skipped = sum(1 for a in anchors_aligned if a.get("combined_status") == "SKIP")
    return {
        "overall_status": overall,
        "passed": passed,
        "failed": failed,
        "total": total,
        "skipped": skipped,
    }


def build_report_payload(
    graph_name: str,
    anchors: list,
    function_search: list | None,
    linux_src: Path | None,
    linux_commit: str,
):
    """Assemble the JSON-serializable report object."""
    anchors_eval = enrich_anchors_with_status(anchors) if anchors else []
    anchors_aligned = attach_linux_source_alignment(anchors_eval, linux_src)
    payload: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "graph_name": graph_name,
        "linux_source_commit": linux_commit,
        "linux_source": {
            "commit": linux_commit,
            "tree_root": str(linux_src.resolve()) if linux_src else None,
            "probes_enabled": linux_src is not None,
        },
        "summary_combined": build_summary_combined(anchors_aligned),
        "anchors": anchors_aligned,
    }
    if function_search is not None:
        payload["function_search"] = function_search
    return payload


def write_report_json(path: Path, payload: dict):
    """Write UTF-8 JSON with stable indentation."""
    text = json.dumps(payload, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main():
    p = argparse.ArgumentParser(description="Query Neo4j graph for CVE anchors or Function search.")
    p.add_argument("--graph-name", default=GRAPH_NAME, help="Value of node property graph_name")
    p.add_argument("--cve", default=None, help="Run only this CVE anchor block, e.g. CVE-2022-0995")
    p.add_argument("--function-name", default=None, help="Function.name CONTAINS (graph search)")
    p.add_argument("--file-contains", default=None, help="Function.file CONTAINS (graph search)")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--search-only", action="store_true", help="Only run Function search, skip CVE anchors")
    p.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write the full report as JSON to this path (relative paths are from cwd).",
    )
    p.add_argument(
        "--stdout",
        action="store_true",
        help="When --output is set, also print JSON to stdout (default: file only).",
    )
    p.add_argument(
        "--fail-on-fail",
        action="store_true",
        help="Exit with code 1 when any anchor graph status is FAIL or summary_combined is FAIL.",
    )
    p.add_argument(
        "--linux-src",
        default=None,
        help="Path to Linux kernel source tree for file/grep probes and graph-vs-tree alignment.",
    )
    p.add_argument(
        "--linux-commit",
        default=DEFAULT_LINUX_SOURCE_COMMIT,
        help=f"Recorded kernel commit for the report (default {DEFAULT_LINUX_SOURCE_COMMIT}).",
    )
    args = p.parse_args()

    driver = _driver()
    anchors: list = []
    function_search: list | None = None

    with driver.session() as session:
        if not args.search_only:
            anchors = run_anchor_checks(session, args.graph_name, args.cve)

        if args.function_name or args.file_contains:
            function_search = search_functions(
                session,
                args.graph_name,
                name_contains=args.function_name,
                file_contains=args.file_contains,
                limit=args.limit,
            )
        elif args.search_only:
            p.error("--search-only requires --function-name and/or --file-contains")

    driver.close()

    linux_src = Path(args.linux_src).expanduser() if args.linux_src else None
    if linux_src is not None and not linux_src.is_dir():
        p.error(f"--linux-src is not a directory: {linux_src}")

    payload = build_report_payload(
        args.graph_name,
        anchors,
        function_search,
        linux_src,
        str(args.linux_commit).strip() or DEFAULT_LINUX_SOURCE_COMMIT,
    )

    if args.output:
        out_path = Path(args.output).expanduser()
        write_report_json(out_path, payload)
        print(f"Wrote {out_path.resolve()}", file=sys.stderr)
        if args.stdout:
            print(json.dumps(payload, indent=2))
    else:
        print(json.dumps(payload, indent=2))

    if args.fail_on_fail:
        graph_fail = any(a.get("status") == "FAIL" for a in payload.get("anchors", []))
        comb = payload.get("summary_combined", {})
        combined_fail = comb.get("overall_status") == "FAIL" if args.linux_src else False
        if graph_fail or combined_fail:
            sys.exit(1)


if __name__ == "__main__":
    main()
