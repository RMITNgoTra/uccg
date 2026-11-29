"""
Merge COPY_SINK discovery hop JSON files into one summary JSON.

Sums per-pattern fire/safe_match_count/false_safe_count across hops (disjoint row sets per hop file).
Sums selected summary counters; recomputes merged accuracy and vuln precision/recall from summed confusion cells.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_SUM_KEYS_INT = (
    "total_rows",
    "safe_rows",
    "unsafe_rows",
    "ground_truth_safe_count",
    "ground_truth_vuln_count",
    "ground_truth_pending_count",
    "accuracy_labeled_count",
    "accuracy_correct",
    "confusion_tp",
    "confusion_fp",
    "confusion_tn",
    "confusion_fn",
)


def _hop_sort_key(path: Path) -> Tuple[int, str]:
    m = re.search(r"_hop(\d+)\.json$", path.name, re.I)
    if m:
        return (int(m.group(1)), path.name)
    return (999, path.name)


def _load_hop_payload(path: Path) -> Tuple[int, Dict[str, Any], List[Dict[str, Any]]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    summary = data.get("summary") or {}
    hop = int(summary.get("hop") or 0)
    rows = data.get("rows") or []
    return hop, summary, rows


def _merge_pattern_stats(summaries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    acc: Dict[str, Dict[str, Any]] = {}
    for summary in summaries:
        for row in summary.get("per_pattern_stats") or []:
            pat = str(row.get("pattern") or "")
            if not pat:
                continue
            if pat not in acc:
                acc[pat] = {
                    "pattern": pat,
                    "p_index": row.get("p_index"),
                    "fire": 0,
                    "safe_match_count": 0,
                    "false_safe_count": 0,
                }
            acc[pat]["fire"] += int(row.get("fire") or 0)
            acc[pat]["safe_match_count"] += int(row.get("safe_match_count") or row.get("tp") or 0)
            acc[pat]["false_safe_count"] += int(row.get("false_safe_count") or row.get("fp") or 0)
            if acc[pat].get("p_index") is None and row.get("p_index") is not None:
                acc[pat]["p_index"] = row.get("p_index")
    out: List[Dict[str, Any]] = []
    for pat in acc:
        r = acc[pat]
        fire = r["fire"]
        safe_match_count = r["safe_match_count"]
        false_safe_count = r["false_safe_count"]
        soundness = round(safe_match_count / fire, 4) if fire else None
        out.append(
            {
                "p_index": r.get("p_index"),
                "pattern": pat,
                "fire": fire,
                "safe_match_count": safe_match_count,
                "false_safe_count": false_safe_count,
                "soundness": soundness,
            }
        )
    out.sort(key=lambda x: (x.get("p_index") is None, x.get("p_index") or 999, x["pattern"]))
    return out


def _merge_summary_ints(summaries: List[Dict[str, Any]]) -> Dict[str, Any]:
    merged: Dict[str, int] = {k: 0 for k in _SUM_KEYS_INT}
    for summary in summaries:
        for k in _SUM_KEYS_INT:
            merged[k] += int(summary.get(k) or 0)
    tp = merged["confusion_tp"]
    fp = merged["confusion_fp"]
    fn = merged["confusion_fn"]
    labeled = merged["accuracy_labeled_count"]
    correct = merged["accuracy_correct"]
    pr_denom = tp + fp
    rc_denom = tp + fn
    merged_out: Dict[str, Any] = dict(merged)
    merged_out["accuracy"] = round(correct / labeled, 4) if labeled else None
    merged_out["precision_vuln"] = round(tp / pr_denom, 4) if pr_denom else None
    merged_out["recall_vuln"] = round(tp / rc_denom, 4) if rc_denom else None
    return merged_out


def _per_hop_slice(summary: Dict[str, Any], path: Path) -> Dict[str, Any]:
    keys = list(_SUM_KEYS_INT) + [
        "graph_name",
        "sink_type",
        "max_hop_allow",
        "hop",
        "accuracy",
        "precision_vuln",
        "recall_vuln",
        "raw_candidate_count",
        "sanitizer_candidate_count",
        "post_sanitizer_count",
        "post_dedup_count",
        "distinct_config_count",
        "distinct_sink_count",
    ]
    out: Dict[str, Any] = {"file": path.name}
    for k in keys:
        if k in summary:
            out[k] = summary[k]
    return out


def build_hops_summary(paths: List[Path]) -> Dict[str, Any]:
    ordered = sorted(paths, key=_hop_sort_key)
    blocks: List[Tuple[Path, int, Dict[str, Any], List[Dict[str, Any]]]] = []
    summaries: List[Dict[str, Any]] = []
    for p in ordered:
        hop, summary, rows = _load_hop_payload(p)
        blocks.append((p, hop, summary, rows))
        summaries.append(summary)
    first = summaries[0] if summaries else {}
    pattern_merged = _merge_pattern_stats(summaries)
    merged_counts = _merge_summary_ints(summaries)
    per_hop = []
    for p, hop, summary, _rows in blocks:
        per_hop.append({"hop": hop, "path": str(p.resolve()), **_per_hop_slice(summary, p)})
    meta = {
        "graph_name": first.get("graph_name"),
        "sink_type": first.get("sink_type"),
        "max_hop_allow": first.get("max_hop_allow"),
        "ground_truth_filter_enabled": first.get("ground_truth_filter_enabled"),
        "raw_candidate_count": first.get("raw_candidate_count"),
        "sanitizer_candidate_count": first.get("sanitizer_candidate_count"),
        "post_sanitizer_count": first.get("post_sanitizer_count"),
        "discovery_elapsed_seconds": first.get("discovery_elapsed_seconds"),
    }
    return {
        "kind": "copy_sink_hops_merged_summary",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": [{"hop": h, "path": str(p.resolve())} for p, h, _, _ in blocks],
        "meta": {k: v for k, v in meta.items() if v is not None},
        "merged_counts": merged_counts,
        "per_pattern_merged": pattern_merged,
        "per_hop": per_hop,
    }


def default_output_path(paths: List[Path]) -> Path:
    first = paths[0]
    stem = re.sub(r"_hop\d+$", "", first.stem, flags=re.I)
    return first.parent / f"{stem}_hops_summary.json"


def write_hops_summary(paths: List[Path], output_path: Path) -> Dict[str, Any]:
    """
    Build merged hop summary and write JSON to output_path. Returns the payload dict.
    """
    payload = build_hops_summary(paths)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Merge COPY_SINK hop JSON outputs into one summary JSON.",
    )
    parser.add_argument("json_paths", nargs="+", type=Path, help="Discovery *_hopN.json files")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output JSON (default: next to first input, <stem>_hops_summary.json)",
    )
    args = parser.parse_args()
    paths = [p.resolve() for p in args.json_paths]
    for p in paths:
        if not p.is_file():
            print(f"Not a file: {p}", file=sys.stderr)
            return 1
    out = args.output or default_output_path(paths)
    write_hops_summary(paths, out)
    print(f"Wrote: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
