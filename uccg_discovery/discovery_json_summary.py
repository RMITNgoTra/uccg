"""
Per-pattern sanitizer stats for COPY_SINK discovery rows (in-process only).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

try:
    from uccg_discovery.copy_sink_sanitizer_v2 import (
        COPY_SINK_PATTERN_P_INDEX,
        COPY_SINK_REPORT_PATTERN_ORDER,
    )
except ImportError:
    from copy_sink_sanitizer_v2 import (
        COPY_SINK_PATTERN_P_INDEX,
        COPY_SINK_REPORT_PATTERN_ORDER,
    )


def default_pattern_report_order() -> List[str]:
    return list(COPY_SINK_REPORT_PATTERN_ORDER)


def _norm_ground_truth(value: Any) -> str:
    s = (value or "").strip().lower()
    if s.startswith("vuln"):
        return "vuln"
    if s.startswith("safe"):
        return "safe"
    return "pending"


def compute_per_pattern_stats(
    rows: Sequence[Dict[str, Any]],
    pattern_order: Optional[Sequence[str]] = None,
    drop_zero_fire: bool = False,
) -> List[Dict[str, Any]]:
    """
    Labeled rows only (ground_truth safe|vuln). For pattern P where row["sanitizer"] == P:
    fire = count, safe_match_count = GT safe, false_safe_count = GT vuln,
    soundness = safe_match_count / fire (sanitizer soundness when pattern fires).
    Default order is COPY_SINK_REPORT_PATTERN_ORDER. p_index uses COPY_SINK_PATTERN_P_INDEX;
    unknown pattern ids get stable indices from 4 upward.
    """
    if pattern_order is not None:
        order = list(pattern_order)
        seen_patterns = {str(r.get("sanitizer")) for r in rows if r.get("sanitizer")}
        for p in sorted(seen_patterns):
            if p and p not in order:
                order.append(p)
    else:
        order = list(COPY_SINK_REPORT_PATTERN_ORDER)
    out: List[Dict[str, Any]] = []
    unknown_index: Dict[str, int] = {}
    next_unknown = 4
    for pattern in order:
        labeled = [
            r
            for r in rows
            if r.get("sanitizer") == pattern and _norm_ground_truth(r.get("ground_truth")) in ("safe", "vuln")
        ]
        fire = len(labeled)
        if drop_zero_fire and fire == 0:
            continue
        safe_match_count = sum(1 for r in labeled if _norm_ground_truth(r.get("ground_truth")) == "safe")
        false_safe_count = sum(1 for r in labeled if _norm_ground_truth(r.get("ground_truth")) == "vuln")
        soundness = round(safe_match_count / fire, 4) if fire else None
        if pattern in COPY_SINK_PATTERN_P_INDEX:
            p_index = COPY_SINK_PATTERN_P_INDEX[pattern]
        else:
            if pattern not in unknown_index:
                unknown_index[pattern] = next_unknown
                next_unknown += 1
            p_index = unknown_index[pattern]
        out.append(
            {
                "p_index": p_index,
                "pattern": pattern,
                "fire": fire,
                "safe_match_count": safe_match_count,
                "false_safe_count": false_safe_count,
                "soundness": soundness,
            }
        )
    return out
