import argparse
import json
import os
import sys
from datetime import datetime


def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_joern_key(item: dict) -> str:
    file_path = str(item.get("file", "")).strip()
    line = int(item.get("line", -1))
    sink = str(item.get("sink", "")).strip()
    return f"{file_path}:{line}:{sink}"


def build_ground_truth_key(item: dict) -> str:
    return str(item.get("sink_file_line_name", "")).strip()


def infer_ground_truth_hop(item: dict):
    path_node = item.get("path_node")
    if isinstance(path_node, list) and len(path_node) >= 2:
        return len(path_node) - 1
    return None


def normalize_joern_item(item: dict) -> dict:
    return {
        "sink": str(item.get("sink", "")),
        "file": str(item.get("file", "")),
        "line": int(item.get("line", -1)),
        "method": str(item.get("method", "")),
        "code": str(item.get("code", "")),
    }


def normalize_ground_truth_item(item: dict) -> dict:
    return {
        "ground_truth": str(item.get("ground_truth", "")),
        "correctness": bool(item.get("correctness", False)),
        "config_name": str(item.get("config_name", "")),
        "sink_file_line_name": str(item.get("sink_file_line_name", "")),
        "hop": infer_ground_truth_hop(item),
    }


def build_set_from_joern_findings(items: list) -> dict:
    result = {}
    for item in items:
        key = build_joern_key(item)
        result[key] = normalize_joern_item(item)
    return result


def compare_one(joern_map: dict, gt_map: dict) -> dict:
    joern_keys = set(joern_map.keys())
    gt_keys = set(gt_map.keys())
    overlap_keys = sorted(joern_keys & gt_keys)
    joern_only_keys = sorted(joern_keys - gt_keys)
    gt_only_keys = sorted(gt_keys - joern_keys)
    uccg_only = [
        {
            "key": key,
            "hop": gt_map[key].get("hop"),
            "uccg": gt_map[key],
        }
        for key in gt_only_keys
    ]
    uccg_only_vuln = [
        row
        for row in uccg_only
        if str((row.get("uccg") or {}).get("ground_truth", "")).strip().lower().startswith("vuln")
    ]

    overlap = [
        {
            "key": key,
            "hop": gt_map[key].get("hop"),
            "joern": joern_map[key],
            "uccg": gt_map[key],
        }
        for key in overlap_keys
    ]
    joern_uccg_overlap_vuln = [
        row
        for row in overlap
        if str((row.get("uccg") or {}).get("ground_truth", "")).strip().lower().startswith("vuln")
    ]

    return {
        "summary": {
            "joern_count": len(joern_keys),
            "uccg_count": len(gt_keys),
            "overlap_count": len(overlap_keys),
            "joern_uccg_overlap_vuln_count": len(joern_uccg_overlap_vuln),
            "joern_only_count": len(joern_only_keys),
            "uccg_only_count": len(gt_only_keys),
            "uccg_only_vuln_count": len(uccg_only_vuln),
        },
        "overlap": overlap,
        "joern_uccg_overlap_vuln": joern_uccg_overlap_vuln,
        "joern_only": [
            {
                "key": key,
                "joern": joern_map[key],
            }
            for key in joern_only_keys
        ],
        "uccg_only": uccg_only,
        "uccg_only_vuln": uccg_only_vuln,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Joern findings with UCCG ground truth.")
    parser.add_argument(
        "--joern-grep-report",
        default=os.path.join(os.path.dirname(__file__), "output", "20260416_2013_copysink_findings_test.json"),
        help="Path to copysink findings test report JSON containing configRelated/nonrelated",
    )
    parser.add_argument(
        "--joern-raw-findings",
        default=os.path.join(os.path.dirname(__file__), "output", "joern_copysink_all_findings.json"),
        help="Path to Joern raw findings JSON (without grep filter)",
    )
    parser.add_argument(
        "--ground-truth",
        default=os.path.join(os.path.dirname(__file__), "output", "zephyr_ground_truth.json"),
        help="Path to zephyr_ground_truth.json",
    )
    parser.add_argument(
        "--report-dir",
        default=os.path.join(os.path.dirname(__file__), "output"),
        help="Directory to write comparison report JSON",
    )
    args = parser.parse_args()

    joern_grep_report_path = os.path.abspath(args.joern_grep_report)
    joern_raw_path = os.path.abspath(args.joern_raw_findings)
    ground_truth_path = os.path.abspath(args.ground_truth)

    if not os.path.isfile(joern_grep_report_path):
        print(f"[compare] Joern grep report not found: {joern_grep_report_path}", file=sys.stderr)
        return 1
    if not os.path.isfile(joern_raw_path):
        print(f"[compare] Joern raw findings not found: {joern_raw_path}", file=sys.stderr)
        return 1
    if not os.path.isfile(ground_truth_path):
        print(f"[compare] UCCG ground truth not found: {ground_truth_path}", file=sys.stderr)
        return 1

    joern_grep_report = load_json(joern_grep_report_path)
    joern_raw = load_json(joern_raw_path)
    ground_truth = load_json(ground_truth_path)

    joern_grep_items = joern_grep_report.get("configRelated", [])
    joern_raw_items = joern_raw.get("findings", [])
    gt_items = ground_truth.get("entries", [])

    if not isinstance(joern_grep_items, list):
        print("[compare] configRelated is not a list", file=sys.stderr)
        return 1
    if not isinstance(joern_raw_items, list):
        print("[compare] raw findings is not a list", file=sys.stderr)
        return 1
    if not isinstance(gt_items, list):
        print("[compare] uccg entries is not a list", file=sys.stderr)
        return 1

    gt_map = {}
    for item in gt_items:
        key = build_ground_truth_key(item)
        gt_map[key] = normalize_ground_truth_item(item)

    joern_grep_map = build_set_from_joern_findings(joern_grep_items)
    joern_raw_map = build_set_from_joern_findings(joern_raw_items)
    compare_grep = compare_one(joern_grep_map, gt_map)
    compare_raw = compare_one(joern_raw_map, gt_map)

    report = {
        "timestamp": datetime.now().isoformat(),
        "joern_grep_report": joern_grep_report_path,
        "joern_raw_findings": joern_raw_path,
        "uccg_ground_truth": ground_truth_path,
        "compare_joern_with_grep_config_vs_ground_truth": compare_grep,
        "compare_joern_raw_without_grep_vs_ground_truth": compare_raw,
    }

    report_dir = os.path.abspath(args.report_dir)
    os.makedirs(report_dir, exist_ok=True)
    timestamp_prefix = datetime.now().strftime("%Y%m%d_%H%M")
    report_path = os.path.join(report_dir, f"{timestamp_prefix}_joern_vs_ground_truth.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("[compare] with grep CONFIG_:")
    print(f"[compare]   joern_count: {compare_grep['summary']['joern_count']}")
    print(f"[compare]   uccg_count: {compare_grep['summary']['uccg_count']}")
    print(f"[compare]   overlap_count: {compare_grep['summary']['overlap_count']}")
    print(f"[compare]   joern_uccg_overlap_vuln_count: {compare_grep['summary']['joern_uccg_overlap_vuln_count']}")
    print(f"[compare]   joern_only_count: {compare_grep['summary']['joern_only_count']}")
    print(f"[compare]   uccg_only_count: {compare_grep['summary']['uccg_only_count']}")
    print(f"[compare]   uccg_only_vuln_count: {compare_grep['summary']['uccg_only_vuln_count']}")
    print("[compare] without grep (raw Joern):")
    print(f"[compare]   joern_count: {compare_raw['summary']['joern_count']}")
    print(f"[compare]   uccg_count: {compare_raw['summary']['uccg_count']}")
    print(f"[compare]   overlap_count: {compare_raw['summary']['overlap_count']}")
    print(f"[compare]   joern_uccg_overlap_vuln_count: {compare_raw['summary']['joern_uccg_overlap_vuln_count']}")
    print(f"[compare]   joern_only_count: {compare_raw['summary']['joern_only_count']}")
    print(f"[compare]   uccg_only_count: {compare_raw['summary']['uccg_only_count']}")
    print(f"[compare]   uccg_only_vuln_count: {compare_raw['summary']['uccg_only_vuln_count']}")
    print(f"[compare] report_path: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
