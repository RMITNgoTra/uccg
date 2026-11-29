import argparse
import json
import os
import re
import sys
from datetime import datetime


ALLOWED_SINKS = {"memcpy", "memmove", "strcpy", "strncpy", "memset", "sprintf", "vsprintf", "snprintf", "vsnprintf"}
CONFIG_AT_ARG_START_PATTERN = re.compile(r"[(,\[]\s*CONFIG_[A-Z0-9_]+")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate joern_copysink_all_findings.json after run_fair_comparison.py")
    parser.add_argument(
        "--json",
        default=os.path.join(os.path.dirname(__file__), "output", "joern_copysink_all_findings.json"),
        help="Path to joern_copysink_all_findings.json",
    )
    parser.add_argument(
        "--report-dir",
        default=os.path.join(os.path.dirname(__file__), "output"),
        help="Directory to write test report JSON",
    )
    parser.add_argument(
        "--expressibility-json",
        default=os.path.join(os.path.dirname(__file__), "output", "joern_config_expressibility_test.json"),
        help="Path to joern_config_expressibility_test.json",
    )
    args = parser.parse_args()

    json_path = os.path.abspath(args.json)
    if not os.path.isfile(json_path):
        print(f"[test] JSON file not found: {json_path}", file=sys.stderr)
        return 1

    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    sink_breakdown = data.get("sink_breakdown", {})
    findings = data.get("findings", [])

    if not isinstance(findings, list):
        print("[test] findings is not a list", file=sys.stderr)
        return 1
    if not isinstance(sink_breakdown, dict):
        print("[test] sink_breakdown is not a dict", file=sys.stderr)
        return 1

    invalid_sink_count = 0
    config_related = []
    nonrelated = []

    for item in findings:
        sink = str(item.get("sink", ""))
        if sink not in ALLOWED_SINKS:
            invalid_sink_count += 1
        finding = {
            "sink": sink,
            "file": str(item.get("file", "")),
            "line": int(item.get("line", -1)),
            "method": str(item.get("method", "")),
            "code": str(item.get("code", "")),
        }
        code = str(item.get("code", ""))
        if CONFIG_AT_ARG_START_PATTERN.search(code):
            config_related.append(finding)
        else:
            nonrelated.append(finding)

    print(f"[test] JSON: {json_path}")
    print(f"[test] invalid_sink_count: {invalid_sink_count}")
    print(f"[test] config_related_count: {len(config_related)}")
    print(f"[test] nonrelated_count: {len(nonrelated)}")

    pass_checks = []
    fail_checks = []
    expressibility_json_path = os.path.abspath(args.expressibility_json)
    expressibility_exists = os.path.isfile(expressibility_json_path)

    if expressibility_exists:
        pass_checks.append("joern_config_expressibility_test.json exists")
    else:
        print(f"[test] expressibility JSON not found: {expressibility_json_path}", file=sys.stderr)
        fail_checks.append("joern_config_expressibility_test.json missing")

    if invalid_sink_count == 0:
        pass_checks.append("all findings use allowed sink names")
    else:
        fail_checks.append("findings contain sink outside allowed sink set")

    ok = len(fail_checks) == 0

    report_dir = os.path.abspath(args.report_dir)
    os.makedirs(report_dir, exist_ok=True)
    timestamp_prefix = datetime.now().strftime("%Y%m%d_%H%M")
    report_path = os.path.join(report_dir, f"{timestamp_prefix}_copysink_findings_test.json")
    report_data = {
        "timestamp": datetime.now().isoformat(),
        "status": "PASS" if ok else "FAIL",
        "input_json": json_path,
        "expressibility_json": expressibility_json_path,
        "metrics": {
            "invalid_sink_count": invalid_sink_count,
            "config_related_count": len(config_related),
            "nonrelated_count": len(nonrelated),
        },
        "configRelated": config_related,
        "nonrelated": nonrelated,
        "pass_checks": pass_checks,
        "fail_checks": fail_checks,
    }
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)
    print(f"[test] report_path: {report_path}")
    print(f"[test] pass_checks: {len(pass_checks)}")
    print(f"[test] fail_checks: {len(fail_checks)}")

    if ok:
        print("[test] PASS")
        return 0

    print("[test] FAIL", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
