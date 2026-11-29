import re
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output


SINK_WRAPPER_TARGETS = {
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
}

MAX_MACRO_BODY_LENGTH = 200

NOISE_PATH_PREFIXES = (
    "include/zephyr/sys/",
)

_ATTRIBUTE_RE = re.compile(r'\b__attribute__\s*\(\(.*?\)\)', re.DOTALL)


def _parse_function_like_macros_from_content(content):
    pattern = re.compile(r"^#\s*define\s+(\w+)\s*\(([^)]*)\)\s+(.*)$")
    macros = {}
    macro_call_wrappers = {}

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped.startswith("#define"):
            continue
        match = pattern.match(stripped)
        if not match:
            continue
        name = match.group(1)
        params_raw = match.group(2)
        body = match.group(3).strip()
        if body.endswith("\\"):
            continue
        if len(body) > MAX_MACRO_BODY_LENGTH:
            continue
        if "CONFIG_" in body:
            continue
        if name in body:
            continue
        if "#" in body or "##" in body:
            continue
        params = [p.strip() for p in params_raw.split(",")] if params_raw.strip() else []
        macros[name] = {
            "params": params,
            "body": body,
        }
        lowered = body.replace(" ", "")
        for target in SINK_WRAPPER_TARGETS:
            if f"{target}(" in lowered:
                macro_call_wrappers[name] = target
                break

    return macros, macro_call_wrappers


def _expand_macros_in_line(line, macros):
    if line.lstrip().startswith("#define"):
        return line

    result = line
    max_iterations = 3
    for _ in range(max_iterations):
        changed = False
        for name, info in macros.items():
            if not name:
                continue
            params = info.get("params") or []
            body = info.get("body") or ""
            if not body:
                continue
            pattern = re.compile(r"\b" + re.escape(name) + r"\s*\(([^)]*)\)")

            def replace_call(match):
                args_raw = match.group(1)
                args = [a.strip() for a in args_raw.split(",")] if args_raw.strip() else []
                substituted = body
                for idx, param in enumerate(params):
                    if idx >= len(args):
                        break
                    if not param:
                        continue
                    arg_value = args[idx]
                    param_pattern = re.compile(r"\b" + re.escape(param) + r"\b")
                    substituted = param_pattern.sub(lambda _m, v=arg_value: v, substituted)
                return substituted

            new_result, count = pattern.subn(replace_call, result)
            if count:
                result = new_result
                changed = True
        if not changed:
            break
    return result


def _strip_attributes(content):
    """Remove __attribute__((…)) annotations that confuse tree-sitter parsing."""
    return _ATTRIBUTE_RE.sub('', content)


def _expand_macros_in_content(content, macros):
    if not macros:
        return content
    lines = content.splitlines()
    expanded_lines = []
    for line in lines:
        expanded_lines.append(_expand_macros_in_line(line, macros))
    return "\n".join(expanded_lines)


def _write_all_preprocessed_files(preprocessed_files, output_dir=None):
    output_root = Path(output_dir).resolve() if output_dir else Path(__file__).resolve().parent.parent / "output"
    output_root.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    out_base = output_root / f"{ts}_stage2_step3_preprocessed"
    written = 0
    for file_info in preprocessed_files:
        if file_info.get("error"):
            continue
        path = file_info.get("path", "")
        content = file_info.get("preprocessed_content", "")
        if not path:
            continue
        safe_path = path.replace("..", "__")
        out_path = out_base / safe_path
        out_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            out_path.write_text(content, encoding="utf-8")
            written += 1
        except Exception as e:
            print(f"  Write failed {out_path}: {e}")
    print(f"  Preprocessed source written: {written} files under {out_base}")


def run_preprocessor_light(cleaned_files, output_dir=None, graph_name=None):
    print("Step 1.3: Light Preprocessor - Expanding simple function-like macros...")
    start_time = time.time()

    if not isinstance(cleaned_files, list):
        cleaned_files = [cleaned_files] if cleaned_files else []

    preprocessed_files = []
    combined_wrappers = {}
    total_files = 0
    total_preprocessed_loc = 0

    for file_info in cleaned_files:
        path = file_info.get("path") or ""
        cleaned_content = file_info.get("cleaned_content") or ""
        if not path or not cleaned_content:
            continue

        if any(path.startswith(prefix) for prefix in NOISE_PATH_PREFIXES):
            macros = {}
            wrappers = {}
            preprocessed_content = cleaned_content
        else:
            macros, wrappers = _parse_function_like_macros_from_content(cleaned_content)
            for name, target in wrappers.items():
                combined_wrappers[name] = target
            preprocessed_content = _expand_macros_in_content(cleaned_content, macros)
        preprocessed_content = _strip_attributes(preprocessed_content)
        preprocessed_loc = len(preprocessed_content.splitlines()) if preprocessed_content.strip() else 0
        total_preprocessed_loc += preprocessed_loc
        total_files += 1

        file_entry = dict(file_info)
        file_entry["preprocessed_content"] = preprocessed_content
        file_entry["preprocessed_lines_of_code"] = preprocessed_loc
        file_entry["cleaned_content"] = preprocessed_content
        file_entry["cleaned_lines_of_code"] = preprocessed_loc
        preprocessed_files.append(file_entry)

        print(f"Preprocessed (light): {path} ({preprocessed_loc} LoC, wrappers: {len(wrappers)})")

    end_time = time.time()
    execution_time = end_time - start_time
    _write_all_preprocessed_files(preprocessed_files, output_dir=output_dir)

    output_data = {
        "step": "1.3",
        "step_name": "Light Preprocessor (macro expansion)",
        "total_files_processed": total_files,
        "total_preprocessed_lines_of_code": total_preprocessed_loc,
        "execution_time_seconds": round(execution_time, 2),
        "execution_time_formatted": f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        "preprocessed_files": preprocessed_files,
        "macro_call_wrappers": combined_wrappers,
    }
    if graph_name is not None:
        output_data["graph_name"] = graph_name

    out_root = output_dir or Path(__file__).parent.parent / "output"
    Path(out_root).mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")
    out_path = Path(out_root) / f"{timestamp}_stage2_step3_output.json"
    with open(out_path, "w", encoding="utf-8") as f:
        import json

        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"Output saved to: {out_path}")

    return preprocessed_files, combined_wrappers

