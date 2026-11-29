import re
import sys
import time
from datetime import datetime
from pathlib import Path
from pathlib import PurePosixPath

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output

DEFINE_DIRECT_CONFIG = re.compile(r"#define\s+(\w+)\s+[^\n]*?(\bCONFIG_[A-Z0-9_]+\b)")
DEFINE_ALIAS = re.compile(r"#define\s+(\w+)\s+(\w+)\s*$", re.MULTILINE)
DEFINE_ANY = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w+)\b", re.MULTILINE)
STRUCT_FIELD_BOUND_TOKEN = re.compile(r"\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)\s*\]")
LOCAL_INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"\s*$', re.MULTILINE)
STRUCT_BLOCK_RE = re.compile(
    r"\bstruct\s+([A-Za-z_]\w*)\s*\{(.*?)\}(?:\s+(?:__packed\b|__aligned\s*\([^)]*\)))*\s*;",
    re.DOTALL,
)
STRUCT_TYPED_FIELD_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*;")

NOISE_MACROS = frozenset({
    "IS_ENABLED", "STRINGIFY", "UTIL_STRINGIFY", "defined", "UTIL_AND", "UTIL_OR", "UTIL_NOT",
    "LOG_MODULE_REGISTER", "LOG_DBG", "LOG_INF", "LOG_WRN", "LOG_ERR", "BUILD_ASSERT",
    "CONTAINER_OF", "OFFSETOF", "ARRAY_SIZE", "MIN", "MAX",
})


def _scan_macros_from_content(content, direct, alias):
    for m in DEFINE_DIRECT_CONFIG.finditer(content):
        macro_name, config_name = m.group(1), m.group(2)
        if macro_name == config_name or macro_name in NOISE_MACROS:
            continue
        direct[macro_name] = config_name
    for m in DEFINE_ALIAS.finditer(content):
        macro_name, rhs = m.group(1), m.group(2)
        if macro_name == rhs or macro_name in NOISE_MACROS:
            continue
        if rhs.startswith("CONFIG_"):
            direct[macro_name] = rhs
        else:
            alias.setdefault(macro_name, []).append(rhs)


def _resolve_macro_to_config(direct, alias):
    def resolve(name, seen):
        if name in seen:
            return None
        seen.add(name)
        if name in direct:
            return direct[name]
        if name in alias:
            for r in alias[name]:
                out = resolve(r, seen)
                if out:
                    return out
        return None

    macro_to_config = {}
    for macro in set(direct) | set(alias):
        res = resolve(macro, set())
        if res:
            macro_to_config[macro] = res
    return macro_to_config


def _resolve_file_macros(direct, alias):
    """
    Per-file resolution: for each macro defined in this file, resolve to config name or None.
    Used to avoid false AFFECTS when the same macro name is defined differently elsewhere (e.g. BUF_SIZE=1024 vs BUF_SIZE=CONFIG_W1_SHELL_BUFFER_SIZE).
    """
    def resolve(name, seen):
        if name in seen:
            return None
        seen.add(name)
        if name in direct:
            return direct[name]
        if name in alias:
            for r in alias[name]:
                out = resolve(r, seen)
                if out:
                    return out
        return None

    result = {}
    for macro in set(direct) | set(alias):
        result[macro] = resolve(macro, set())
    return result


def _scan_struct_field_configs(content, file_macro_defs=None):
    out = {}
    file_macro_defs = file_macro_defs or {}
    for m in STRUCT_FIELD_BOUND_TOKEN.finditer(content or ""):
        field_name = m.group(1)
        token_name = m.group(2)
        if token_name.startswith("CONFIG_"):
            config_name = token_name
        else:
            config_name = file_macro_defs.get(token_name)
        if not field_name or not config_name:
            continue
        if field_name not in out:
            out[field_name] = []
        entry = {"config": config_name, "token": token_name}
        if entry not in out[field_name]:
            out[field_name].append(entry)
    return out


def _scan_macro_define_lines(content):
    out = {}
    for m in DEFINE_ANY.finditer(content or ""):
        name = (m.group(1) or "").strip()
        if not name:
            continue
        line = (content or "").count("\n", 0, m.start()) + 1
        out.setdefault(name, [])
        if line not in out[name]:
            out[name].append(line)
    return out


def _scan_struct_type_configs(content, file_macro_defs=None):
    file_macro_defs = file_macro_defs or {}
    type_bounds = {}
    type_deps = {}
    type_lines = {}
    for m in STRUCT_BLOCK_RE.finditer(content or ""):
        type_name = (m.group(1) or "").strip()
        body = m.group(2) or ""
        if not type_name:
            continue
        type_lines[type_name] = (content or "").count("\n", 0, m.start()) + 1
        entries = []
        for fm in STRUCT_FIELD_BOUND_TOKEN.finditer(body):
            field_name = fm.group(1)
            token_name = fm.group(2)
            if token_name.startswith("CONFIG_"):
                config_name = token_name
            else:
                config_name = file_macro_defs.get(token_name)
            if not field_name or not config_name:
                continue
            entry = {"field": field_name, "config": config_name, "token": token_name}
            if entry not in entries:
                entries.append(entry)
        if entries:
            type_bounds[type_name] = entries
        deps = []
        for dm in STRUCT_TYPED_FIELD_RE.finditer(body):
            nested = (dm.group(1) or "").strip()
            if nested and nested != type_name and nested not in deps:
                deps.append(nested)
        if deps:
            type_deps[type_name] = deps
    return type_bounds, type_deps, type_lines


def _scan_local_includes(content):
    out = []
    for m in LOCAL_INCLUDE_RE.finditer(content or ""):
        name = (m.group(1) or "").strip()
        if name:
            out.append(name)
    return out


def _resolve_local_include(source_path, include_name, known_paths):
    try:
        src_parent = PurePosixPath(source_path).parent
    except Exception:
        return None
    candidate = (src_parent / include_name).as_posix()
    if candidate in known_paths:
        return candidate
    return None


def _merge_struct_field_configs(path, include_targets_by_path, base_map, memo, visiting):
    if path in memo:
        return memo[path]
    if path in visiting:
        return {}
    visiting.add(path)
    merged = {}
    for field_name, cfgs in (base_map.get(path) or {}).items():
        if field_name not in merged:
            merged[field_name] = []
        for cfg_entry in cfgs or []:
            if cfg_entry not in merged[field_name]:
                merged[field_name].append(cfg_entry)
    for target in include_targets_by_path.get(path, []):
        target_map = _merge_struct_field_configs(target, include_targets_by_path, base_map, memo, visiting)
        for field_name, cfgs in (target_map or {}).items():
            if field_name not in merged:
                merged[field_name] = []
            for cfg_entry in cfgs or []:
                if cfg_entry not in merged[field_name]:
                    merged[field_name].append(cfg_entry)
    visiting.remove(path)
    memo[path] = merged
    return merged


def _merge_struct_type_configs(path, include_targets_by_path, base_bounds, base_deps, memo_bounds, memo_deps, visiting):
    if path in memo_bounds and path in memo_deps:
        return memo_bounds[path], memo_deps[path]
    if path in visiting:
        return {}, {}
    visiting.add(path)
    merged_bounds = {}
    merged_deps = {}
    for type_name, entries in (base_bounds.get(path) or {}).items():
        merged_bounds.setdefault(type_name, [])
        for entry in entries or []:
            if entry not in merged_bounds[type_name]:
                merged_bounds[type_name].append(entry)
    for type_name, deps in (base_deps.get(path) or {}).items():
        merged_deps.setdefault(type_name, [])
        for dep in deps or []:
            if dep not in merged_deps[type_name]:
                merged_deps[type_name].append(dep)
    for target in include_targets_by_path.get(path, []):
        tb, td = _merge_struct_type_configs(target, include_targets_by_path, base_bounds, base_deps, memo_bounds, memo_deps, visiting)
        for type_name, entries in (tb or {}).items():
            merged_bounds.setdefault(type_name, [])
            for entry in entries or []:
                if entry not in merged_bounds[type_name]:
                    merged_bounds[type_name].append(entry)
        for type_name, deps in (td or {}).items():
            merged_deps.setdefault(type_name, [])
            for dep in deps or []:
                if dep not in merged_deps[type_name]:
                    merged_deps[type_name].append(dep)
    visiting.remove(path)
    memo_bounds[path] = merged_bounds
    memo_deps[path] = merged_deps
    return merged_bounds, merged_deps


def run_step2(validated_input, output_dir=None, graph_name=None):
    print("Step 1.2: Preprocessing and Noise Removal - Removing comments and whitespace...")
    start_time = time.time()

    direct = {}
    alias = {}
    macro_defs_per_file = {}
    struct_field_configs_per_file = {}
    macro_def_lines_per_file = {}
    struct_type_configs_per_file = {}
    struct_type_deps_per_file = {}
    struct_type_lines_per_file = {}
    local_includes_per_file = {}
    content_by_path = {}
    cleaned_files = []
    total_original_loc = 0
    total_cleaned_loc = 0

    for file_info in validated_input:
        file_path = Path(file_info['absolute_path'])
        original_loc = file_info.get('lines_of_code', 0)
        total_original_loc += original_loc

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()

            _scan_macros_from_content(content, direct, alias)
            direct_f, alias_f = {}, {}
            _scan_macros_from_content(content, direct_f, alias_f)
            file_macro_defs = _resolve_file_macros(direct_f, alias_f)
            macro_defs_per_file[file_info['path']] = file_macro_defs
            macro_def_lines_per_file[file_info['path']] = _scan_macro_define_lines(content)
            struct_field_configs_per_file[file_info['path']] = _scan_struct_field_configs(content, file_macro_defs)
            type_bounds, type_deps, type_lines = _scan_struct_type_configs(content, file_macro_defs)
            struct_type_configs_per_file[file_info['path']] = type_bounds
            struct_type_deps_per_file[file_info['path']] = type_deps
            struct_type_lines_per_file[file_info['path']] = type_lines
            local_includes_per_file[file_info['path']] = _scan_local_includes(content)
            content_by_path[file_info['path']] = True

            cleaned_content = remove_comments(content)
            cleaned_content = remove_whitespace(cleaned_content)
            
            cleaned_loc = len(cleaned_content.splitlines()) if cleaned_content.strip() else 0
            total_cleaned_loc += cleaned_loc
            
            cleaned_files.append({
                'path': file_info['path'],
                'absolute_path': file_info['absolute_path'],
                'size': file_info['size'],
                'encoding': file_info['encoding'],
                'original_lines_of_code': original_loc,
                'cleaned_lines_of_code': cleaned_loc,
                'cleaned_content': cleaned_content
            })
            
            print(f"Cleaned: {file_info['path']} ({original_loc} -> {cleaned_loc} LoC)")
            
        except (IOError, OSError, UnicodeDecodeError) as e:
            print(f"Error processing {file_info['path']}: {e}")
            cleaned_files.append({
                'path': file_info['path'],
                'absolute_path': file_info['absolute_path'],
                'error': str(e),
                'original_lines_of_code': original_loc,
                'cleaned_lines_of_code': 0
            })
            continue

    known_paths = set(content_by_path.keys())
    include_targets_by_path = {}
    for source_path, include_names in local_includes_per_file.items():
        targets = []
        for include_name in include_names or []:
            target = _resolve_local_include(source_path, include_name, known_paths)
            if target and target not in targets:
                targets.append(target)
        include_targets_by_path[source_path] = targets
    merged_struct_fields = {}
    merged_struct_type_configs = {}
    merged_struct_type_deps = {}
    merged_struct_type_lines = {}
    memo = {}
    for source_path in known_paths:
        merged_struct_fields[source_path] = _merge_struct_field_configs(
            source_path,
            include_targets_by_path,
            struct_field_configs_per_file,
            memo,
            set(),
        )
        # Keep type ownership in the original declaring file.
        # Do not propagate Type nodes to includer .c files (avoids duplicate type nodes).
        merged_struct_type_configs[source_path] = struct_type_configs_per_file.get(source_path, {})
        merged_struct_type_deps[source_path] = struct_type_deps_per_file.get(source_path, {})
        merged_struct_type_lines[source_path] = struct_type_lines_per_file.get(source_path, {})
    struct_field_configs_per_file = merged_struct_fields
    struct_type_configs_per_file = merged_struct_type_configs
    struct_type_deps_per_file = merged_struct_type_deps
    struct_type_lines_per_file = merged_struct_type_lines

    macro_to_config = _resolve_macro_to_config(direct, alias)
    end_time = time.time()
    execution_time = end_time - start_time

    output_data = {
        'step': '1.2',
        'step_name': 'Preprocessing and Noise Removal',
        'total_files_processed': len(cleaned_files),
        'total_original_lines_of_code': total_original_loc,
        'total_cleaned_lines_of_code': total_cleaned_loc,
        'reduction_percentage': round((1 - total_cleaned_loc / total_original_loc) * 100, 2) if total_original_loc > 0 else 0,
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'cleaned_files': cleaned_files,
        'macro_to_config': macro_to_config,
        'macro_defs_per_file': macro_defs_per_file,
        'macro_def_lines_per_file': macro_def_lines_per_file,
        'struct_field_configs_per_file': struct_field_configs_per_file,
        'struct_type_configs_per_file': struct_type_configs_per_file,
        'struct_type_deps_per_file': struct_type_deps_per_file,
        'struct_type_lines_per_file': struct_type_lines_per_file,
    }
    if graph_name is not None:
        output_data['graph_name'] = graph_name

    save_step_output(output_data, 'stage2_step2', output_dir or 'output')
    print(f"Step 1.2 completed: {len(cleaned_files)} files processed, {total_original_loc} -> {total_cleaned_loc} LoC ({output_data['reduction_percentage']}% reduction), macro_to_config: {len(macro_to_config)}, macro_defs_per_file: {len(macro_defs_per_file)} files (took {output_data['execution_time_formatted']})")

    return cleaned_files, macro_to_config, macro_defs_per_file, macro_def_lines_per_file, struct_field_configs_per_file, struct_type_configs_per_file, struct_type_deps_per_file, struct_type_lines_per_file


def _write_all_cleaned_files(cleaned_files, output_dir=None):
    output_root = Path(output_dir).resolve() if output_dir else Path(__file__).resolve().parent.parent / "output"
    output_root.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    out_base = output_root / f"{ts}_stage2_step2_cleaned"
    written = 0
    for file_info in cleaned_files:
        if file_info.get("error"):
            continue
        path = file_info.get("path", "")
        content = file_info.get("cleaned_content", "")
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
    print(f"  Cleaned source written: {written} files under {out_base}")


def remove_comments(content):
    result = []
    i = 0
    n = len(content)
    while i < n:
        if i < n - 1 and content[i:i+2] == '//':
            while i < n and content[i] not in '\n\r':
                i += 1
        elif i < n - 1 and content[i:i+2] == '/*':
            i += 2
            newline_count = 0
            while i < n:
                if i < n - 1 and content[i:i+2] == '*/':
                    i += 2
                    for _ in range(newline_count):
                        result.append('\n')
                    if newline_count == 0:
                        result.append(' ')
                    break
                if content[i] in '\n\r':
                    newline_count += 1
                i += 1
        else:
            result.append(content[i])
            i += 1
    return ''.join(result)


def remove_whitespace(content):
    lines = content.split('\n')
    cleaned_lines = [line.strip() for line in lines]
    return '\n'.join(cleaned_lines)
