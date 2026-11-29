"""
Step 1.6: Create Graph Edges (AST + CFG + DFG)

Builds CFG and DFG edges from AST-derived nodes:
- AST/structure: CONTAINED_IN (node -> function), DEFINES
- CFG: CONTAINS (ConfigBranch -> Statement or Operation in #if block)
- DFG: DATA_FLOW (variable -> variable), USES (operation/statement -> variable; reverse for "used by")

Other edges: CALLS (caller -> operation), AFFECTS (ConfigParam -> Variable/Statement/Operation).
"""

import bisect
import json
import os
import re
import time
from datetime import datetime
from pathlib import Path

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output


class _EdgeWriter:
    """Write each edge to a JSONL file immediately to reduce RAM. Tracks counts per type."""

    REL_TYPES = (
        'CALLS',
        'DEFINES',
        'USES',
        'DATA_FLOW',
        'RESULT_FLOWS_TO',
        'CONTAINED_IN',
        'CONTAINS',
        'AFFECTS',
        'CONTROLS',
        'TYPE_CONTAINS',
        'INSTANCE_OF',
    )

    def __init__(self, edges_dir):
        self.edges_dir = Path(edges_dir)
        self.edges_dir.mkdir(parents=True, exist_ok=True)
        self.files = {}
        self.counts = {t: 0 for t in self.REL_TYPES}
        for t in self.REL_TYPES:
            self.files[t] = open(self.edges_dir / f"{t}.jsonl", 'w', encoding='utf-8')

    def write(self, edge_type, edge_dict):
        self.files[edge_type].write(json.dumps(edge_dict, ensure_ascii=False) + '\n')
        self.counts[edge_type] += 1

    def close(self):
        for f in self.files.values():
            f.close()
        self.files.clear()


# --- Node ID helpers (stable string IDs for edges) ---

def _function_id(fn):
    return f"F:{fn.get('file', '')}:{fn.get('line', 0)}:{fn.get('name', '')}"


def _variable_id(name):
    return f"V:{name}"


def _variable_id_from_node(var_node):
    if isinstance(var_node, dict) and var_node.get('id'):
        return var_node['id']
    if isinstance(var_node, str):
        return f"V:{var_node}"
    return None


def _operation_id(name):
    return f"O:{name}"


def _operation_id_from_node(op_node):
    if isinstance(op_node, dict) and op_node.get('id'):
        return op_node['id']
    if isinstance(op_node, dict):
        return f"O:{op_node.get('file','')}:{op_node.get('line',0)}:{op_node.get('name','')}"
    if isinstance(op_node, str):
        return f"O:{op_node}"
    return None


def _statement_id(stmt):
    return f"S:{stmt.get('file', '')}:{stmt.get('line', 0)}:{stmt.get('column', 0)}"


def _config_branch_id(cb):
    base = f"C:{cb.get('file', '')}:{cb.get('line', 0)}"
    if cb.get('branch_kind') == 'else':
        return f"{base}:else"
    return base


def _config_param_id(param_name):
    return f"CONFIG:{param_name}" if param_name else None


def _type_id(file_path, type_name):
    return f"T:{file_path}:{type_name}"


CONFIG_NAME_RE = re.compile(r"CONFIG_[A-Z0-9_]+")
CONFIG_PATTERN_WORD = re.compile(r"\bCONFIG_[A-Z0-9_]+\b")
AFFECTS_NOISE_OPERATIONS = frozenset({
    "LOG_MODULE_REGISTER", "LOG_DBG", "LOG_INF", "LOG_WRN", "LOG_ERR",
    "LOG_HEXDUMP_DBG", "LOG_HEXDUMP_INF", "IS_ENABLED", "defined",
    "UTIL_NOT", "UTIL_AND", "UTIL_OR", "STRINGIFY", "UTIL_STRINGIFY",
    "DEVICE_DT_INST_DEFINE", "NET_DEVICE_DT_INST_DEFINE", "DEVICE_DEFINE",
    "Z_DEVICE_DEFINE", "DEVICE_DT_DEFINE", "DT_INST_PROP", "DT_PROP",
    "DT_INST_FOREACH_STATUS_OKAY", "SHELL_CMD_REGISTER",
    "SHELL_STATIC_SUBCMD_SET_CREATE", "SYS_INIT", "Z_INIT_ENTRY_DEFINE",
    "BUILD_ASSERT",
})
STRUCT_TYPE_REF_RE = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\b")
MEMBER_ACCESS_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)")
MEMBER_CHAIN_RE = re.compile(r"\b([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w+)+)")
NOISE_FILE_PATTERNS = [
    "/tests/", "/boards/", "/dts/", "/doc/",
    "/scripts/", "/cmake/", "Kconfig", "CMakeLists.txt", "prj.conf", ".rst",
]


def _is_noise_file(file_path):
    """
    Used to skip creating config->code cross-edges (AFFECTS/CONTROLS) on noisy paths.
    """
    if not file_path:
        return True
    for pattern in NOISE_FILE_PATTERNS:
        if pattern in file_path:
            return True
    return False


_PREPROCESSOR_LINE_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef|elif|else|endif|define|undef|include)\b.*", re.MULTILINE)


def _strip_preprocessor_lines(text):
    """Remove preprocessor directive lines so CONFIG refs in #if/#ifdef are not treated as data flow."""
    return _PREPROCESSOR_LINE_RE.sub("", text)


def _config_refs_in_text(text, config_lookup):
    """Yield CONFIG_* names found in text that exist in config_lookup and are affects_eligible."""
    if not text or not config_lookup:
        return
    for m in CONFIG_NAME_RE.finditer(text):
        name = m.group(0)
        info = config_lookup.get(name)
        if info:
            yield name


def _config_refs_in_initializer(initializer_text, config_lookup):
    """
    Yield config symbol names found in variable initializer text.
    Uses word-boundary CONFIG_* regex and any whole-word identifier in config_lookup (affects_eligible).
    Critical for Category-3: ConfigParam -[:AFFECTS]-> Variable so path CONFIG -> Variable -> Operation exists.
    """
    if not initializer_text or not config_lookup:
        return
    seen = set()
    for m in CONFIG_PATTERN_WORD.finditer(initializer_text):
        name = m.group(0)
        if name in seen:
            continue
        info = config_lookup.get(name)
        if info:
            seen.add(name)
            yield name
    for word in re.findall(r"\b\w+\b", initializer_text):
        if word in seen:
            continue
        info = config_lookup.get(word)
        if info:
            seen.add(word)
            yield word


def _macro_refs_in_text(text, macro_to_config, file_path=None, macro_defs_per_file=None):
    """
    Yield (config_name, macro_name) for whole words in text that map to a config.
    When file_path and macro_defs_per_file are set, only yield if in this file the macro
    resolves to a config (not to a literal). Avoids false AFFECTS when the same macro name
    is defined differently elsewhere (e.g. BUF_SIZE=1024 in memc vs BUF_SIZE=CONFIG_* in w1).
    """
    if not text or not macro_to_config:
        return
    seen = set()
    for word in re.findall(r"\b\w+\b", text):
        if word not in macro_to_config or word in seen:
            continue
        seen.add(word)
        if file_path and macro_defs_per_file:
            file_defs = macro_defs_per_file.get(file_path, {})
            if word in file_defs:
                if file_defs[word] is None:
                    continue
                config_name = file_defs[word]
            else:
                config_name = macro_to_config[word]
        else:
            config_name = macro_to_config[word]
        yield (config_name, word)


def _op_args_to_text(arguments):
    if arguments is None:
        return ""
    if isinstance(arguments, str):
        return arguments
    if isinstance(arguments, (list, tuple)):
        return " ".join(str(a) for a in arguments)
    return str(arguments)


def _build_file_to_functions(functions):
    """Build index: file -> sorted list of (line, fn). Lookup containing function in O(log F)."""
    by_file = {}
    for fn in functions:
        f = fn.get('file', '')
        line = fn.get('line', 0)
        if f not in by_file:
            by_file[f] = []
        by_file[f].append((line, fn))
    for f in by_file:
        by_file[f].sort(key=lambda x: x[0])
    return by_file


def _get_containing_function(file_path, line, file_to_functions):
    """Return function in same file with func.line <= line <= func.end_line (largest such). O(log F)."""
    rows = file_to_functions.get(file_path)
    if not rows:
        return None
    lines_only = [r[0] for r in rows]
    i = bisect.bisect_right(lines_only, line) - 1
    if i < 0:
        return None
    fn = rows[i][1]
    end_line = fn.get('end_line')
    if end_line is not None and line > end_line:
        return None
    return fn


def _build_variable_scope_index(variables_list, file_to_functions):
    """
    Build (function_id, name) -> [(def_line, var_id)] for function-scope vars;
    and file_scope_index (file_path, name) -> [(def_line, var_id)] for file-scope (global/static) vars.
    Returns (scope_index, file_scope_index). Each list sorted by def_line desc for resolution.
    """
    by_scope = {}
    file_scope = {}
    for var in variables_list or []:
        if not var or not var.get('id'):
            continue
        vid = var['id']
        name = var.get('name')
        if not name:
            continue
        file_path = var.get('file', '')
        def_line = var.get('line', 0)
        fn = _get_containing_function(file_path, def_line, file_to_functions)
        if fn:
            key = (_function_id(fn), name)
            if key not in by_scope:
                by_scope[key] = []
            by_scope[key].append((def_line, vid))
        else:
            key = (file_path, name)
            if key not in file_scope:
                file_scope[key] = []
            file_scope[key].append((def_line, vid))
    for key in by_scope:
        by_scope[key].sort(key=lambda x: (-x[0], x[1]))
    for key in file_scope:
        file_scope[key].sort(key=lambda x: (-x[0], x[1]))
    return by_scope, file_scope


def _resolve_var_at(file_path, line, name, scope_index, file_to_functions, file_scope_index=None):
    fn = _get_containing_function(file_path, line, file_to_functions)
    key = (_function_id(fn), name) if fn else (None, name)
    cands = scope_index.get(key, [])
    for def_line, vid in cands:
        if def_line <= line:
            return vid
    if fn and file_scope_index:
        cands = file_scope_index.get((file_path, name), [])
        for def_line, vid in cands:
            if def_line <= line:
                return vid
    return None


def _create_all_edges_single_pass(semantic_nodes, edge_writer, config_lookup=None, macro_to_config=None, macro_defs_per_file=None, macro_def_lines_per_file=None, struct_field_configs_per_file=None, struct_type_configs_per_file=None, struct_type_deps_per_file=None, struct_type_lines_per_file=None):
    """
    Build all edge types with minimal passes. edge_writer has .write(edge_type, edge_dict)
    and writes each edge to a JSONL file immediately (reduces RAM).
    config_lookup: optional dict from Stage 1 (config parser) for AFFECTS/CONTROLS; if None, skip cross-edges.
    macro_to_config: optional dict {macro_name: config_name} from step 1.2 for AFFECTS via_macro.
    macro_defs_per_file: optional dict {file_path: {macro: config_name or None}} from step 1.2; when set, AFFECTS via_macro is file-scoped.
    """
    config_lookup = config_lookup or {}
    macro_to_config = macro_to_config or {}
    macro_defs_per_file = macro_defs_per_file or {}
    macro_def_lines_per_file = macro_def_lines_per_file or {}
    struct_field_configs_per_file = struct_field_configs_per_file or {}
    struct_type_configs_per_file = struct_type_configs_per_file or {}
    struct_type_deps_per_file = struct_type_deps_per_file or {}
    struct_type_lines_per_file = struct_type_lines_per_file or {}
    deferred_cross_edges = []

    def _defer_cross_edge(edge_type, edge_dict):
        deferred_cross_edges.append((edge_type, edge_dict))
    functions = semantic_nodes.get('functions', [])
    variables_raw = semantic_nodes.get('variables')
    if isinstance(variables_raw, dict):
        variables = list(variables_raw.values()) if variables_raw else []
    else:
        variables = list(variables_raw) if variables_raw else []
    existing_var_ids = {
        v.get("id")
        for v in variables
        if isinstance(v, dict) and v.get("id")
    }
    for file_path, file_defs in (macro_defs_per_file or {}).items():
        if not isinstance(file_defs, dict):
            continue
        for macro_name, resolved_config in file_defs.items():
            if not macro_name:
                continue
            macro_var_id = f"V:M:{file_path}:{macro_name}"
            if macro_var_id in existing_var_ids:
                continue
            macro_line = 0
            lines = (macro_def_lines_per_file.get(file_path) or {}).get(macro_name) or []
            if lines:
                macro_line = int(lines[0])
            variables.append({
                "type": "VARIABLE",
                "id": macro_var_id,
                "name": macro_name,
                "variable_type": "macro",
                "scope": "macro",
                "initialization": resolved_config or "",
                "file": file_path,
                "line": macro_line,
                "column": 0,
                "reference_count": 1,
                "is_macro": True,
            })
            existing_var_ids.add(macro_var_id)
    semantic_nodes["variables"] = variables
    existing_type_ids = set()
    types = list(semantic_nodes.get("types") or [])
    for t in types:
        if isinstance(t, dict) and t.get("id"):
            existing_type_ids.add(t["id"])
    for file_path in set(struct_type_configs_per_file.keys()) | set(struct_type_deps_per_file.keys()):
        type_bounds = struct_type_configs_per_file.get(file_path) or {}
        type_deps = struct_type_deps_per_file.get(file_path) or {}
        type_lines = struct_type_lines_per_file.get(file_path) or {}
        for type_name in set(type_bounds.keys()) | set(type_deps.keys()):
            if not type_name:
                continue
            tid = _type_id(file_path, type_name)
            if tid in existing_type_ids:
                continue
            types.append({
                "type": "TYPE",
                "id": tid,
                "name": type_name,
                "file": file_path,
                "line": int(type_lines.get(type_name) or 0),
                "column": 0,
                "kind": "struct",
            })
            existing_type_ids.add(tid)
    semantic_nodes["types"] = types
    type_ids_by_name = {}
    for t in types:
        if not isinstance(t, dict):
            continue
        tname = (t.get("name") or "").strip()
        tid = t.get("id")
        if not tname or not tid:
            continue
        type_ids_by_name.setdefault(tname, [])
        type_ids_by_name[tname].append({"id": tid, "file": t.get("file", "")})

    project_root = Path(__file__).resolve().parents[3]
    include_cache = {}
    _source_root_cache = [None]

    def _discover_source_root(sample_rel):
        """Walk project_root to find the actual directory prefix for graph-relative paths."""
        if _source_root_cache[0] is not None:
            return _source_root_cache[0]
        rel = (sample_rel or "").replace("\\", "/").lstrip("/")
        if not rel:
            _source_root_cache[0] = ""
            return ""
        for dirpath, _dirs, _files in os.walk(project_root):
            candidate = Path(dirpath) / rel
            if candidate.is_file():
                _source_root_cache[0] = str(dirpath)
                return str(dirpath)
        _source_root_cache[0] = ""
        return ""

    all_known_files = set()
    for fn in functions:
        f = fn.get("file", "")
        if f:
            all_known_files.add(f)
    for v in variables:
        if isinstance(v, dict) and v.get("file"):
            all_known_files.add(v["file"])
    if all_known_files:
        _discover_source_root(next(iter(all_known_files)))

    def _load_includes_for_file(path_text):
        if path_text in include_cache:
            return include_cache[path_text]
        includes = set()
        rel = (path_text or "").replace("\\", "/").lstrip("/")
        src_root = _source_root_cache[0] or ""
        candidates = [Path(src_root) / rel] if src_root else []
        candidates.append(project_root / rel)
        try:
            for p in candidates:
                if not p.exists():
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
                for m in re.finditer(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', text, re.MULTILINE):
                    inc = (m.group(1) or "").strip()
                    if inc:
                        includes.add(inc.replace("\\", "/"))
                if includes:
                    break
        except OSError:
            pass
        include_cache[path_text] = includes
        return includes

    def _is_header_included(usage_file, type_file):
        includes = _load_includes_for_file(usage_file)
        if not includes:
            return False
        tf = (type_file or "").replace("\\", "/").strip()
        if not tf:
            return False
        tf_base = tf.rsplit("/", 1)[-1]
        for inc in includes:
            if inc == tf or tf.endswith("/" + inc) or inc.endswith("/" + tf):
                return True
            if tf_base and inc.rsplit("/", 1)[-1] == tf_base:
                return True
        return False

    def _resolve_type_targets(usage_file, type_name):
        cands = type_ids_by_name.get(type_name) or []
        if not cands:
            return []
        local = [c["id"] for c in cands if c.get("file") == usage_file]
        if local:
            return local
        include_matched = []
        for c in cands:
            cf = c.get("file", "")
            if cf and cf.endswith(".h") and _is_header_included(usage_file, cf):
                include_matched.append(c["id"])
        if include_matched:
            return include_matched
        return []
    operations_raw = semantic_nodes.get('operations')
    if isinstance(operations_raw, dict):
        operations = list(operations_raw.values()) if operations_raw else []
    else:
        operations = list(operations_raw) if operations_raw else []
    statements = semantic_nodes.get('statements', [])
    config_branches = semantic_nodes.get('config_branches', [])

    var_names = {v.get('name') for v in variables if v and v.get('name')}
    param_names = set()
    for f in functions:
        for p in f.get('parameters', []) or []:
            n = p.get('name') if isinstance(p, dict) else p
            if n:
                param_names.add(n)
    known_var_names = var_names | param_names
    name_to_fn = {f.get('name'): f for f in functions if f.get('name')}

    fn_id_to_param_var_ids = {}
    for fn in functions:
        if not fn or not fn.get("name"):
            continue
        fid = _function_id(fn)
        params = fn.get("parameters", []) or []
        ids = []
        for p in params:
            pname = p.get("name") if isinstance(p, dict) else None
            if not pname:
                ids.append(None)
                continue
            ids.append(f"V:F:{fn.get('file','')}:{fn.get('line',0)}:{fn.get('name','')}:param:{pname}")
        fn_id_to_param_var_ids[fid] = ids


    print("  Building indexes (file->functions, location->statements, variable scope)...")
    file_to_functions = _build_file_to_functions(functions)
    scope_index, file_scope_index = _build_variable_scope_index(variables, file_to_functions)
    var_at_loc = {}
    for v in variables:
        if not v or not v.get('id'):
            continue
        key = (v.get('file', ''), v.get('line', 0), v.get('name', ''))
        var_at_loc[key] = v['id']
    stmt_by_loc = {}  # (file, line) -> list of statements at that location
    stmts_by_file = {}
    for stmt in statements:
        f, line = stmt.get('file', ''), stmt.get('line', 0)
        key = (f, line)
        if key not in stmt_by_loc:
            stmt_by_loc[key] = []
        stmt_by_loc[key].append(stmt)
        if f not in stmts_by_file:
            stmts_by_file[f] = []
        stmts_by_file[f].append(stmt)

    for f in stmts_by_file:
        stmts_by_file[f].sort(key=lambda s: (s.get('line', 0), s.get('column', 0)))
    op_by_loc = {}
    for op_node in operations:
        if not op_node:
            continue
        oid = _operation_id_from_node(op_node)
        if not oid:
            continue
        key = (op_node.get('file', ''), op_node.get('line', 0))
        if key not in op_by_loc:
            op_by_loc[key] = []
        op_by_loc[key].append((oid, op_node.get('name', '')))

    field_configs_by_file = {}
    field_owner_types_by_file = {}
    struct_type_info_by_file = {}
    for file_path, field_map in struct_field_configs_per_file.items():
        if not isinstance(field_map, dict):
            continue
        if file_path not in field_configs_by_file:
            field_configs_by_file[file_path] = {}
        for field_name, config_entries in field_map.items():
            if not field_name:
                continue
            slot = field_configs_by_file[file_path].setdefault(
                field_name,
                {"configs": set(), "tokens": set()},
            )
            for entry in (config_entries or []):
                if isinstance(entry, dict):
                    config_name = entry.get("config")
                    token_name = entry.get("token")
                else:
                    config_name = entry
                    token_name = None
                if config_name not in config_lookup:
                    continue
                slot["configs"].add(config_name)
                if token_name:
                    slot["tokens"].add(token_name)
    for file_path, type_map in struct_type_configs_per_file.items():
        if not isinstance(type_map, dict):
            continue
        struct_type_info_by_file[file_path] = {}
        for type_name, entries in type_map.items():
            if not type_name:
                continue
            slot = struct_type_info_by_file[file_path].setdefault(
                type_name,
                {"configs": set(), "tokens": set(), "fields": set()},
            )
            for entry in entries or []:
                if isinstance(entry, dict):
                    cfg = entry.get("config")
                    tok = entry.get("token")
                    fld = entry.get("field")
                else:
                    cfg = entry
                    tok = None
                    fld = None
                if cfg in config_lookup:
                    slot["configs"].add(cfg)
                if tok:
                    slot["tokens"].add(tok)
                if fld:
                    slot["fields"].add(fld)
    for file_path, type_map in struct_type_info_by_file.items():
        for type_name, spec in type_map.items():
            target_tid = _type_id(file_path, type_name)
            direct_configs = set()
            for entry in (struct_type_configs_per_file.get(file_path, {}).get(type_name) or []):
                if not isinstance(entry, dict):
                    continue
                token_name = entry.get("token")
                config_name = entry.get("config")
                if token_name and token_name.startswith("CONFIG_") and config_name in config_lookup:
                    direct_configs.add(config_name)
            for config_name in direct_configs:
                info = config_lookup.get(config_name)
                if not info:
                    continue
                _defer_cross_edge("AFFECTS", {
                    "source_id": info["node_id"],
                    "target_id": target_tid,
                    "properties": {"hop": 2, "type": "struct_type_bound_direct", "struct": type_name, "file": file_path},
                })
            for token_name in spec.get("tokens") or set():
                macro_var_id = f"V:M:{file_path}:{token_name}"
                if macro_var_id not in existing_var_ids:
                    continue
                _defer_cross_edge("AFFECTS", {
                    "source_id": macro_var_id,
                    "target_id": target_tid,
                    "properties": {"hop": 2, "type": "macro_to_struct_type", "struct": type_name, "macro": token_name, "file": file_path},
                })
    for file_path, dep_map in struct_type_deps_per_file.items():
        if not isinstance(dep_map, dict):
            continue
        for container_type, deps in dep_map.items():
            tgt_tid = _type_id(file_path, container_type)
            for dep in deps or []:
                src_tid = _type_id(file_path, dep)
                if src_tid == tgt_tid:
                    continue
                _defer_cross_edge("TYPE_CONTAINS", {
                    "source_id": src_tid,
                    "target_id": tgt_tid,
                    "properties": {"file": file_path, "from_struct": dep, "to_struct": container_type},
            })
    for file_path, type_map in struct_type_info_by_file.items():
        if file_path not in field_owner_types_by_file:
            field_owner_types_by_file[file_path] = {}
        for type_name, spec in type_map.items():
            for field_name in (spec.get("fields") or set()):
                field_owner_types_by_file[file_path].setdefault(field_name, set()).add(type_name)

    var_type_by_id = {}
    for v in variables:
        if not isinstance(v, dict):
            continue
        vid = v.get("id")
        if not vid:
            continue
        var_type_by_id[vid] = (v.get("variable_type") or "").strip()
    type_info_by_id = {}
    for file_path, type_map in struct_type_info_by_file.items():
        for type_name, spec in type_map.items():
            tid = _type_id(file_path, type_name)
            type_info_by_id[tid] = {
                "configs": set(spec.get("configs") or set()),
                "tokens": set(spec.get("tokens") or set()),
                "fields": set(spec.get("fields") or set()),
            }
    macro_line_map = macro_def_lines_per_file or {}
    for cb in config_branches:
        if not isinstance(cb, dict):
            continue
        file_path = cb.get("file") or ""
        bstart = cb.get("block_start")
        bend = cb.get("block_end")
        if not file_path:
            continue
        file_macro_lines = macro_line_map.get(file_path) or {}
        for macro_name, lines in file_macro_lines.items():
            if not lines:
                continue
            if bstart is not None and bend is not None:
                in_branch = any((bstart <= int(ln) <= bend) for ln in lines)
            else:
                cb_line = int(cb.get("line") or 0)
                in_branch = any((cb_line <= int(ln) <= cb_line + 4) for ln in lines)
            if not in_branch:
                continue
            macro_var_id = f"V:M:{file_path}:{macro_name}"
            if macro_var_id not in existing_var_ids:
                continue
            if bstart is not None and bend is not None:
                macro_line = min(int(x) for x in lines if bstart <= int(x) <= bend)
            else:
                cb_line = int(cb.get("line") or 0)
                macro_line = min(int(x) for x in lines if cb_line <= int(x) <= cb_line + 4)
            edge_writer.write("CONTROLS", {
                "source_id": _config_branch_id(cb),
                "target_id": macro_var_id,
                "properties": {
                    "type": "branch_macro_define",
                    "file": file_path,
                    "branch_line": cb.get("line"),
                    "macro_line": macro_line,
                },
            })
    for v in variables:
        if not isinstance(v, dict):
            continue
        vtype = (v.get("variable_type") or "").strip()
        m = STRUCT_TYPE_REF_RE.search(vtype)
        if not m:
            continue
        type_name = m.group(1)
        vid = v.get("id")
        usage_file = v.get("file", "")
        if not vid or not usage_file:
            continue
        for target_tid in _resolve_type_targets(usage_file, type_name):
            _defer_cross_edge("INSTANCE_OF", {
                "source_id": target_tid,
                "target_id": vid,
                "properties": {"struct": type_name, "file": usage_file, "line": v.get("line")},
            })

    var_id_to_def_stmt_id = {}
    for var_node in variables:
        if not var_node or not var_node.get("id"):
            continue
        file_path = var_node.get("file", "")
        line = var_node.get("line", 0)
        stmt_list = stmt_by_loc.get((file_path, line), [])
        if not stmt_list:
            continue
        for stmt in stmt_list:
            if stmt.get("statement_type") == "declaration":
                var_id_to_def_stmt_id[var_node["id"]] = _statement_id(stmt)
                break

    # --- Pass 1: operations (per call site) -> CALLS, USES ---
    print("  Pass 1/6: operations (per call site) -> CALLS, USES...")
    for op_node in operations:
        if not op_node:
            continue
        op_id = _operation_id_from_node(op_node)
        if not op_id:
            continue
        op_name = op_node.get('name', '')
        file_path = op_node.get('file', '')
        line = op_node.get('line', 0)
        caller = _get_containing_function(file_path, line, file_to_functions)
        if not caller:
            continue
        caller_param_names = {
            (p.get("name") or "").strip()
            for p in (caller.get("parameters") or [])
            if isinstance(p, dict) and (p.get("name") or "").strip()
        }
        caller_param_types = {
            (p.get("name") or "").strip(): (p.get("type") or "").strip()
            for p in (caller.get("parameters") or [])
            if isinstance(p, dict) and (p.get("name") or "").strip()
        }
        edge_writer.write('CALLS', {
            'source_id': _function_id(caller),
            'target_id': op_id,
            'properties': {
                'call_file': file_path,
                'call_line': line,
                'arguments': op_node.get('arguments', []),
            }
        })
        callee_fn = name_to_fn.get(op_name) if op_name else None
        callee_fid = _function_id(callee_fn) if callee_fn else None
        callee_param_ids = fn_id_to_param_var_ids.get(callee_fid, []) if callee_fid else []
        emitted_stmt_to_op = set()
        for arg_index, arg in enumerate(op_node.get('arguments', [])):
            arg_text = arg.strip()

            rhs_words = set(re.findall(r'\w+', arg_text))
            field_names = {m.group(2) for m in MEMBER_ACCESS_RE.finditer(arg_text)}
            rhs_vars = (rhs_words - field_names) & known_var_names

            for rhs_var in rhs_vars:

                var_id = _resolve_var_at(file_path, line, rhs_var, scope_index, file_to_functions, file_scope_index)

                if var_id:
                    edge_writer.write('USES', {
                        'source_id': var_id,
                        'target_id': op_id,
                        'properties': {
                            'usage_type': 'used_by',
                            'call_file': file_path,
                            'call_line': line,
                            'arg_index': arg_index,
                        }
                    })
                    if callee_fid and arg_index < len(callee_param_ids):
                        param_var_id = callee_param_ids[arg_index]
                        if param_var_id:
                            edge_writer.write('DATA_FLOW', {
                                'source_id': op_id,
                                'target_id': param_var_id,
                                'properties': {
                                    'transformation_type': 'callee_param_inflow',
                                    'file': file_path,
                                    'line': line,
                                    'callee': callee_fid,
                                    'arg_index': arg_index,
                                }
                            })
                    def_stmt_id = var_id_to_def_stmt_id.get(var_id)
                    if def_stmt_id and (def_stmt_id, op_id) not in emitted_stmt_to_op:
                        edge_writer.write('RESULT_FLOWS_TO', {
                            'source_id': def_stmt_id,
                            'target_id': op_id,
                            'properties': {
                                'file': file_path,
                                'line': line,
                                'via_var': var_id,
                            }
                        })
                        emitted_stmt_to_op.add((def_stmt_id, op_id))
        if config_lookup and op_name not in AFFECTS_NOISE_OPERATIONS and not _is_noise_file(file_path):
            args_text = _op_args_to_text(op_node.get("arguments"))
            for config_name in _config_refs_in_text(args_text, config_lookup):
                info = config_lookup[config_name]
                _defer_cross_edge("AFFECTS", {
                    "source_id": info["node_id"],
                    "target_id": op_id,
                    "properties": {"hop": 1, "type": "direct", "file": file_path, "line": line},
                })
            file_field_cfg = field_configs_by_file.get(file_path, {})
            field_owner_types = field_owner_types_by_file.get(file_path, {})
            if file_field_cfg and args_text:
                for chain_match in MEMBER_CHAIN_RE.finditer(args_text):
                    chain_text = chain_match.group(1) or ""
                    chain_tokens = [t for t in re.split(r"\s*(?:->|\.)\s*", chain_text) if t]
                    if len(chain_tokens) < 2:
                        continue
                    base_var = chain_tokens[0]
                    base_var_id = _resolve_var_at(file_path, line, base_var, scope_index, file_to_functions, file_scope_index)
                    if not base_var_id:
                        continue
                    for field_name in chain_tokens[1:]:
                        spec = file_field_cfg.get(field_name) or {}
                        cfgs = spec.get("configs") or set()
                        tokens = spec.get("tokens") or set()
                        if cfgs or tokens:
                            # Keep struct-bound influence on type-level edges only
                            # (AFFECTS->Variable here creates redundant overlap with INSTANCE_OF).
                            pass
                for mm in MEMBER_ACCESS_RE.finditer(args_text):
                    base_var = mm.group(1)
                    field_name = mm.group(2)
                    spec = file_field_cfg.get(field_name) or {}
                    cfgs = spec.get("configs") or set()
                    tokens = spec.get("tokens") or set()
                    if not cfgs:
                        cfgs = set()
                    if not cfgs and base_var in caller_param_names:
                        ptype = caller_param_types.get(base_var, "")
                        mm_type = STRUCT_TYPE_REF_RE.search(ptype or "")
                        if mm_type:
                            pstruct = mm_type.group(1)
                            for tid in _resolve_type_targets(file_path, pstruct):
                                info = type_info_by_id.get(tid) or {}
                                fields = info.get("fields") or set()
                                if field_name in fields:
                                    cfgs = set(info.get("configs") or set())
                                    tokens = set(tokens or set()) | set(info.get("tokens") or set())
                                    break
                    base_var_id = _resolve_var_at(file_path, line, base_var, scope_index, file_to_functions, file_scope_index)
                    base_struct = None
                    ptype = caller_param_types.get(base_var, "")
                    mm_param = STRUCT_TYPE_REF_RE.search(ptype or "")
                    if mm_param:
                        base_struct = mm_param.group(1)
                    if not base_struct and base_var_id:
                        vtype = var_type_by_id.get(base_var_id, "")
                        mm_var = STRUCT_TYPE_REF_RE.search(vtype or "")
                        if mm_var:
                            base_struct = mm_var.group(1)
                    owners = field_owner_types.get(field_name) or set()
                    if owners and base_struct and base_struct not in owners:
                        cfgs = set()
                        tokens = set()
                    if cfgs or tokens:
                        # Keep struct-field influence on type/instance path only.
                        # Do not create direct Config->Operation from member access.
                        pass

    # --- Pass 2: variables -> DEFINES (Statement->Var only; no V->F CONTAINED_IN or F->V DEFINES
    #     to avoid spurious bounce paths: V->F->O where V and O are unrelated) ---
    print("  Pass 2/6: variables -> DEFINES...")
    for var_node in variables:
        if not var_node:
            continue
        var_id = _variable_id_from_node(var_node)
        if not var_id:
            continue
        var_name = var_node.get('name', '')
        file_path = var_node.get('file', '')
        line = var_node.get('line', 0)
        var_scope = (var_node.get('scope') or '').strip()
        def_stmt = None
        if var_scope != 'parameter':
            for stmt in stmt_by_loc.get((file_path, line), []):
                if stmt.get('variable') == var_name:
                    def_stmt = stmt
                    edge_writer.write('DEFINES', {
                        'source_id': _statement_id(stmt),
                        'target_id': var_id,
                        'properties': {
                            'definition_file': file_path,
                            'definition_line': line,
                            'initializer': stmt.get('initializer'),
                        }
                    })
                    break
            if def_stmt is None:
                var_fn = _get_containing_function(file_path, line, file_to_functions)
                var_fn_id = _function_id(var_fn) if var_fn else None
                best_stmt = None
                best_dist = float('inf')
                for stmt in stmts_by_file.get(file_path, []):
                    if stmt.get('statement_type') != 'declaration' or stmt.get('variable') != var_name:
                        continue
                    stmt_line = int(stmt.get('line', 0))
                    if stmt_line > int(line):
                        continue
                    stmt_fn = _get_containing_function(file_path, stmt_line, file_to_functions)
                    stmt_fn_id = _function_id(stmt_fn) if stmt_fn else None
                    if stmt_fn_id != var_fn_id:
                        continue
                    dist = abs(stmt_line - int(line))
                    if dist < best_dist:
                        best_dist = dist
                        best_stmt = stmt
                if best_stmt is not None:
                    def_stmt = best_stmt
                    edge_writer.write('DEFINES', {
                        'source_id': _statement_id(def_stmt),
                        'target_id': var_id,
                        'properties': {
                            'definition_file': file_path,
                            'definition_line': def_stmt.get('line', line),
                            'initializer': def_stmt.get('initializer'),
                        }
                    })
        if config_lookup and not _is_noise_file(file_path):
            initializer = var_node.get("initialization") or ""
            if def_stmt and def_stmt.get("initializer"):
                initializer = f"{initializer} {def_stmt.get('initializer')}".strip()
            if "CONFIG_" in (initializer or ""):
                print("  CONFIG initializer:", initializer[:80] + ("..." if len(initializer) > 80 else ""))
            for config_name in _config_refs_in_initializer(initializer, config_lookup):
                info = config_lookup[config_name]
                _defer_cross_edge("AFFECTS", {
                    "source_id": info["node_id"],
                    "target_id": var_id,
                    "properties": {"hop": 1, "type": "initializer", "file": file_path, "line": line},
                })

    # --- Pass 3: statements (by file) -> DATA_FLOW, USES (text), AFFECTS ---
    # USES: O(S*T) by extracting words from text once, then intersect with var_names (was O(S*V) with regex per var).
    total_files_p3 = len(stmts_by_file)
    total_stmts_p3 = sum(len(sl) for sl in stmts_by_file.values())
    print(f"  Pass 3/6: statements -> DATA_FLOW, USES (text), AFFECTS... {total_files_p3} files, {total_stmts_p3} statements")
    log_interval_files = max(1, total_files_p3 // 20)  # log ~20 times over the pass
    files_done = 0
    stmts_done = 0
    for file_path, stmt_list in stmts_by_file.items():
        for i, stmt in enumerate(stmt_list):
            line = stmt.get('line', 0)
            curr_fn = _get_containing_function(file_path, line, file_to_functions)
            if stmt.get('statement_type') == 'declaration':
                var_name = stmt.get('variable')
                initializer = (stmt.get('initializer') or '').strip()
                target_var_id = var_at_loc.get((file_path, line, var_name)) if var_name else None

                if var_name and initializer and target_var_id:

                    rhs_words = set(re.findall(r'\w+', initializer))
                    field_names_decl = {m.group(2) for m in MEMBER_ACCESS_RE.finditer(initializer)}
                    rhs_vars = (rhs_words - field_names_decl) & known_var_names

                    for rhs_var in rhs_vars:
                        if rhs_var == var_name:
                            continue

                        source_var_id = _resolve_var_at(file_path, line, rhs_var, scope_index, file_to_functions, file_scope_index)

                        if source_var_id:
                            edge_writer.write('DATA_FLOW', {
                                'source_id': source_var_id,
                                'target_id': target_var_id,
                                'properties': {
                                    'transformation_type': 'declaration_assignment',
                                    'file': file_path,
                                    'line': line,
                                }
                            })
                if target_var_id and (initializer or '').strip():
                    for op_id, op_name in op_by_loc.get((file_path, line), []):
                        if op_name and op_name in (initializer or ''):
                            edge_writer.write('RESULT_FLOWS_TO', {
                                'source_id': op_id,
                                'target_id': target_var_id,
                                'properties': {'file': file_path, 'line': line},
                            })
            elif stmt.get('statement_type') == 'expression':
                text_expr = (stmt.get('compressed_text') or '').strip()
                assign_match = re.match(r'^\s*([a-zA-Z0-9_\->\[\]\.]+)\s*=', text_expr)
                if assign_match:
                    lhs_raw = assign_match.group(1)
                    parts = re.split(r'->|\.|\[', lhs_raw)
                    lhs = (parts[0] if '[' in lhs_raw else parts[-1]).strip()
                    rhs_text = text_expr[assign_match.end():].strip()
                    rhs_words = set(re.findall(r'\w+', rhs_text))
                    field_names_expr = {m.group(2) for m in MEMBER_ACCESS_RE.finditer(rhs_text)}
                    rhs_vars = (rhs_words - field_names_expr) & known_var_names
                    target_var_id = _resolve_var_at(file_path, line, lhs, scope_index, file_to_functions, file_scope_index)
                    if target_var_id and rhs_vars:
                        for rhs_var in rhs_vars:
                            if rhs_var == lhs:
                                continue
                            source_var_id = _resolve_var_at(file_path, line, rhs_var, scope_index, file_to_functions, file_scope_index)
                            if source_var_id:
                                edge_writer.write('DATA_FLOW', {
                                    'source_id': source_var_id,
                                    'target_id': target_var_id,
                                    'properties': {
                                        'transformation_type': 'assignment',
                                        'file': file_path,
                                        'line': line,
                                    }
                                })
                    if target_var_id:
                        for op_id, op_name in op_by_loc.get((file_path, line), []):
                            if op_name and op_name in text_expr:
                                edge_writer.write('RESULT_FLOWS_TO', {
                                    'source_id': op_id,
                                    'target_id': target_var_id,
                                    'properties': {'file': file_path, 'line': line},
                                })
            stmt_id = _statement_id(stmt)
            text = (stmt.get('compressed_text') or '') + ' ' + (stmt.get('initializer') or '')
            words_in_text = set(re.findall(r'\w+', text))
            field_names_stmt = {m.group(2) for m in MEMBER_ACCESS_RE.finditer(text)}
            for name in (words_in_text - field_names_stmt) & var_names:
                var_id = _resolve_var_at(file_path, line, name, scope_index, file_to_functions, file_scope_index)
                if var_id:
                    edge_writer.write('USES', {
                        'source_id': var_id,
                        'target_id': stmt_id,
                        'properties': {'usage_type': 'used_by', 'file': file_path, 'line': line},
                    })
            if config_lookup and not _is_noise_file(file_path):
                stmt_text = (stmt.get("compressed_text") or "") + " " + (stmt.get("initializer") or "")
                has_operation_same_line = bool(op_by_loc.get((file_path, line)))
                if stmt.get("statement_type") == "expression" and has_operation_same_line:
                    continue
                for config_name in _config_refs_in_text(stmt_text, config_lookup):
                    info = config_lookup[config_name]
                    _defer_cross_edge("AFFECTS", {
                        "source_id": info["node_id"],
                        "target_id": stmt_id,
                        "properties": {"hop": 1, "type": "direct", "file": file_path, "line": line},
                    })
        files_done += 1
        stmts_done += len(stmt_list)
        if files_done % log_interval_files == 0 or files_done == total_files_p3:
            print(f"  Pass 3/6: {files_done}/{total_files_p3} files, {stmts_done}/{total_stmts_p3} statements...")

    # --- Pass 4: config_branches -> CONTROLS (ConfigParam -> ConfigBranch; ENABLED_BY removed as redundant) ---
    n_cb = len(config_branches)
    print(f"  Pass 4/6: config_branches -> CONTROLS... {n_cb} branches")
    log_interval_cb = max(1, n_cb // 20) if n_cb else 1
    for idx, cb in enumerate(config_branches):
        # a compound condition (`#if defined(A) && B`) is controlled by every
        # symbol it tests, not only the first
        cb_params = list(cb.get('config_parameters') or [])
        param = cb.get('config_parameter')
        if param and param not in cb_params:
            cb_params.insert(0, param)
        if not cb_params:
            continue
        for cb_param in cb_params:
            if config_lookup and cb_param in config_lookup:
                info = config_lookup[cb_param]
                _defer_cross_edge('CONTROLS', {
                    'source_id': info['node_id'],
                    'target_id': _config_branch_id(cb),
                    'properties': {
                        'file': cb.get('file'),
                        'line': cb.get('line'),
                        'negated': bool(cb.get('negated', False)),
                    },
                })
        if (idx + 1) % log_interval_cb == 0 or (idx + 1) == n_cb:
            print(f"  Pass 4/6: {idx + 1}/{n_cb} config_branches...")

    # --- Pass 5: config_branches -> CONTAINED_IN -> Function ---
    print(f"  Pass 5/6: config_branches -> CONTAINED_IN (Function)... {n_cb} branches")
    for idx, cb in enumerate(config_branches):
        fn = _get_containing_function(cb.get('file'), cb.get('line', 0), file_to_functions)
        if fn is None:
            continue
        edge_writer.write('CONTAINED_IN', {
            'source_id': _config_branch_id(cb),
            'target_id': _function_id(fn),
            'properties': {
                'file': cb.get('file'),
                'line': cb.get('line'),
            }
        })
        if (idx + 1) % log_interval_cb == 0 or (idx + 1) == n_cb:
            print(f"  Pass 5/6: {idx + 1}/{n_cb} config_branches...")

    # --- Pass 6: config_branches (with block_start/block_end) -> CONTAINS -> Statement + Operation ---
    ops_by_file = {}
    for op_node in operations:
        if not op_node:
            continue
        f = op_node.get("file", "")
        if not f:
            continue
        oline = int(op_node.get("line") or 0)
        if not oline:
            continue
        oid = _operation_id_from_node(op_node)
        if not oid:
            continue
        if f not in ops_by_file:
            ops_by_file[f] = []
        ops_by_file[f].append((oline, oid, op_node))
    for f in ops_by_file:
        ops_by_file[f].sort(key=lambda x: x[0])

    ranged_cbs = [(cb, cb.get("block_start"), cb.get("block_end"), cb.get("file", ""))
                  for cb in config_branches
                  if cb.get("block_start") is not None and cb.get("block_end") is not None and cb.get("file")]
    n_ranged = len(ranged_cbs)
    log_interval_p6 = max(1, n_ranged // 20)
    n_contains_stmt = 0
    n_contains_op = 0
    for idx, (cb, block_start, block_end, file_path) in enumerate(ranged_cbs):
        cb_id = _config_branch_id(cb)
        for stmt in stmts_by_file.get(file_path, []):
            sline = stmt.get("line", 0)
            if block_start <= sline <= block_end:
                edge_writer.write("CONTAINS", {
                    "source_id": cb_id,
                    "target_id": _statement_id(stmt),
                    "properties": {"file": file_path, "branch_line": cb.get("line"), "stmt_line": sline},
                })
                n_contains_stmt += 1
        file_ops = ops_by_file.get(file_path, [])
        if file_ops:
            lo = bisect.bisect_left([x[0] for x in file_ops], block_start)
            for j in range(lo, len(file_ops)):
                oline, oid, _ = file_ops[j]
                if oline > block_end:
                    break
                edge_writer.write("CONTAINS", {
                    "source_id": cb_id,
                    "target_id": oid,
                    "properties": {"file": file_path, "branch_line": cb.get("line"), "op_line": oline},
                })
                n_contains_op += 1
        if (idx + 1) % log_interval_p6 == 0 or (idx + 1) == n_ranged:
            print(f"  Pass 6/6: {idx + 1}/{n_ranged} ranged branches... (stmt={n_contains_stmt}, op={n_contains_op})")
    print(f"  Pass 6/6: config_branches -> CONTAINS (Statement)... {n_contains_stmt} edges")
    if n_contains_op:
        print(f"  Pass 6b: config_branches -> CONTAINS (Operation)... {n_contains_op} edges")

    if deferred_cross_edges:
        print(f"  Cross-link pass: writing {len(deferred_cross_edges)} config/macro -> code edges...")
        for edge_type, edge_dict in deferred_cross_edges:
            edge_writer.write(edge_type, edge_dict)


def run_step6(semantic_nodes, limit_files=None, output_dir=None, graph_name=None, config_lookup=None, macro_to_config=None, macro_defs_per_file=None, macro_def_lines_per_file=None, struct_field_configs_per_file=None, struct_type_configs_per_file=None, struct_type_deps_per_file=None, struct_type_lines_per_file=None):
    """
    Build edges from semantic nodes (step5 output).
    Each edge type is written to a JSONL file immediately to reduce RAM.
    config_lookup: optional dict from Stage 1 (config parser) for AFFECTS/CONTROLS edges.
    macro_to_config: optional dict {macro_name: config_name} from step 1.2 for AFFECTS via_macro.
    macro_defs_per_file: optional dict {file_path: {macro: config_name or None}} from step 1.2; when set, AFFECTS via_macro is file-scoped to avoid false positives.
    macro_def_lines_per_file: optional dict {file_path: {macro: [lines...]}} from step 1.2 for branch->macro controls edges.
    struct_field_configs_per_file: optional dict {file_path: {field_name: [CONFIG_*]}} from step 1.2 for struct-field bound propagation.
    struct_type_configs_per_file: optional dict {file_path: {struct_type: [{field, token, config}]}} for type nodes.
    struct_type_deps_per_file: optional dict {file_path: {container_struct: [nested_struct,...]}} for type propagation.
    struct_type_lines_per_file: optional dict {file_path: {struct_type: line}} for type source lines.

    semantic_nodes: dict with keys functions, variables, operations, statements, config_branches.
    Returns: output_data dict (edges on disk in edges_dir; use load_edges_from_dir() or step7 reads from files).
    """
    print("Step 1.6: Create Edges (streaming to files)...")
    start_time = time.time()

    if not isinstance(semantic_nodes, dict):
        semantic_nodes = {}
    config_lookup = config_lookup or {}
    macro_to_config = macro_to_config or {}
    macro_defs_per_file = macro_defs_per_file or {}
    macro_def_lines_per_file = macro_def_lines_per_file or {}
    struct_field_configs_per_file = struct_field_configs_per_file or {}
    struct_type_configs_per_file = struct_type_configs_per_file or {}
    struct_type_deps_per_file = struct_type_deps_per_file or {}
    struct_type_lines_per_file = struct_type_lines_per_file or {}

    n_funcs = len(semantic_nodes.get('functions', []))
    n_vars = len(semantic_nodes.get('variables') or [])
    n_ops = len(semantic_nodes.get('operations') or [])
    n_stmts = len(semantic_nodes.get('statements', []))
    n_config = len(semantic_nodes.get('config_branches', []))
    print(f"  Input: {n_funcs} functions, {n_vars} variables, {n_ops} operations, {n_stmts} statements, {n_config} config_branches")

    output_dir = Path(output_dir).resolve() if output_dir else Path(__file__).parent.parent / 'output'
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M')
    edges_dir = output_dir / f"{timestamp}_stage2_step6_edges"
    writer = _EdgeWriter(edges_dir)

    try:
        _create_all_edges_single_pass(
            semantic_nodes,
            writer,
            config_lookup=config_lookup,
            macro_to_config=macro_to_config,
            macro_defs_per_file=macro_defs_per_file,
            macro_def_lines_per_file=macro_def_lines_per_file,
            struct_field_configs_per_file=struct_field_configs_per_file,
            struct_type_configs_per_file=struct_type_configs_per_file,
            struct_type_deps_per_file=struct_type_deps_per_file,
            struct_type_lines_per_file=struct_type_lines_per_file,
        )
    finally:
        writer.close()

    counts = writer.counts
    print(f"  CALLS: {counts['CALLS']} | DEFINES: {counts['DEFINES']} | USES: {counts['USES']} | "
          f"DATA_FLOW: {counts['DATA_FLOW']} | RESULT_FLOWS_TO: {counts.get('RESULT_FLOWS_TO', 0)} | "
          f"CONTAINED_IN: {counts['CONTAINED_IN']} | CONTAINS: {counts['CONTAINS']}", end="")
    if config_lookup:
        print(f" | AFFECTS: {counts.get('AFFECTS', 0)} | CONTROLS: {counts.get('CONTROLS', 0)}")
    else:
        print()

    total_edges = sum(counts.values())
    end_time = time.time()
    execution_time = end_time - start_time

    output_data = {
        'step': '1.6',
        'step_name': 'Create Edges',
        'total_edges': total_edges,
        'total_CALLS': counts['CALLS'],
        'total_DEFINES': counts['DEFINES'],
        'total_USES': counts['USES'],
        'total_DATA_FLOW': counts['DATA_FLOW'],
        'total_RESULT_FLOWS_TO': counts.get('RESULT_FLOWS_TO', 0),
        'total_CONTAINED_IN': counts['CONTAINED_IN'],
        'total_CONTAINS': counts['CONTAINS'],
        'total_AFFECTS': counts.get('AFFECTS', 0),
        'total_CONTROLS': counts.get('CONTROLS', 0),
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'edges_dir': str(edges_dir),
        'edge_files': {t: f"{t}.jsonl" for t in _EdgeWriter.REL_TYPES},
    }
    if graph_name is not None:
        output_data['graph_name'] = graph_name

    out_path = output_dir / f"{timestamp}_stage2_step6_output.json"
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"Output saved to: {out_path}")
    print(
        f"Step 1.6 completed: {total_edges} edges (edges in {edges_dir}) "
        f"(took {output_data['execution_time_formatted']})"
    )

    return output_data


def load_edges_from_dir(edges_dir, rel_types=None):
    """Load edges from JSONL files in edges_dir. Yields or returns dict of lists by type."""
    edges_dir = Path(edges_dir)
    if rel_types is None:
        rel_types = _EdgeWriter.REL_TYPES
    result = {t: [] for t in rel_types}
    for t in rel_types:
        path = edges_dir / f"{t}.jsonl"
        if not path.exists():
            continue
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                result[t].append(json.loads(line))
    return result

