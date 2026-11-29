"""
Step 2.1: Parse config files and extract parameters

Purpose: Extract configuration parameters and their properties from config files.

Process:
1. Discover config files (Kconfig, Config.in, defconfig, .config, etc.)
2. Parse source syntax: config, menuconfig, choice, menu, depends on, select, range, default, type, help
3. Parse value files: CONFIG_*=y/n/m, # CONFIG_* is not set
4. Merge into one parameters list; extract choice groups and menu hierarchy.
"""

import json
import os
import re
from datetime import datetime
from pathlib import Path


def _is_config_file(name):
    """True if filename is a config file (Kconfig, Kconfig.*, Config.in, defconfig, .config)."""
    if name == "Kconfig" or name.endswith("Kconfig") or name.startswith("Kconfig."):
        return True
    if name in ("Config.in", "config.in"):
        return True
    if name == ".config" or name == "defconfig" or name.endswith("defconfig"):
        return True
    return False


def _is_config_value_file(name):
    """True if file stores CONFIG_*=y/n (value-only format)."""
    if name == ".config":
        return True
    if name == "defconfig" or name.endswith("defconfig"):
        return True
    return False


def _should_skip(path):
    """Cùng logic analysis/stats: bỏ qua .git, Documentation, file .md."""
    path_obj = Path(path) if not isinstance(path, Path) else path
    parts = path_obj.parts
    if ".git" in parts:
        return True
    if "Documentation" in parts:
        return True
    path_str = str(path_obj)
    if path_str.endswith(".git") or ".git" in path_str:
        return True
    if path_obj.is_file():
        lower = path_str.lower()
        if lower.endswith(".md") or lower.endswith(".markdown"):
            return True
    return False


def _should_skip_dir(path_parts):
    """Skip .git, Documentation (giữ cho tương thích)."""
    if ".git" in path_parts:
        return True
    if "Documentation" in path_parts:
        return True
    return False


def discover_config_files(root_path):
    """
    Discover all config files. Cùng thuật toán analysis/stats.
    Returns list of relative paths (str).
    """
    root = Path(root_path)
    if not root.exists() or not root.is_dir():
        return []
    found = []
    for root_dir, dirs, files in os.walk(root_path):
        root_dir = Path(root_dir)
        dirs[:] = [d for d in dirs if not _should_skip(root_dir / d)]
        if _should_skip(root_dir):
            continue
        for f in files:
            if not _is_config_file(f):
                continue
            full = root_dir / f
            if _should_skip(full):
                continue
            rel = os.path.relpath(full, root_path)
            found.append(rel)
    found.sort()
    return found


# Value file: CONFIG_FOO=y, CONFIG_FOO=m, # CONFIG_FOO is not set, CONFIG_FOO=123
_RE_CONFIG_SET = re.compile(r"^\s*CONFIG_(\w+)=(.*)$")
_RE_CONFIG_UNSET = re.compile(r"^\s*#\s*CONFIG_(\w+)\s+is\s+not\s+set\s*$")


def _parse_config_value_file(file_path, root_path, rel_path):
    """Parse one value file (.config / defconfig). Returns list of { name, value, source_file, line }."""
    path_str = str(rel_path).replace("\\", "/")
    entries = []
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return entries
    for i, line in enumerate(text.splitlines(), 1):
        line_stripped = line.strip()
        if not line_stripped:
            continue
        m = _RE_CONFIG_UNSET.match(line)
        if m:
            entries.append({
                "name": "CONFIG_" + m.group(1),
                "value": "n",
                "source_file": path_str,
                "line": i,
            })
            continue
        m = _RE_CONFIG_SET.match(line)
        if m:
            raw_value = m.group(2).strip()
            if raw_value in ("y", "n", "m"):
                value = raw_value
            elif raw_value.startswith('"') and raw_value.endswith('"'):
                value = raw_value[1:-1].replace('\\"', '"')
            else:
                try:
                    value = int(raw_value)
                except ValueError:
                    value = raw_value
            entries.append({
                "name": "CONFIG_" + m.group(1),
                "value": value,
                "source_file": path_str,
                "line": i,
            })
    return entries


# ---- Config source parser (config FOO, type "prompt", depends on, select, etc.) ----

_RE_CONFIG = re.compile(r"^\s*config\s+(\w+)\s*$")
_RE_MENUCONFIG = re.compile(r"^\s*menuconfig\s+(\w+)\s*$")
# Old Config.in: bool/tristate 'prompt' CONFIG_SYMBOL (symbol at end)
_RE_OLD_TYPE_PROMPT_SYMBOL = re.compile(
    r"^\s*(bool|tristate|string|int|hex)\s+['\"]([^'\"]*)['\"]\s+(CONFIG_\w+)\s*$"
)
_RE_CHOICE = re.compile(r"^\s*choice\s*(?:\s+(\w+))?\s*$")
_RE_ENDCHOICE = re.compile(r"^\s*endchoice\s*$")
_RE_MENU = re.compile(r'^\s*menu\s+"([^"]*)"\s*$')
_RE_ENDMENU = re.compile(r"^\s*endmenu\s*$")
_RE_SOURCE = re.compile(r'^\s*source\s+"([^"]+)"\s*$')
_RE_DEPENDS = re.compile(r"^\s*depends\s+on\s+(.+)$")
_RE_SELECT = re.compile(r"^\s*select\s+(.+)$")
_RE_DEFAULT = re.compile(r"^\s*default\s+(.+)$")
_RE_RANGE = re.compile(r"^\s*range\s+(\S+)\s+(\S+)\s*$")
_RE_HELP = re.compile(r"^\s*help\s*$")
_RE_TYPE_PROMPT = re.compile(
    r'^\s*(bool|tristate|string|int|hex)\s+"([^"]*)"\s*$'
)
_RE_TYPE_ONLY = re.compile(r"^\s*(bool|tristate|string|int|hex)\s*$")
_RE_PROMPT = re.compile(r'^\s*prompt\s+"([^"]*)"\s*$')

# ---- Linux 2.0 Config.in / Configure ----
# dep_tristate 'prompt' CONFIG_OPTION $CONFIG_DEP
_RE_DEP_TRISTATE = re.compile(
    r"^\s*dep_(?:tristate|bool|mbool)\s+['\"]([^'\"]*)['\"]\s+(CONFIG_\w+)\s+\$(\w+)\s*$"
)
# if [ "$CONFIG_X" = "y" ]; then define_bool CONFIG_Y y; fi
_RE_SHELL_SELECT = re.compile(
    r'if\s+\[\s*"\$(\w+)"\s*=\s*"y"\s*\]\s*;\s*then\s+define_(?:bool|tristate)\s+(\w+)\s+\w+\s*;\s*fi'
)
# comment 'Tên nhóm' → menu title (L2)
_RE_COMMENT_MENU = re.compile(r"^\s*comment\s+['\"]([^'\"]*)['\"]\s*$")
# choice 'Câu hỏi' "Tên1 CONFIG_A Tên2 CONFIG_B ..." [default]
_RE_CHOICE_L2 = re.compile(r'^\s*choice\s+[\'"]([^\'"]*)[\'"]\s+"([^"]*)"\s*(?:\w+)?\s*$')
# int/hex CONFIG_SYMBOL [value] (không có prompt, Linux 2.0 Configure)
_RE_TYPE_SYMBOL_VALUE = re.compile(
    r"^\s*(int|hex)\s+(CONFIG_\w+)\s*(?:\s+(.+))?\s*$",
    re.IGNORECASE
)


def _normalize_param_name(name):
    """Ensure param name has CONFIG_ prefix for merge with value files."""
    if not name:
        return name
    return name if name.startswith("CONFIG_") else "CONFIG_" + name


def _strip_comment(line):
    """Remove # comment from line (respecting quoted strings)."""
    out = []
    i = 0
    quote = None
    while i < len(line):
        c = line[i]
        if quote:
            if c == quote and (i == 0 or line[i - 1] != "\\"):
                quote = None
            out.append(c)
            i += 1
            continue
        if c in '"\'':
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#":
            break
        out.append(c)
        i += 1
    return "".join(out).strip()


def _normalize_expr(expr):
    """Normalize expression string (strip, collapse space)."""
    if not expr:
        return expr
    return " ".join(expr.split())


def _parse_one_file(file_path, root_path, rel_path, menu_stack, choice_stack, select_relations=None):
    """
    Parse a single config source file. Append to shared lists; menu_stack/choice_stack track context.
    select_relations: if provided, append {"source": CONFIG_X, "target": CONFIG_Y} for shell-style select.
    Returns (parameters_list, choices_list, menus_list).
    """
    if select_relations is None:
        select_relations = []
    parameters = []
    choices = []
    menus = []
    current_param = None
    current_choice = None
    in_help = False
    help_lines = []
    current_depends = None  # optional depends on for menu

    path_str = str(rel_path).replace("\\", "/")

    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return parameters, choices, menus

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = _strip_comment(raw)
        line_stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        is_indented = indent > 0 or (line and line_stripped and raw[0] in "\t ")

        if in_help:
            if line and is_indented:
                help_lines.append(line)
                i += 1
                continue
            else:
                if current_param:
                    current_param["help"] = "\n".join(help_lines)
                in_help = False
                help_lines = []

        if not line:
            i += 1
            continue

        # Linux 2.0: if [ "$CONFIG_X" = "y" ]; then define_bool CONFIG_Y y; fi
        m = _RE_SHELL_SELECT.match(line)
        if m:
            src = m.group(1) if m.group(1).startswith("CONFIG_") else "CONFIG_" + m.group(1)
            tgt = m.group(2) if m.group(2).startswith("CONFIG_") else "CONFIG_" + m.group(2)
            select_relations.append({"source": src, "target": tgt})
            i += 1
            continue

        # Linux 2.0: dep_tristate 'prompt' CONFIG_OPTION $CONFIG_DEP
        m = _RE_DEP_TRISTATE.match(line)
        if m:
            _flush_param(current_param, parameters)
            name = m.group(2)  # CONFIG_*
            dep_var = m.group(3)  # CONFIG_DEP (after $)
            if not dep_var.startswith("CONFIG_"):
                dep_var = "CONFIG_" + dep_var
            current_param = {
                "name": name,
                "type": "tristate",
                "prompt": m.group(1),
                "default": None,
                "range": None,
                "depends_on": dep_var,
                "selects": [],
                "help": None,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
                "menuconfig": False,
                "in_choice": current_choice.get("name") if current_choice else None,
            }
            if current_choice is not None:
                current_choice["members"].append(name)
            i += 1
            continue

        m = _RE_CONFIG.match(line)
        if m:
            _flush_param(current_param, parameters)
            name = _normalize_param_name(m.group(1))
            current_param = {
                "name": name,
                "type": None,
                "prompt": None,
                "default": None,
                "range": None,
                "depends_on": None,
                "selects": [],
                "help": None,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
                "in_choice": current_choice.get("name") if current_choice else None,
            }
            if current_choice is not None:
                current_choice["members"].append(name)
            i += 1
            continue

        m = _RE_OLD_TYPE_PROMPT_SYMBOL.match(line)
        if m:
            _flush_param(current_param, parameters)
            name = m.group(3)  # already CONFIG_*
            current_param = {
                "name": name,
                "type": m.group(1),
                "prompt": m.group(2),
                "default": None,
                "range": None,
                "depends_on": None,
                "selects": [],
                "help": None,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
                "menuconfig": False,
                "in_choice": current_choice.get("name") if current_choice else None,
            }
            if current_choice is not None:
                current_choice["members"].append(name)
            i += 1
            continue

        # int/hex CONFIG_SYMBOL [value] (không có prompt)
        m = _RE_TYPE_SYMBOL_VALUE.match(line)
        if m:
            _flush_param(current_param, parameters)
            name = m.group(2)  # CONFIG_*
            default_val = m.group(3).strip() if m.group(3) else None
            current_param = {
                "name": name,
                "type": m.group(1).lower(),
                "prompt": None,
                "default": _normalize_expr(default_val) if default_val else None,
                "range": None,
                "depends_on": None,
                "selects": [],
                "help": None,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
                "menuconfig": False,
                "in_choice": current_choice.get("name") if current_choice else None,
            }
            if current_choice is not None:
                current_choice["members"].append(name)
            i += 1
            continue

        m = _RE_MENUCONFIG.match(line)
        if m:
            _flush_param(current_param, parameters)
            name = _normalize_param_name(m.group(1))
            current_param = {
                "name": name,
                "type": None,
                "prompt": None,
                "default": None,
                "range": None,
                "depends_on": None,
                "selects": [],
                "help": None,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
                "menuconfig": True,
                "in_choice": None,
            }
            i += 1
            continue

        if _RE_ENDCHOICE.match(line):
            if current_choice:
                choices.append(current_choice)
            current_choice = None
            i += 1
            continue

        # Linux 2.0: choice 'Câu hỏi' "Tên1 CONFIG_A Tên2 CONFIG_B ..." [default]
        m = _RE_CHOICE_L2.match(line)
        if m:
            prompt = m.group(1)
            list_str = m.group(2)
            members = list(re.findall(r"CONFIG_\w+", list_str))
            choice_name = re.sub(r"\s+", "_", prompt) if prompt else f"choice_{path_str}:{i + 1}"
            choices.append({
                "name": choice_name,
                "prompt": prompt,
                "members": members,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
            })
            i += 1
            continue

        m = _RE_CHOICE.match(line)
        if m:
            _flush_param(current_param, parameters)
            current_param = None
            current_choice = {
                "name": m.group(1),
                "prompt": None,
                "members": [],
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack),
            }
            i += 1
            continue

        if _RE_ENDMENU.match(line):
            if menu_stack:
                menu_stack.pop()
            i += 1
            continue

        # Linux 2.0: comment 'Tên nhóm' → menu block
        m = _RE_COMMENT_MENU.match(line)
        if m:
            title = m.group(1)
            menu_stack.append(title)
            menus.append({
                "title": title,
                "prompt": title,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack[:-1]),
            })
            i += 1
            continue

        m = _RE_MENU.match(line)
        if m:
            title = m.group(1)
            menu_stack.append(title)
            menus.append({
                "title": title,
                "prompt": title,
                "location": f"{path_str}:{i + 1}",
                "menu_path": list(menu_stack[:-1]),
            })
            i += 1
            continue

        if current_param:
            m = _RE_DEPENDS.match(line)
            if m:
                current_param["depends_on"] = _normalize_expr(m.group(1))
                i += 1
                continue
            m = _RE_SELECT.match(line)
            if m:
                expr = _normalize_expr(m.group(1))
                if not expr:
                    i += 1
                    continue
                if " if " in expr:
                    part0, _, part1 = expr.partition(" if ")
                    sym = part0.strip().split()[0] if part0.strip() else None
                    sym = _normalize_param_name(sym) if sym else None
                    condition = _normalize_expr(part1.strip()) if part1.strip() else None
                    if sym:
                        current_param.setdefault("selects", []).append({"target": sym, "depends_on": condition})
                else:
                    sym = expr.split()[0] if expr else None
                    sym = _normalize_param_name(sym) if sym else None
                    if sym:
                        current_param.setdefault("selects", []).append(sym)
                i += 1
                continue
            m = _RE_DEFAULT.match(line)
            if m:
                current_param["default"] = _normalize_expr(m.group(1))
                i += 1
                continue
            m = _RE_RANGE.match(line)
            if m:
                current_param["range"] = [m.group(1), m.group(2)]
                i += 1
                continue
            if _RE_HELP.match(line):
                in_help = True
                help_lines = []
                i += 1
                continue
            m = _RE_TYPE_PROMPT.match(line)
            if m:
                current_param["type"] = m.group(1)
                current_param["prompt"] = m.group(2)
                i += 1
                continue
            m = _RE_TYPE_ONLY.match(line)
            if m:
                current_param["type"] = m.group(1)
                i += 1
                continue
            m = _RE_PROMPT.match(line)
            if m:
                current_param["prompt"] = m.group(1)
                i += 1
                continue

        if current_choice and not current_param:
            m = _RE_TYPE_PROMPT.match(line)
            if m and current_choice.get("prompt") is None:
                current_choice["prompt"] = m.group(2)
            m = _RE_PROMPT.match(line)
            if m and current_choice.get("prompt") is None:
                current_choice["prompt"] = m.group(1)
            m = _RE_DEFAULT.match(line)
            if m:
                current_choice.setdefault("default", _normalize_expr(m.group(1)))
            m = _RE_CONFIG.match(line)
            if m and current_choice:
                current_choice["members"].append(_normalize_param_name(m.group(1)))

        i += 1

    _flush_param(current_param, parameters)
    if current_choice:
        choices.append(current_choice)
    return parameters, choices, menus


def _flush_param(p, parameters):
    if p is None:
        return
    parameters.append(p)


# ---- Thuật toán tìm config (cùng analysis/stats) ----
_RE_COLLECT_VALUE_SET = re.compile(r"^\s*CONFIG_(\w+)=")
_RE_COLLECT_VALUE_UNSET = re.compile(r"^\s*#\s*CONFIG_(\w+)\s+is\s+not\s+set\s*$")
_RE_COLLECT_CONFIG_MENUCONFIG = re.compile(r"^\s*(?:config|menuconfig)\s+(\w+)", re.IGNORECASE)
_RE_COLLECT_TYPE_PROMPT_SYMBOL = re.compile(
    r'^\s*(?:dep_)?(?:bool|tristate|string|int|hex)\s+[\'"][^\'"]*[\'"]\s+(CONFIG_\w+)',
    re.IGNORECASE
)
_RE_COLLECT_TYPE_SYMBOL_VALUE = re.compile(
    r"^\s*(?:int|hex)\s+(CONFIG_\w+)\s*(?:\s+.+)?\s*$",
    re.IGNORECASE
)


def _collect_config_parameter_names(root_path, config_files):
    """
    Thu thập mọi tên parameter config (cùng thuật toán analysis/stats count_total_config).
    Chỉ đếm: value files (CONFIG_X= / # CONFIG_X is not set), source (config/menuconfig X,
    type 'prompt' CONFIG_X, int/hex CONFIG_X value). Trả về set(str) tên CONFIG_*.
    """
    root = Path(root_path)
    symbols = set()
    if not root.exists():
        return symbols
    for rel in config_files:
        full = root / rel
        if not full.is_file():
            continue
        name = Path(rel).name
        if _is_config_value_file(name):
            try:
                text = full.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for line in text.splitlines():
                m = _RE_COLLECT_VALUE_SET.match(line) or _RE_COLLECT_VALUE_UNSET.match(line)
                if m:
                    symbols.add("CONFIG_" + m.group(1))
        elif _is_config_file(name):
            try:
                text = full.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for line in text.splitlines():
                m = _RE_COLLECT_CONFIG_MENUCONFIG.match(line)
                if m:
                    sym = m.group(1)
                    symbols.add(sym if sym.startswith("CONFIG_") else "CONFIG_" + sym)
                    continue
                m = _RE_COLLECT_TYPE_PROMPT_SYMBOL.match(line)
                if m:
                    symbols.add(m.group(1))
                    continue
                m = _RE_COLLECT_TYPE_SYMBOL_VALUE.match(line)
                if m:
                    symbols.add(m.group(1))
    return symbols


def _minimal_param(name):
    """Tạo dict param tối thiểu cho merge (cùng cấu trúc step2 cần)."""
    return {
        "name": name,
        "value": None,
        "source_file": None,
        "line": None,
        "type": None,
        "prompt": None,
        "default": None,
        "range": None,
        "depends_on": None,
        "selects": [],
        "help": None,
        "location": None,
        "menu_path": None,
        "menuconfig": None,
        "in_choice": None,
    }


def run_step1(config_root_path, config_files=None, output_dir=None, graph_name=None):
    """
    Parse config files under config_root_path and extract parameters.

    config_root_path: root directory (e.g. kernel source root).
    config_files: optional list of relative paths to parse; if None, discover automatically.

    Returns: dict with
      - config_files: list of path str (all config files)
      - parameters: merged list (name, type, prompt, value, depends_on, selects, menu_path, in_choice, ...)
      - choices: list of choice name, prompt, members, location, menu_path
      - menus: list of menu title, prompt, location, menu_path
    """
    print("Step 2.1: Parse config files and extract parameters...")
    root = Path(config_root_path)
    if not root.exists() or not root.is_dir():
        print(f"  Root path does not exist or is not a directory: {config_root_path}")
        return {
            "config_files": [], "parameters": [], "choices": [], "menus": [],
        }

    if config_files is None:
        config_files = discover_config_files(config_root_path)
    print(f"  Discovered {len(config_files)} config files")

    param_by_name = {}
    all_choices = []
    all_menus = []
    all_select_relations = []
    menu_stack = []
    choice_stack = []

    source_paths = [p for p in config_files if not _is_config_value_file(Path(p).name)]
    value_paths = [p for p in config_files if _is_config_value_file(Path(p).name)]

    for rel in source_paths:
        full = root / rel
        if not full.is_file():
            continue
        menu_stack = []
        params, choices, menus = _parse_one_file(
            full, root, rel, menu_stack, choice_stack, select_relations=all_select_relations
        )
        for p in params:
            name = p.get("name")
            if name and name not in param_by_name:
                param_by_name[name] = {**p, "value": None, "source_file": p.get("location"), "line": None}
        all_choices.extend(choices)
        all_menus.extend(menus)

    for rel in value_paths:
        full = root / rel
        if not full.is_file():
            continue
        entries = _parse_config_value_file(full, root, rel)
        for e in entries:
            name = e.get("name")
            if not name:
                continue
            if name in param_by_name:
                param_by_name[name]["value"] = e.get("value")
                param_by_name[name]["source_file"] = e.get("source_file")
                param_by_name[name]["line"] = e.get("line")
            else:
                param_by_name[name] = {
                    "name": name,
                    "value": e.get("value"),
                    "source_file": e.get("source_file"),
                    "line": e.get("line"),
                }

    # Merge với tập tên từ thuật toán tìm config (cùng analysis/stats) để không bỏ sót
    all_names = _collect_config_parameter_names(root, config_files)
    for name in all_names:
        if name not in param_by_name:
            param_by_name[name] = _minimal_param(name)

    parameters = list(param_by_name.values())
    print(f"  Extracted {len(parameters)} parameters, {len(all_choices)} choices, {len(all_menus)} menus, {len(all_select_relations)} select (shell)")

    result = {
        "config_files": config_files,
        "parameters": parameters,
        "choices": all_choices,
        "menus": all_menus,
        "select_relations": all_select_relations,
    }

    out_dir = Path(output_dir).resolve() if output_dir else Path(__file__).resolve().parent.parent / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")
    out_path = out_dir / f"{timestamp}_stage1_step1_output.json"
    output_data = {
        "step": "2.1",
        "step_name": "Parse config",
        "config_root_path": str(root),
        "total_config_files": len(config_files),
        "total_parameters": len(parameters),
        "total_choices": len(all_choices),
        "total_menus": len(all_menus),
        "total_select_relations": len(all_select_relations),
        **result,
    }
    if graph_name is not None:
        output_data["graph_name"] = graph_name
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"  Output saved to: {out_path}")

    return result
