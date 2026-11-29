# Discovery with 2-hop sanitizer: python3 run_copy_sink_discovery.py --graph-name latest --sink-type COPY_SINK --max-hops 3 --value-types int,string,hex --file-prefix kernel/ --limit 0
"""
COPY_SINK sanitizer: memcpy/memmove/strcpy/strncpy-style sinks marked safe when
patterns below match. Operates on dicts from the discovery driver (no Neo4j here).

Active patterns: P1_sizeof (sizeof destination or same-base .len field), P2_config_size_naming
(CONFIG_*_SIZE/LEN/BYTES naming), P3_bounded_format (bounded format-write APIs).

Not used as safe signals: assert-based guards (stripped in many builds),
pointer-only dst without size evidence, malloc/alloc-size vs copy-length pairing, and
distant if-guard bounded comparisons on length (removed as P1_bounded).

Layout and sanitizer knobs: copy_sink_sanitizer.yml next to this module (loaded at runtime).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import AbstractSet, Any, Dict, List, Optional, Tuple

SANITIZER_CONFIG: Dict[str, Any] = {
    "sizeof_pattern": "sizeof",
}

# Sanitizer pattern identifiers (single source of truth).
PATTERN_P1_SIZEOF = "P1_sizeof"
PATTERN_P2_CONFIG_SIZE_NAMING = "P2_config_size_naming"

_COPY_SINK_YAML_CACHE: Optional[Dict[str, Any]] = None

_DEFAULT_BOUNDED_OUTPUT_FUNCS = frozenset(
    {
        "snprintf",
        "vsnprintf",
        "snprintk",
        "vsnprintk",
        "snprintf_s",
        "vsnprintf_s",
    }
)
_DEFAULT_BOUNDED_OUTPUT_PATTERN_ID = "P3_bounded_format"


def _load_copy_sink_yaml() -> Dict[str, Any]:
    global _COPY_SINK_YAML_CACHE
    if _COPY_SINK_YAML_CACHE is not None:
        return _COPY_SINK_YAML_CACHE
    path = Path(__file__).resolve().parent / "copy_sink_sanitizer.yml"
    if not path.is_file():
        _COPY_SINK_YAML_CACHE = {}
        return _COPY_SINK_YAML_CACHE
    try:
        import yaml

        with open(path, encoding="utf-8") as f:
            _COPY_SINK_YAML_CACHE = yaml.safe_load(f) or {}
    except Exception:
        _COPY_SINK_YAML_CACHE = {}
    return _COPY_SINK_YAML_CACHE


_root_yaml = _load_copy_sink_yaml()
_sanitizer_yaml = _root_yaml.get("sanitizer") or {}
PATTERN_P3_BOUNDED_FORMAT = str(
    _sanitizer_yaml.get("bounded_output_pattern_id") or _DEFAULT_BOUNDED_OUTPUT_PATTERN_ID
)
_bounded_list = _sanitizer_yaml.get("bounded_output_functions")
if isinstance(_bounded_list, (list, tuple)) and _bounded_list:
    BOUNDED_SINK_FUNCS = frozenset(str(x).strip().lower() for x in _bounded_list if str(x).strip())
else:
    BOUNDED_SINK_FUNCS = _DEFAULT_BOUNDED_OUTPUT_FUNCS

COPY_SINK_REPORT_PATTERN_ORDER = (
    PATTERN_P1_SIZEOF,
    PATTERN_P2_CONFIG_SIZE_NAMING,
    PATTERN_P3_BOUNDED_FORMAT,
)

COPY_SINK_PATTERN_P_INDEX = {
    PATTERN_P1_SIZEOF: 1,
    PATTERN_P2_CONFIG_SIZE_NAMING: 2,
    PATTERN_P3_BOUNDED_FORMAT: 3,
}

SANITIZER_PATTERNS = [
    PATTERN_P1_SIZEOF,
    PATTERN_P2_CONFIG_SIZE_NAMING,
    PATTERN_P3_BOUNDED_FORMAT,
]

# CONFIG names ending with these suffixes are buffer sizes/lengths.
# When used directly as the len arg, the dst was declared with the same config (P2 naming).
# Generalises to u-boot (CONFIG_ENV_SIZE, CONFIG_SYS_CBSIZE) and linux.
SIZE_CONFIG_SUFFIX_RE = re.compile(
    r"_(?:SIZE|BYTES|LEN|LENGTH|"
    r"MAX_LEN|MAX_SIZE|MAX_BYTES|MAX_LENGTH|"
    r"BUF_SIZE|BUF_LEN|BUFFER_SIZE|BUFFER_LEN|"
    r"STACK_SIZE|PAGE_SIZE|KEY_SIZE|"
    r"PKT_SIZE|DATA_SIZE|FRAME_SIZE|MSG_SIZE|"
    r"STR_SIZE|ENTRY_SIZE|ITEM_SIZE|UNIT_SIZE|"
    r"NAME_LEN|ADDR_LEN|ID_LEN|STR_LEN)$",
    re.IGNORECASE,
)


def _is_size_config(config_name: Optional[str]) -> bool:
    return bool(config_name and SIZE_CONFIG_SUFFIX_RE.search(config_name))


def _len_matches_config(len_arg: str, config_name: str) -> bool:
    """True if len_arg IS config_name, or config_name ± N / config_name * N."""
    if len_arg == config_name:
        return True
    if len_arg.startswith(config_name):
        rest = len_arg[len(config_name):].strip()
        return bool(rest) and rest[0] in ("+", "-", "*", "/")
    return False


def parse_arguments(args_str: Optional[str]) -> List[str]:
    """
    Parse sink.arguments string to list of argument names.
    Format: '["dst", "src", "len"]' or '["buf", "data"]'. Returns ['dst', 'src', 'len'].
    """
    if not args_str or not isinstance(args_str, str):
        return []
    s = args_str.strip()
    try:
        parsed = json.loads(s)
        if isinstance(parsed, list):
            return [str(x).strip().strip('"') for x in parsed]
        return []
    except (json.JSONDecodeError, TypeError):
        cleaned = s.strip("[]\"'")
        return [a.strip().strip('"\'') for a in cleaned.split(",") if a.strip()]


def sink_arg_indices(sink_name: Optional[str]) -> Tuple[int, Optional[int]]:
    """
    Return (dst_arg_index, len_arg_index) for sink_name from copy_sink_sanitizer.yml.
    Unknown names use defaults (dst=0, len=2). Missing YAML uses the same defaults.
    """
    layout = _load_copy_sink_yaml()
    defaults = layout.get("defaults") or {}
    dst_i = int(defaults.get("dst_arg_index", 0))
    raw_len = defaults.get("len_arg_index", 2)
    len_i: Optional[int] = None if raw_len is None else int(raw_len)
    key = (sink_name or "").strip().lower()
    funcs = layout.get("functions") or {}
    if key and isinstance(funcs.get(key), dict):
        entry = funcs[key]
        if "dst_arg_index" in entry:
            dst_i = int(entry["dst_arg_index"])
        if "len_arg_index" in entry:
            v = entry["len_arg_index"]
            len_i = None if v is None else int(v)
    return (dst_i, len_i)


SIZE_EXPR_RE = re.compile(
    r"^\s*([A-Z][A-Z0-9_]+)\s*((?:\+\s*\d+)|(?:-\s*\d+))?\s*$"
)
BRACKET_SIZE_RE = re.compile(
    r"\[([A-Z][A-Z0-9_]+)\s*((?:\+\s*\d+)|(?:-\s*\d+))?\]"
)


def _array_base_name(dst_arg: str) -> Optional[str]:
    """
    If dst has subscript like sensor_type[index], return base name sensor_type; else None.
    """
    if not dst_arg or "[" not in dst_arg:
        return None
    return dst_arg.split("[")[0].strip() or None


def _extract_last_dimension_size(
    array_base: str,
    variable_definitions: List[Dict[str, Any]],
    neighbors: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[Optional[str], int]:
    """
    Find definition of array_base (e.g. sensor_type) and return (macro, delta) from the
    rightmost [MACRO] or [MACRO±n] — for 2D arrays the last dimension is the element size.
    """
    if not array_base:
        return (None, 0)
    array_base = array_base.strip()
    for defn in variable_definitions or []:
        text = (defn.get("text") or "") + " " + (defn.get("init") or "")
        if array_base not in text or not re.search(r"\b" + re.escape(array_base) + r"\b", text):
            continue
        matches = list(BRACKET_SIZE_RE.finditer(text))
        if matches:
            m = matches[-1]
            return (m.group(1), _parse_delta(m.group(2) or ""))
    for n in neighbors or []:
        text = (n.get("text") or "") + " " + (n.get("init") or "") + " " + (n.get("args") or "")
        if array_base not in text or not re.search(r"\b" + re.escape(array_base) + r"\b", text):
            continue
        matches = list(BRACKET_SIZE_RE.finditer(text))
        if matches:
            m = matches[-1]
            return (m.group(1), _parse_delta(m.group(2) or ""))
    return (None, 0)


def _strip_c_cast_prefix(expr: str) -> str:
    s = (expr or "").strip()
    cast_re = re.compile(r"^\(\s*[A-Za-z_][\w\s\*]*\s*\)\s*")
    while True:
        m = cast_re.match(s)
        if not m:
            break
        s = s[m.end() :].lstrip()
    return s


def extract_base_var(arg_text: str) -> Optional[str]:
    """
    Base variable name before . or -> or [ or (.
    "context.uri" -> "context", "marg->params[0]" -> "marg", "&buf[0]" -> "buf", "name" -> "name".
    """
    if not arg_text or not isinstance(arg_text, str):
        return None
    cleaned = _strip_c_cast_prefix(arg_text).lstrip("&*").strip()
    if not cleaned:
        return None
    base = re.split(r"->|\.|[\[\(]", cleaned)[0]
    return base.strip() or None


def _split_dst_base_member(dst_arg: str) -> Tuple[Optional[str], Optional[str]]:
    """
    If dst is base.member or base->member, return (base_var, member); else (None, None).
    """
    if not dst_arg or not isinstance(dst_arg, str):
        return (None, None)
    s = _strip_c_cast_prefix(dst_arg)
    for sep in ("->", "."):
        if sep in s:
            parts = [p.strip() for p in s.split(sep) if p.strip()]
            if len(parts) >= 2:
                return (parts[0], parts[-1])
    return (None, None)


def _dst_def_is_sized_array(dst_def_node: Optional[Dict[str, Any]], dst_base_name: Optional[str]) -> bool:
    """
    True if dst_def_node text shows dst declared as array with non-empty size, e.g. opt_buf[COAP_OPTION_BUF_LEN].
    Such a dst is not a pointer; only [] with nothing or pointer type is pointer for P5.
    """
    if not dst_def_node or not dst_base_name:
        return False
    text = (dst_def_node.get("text") or "") + " " + (dst_def_node.get("init") or "")
    m = re.search(r"\b" + re.escape(dst_base_name) + r"\s*\[\s*([^\]]+)\]\s*", text)
    return m is not None and bool((m.group(1) or "").strip())


def _find_member_size_in_base_defn(
    base_var: str,
    member: str,
    variable_definitions: List[Dict[str, Any]],
) -> Tuple[Optional[str], int]:
    """
    For dst like base.member: find definition of base_var, then find member in that
    definition and return (size_macro, delta) from member[MACRO] or member[MACRO±n].
    """
    if not base_var or not member or not variable_definitions:
        return (None, 0)
    base_var = base_var.strip()
    member = member.strip()
    decl_pattern = re.compile(
        re.escape("} " + base_var + ";")
        + "|"
        + re.escape(" " + base_var + ";")
        + "|"
        + r"\b"
        + re.escape(base_var)
        + r"\s*;"
    )
    member_bracket_re = re.compile(
        r"\b"
        + re.escape(member)
        + r"\s*\[\s*([A-Z][A-Z0-9_]+)\s*((?:\+\s*\d+)|(?:-\s*\d+))?\s*\]"
    )
    for defn in variable_definitions:
        text = (defn.get("text") or "") + " " + (defn.get("init") or "")
        if not decl_pattern.search(text):
            continue
        m = member_bracket_re.search(text)
        if m:
            return (m.group(1), _parse_delta(m.group(2) or ""))
    for defn in variable_definitions:
        text = (defn.get("text") or "") + " " + (defn.get("init") or "")
        if not re.search(r"\b" + re.escape(base_var) + r"\b", text):
            continue
        m = member_bracket_re.search(text)
        if m:
            return (m.group(1), _parse_delta(m.group(2) or ""))
    return (None, 0)


def _parse_delta(suffix: str) -> int:
    s = (suffix or "").replace(" ", "").strip()
    if not s:
        return 0
    if s.startswith("+"):
        try:
            return int(s[1:])
        except ValueError:
            return 0
    if s.startswith("-"):
        try:
            return -int(s[1:])
        except ValueError:
            return 0
    return 0


def parse_size_expr(expr: str) -> Tuple[Optional[str], int]:
    """
    Parse size expression into (base_macro, delta). delta is any integer.
    E.g. 'ABC' -> (ABC, 0), 'ABC + 1' -> (ABC, 1), 'ABC - 2' -> (ABC, -2).
    Safe when same base and buffer >= len, i.e. dst_delta >= len_delta.
    """
    if not expr or not isinstance(expr, str):
        return (None, 0)
    m = SIZE_EXPR_RE.match(expr.strip())
    if not m:
        return (None, 0)
    base = m.group(1)
    delta = _parse_delta(m.group(2) or "")
    return (base, delta)


def extract_size_expr(
    arg_text: str,
    variable_definitions: List[Dict[str, Any]],
    neighbors: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[Optional[str], int]:
    """
    Get (base_macro, delta) for buffer size from arg (variable name or member).
    Looks for [MACRO], [MACRO+n], [MACRO-n] in definitions.
    """
    if not arg_text or not isinstance(arg_text, str):
        return (None, 0)
    arg = arg_text.strip()
    arg_re = re.compile(r"\b" + re.escape(arg) + r"\b")
    for defn in variable_definitions or []:
        text = (defn.get("text") or "") + " " + (defn.get("init") or "")
        if not arg_re.search(text):
            continue
        match = BRACKET_SIZE_RE.search(text)
        if match:
            base = match.group(1)
            delta = _parse_delta(match.group(2) or "")
            return (base, delta)
    for n in neighbors or []:
        text = (n.get("text") or "") + " " + (n.get("init") or "") + " " + (n.get("args") or "")
        if not arg_re.search(text):
            continue
        match = BRACKET_SIZE_RE.search(text)
        if match:
            base = match.group(1)
            delta = _parse_delta(match.group(2) or "")
            return (base, delta)
    return (None, 0)


def _defn_for_dst_from_pairs(
    dst_ident_candidates: List[Optional[str]],
    used_variables: List[Dict[str, Any]],
    variable_definitions: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """
    Pipeline returns used_variables and variable_definitions in 1:1 order (DEFINES per used var).
    Return the definition node for the dst variable when used_variables[i].name matches a candidate.
    """
    if not variable_definitions or len(used_variables) != len(variable_definitions):
        return None
    names = {c for c in dst_ident_candidates if c}
    for i, var in enumerate(used_variables):
        if var.get("name") in names and i < len(variable_definitions):
            return dict(variable_definitions[i])
    return None


def _text_of(d: Dict[str, Any]) -> str:
    return (
        (d.get("text") or "")
        + " "
        + (d.get("init") or "")
        + " "
        + (d.get("args") or "")
        + " "
        + (d.get("var_type") or "")
        + " "
        + (d.get("name") or "")
    )


def _is_declaration_node(d: Dict[str, Any], dst_ident: str) -> bool:
    return bool(dst_ident and re.search(r"\b" + re.escape(dst_ident) + r"\s*\[", _text_of(d)))


def _find_defn_node_for_dst(
    dst_arg: str,
    dst_base: Optional[str],
    base_var: Optional[str],
    arr_base: Optional[str],
    variable_definitions: List[Dict[str, Any]],
    neighbors: Optional[List[Dict[str, Any]]] = None,
    used_variables: Optional[List[Dict[str, Any]]] = None,
    sink_line: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    """
    Return the graph node that contains the definition of the dst variable (for sanitizer_node metadata).
    Declaration must be before the sink: only consider nodes with line < sink_line.
    """
    dst_ident = (
        base_var
        or arr_base
        or (dst_arg.strip().split("[")[0].split(".")[0].split("->")[0].strip() if dst_arg else None)
    )

    def line_of(d: Dict[str, Any]) -> int:
        return d.get("line") if d.get("line") is not None else 999999

    def before_sink(d: Dict[str, Any]) -> bool:
        if sink_line is None:
            return True
        ln = d.get("line")
        return ln is not None and ln < sink_line

    if used_variables and variable_definitions and dst_ident:
        node = _defn_for_dst_from_pairs(
            [base_var, arr_base, dst_ident],
            used_variables,
            variable_definitions,
        )
        if node and _is_declaration_node(node, dst_ident) and before_sink(node):
            return node
        decls = [d for d in variable_definitions if _is_declaration_node(d, dst_ident) and before_sink(d)]
        if decls:
            return dict(min(decls, key=line_of))
    candidates = list(variable_definitions or []) + list(neighbors or [])

    if dst_base and dst_ident:
        matches = [
            d
            for d in candidates
            if before_sink(d) and dst_base in _text_of(d) and re.search(r"\b" + re.escape(dst_ident) + r"\b", _text_of(d))
        ]
        if matches:
            decls = [d for d in matches if _is_declaration_node(d, dst_ident)]
            best = min(decls, key=line_of) if decls else min(matches, key=line_of)
            return dict(best)
    if dst_base:
        for d in variable_definitions or []:
            if before_sink(d) and dst_base in _text_of(d):
                return dict(d)
        for d in neighbors or []:
            if before_sink(d) and dst_base in _text_of(d):
                return dict(d)
    if dst_ident:
        for d in variable_definitions or []:
            if before_sink(d) and re.search(r"\b" + re.escape(dst_ident) + r"\b", _text_of(d)):
                return dict(d)
        for d in neighbors or []:
            if before_sink(d) and re.search(r"\b" + re.escape(dst_ident) + r"\b", _text_of(d)):
                return dict(d)
    return None


def get_dst_and_len_def_nodes(
    sink_args: Optional[str],
    used_variables: List[Dict[str, Any]],
    variable_definitions: List[Dict[str, Any]],
    neighbors: Optional[List[Dict[str, Any]]] = None,
    sink_line: Optional[int] = None,
    func_parameters: Optional[Any] = None,
    func_line: Optional[int] = None,
    sink_name: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    For func(dst, src, len): return (node that defines dst, node that defines len).
    Uses 1:1 (used_variables, variable_definitions) first; if dst/len not found there,
    checks the containing function's parameter list (func_parameters from Function node).
    Argument indices come from copy_sink_sanitizer.yml via sink_name.
    """
    args_list = parse_arguments(sink_args)
    dst_ix, len_ix = sink_arg_indices(sink_name)
    dst_def_node = None
    len_def_node = None
    dst_arg = args_list[dst_ix].strip() if len(args_list) > dst_ix else None
    len_arg = (
        args_list[len_ix].strip()
        if len_ix is not None and len(args_list) > len_ix
        else None
    )
    base_var = _split_dst_base_member(dst_arg)[0] if dst_arg else None

    def _defn_text(d: Dict[str, Any]) -> str:
        return (d.get("text") or "") + " " + (d.get("init") or "")

    def _text_contains_dst(text: str) -> bool:
        if not dst_arg:
            return False
        return dst_arg in text or (base_var and base_var in text)

    if used_variables and variable_definitions and len(used_variables) == len(variable_definitions):
        if dst_arg:
            arr_base = _array_base_name(dst_arg)
            base_from_arg = extract_base_var(dst_arg)
            dst_name_candidates = {dst_arg, base_var, arr_base, base_from_arg}
            dst_name_candidates.discard(None)
            for i, var in enumerate(used_variables):
                vname = var.get("name")
                if vname is None or i >= len(variable_definitions):
                    continue
                if vname in dst_name_candidates:
                    dst_def_node = dict(variable_definitions[i])
                    break
                if base_from_arg and (vname == dst_arg or vname.startswith(base_from_arg + ".") or vname.startswith(base_from_arg + "->")):
                    dst_def_node = dict(variable_definitions[i])
                    break
        if len_arg:
            for i, var in enumerate(used_variables):
                if var.get("name") != len_arg or i >= len(variable_definitions):
                    continue
                defn = variable_definitions[i]
                text = _defn_text(defn)
                if _text_contains_dst(text):
                    if dst_def_node is None:
                        dst_def_node = dict(defn)
                    continue
                len_def_node = dict(defn)
                break
    if (dst_def_node is None or len_def_node is None) and func_parameters is not None and func_line is not None:
        params_list = func_parameters
        if isinstance(func_parameters, str):
            try:
                params_list = json.loads(func_parameters)
            except (json.JSONDecodeError, TypeError):
                params_list = []
        if isinstance(params_list, list):
            dst_arg = args_list[dst_ix].strip() if len(args_list) > dst_ix else None
            base_var = _split_dst_base_member(dst_arg)[0] if dst_arg else None
            len_arg = (
                args_list[len_ix].strip()
                if len_ix is not None and len(args_list) > len_ix
                else None
            )
            for p in params_list:
                if not isinstance(p, dict):
                    continue
                pname = (p.get("name") or "").strip()
                if not pname:
                    continue
                if dst_def_node is None and dst_arg and (pname == dst_arg or (base_var and pname == base_var)):
                    dst_def_node = {"line": func_line, "text": pname, "name": pname}
                    break
            for p in params_list:
                if not isinstance(p, dict):
                    continue
                pname = (p.get("name") or "").strip()
                if len_def_node is None and len_arg and pname == len_arg:
                    len_def_node = {"line": func_line, "text": pname, "name": pname}
                    break
    if dst_def_node is None and dst_arg:
        arr_base = _array_base_name(dst_arg)
        base_var, _member = _split_dst_base_member(dst_arg)
        dst_base, _dst_delta = extract_size_expr(
            dst_arg, variable_definitions, neighbors=neighbors
        )
        dst_def_node = _find_defn_node_for_dst(
            dst_arg=dst_arg,
            dst_base=dst_base,
            base_var=base_var,
            arr_base=arr_base,
            variable_definitions=variable_definitions,
            neighbors=neighbors,
            used_variables=used_variables,
            sink_line=sink_line,
        )
    return (dst_def_node, len_def_node)


def extract_if_condition(s: str) -> str:
    s = (s or "").strip()
    if not (s.startswith("if ") or s.startswith("if(")):
        return ""
    rest = s[2:].lstrip() if s.startswith("if ") else s[3:].lstrip()
    if not rest.startswith("("):
        return ""
    rest = rest[1:]
    depth = 1
    for i, c in enumerate(rest):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return rest[:i]
    return ""


def _p1_dst_name_candidates(dst_arg0: str) -> set[str]:
    out: set[str] = set()
    if not dst_arg0:
        return out
    base = extract_base_var(dst_arg0)
    ab = _array_base_name(dst_arg0)
    bvar, memb = _split_dst_base_member(dst_arg0)
    for x in (dst_arg0, base, ab, bvar, memb):
        if x and x.strip():
            out.add(x.strip())
    return out


def _p1_take_rhs(condition: str, start: int) -> str:
    s = condition[start:].lstrip()
    if not s:
        return ""
    low = s.lower()
    if low.startswith("sizeof"):
        depth = 0
        for i, c in enumerate(s):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return s[: i + 1].strip()
        return s.split("&&")[0].split("||")[0].strip()
    m = re.match(r"^([A-Za-z_][\w]*)", s)
    if m:
        return m.group(1)
    m = re.match(r"^(\d+)", s)
    if m:
        return m.group(1)
    return s.split("&&")[0].split("||")[0].strip()


def _p1_valid_capacity_rhs(rhs: str, dst_names: set[str], config_name: Optional[str]) -> bool:
    rhs = (rhs or "").strip()
    if rhs.endswith(")") and not rhs.lower().startswith("sizeof"):
        rhs = rhs.rstrip(")").strip()
    if not rhs:
        return False
    if re.match(r"^\d+$", rhs):
        return int(rhs) > 0
    if rhs.startswith("CONFIG_") or re.match(r"^[A-Z][A-Z0-9_]+$", rhs):
        return True
    if config_name and rhs == config_name:
        return True
    if rhs.lower().startswith("sizeof"):
        m = re.match(r"^sizeof\s*\((.+)\)\s*$", rhs, re.S | re.I)
        if not m:
            return False
        inner = m.group(1)
        for d in dst_names:
            if d and re.search(rf"\b{re.escape(d)}\b", inner):
                return True
        return False
    for d in dst_names:
        if d and rhs == d:
            return True
    return False


def _p1_safe_compare_in_condition(
    cond: str, len_arg: str, dst_names: set[str], config_name: Optional[str]
) -> bool:
    if not cond or not len_arg:
        return False
    la = re.escape(len_arg)
    for op in ("<=", "<"):
        for m in re.finditer(rf"\b{la}\b\s*{re.escape(op)}\s*", cond):
            rhs = _p1_take_rhs(cond, m.end())
            if rhs and _p1_valid_capacity_rhs(rhs, dst_names, config_name):
                return True
    for op in (">", ">="):
        pat = rf"([A-Za-z0-9_.()\[\]]+)\s*{re.escape(op)}\s*\b{la}\b"
        for m in re.finditer(pat, cond):
            lhs = m.group(1).strip()
            if _p1_valid_capacity_rhs(lhs, dst_names, config_name):
                return True
    return False


def _p1_unsafe_compare_in_condition(
    cond: str, len_arg: str, dst_names: set[str], config_name: Optional[str]
) -> bool:
    if not cond or not len_arg:
        return False
    la = re.escape(len_arg)
    for op in (">", ">="):
        for m in re.finditer(rf"\b{la}\b\s*{re.escape(op)}\s*", cond):
            rhs = _p1_take_rhs(cond, m.end())
            if rhs and _p1_valid_capacity_rhs(rhs, dst_names, config_name):
                return True
    for op in ("<", "<="):
        pat = rf"([A-Za-z0-9_.()\[\]]+)\s*{re.escape(op)}\s*\b{la}\b"
        for m in re.finditer(pat, cond):
            lhs = m.group(1).strip()
            if _p1_valid_capacity_rhs(lhs, dst_names, config_name):
                return True
    return False


def _p4_len_is_plain_sizeof_dst(len_arg: str, dst_arg0: str) -> bool:
    s = (len_arg or "").strip()
    if not s or "sizeof" not in s.lower():
        return False
    if any(op in s for op in ("+", "*", "<<", ">>", "-")):
        return False
    dst_names = _p1_dst_name_candidates(dst_arg0)
    m = re.match(r"^(?:\(\s*[^()]+\s*\)\s*)?sizeof\s*\(([^)]+)\)\s*$", s, re.I)
    if not m:
        return False
    inner = m.group(1).strip()
    for d in dst_names:
        if d and re.search(rf"\b{re.escape(d)}\b", inner):
            return True
    return False


def check_sanitized(
    sink_args: Optional[str],
    sink_name: Optional[str],
    neighbors: List[Dict[str, Any]],
    used_variables: List[Dict[str, Any]],
    variable_definitions: List[Dict[str, Any]],
    config_name: Optional[str],
    sink_line: Optional[int],
    dst_def_node: Optional[Dict[str, Any]] = None,
    len_def_node: Optional[Dict[str, Any]] = None,
    allowed_patterns: Optional[AbstractSet[str]] = None,
) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Return (is_safe, pattern_matched, sanitizer_node, sanitizer_evidence). First matching pattern wins.
    If allowed_patterns is set, only those pattern ids may be returned as the match (others are skipped).
    """
    args_str = (sink_args or "").strip()
    args_list = parse_arguments(args_str)

    def _accept(
        pattern: str,
        sanitizer_node: Optional[Dict[str, Any]] = None,
        sanitizer_evidence: Optional[Dict[str, Any]] = None,
    ) -> Optional[Tuple[bool, str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]]:
        if allowed_patterns is not None and pattern not in allowed_patterns:
            return None
        return (True, pattern, sanitizer_node, sanitizer_evidence)

    # P3_bounded_format: bounded format-write APIs (see copy_sink_sanitizer.yml).
    if sink_name and sink_name.lower() in BOUNDED_SINK_FUNCS:
        hit = _accept(PATTERN_P3_BOUNDED_FORMAT, None, None)
        if hit:
            return hit

    dst_ix, len_ix = sink_arg_indices(sink_name)

    def _arg_at(ix: int) -> str:
        return args_list[ix].strip() if 0 <= ix < len(args_list) else ""

    dst0 = _arg_at(dst_ix)
    _has_len_arg = (
        len_ix is not None
        and dst_ix < len(args_list)
        and len_ix < len(args_list)
    )
    len0 = _arg_at(len_ix) if _has_len_arg else ""

    if _has_len_arg:
        dst_arg0 = dst0
        len_arg0 = len0
        base_dst, member_dst = _split_dst_base_member(dst_arg0)
        base_len, member_len = _split_dst_base_member(len_arg0)
        if base_dst and base_len and base_dst == base_len and member_len and "len" in member_len.lower():
            hit = _accept(PATTERN_P1_SIZEOF, None, None)
            if hit:
                return hit
        if _p4_len_is_plain_sizeof_dst(len_arg0, dst_arg0):
            hit = _accept(PATTERN_P1_SIZEOF, None, None)
            if hit:
                return hit

    # P1b: sizeof appears in the len argument itself (e.g. CONFIG_N * sizeof(elem),
    # sizeof(src_string)).  The strict P1 check above only fires when sizeof wraps
    # the dst; this catch covers the common src-sizeof and element-sizeof patterns.
    if _has_len_arg and "sizeof" in len0.lower():
        hit = _accept(PATTERN_P1_SIZEOF, None, None)
        if hit:
            return hit

    # P2_config_size_naming: CONFIG_*_SIZE/LEN/BYTES is the len or bounds the len.
    # Two sub-cases:
    #   a) config is len directly (or ± N): dst declared with same config → safe.
    #   b) config appears inside MIN(a, CONFIG_SIZE): len ≤ config ≤ dst_size → safe.
    # Works without variable definitions; generalises across zephyr/u-boot/linux.
    if _has_len_arg and config_name and _is_size_config(config_name):
        len_arg_cfg = len0
        if _len_matches_config(len_arg_cfg, config_name):
            hit = _accept(PATTERN_P2_CONFIG_SIZE_NAMING, None, None)
            if hit:
                return hit
        if config_name in len_arg_cfg and any(
            kw in len_arg_cfg for kw in ("MIN(", "min(", "min_t(")
        ):
            hit = _accept(PATTERN_P2_CONFIG_SIZE_NAMING, None, None)
            if hit:
                return hit

    return (False, None, None, None)


def is_sanitized_sink_args(
    sink_node: Dict[str, Any],
    dst_var: Optional[Dict[str, Any]] = None,
    len_var: Optional[Dict[str, Any]] = None,
    decl_node: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Type A: analyse only the sink's arguments and dst/len/decl metadata.
    Applies sizeof(dst), same-macro vs declaration. Pointer-only dst is not treated as safe here.
    """
    args_str = _arguments_str(sink_node)
    if not args_str:
        return (False, None)

    if dst_var and (dst_name := dst_var.get("name")):
        sizeof_sub = f"sizeof({dst_name})"
        if SANITIZER_CONFIG["sizeof_pattern"] in args_str and sizeof_sub in args_str:
            return (True, "sanitized_by_sizeof_dest")

    args_list = parse_arguments(args_str)
    di, li = sink_arg_indices(sink_node.get("name"))
    dst_a = args_list[di].strip() if len(args_list) > di else ""
    has_len = (
        li is not None
        and di < len(args_list)
        and li < len(args_list)
    )
    len_a = args_list[li].strip() if has_len else ""
    if has_len and _p4_len_is_plain_sizeof_dst(len_a, dst_a):
        return (True, "sanitized_by_sizeof_dest")

    if decl_node and args_str:
        initializer = (decl_node.get("initializer") or "") + " "
        initializer += (decl_node.get("compressed_text") or "")
        macro_tokens = _macro_like_tokens(initializer)
        for token in macro_tokens:
            if token and token in args_str:
                return (True, "sanitized_by_same_macro")

    return (False, None)


def is_sanitized_path(
    context: Dict[str, Any],
    len_var_name: str,
    config_name: Optional[str] = None,
) -> Tuple[bool, Optional[str]]:
    """
    Type B: check statements before the sink in the same function.
    Uses tightened bounds in if-conditions on length or config.
    context must have: stmts, sink (Operation dict); allocs key is ignored.
    """
    stmts: List[Dict[str, Any]] = context.get("stmts") or []
    sink: Dict[str, Any] = context.get("sink") or {}
    sink_line = sink.get("line")
    empty_dst: set[str] = set()

    for st in stmts:
        if st.get("line") is not None and sink_line is not None and st["line"] >= sink_line:
            continue
        text = (st.get("compressed_text") or "") + " " + (st.get("initializer") or "")
        if not text.strip():
            continue
        has_len_or_cfg = (len_var_name and len_var_name in text) or (
            config_name and config_name in text
        )
        if not has_len_or_cfg:
            continue
        ts = text.strip()
        cond_guess = extract_if_condition(text) if ts.startswith("if ") or ts.startswith("if(") else text
        if len_var_name and len_var_name in cond_guess:
            if _p1_safe_compare_in_condition(cond_guess, len_var_name, empty_dst, config_name):
                if not _p1_unsafe_compare_in_condition(
                    cond_guess, len_var_name, empty_dst, config_name
                ):
                    return (True, "sanitized_by_comparison")

    return (False, None)


def _arguments_str(node: Dict[str, Any]) -> str:
    raw = node.get("arguments")
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, list):
        return ", ".join(str(x) for x in raw)
    return str(raw)


def _macro_like_tokens(text: str) -> List[str]:
    words = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text)
    return [w for w in words if w.upper() == w or w.startswith("CONFIG_")]
