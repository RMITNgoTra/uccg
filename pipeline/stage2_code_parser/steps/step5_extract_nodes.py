"""
Step 1.5: Extract Semantic Nodes from AST (AST layer for AST + CFG + DFG).

Walks the tree-sitter C AST and produces: Function, Variable, Operation (per call site),
Statement, ConfigBranch. These nodes are used by step 1.6 to build CFG (CONTROL_FLOW, CONTAINS)
and DFG (DATA_FLOW, USES, DEFINES) edges.
"""
from __future__ import annotations

import time
import json
import re
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output

SINK_SPECS = {
    "malloc": {"sink_type": "ALLOC_SINK"},
    "kmalloc": {"sink_type": "ALLOC_SINK"},
    "calloc": {"sink_type": "ALLOC_SINK"},
    "vmalloc": {"sink_type": "ALLOC_SINK"},
    "kzalloc": {"sink_type": "ALLOC_SINK"},
    "memcpy": {"sink_type": "COPY_SINK", "length_arg_index": 2},
    "memmove": {"sink_type": "COPY_SINK", "length_arg_index": 2},
    "strcpy": {"sink_type": "COPY_SINK"},
    "strncpy": {"sink_type": "COPY_SINK", "length_arg_index": 2},
    "memset": {"sink_type": "COPY_SINK", "length_arg_index": 2},
    "sprintf": {"sink_type": "COPY_SINK"},
    "vsprintf": {"sink_type": "COPY_SINK"},
    "snprintf": {"sink_type": "COPY_SINK", "length_arg_index": 1},
    "vsnprintf": {"sink_type": "COPY_SINK", "length_arg_index": 1},
}
SINK_SIGNATURES = {k: v["sink_type"] for k, v in SINK_SPECS.items()}

MAX_INITIALIZER_LENGTH = 512

_MULTI_STMT_RE = re.compile(r";\s*(?:static\s|const\s|volatile\s|extern\s|struct\s|enum\s|union\s|void\s|int\s|char\s|unsigned\s|signed\s|long\s|short\s|float\s|double\s|#)")
_DIRECTIVE_RE = re.compile(r"^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b")
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_SOURCE_ROOT: str | None = None
_SOURCE_LINES_CACHE: dict[str, list[str] | None] = {}


def _sanitize_initializer(text):
    """
    Prevent tree-sitter misparses from leaking unrelated code into a
    variable's initialization field.  Two guards:
      1. Truncate at the first sign of a new top-level declaration/directive
         (e.g. "; static", "; void", "; #").
      2. Hard cap at MAX_INITIALIZER_LENGTH characters.
    """
    if not text:
        return text
    m = _MULTI_STMT_RE.search(text)
    if m:
        text = text[:m.start() + 1].strip()
    if len(text) > MAX_INITIALIZER_LENGTH:
        text = text[:MAX_INITIALIZER_LENGTH]
    return text


def _classify_sink(operation_name):
    if not operation_name:
        return "UNKNOWN_SINK"
    return SINK_SIGNATURES.get(operation_name, "UNKNOWN_SINK")


def _length_arg_index(operation_name):
    if not operation_name:
        return None
    spec = SINK_SPECS.get(operation_name)
    if not spec:
        return None
    idx = spec.get("length_arg_index")
    return int(idx) if idx is not None else None


def _line_col_1based(start_point):
    """Convert tree-sitter 0-based row/column to 1-based line/column (file convention)."""
    sp = start_point or {}
    return sp.get('row', 0) + 1, sp.get('column', 0) + 1


def _block_contains_config(node):
    """True if node or any descendant is preproc_if/ifdef/elif or text contains CONFIG_."""
    if not isinstance(node, dict):
        return False
    if node.get('type') in ('preproc_if', 'preproc_ifdef', 'preproc_elif'):
        return True
    if 'CONFIG_' in (node.get('text') or ''):
        return True
    for c in node.get('children', []) or []:
        if _block_contains_config(c):
            return True
    return False


def _contains_call_expression(node):
    if not isinstance(node, dict):
        return False
    if node.get("type") == "call_expression":
        return True
    for child in node.get("children", []) or []:
        if _contains_call_expression(child):
            return True
    return False


def run_step5(ast_tree, limit_files=None, operation_types_file=None, step4_output_dir=None, output_dir=None, graph_name=None, macro_call_wrappers=None):
    print("Step 1.5: Extract Semantic Nodes...")
    start_time = time.time()

    if not isinstance(ast_tree, list):
        ast_tree = [ast_tree] if ast_tree else []

    if limit_files:
        ast_tree = ast_tree[:limit_files]
        print(f"Limiting to {limit_files} files for testing")

    operation_types = load_operation_types(operation_types_file)

    if step4_output_dir is None:
        step4_output_dir = Path(output_dir) / 'step4' if output_dir else Path(__file__).parent.parent / 'output' / 'step4'
    
    semantic_nodes = {
        'functions': [],
        'variables': [],
        'operations': [],
        'statements': [],
        'config_branches': []
    }
    
    total_files_processed = 0
    
    for file_info in ast_tree:
        file_path = file_info.get('path', '')
        ast_tree_data = file_info.get('ast_tree')
        ast_nodes = file_info.get('ast_nodes', [])
        output_file = file_info.get('output_file', '')
        
        if not ast_tree_data and not ast_nodes and output_file:
            try:
                step4_file = step4_output_dir / output_file
                if step4_file.exists():
                    with open(step4_file, 'r', encoding='utf-8') as f:
                        loaded = json.load(f)
                    ast_tree_data = loaded.get('ast_tree')
                    ast_nodes = loaded.get('ast_nodes', [])
            except Exception as e:
                print(f"Could not load step4 file {output_file}: {e}")
                continue
        
        if not ast_tree_data and not ast_nodes:
            continue
        
        try:
            file_semantic_nodes = extract_semantic_nodes_from_ast(ast_tree_data, ast_nodes, file_path, operation_types, macro_call_wrappers=macro_call_wrappers)

            semantic_nodes['functions'].extend(file_semantic_nodes['functions'])
            semantic_nodes['variables'].extend(file_semantic_nodes['variables'])
            semantic_nodes['operations'].extend(file_semantic_nodes['operations'])
            semantic_nodes['statements'].extend(file_semantic_nodes['statements'])
            semantic_nodes['config_branches'].extend(file_semantic_nodes['config_branches'])
            
            total_files_processed += 1
            print(f"Extracted nodes from {file_path}: {len(file_semantic_nodes['functions'])} functions, {len(file_semantic_nodes['variables'])} variables, {len(file_semantic_nodes['operations'])} operations")
            
        except Exception as e:
            print(f"Error extracting nodes from {file_path}: {e}")
            continue
    
    end_time = time.time()
    execution_time = end_time - start_time
    
    total_functions = len(semantic_nodes['functions'])
    total_variables = len(semantic_nodes.get('variables') or [])
    total_operations = len(semantic_nodes.get('operations') or [])
    total_statements = len(semantic_nodes['statements'])
    total_config_branches = len(semantic_nodes['config_branches'])
    total_nodes = total_functions + total_variables + total_operations + total_statements + total_config_branches

    output_data = {
        'step': '1.5',
        'step_name': 'Extract Semantic Nodes',
        'total_files_processed': total_files_processed,
        'total_functions': total_functions,
        'total_variables': total_variables,
        'total_operations': total_operations,
        'total_statements': total_statements,
        'total_config_branches': total_config_branches,
        'total_nodes': total_nodes,
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'semantic_nodes': semantic_nodes
    }
    if graph_name is not None:
        output_data['graph_name'] = graph_name

    save_step_output(output_data, 'stage2_step5', output_dir or 'output')
    print(f"Step 1.5 completed: {total_nodes} total nodes ({total_functions} functions, {total_variables} variables, {total_operations} operations, {total_statements} statements, {total_config_branches} config branches) (took {output_data['execution_time_formatted']})")
    
    return semantic_nodes


def load_operation_types(operation_types_file):
    operation_types = {}
    
    if operation_types_file:
        file_path = Path(operation_types_file)
        if file_path.exists():
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if isinstance(data, dict):
                        operation_types = data
                    elif isinstance(data, list):
                        for item in data:
                            if isinstance(item, dict) and 'name' in item:
                                operation_types[item['name']] = item.get('type', 'unknown')
            except Exception as e:
                print(f"Warning: Could not load operation types file: {e}")
    
    return operation_types


def _variable_scoped_id(file_path, line, column, name):
    return f"V:{file_path}:{line}:{column}:{name}"


def _param_variable_id(fn_file, fn_line, fn_name, param_name):
    return f"V:F:{fn_file}:{fn_line}:{fn_name}:param:{param_name}"


def _operation_scoped_id(file_path, line, name):
    return f"O:{file_path}:{line}:{name}"


def set_source_root(source_code_path) -> None:
    """Pin the tree this run is parsing.

    Node paths are stored relative to it, and the preprocessor arm extents are
    read back from those files. Guessing the root instead means walking the
    whole project, which is slow and ambiguous as soon as more than one codebase
    is checked out beside another: a relative path such as `common/main.c`
    resolves in several trees, and the first match wins. The caller always knows
    which tree it was given, so it says so.
    """
    global _SOURCE_ROOT
    _SOURCE_ROOT = str(Path(source_code_path).resolve()) if source_code_path else None
    _SOURCE_LINES_CACHE.clear()


def _discover_source_root(sample_rel: str) -> str:
    """Fallback for callers that never pinned a root (single-step reruns)."""
    global _SOURCE_ROOT
    if _SOURCE_ROOT is not None:
        return _SOURCE_ROOT
    rel = (sample_rel or "").replace("\\", "/").lstrip("/")
    if not rel:
        _SOURCE_ROOT = ""
        return ""
    for dirpath, _dirs, _files in os.walk(_PROJECT_ROOT):
        candidate = Path(dirpath) / rel
        if candidate.is_file():
            _SOURCE_ROOT = str(dirpath)
            return _SOURCE_ROOT
    _SOURCE_ROOT = ""
    return ""


def _load_source_lines(file_path: str) -> list[str] | None:
    if file_path in _SOURCE_LINES_CACHE:
        return _SOURCE_LINES_CACHE[file_path]
    rel = (file_path or "").replace("\\", "/").lstrip("/")
    candidates: list[Path] = []
    if rel:
        root = _discover_source_root(rel)
        if root:
            candidates.append(Path(root) / rel)
        candidates.append(_PROJECT_ROOT / rel)
    lines: list[str] | None = None
    for path in candidates:
        if path.is_file():
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                break
            except OSError:
                continue
    _SOURCE_LINES_CACHE[file_path] = lines
    return lines


def _directive_last_row(lines: list[str], head_row_0based: int) -> int:
    """0-based row where the directive starting at head_row_0based ends.

    A condition may be split over several lines with backslash continuations,
    in which case the guarded body starts after the last of them, not after the
    first.
    """
    row = head_row_0based
    while row + 1 < len(lines) and lines[row].rstrip().endswith("\\"):
        row += 1
    return row


def _preproc_arm_end_row(lines: list[str], head_row_0based: int) -> int | None:
    """0-based row of the directive that closes the arm opened at head_row_0based.

    That is the first #elif, #else or #endif at the same nesting depth. Counting
    directives over the raw lines cannot be confused by an arm that sits inside
    an expression — a call argument list, a struct initializer — where the
    directive matches no expression boundary and tree-sitter attaches a later,
    unrelated #else to it.
    """
    depth = 1
    start = _directive_last_row(lines, head_row_0based) + 1
    for idx in range(start, len(lines)):
        match = _DIRECTIVE_RE.match(lines[idx])
        if not match:
            continue
        kind = match.group(1)
        if kind in ("if", "ifdef", "ifndef"):
            depth += 1
        elif kind == "endif":
            depth -= 1
            if depth == 0:
                return idx
        elif kind in ("elif", "else") and depth == 1:
            return idx
    return None


def _preproc_close_row(lines: list[str], head_row_0based: int) -> int | None:
    """0-based row of the #endif closing the arm opened at head_row_0based.

    Stops only at #endif, never at an intervening #elif/#else, so it spans the
    whole chain rather than one arm. Use _preproc_arm_end_row for arm extents.
    """
    depth = 0
    for idx in range(head_row_0based, len(lines)):
        m = _DIRECTIVE_RE.match(lines[idx])
        if not m:
            continue
        kind = m.group(1)
        if kind in ("if", "ifdef", "ifndef"):
            depth += 1
        elif kind == "endif":
            depth -= 1
            if depth == 0:
                return idx
    return None


def extract_semantic_nodes_from_ast(ast_tree_data, ast_nodes, file_path, operation_types, macro_call_wrappers=None):
    semantic_nodes = {
        'functions': [],
        'variables': [],
        'operations': [],
        'statements': [],
        'config_branches': []
    }
    file_lines = _load_source_lines(file_path)

    if ast_tree_data:
        walk_ast_tree(
            ast_tree_data, semantic_nodes, file_path, operation_types,
            macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
        )
    elif ast_nodes:
        for node in ast_nodes:
            process_ast_node(
                node, semantic_nodes, file_path, operation_types,
                macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
            )

    return semantic_nodes


def walk_ast_tree(
    node, semantic_nodes, file_path, operation_types,
    current_function=None, suppress_inner_statements=False,
    macro_call_wrappers=None, file_lines=None,
):
    if not isinstance(node, dict):
        return

    node_type = node.get('type', '')

    if node_type == 'function_definition':
        function_node = extract_function(node, file_path)
        if function_node:
            semantic_nodes['functions'].append(function_node)
            fn_file = function_node.get('file', '')
            fn_line = function_node.get('line', 0)
            fn_name = function_node.get('name', '')
            for p in function_node.get('parameters', []) or []:
                if not isinstance(p, dict):
                    continue
                pname = (p.get('name') or '').strip()
                if not pname:
                    continue
                semantic_nodes['variables'].append({
                    'type': 'VARIABLE',
                    'id': _param_variable_id(fn_file, fn_line, fn_name, pname),
                    'name': pname,
                    'variable_type': (p.get('type') or '').strip(),
                    'scope': 'parameter',
                    'initialization': None,
                    'file': fn_file,
                    'line': fn_line,
                    'column': 0,
                    'reference_count': 1,
                })
        inner_fn = function_node if function_node else current_function
        children = node.get('children', [])
        for child in children:
            if isinstance(child, dict):
                walk_ast_tree(
                    child, semantic_nodes, file_path, operation_types,
                    current_function=inner_fn, suppress_inner_statements=False,
                    macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
                )
        return

    elif node_type == 'declaration':
        variable_nodes = extract_variables(node, file_path, current_function=current_function)
        for var_node in variable_nodes:
            semantic_nodes['variables'].append(var_node)
        if not suppress_inner_statements:
            statement_node = compress_statement(node, file_path)
            if statement_node:
                semantic_nodes['statements'].append(statement_node)
    
    elif node_type == 'call_expression':
        operation_node = extract_operation(node, file_path, operation_types, macro_call_wrappers=macro_call_wrappers)
        if operation_node:
            op_name = operation_node.get('name', '')
            if op_name:
                line = operation_node.get('line', 0)
                op_id = _operation_scoped_id(file_path, line, op_name)
                operation_node['id'] = op_id
                operation_node['call_count'] = 1
                semantic_nodes['operations'].append(operation_node)
    
    elif node_type in ['if_statement', 'for_statement', 'while_statement', 'switch_statement']:
        if _block_contains_config(node):
            for child in node.get('children', []) or []:
                if isinstance(child, dict):
                    walk_ast_tree(
                        child, semantic_nodes, file_path, operation_types,
                        current_function=current_function, suppress_inner_statements=False,
                        macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
                    )
        else:
            statement_node = compress_statement(node, file_path)
            if statement_node:
                semantic_nodes['statements'].append(statement_node)
            for child in node.get('children', []) or []:
                if isinstance(child, dict):
                    walk_ast_tree(
                        child, semantic_nodes, file_path, operation_types,
                        current_function=current_function, suppress_inner_statements=True,
                        macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
                    )
        return

    elif node_type in ['expression_statement', 'return_statement']:
        should_emit_statement = not suppress_inner_statements
        if node_type == 'expression_statement' and _contains_call_expression(node):
            should_emit_statement = False
        if should_emit_statement:
            statement_node = compress_statement(node, file_path)
            if statement_node:
                semantic_nodes['statements'].append(statement_node)
        children = node.get('children', [])
        for child in children:
            if isinstance(child, dict):
                walk_ast_tree(
                    child, semantic_nodes, file_path, operation_types,
                    current_function=current_function, suppress_inner_statements=suppress_inner_statements,
                    macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
                )
        return

    elif node_type in ('preproc_if', 'preproc_ifdef', 'preproc_elif', 'preproc_else'):
        if node_type == 'preproc_else':
            pass
        else:
            config_branch = extract_config_branch(node, file_path)
            if config_branch:
                extent = _arm_extent(node, file_lines)
                if extent:
                    config_branch['block_start'] = extent[0]
                    config_branch['block_end'] = extent[1]
                semantic_nodes['config_branches'].append(config_branch)

                # Synthesise the closing #else arm, which tree-sitter nests at
                # the end of the alternative chain rather than exposing as a
                # sibling. The #else is compiled only when *no* arm of the chain
                # holds, so it carries every symbol the chain tests, negated.
                # Only the chain head runs this, so the arm is created once.
                if config_branch.get('config_parameter') and node_type in ('preproc_if', 'preproc_ifdef'):
                    chain_params = list(config_branch.get('config_parameters') or [])
                    chain_conditions = [config_branch.get('condition')]
                    else_node = None
                    cursor = node
                    while cursor is not None:
                        next_arm = None
                        for child in cursor.get('children', []) or []:
                            if not isinstance(child, dict):
                                continue
                            child_type = child.get('type')
                            if child_type == 'preproc_else':
                                else_node = child
                                break
                            if child_type == 'preproc_elif':
                                next_arm = child
                                break
                        if else_node is not None or next_arm is None:
                            break
                        arm_branch = extract_config_branch(next_arm, file_path) or {}
                        for arm_param in arm_branch.get('config_parameters') or []:
                            if arm_param not in chain_params:
                                chain_params.append(arm_param)
                        chain_conditions.append(arm_branch.get('condition'))
                        cursor = next_arm
                    else_condition = ' && '.join(
                        '!({})'.format(c) for c in chain_conditions if c) or None

                    if else_node is not None:
                        line, column = _line_col_1based(else_node.get('start_point', {}))
                        else_branch = {
                            'type': 'CONFIG_BRANCH',
                            'config_parameter': chain_params[0] if chain_params else None,
                            'config_parameters': chain_params,
                            'branch': 'else',
                            'negated': not config_branch.get('negated', False),
                            'condition': else_condition,
                            'file': file_path,
                            'line': line,
                            'column': column,
                            'branch_kind': 'else',
                        }
                        # The terminal #else runs to the #endif, which belongs to
                        # the chain head: tree-sitter ends a nested preproc_else
                        # at the last line of its own body but a directly nested
                        # one at the #endif, so only the head's end is reliable.
                        else_start = (else_node.get('start_point', {}).get('row') or 0) + 2
                        head_row = node.get('start_point', {}).get('row')
                        chain_end = None
                        if file_lines is not None and head_row is not None:
                            chain_end = _preproc_close_row(file_lines, head_row)
                        if chain_end is None:
                            chain_end = node.get('end_point', {}).get('row')
                        if chain_end is not None and chain_end >= else_start:
                            else_branch['block_start'] = else_start
                            else_branch['block_end'] = chain_end
                        semantic_nodes['config_branches'].append(else_branch)
        children = node.get('children', [])
        for child in children:
            if isinstance(child, dict):
                walk_ast_tree(
                    child, semantic_nodes, file_path, operation_types,
                    current_function=current_function, suppress_inner_statements=False,
                    macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
                )
        return

    children = node.get('children', [])
    for child in children:
        if isinstance(child, dict):
            walk_ast_tree(
                child, semantic_nodes, file_path, operation_types,
                current_function=current_function, suppress_inner_statements=suppress_inner_statements,
                macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
            )


def process_ast_node(node, semantic_nodes, file_path, operation_types, macro_call_wrappers=None, file_lines=None):
    walk_ast_tree(
        node, semantic_nodes, file_path, operation_types,
        macro_call_wrappers=macro_call_wrappers, file_lines=file_lines,
    )


def extract_function(node, file_path):
    function_name = None
    return_type = None
    parameters = []
    location = node.get('start_point', {})
    end_point = node.get('end_point', {})

    children = node.get('children', [])

    def _find_first_node_by_type(n, wanted_type):
        if not isinstance(n, dict):
            return None
        if n.get('type') == wanted_type:
            return n
        for ch in n.get('children', []) or []:
            found = _find_first_node_by_type(ch, wanted_type)
            if found is not None:
                return found
        return None

    def _extract_function_name_from_declarator(n):
        if not isinstance(n, dict):
            return None
        ntype = n.get('type', '')
        if ntype == 'identifier':
            text = (n.get('text') or '').strip()
            return text or None
        for ch in n.get('children', []) or []:
            name = _extract_function_name_from_declarator(ch)
            if name:
                return name
        return None

    for child in children:
        if not isinstance(child, dict):
            continue

        child_type = child.get('type', '')

        if child_type in ('primitive_type', 'type_identifier', 'struct_specifier', 'enum_specifier', 'union_specifier', 'sized_type_specifier'):
            t = _get_node_text(child).strip()
            if t:
                return_type = t if not return_type else f"{return_type} {t}".strip()

        function_decl = _find_first_node_by_type(child, 'function_declarator')
        if function_decl is not None:
            if not function_name:
                function_name = _extract_function_name_from_declarator(function_decl)
            if not parameters:
                param_list = _find_first_node_by_type(function_decl, 'parameter_list')
                if param_list is not None:
                    parameters = extract_parameters(param_list)

    if function_name:
        line, column = _line_col_1based(location)
        end_line = end_point.get('row', line - 1) + 1
        return {
            'type': 'FUNCTION',
            'name': function_name,
            'return_type': return_type,
            'parameters': parameters,
            'file': file_path,
            'line': line,
            'column': column,
            'end_line': end_line
        }
    return None


def _parse_declarator(declarator_node):
    """Extract parameter name and pointer/array suffix from a declarator node.
    Returns (param_name: str|None, ptr_suffix: str).
    - identifier -> (name, '')
    - pointer_declarator -> recurse; (name, '*' + suffix)
    - abstract_pointer_declarator -> (None, '*' * n)
    - array_declarator -> (name from inner, '*')  # array param decays to pointer
    """
    if not isinstance(declarator_node, dict):
        return None, ''
    node_type = declarator_node.get('type', '')
    children = declarator_node.get('children', [])
    text = (declarator_node.get('text') or '').strip()

    if node_type == 'identifier':
        return text or None, ''

    if node_type == 'pointer_declarator':
        inner_name, inner_suffix = None, ''
        for c in children:
            if not isinstance(c, dict):
                continue
            ct = c.get('type', '')
            if ct == 'identifier':
                inner_name = (c.get('text') or '').strip() or None
                inner_suffix = ''
                break
            if ct == 'pointer_declarator':
                inner_name, inner_suffix = _parse_declarator(c)
                break
        return inner_name, '*' + inner_suffix

    if node_type == 'abstract_pointer_declarator':
        for c in children:
            if not isinstance(c, dict):
                continue
            if c.get('type') == 'abstract_pointer_declarator':
                _, sub_suffix = _parse_declarator(c)
                return None, '*' + sub_suffix
        return None, '*'

    if node_type == 'array_declarator':
        for c in children:
            if not isinstance(c, dict):
                continue
            ct = c.get('type', '')
            if ct == 'identifier':
                return (c.get('text') or '').strip() or None, '*'
            if ct in ('pointer_declarator', 'array_declarator'):
                inner_name, inner_suffix = _parse_declarator(c)
                return inner_name, inner_suffix + '*'
        return None, '*'

    return None, ''


def extract_parameters(parameter_list_node):
    parameters = []
    children = parameter_list_node.get('children', [])

    for child in children:
        if not isinstance(child, dict):
            continue
        if child.get('type') != 'parameter_declaration':
            continue

        base_type_parts = []
        declarator_node = None
        param_children = child.get('children', [])

        for pc in param_children:
            if not isinstance(pc, dict):
                continue
            pc_type = pc.get('type', '')
            pc_text = (pc.get('text') or '').strip()
            if pc_type in ('type_qualifier', 'primitive_type', 'type_identifier'):
                base_type_parts.append(pc_text)
            elif pc_type in ('struct_specifier', 'enum_specifier', 'union_specifier', 'sized_type_specifier'):
                bt = _get_node_text(pc).strip()
                if bt:
                    base_type_parts.append(bt)
            elif pc_type in ('identifier', 'pointer_declarator', 'array_declarator', 'abstract_pointer_declarator'):
                declarator_node = pc

        base_type = ' '.join(p for p in base_type_parts if p).strip()
        param_name = None
        param_type = base_type

        if declarator_node:
            param_name, ptr_suffix = _parse_declarator(declarator_node)
            param_type = (base_type + ptr_suffix) if base_type else ptr_suffix
        if not param_type and not param_name:
            continue
        parameters.append({
            'name': param_name,
            'type': param_type or None
        })

    return parameters


def _declarator_name_and_loc(decl_node):
    if not isinstance(decl_node, dict):
        return None, 0, 0
    name, _ = _parse_declarator(decl_node)
    loc = decl_node.get('start_point', {})
    line, column = _line_col_1based(loc)
    return name, line, column


def _identifier_loc(n):
    if not isinstance(n, dict):
        return 0, 0
    p = n.get('start_point', {})
    return _line_col_1based(p)


def extract_variables(node, file_path, current_function=None):
    variables = []
    decl_location = node.get('start_point', {})
    children = node.get('children', [])
    var_type = None
    scope = 'local'
    storage_class = None

    for child in children:
        if not isinstance(child, dict):
            continue
        child_type = child.get('type', '')
        text = (child.get('text') or '').strip()
        if child_type == 'storage_class_specifier':
            storage_class = text
            if text in ('static', 'extern'):
                scope = 'static' if text == 'static' else 'extern'
        if child_type in ('primitive_type', 'type_identifier'):
            var_type = text or var_type
        elif child_type in ('struct_specifier', 'enum_specifier', 'sized_type_specifier', 'union_specifier'):
            var_type = _get_node_text(child).strip() or var_type

    if current_function is None:
        scope = 'global' if scope == 'local' else scope
    elif storage_class and scope == 'local':
        scope = storage_class

    line, column = _line_col_1based(decl_location)
    for child in children:
        if not isinstance(child, dict):
            continue
        child_type = child.get('type', '')
        var_name = None
        initialization = None

        ptr_suffix = ''
        if child_type == 'init_declarator':
            init_children = child.get('children', [])
            decl_child = None
            saw_equals = False
            for ic in init_children:
                if not isinstance(ic, dict):
                    continue
                if ic.get('type') == '=':
                    saw_equals = True
                    continue
                if saw_equals and initialization is None:
                    initialization = _sanitize_initializer(_get_node_text(ic).strip())
                if decl_child is None and ic.get('type') in ('identifier', 'declarator', 'pointer_declarator', 'array_declarator'):
                    decl_child = ic
            if decl_child:
                var_name, line, column = _declarator_name_and_loc(decl_child)
                _, ptr_suffix = _parse_declarator(decl_child)
        elif child_type in ('declarator', 'pointer_declarator', 'array_declarator'):
            var_name, line, column = _declarator_name_and_loc(child)
            _, ptr_suffix = _parse_declarator(child)
        elif child_type == 'identifier' and var_type is not None:
            var_name = (child.get('text') or '').strip()
            if var_name:
                line, column = _identifier_loc(child)

        if var_name:
            var_id = _variable_scoped_id(file_path, line, column, var_name)
            effective_type = (var_type or '') + ptr_suffix if ptr_suffix else var_type
            variables.append({
                'type': 'VARIABLE',
                'id': var_id,
                'name': var_name,
                'variable_type': effective_type,
                'scope': scope,
                'initialization': initialization,
                'file': file_path,
                'line': line,
                'column': column,
                'reference_count': 1,
            })
    return variables


def extract_operation(node, file_path, operation_types, macro_call_wrappers=None):
    operation_name = None
    arguments = []
    location = node.get('start_point', {})
    
    children = node.get('children', [])
    for child in children:
        if not isinstance(child, dict):
            continue
        
        child_type = child.get('type', '')
        
        if child_type == 'identifier':
            operation_name = (child.get('text') or '').strip()
        
        elif child_type == 'argument_list':
            arg_children = child.get('children', [])
            for ac in arg_children:
                if isinstance(ac, dict):
                    t = (ac.get('text') or '').strip()
                    if not t:
                        continue
                    if ac.get('type') in ('(', ')', ','):
                        continue
                    arguments.append(t[:100])
    
    if operation_name:
        effective_name = operation_name
        called_via_macro = False
        raw_name = None
        if macro_call_wrappers and operation_name in macro_call_wrappers:
            effective_name = macro_call_wrappers.get(operation_name, operation_name)
            called_via_macro = True
            raw_name = operation_name
        sink_type = _classify_sink(effective_name)
        operation_type_tag = operation_types.get(effective_name) or operation_types.get(operation_name) or sink_type or 'unknown'
        line, column = _line_col_1based(location)
        op = {
            'type': 'OPERATION',
            'name': effective_name,
            'operation_type': operation_type_tag,
            'sink_type': sink_type,
            'arguments': arguments,
            'file': file_path,
            'line': line,
            'column': column,
            'call_count': 1
        }
        len_idx = _length_arg_index(effective_name)
        if len_idx is None and effective_name != operation_name:
            len_idx = _length_arg_index(operation_name)
        if len_idx is not None:
            op['length_arg_index'] = int(len_idx)
        if called_via_macro and raw_name:
            op['raw_name'] = raw_name
            op['called_via_macro'] = True
        return op
    return None


def compress_statement(node, file_path):
    node_type = node.get('type', '')
    location = node.get('start_point', {})
    text = (node.get('text') or '').strip()
    line, column = _line_col_1based(location)

    statement_type_map = {
        'if_statement': 'if',
        'for_statement': 'for',
        'while_statement': 'while',
        'switch_statement': 'switch',
        'expression_statement': 'expression',
        'declaration': 'declaration',
        'return_statement': 'return',
    }

    compressed = {
        'type': 'STATEMENT',
        'statement_type': statement_type_map.get(node_type, 'statement'),
        'file': file_path,
        'line': line,
        'column': column,
    }
    
    if node_type == 'declaration':
        var_name, initializer = _flatten_declaration(node)
        compressed['variable'] = var_name
        compressed['initializer'] = initializer
        compressed['compressed_text'] = text
    else:
        compressed['compressed_text'] = text
    
    return compressed


def _get_node_text(node):
    if not isinstance(node, dict):
        return ''
    text = (node.get('text') or '').strip()
    if text:
        return text
    parts = []
    for c in node.get('children', []):
        parts.append(_get_node_text(c))
    return ' '.join(p for p in parts if p)


def _identifiers_in_order(n):
    """Depth-first list of all identifier nodes under n."""
    out = []
    if not isinstance(n, dict):
        return out
    if n.get('type') == 'identifier':
        out.append(n)
    for c in n.get('children', []):
        out.extend(_identifiers_in_order(c))
    return out


def _flatten_declaration(node):
    var_name = None
    initializer = None
    children = node.get('children', [])
    for child in children:
        if not isinstance(child, dict):
            continue
        if child.get('type') == 'init_declarator':
            saw_equals = False
            for c in child.get('children', []):
                if not isinstance(c, dict):
                    continue
                if c.get('type') == '=':
                    saw_equals = True
                    continue
                if saw_equals and initializer is None:
                    initializer = _sanitize_initializer(_get_node_text(c).strip())
                if not saw_equals and var_name is None and c.get('type') in ('identifier', 'pointer_declarator', 'array_declarator', 'declarator'):
                    var_name, _ = _parse_declarator(c)
                    if not var_name and c.get('type') == 'identifier':
                        var_name = (c.get('text') or '').strip()
            break
    if var_name is None:
        for child in children:
            if not isinstance(child, dict):
                continue
            if child.get('type') in ('pointer_declarator', 'array_declarator', 'identifier', 'declarator'):
                var_name, _ = _parse_declarator(child)
                if not var_name and child.get('type') == 'identifier':
                    var_name = (child.get('text') or '').strip()
                if var_name:
                    break
    return var_name, initializer


def _arm_extent(node, file_lines=None):
    """1-based (start, end) inclusive line range of the body one preprocessor arm guards.

    The body runs from the line after the directive through the line before the
    arm that closes it. The source text decides that boundary whenever it is
    available: tree-sitter cannot nest a directive that sits inside an
    expression, so for an #if in a call argument list or a struct initializer it
    both stretches end_point past the real #endif and attaches an unrelated
    later #else as a child. Either mistake hands the arm hundreds of lines that
    a different symbol actually gates. The AST is used only as a fallback, when
    the file could not be read.
    """
    own = node.get('start_point', {}).get('row')
    if own is None:
        return None
    end = _preproc_arm_end_row(file_lines, own) if file_lines is not None else None
    if end is None:
        next_arm = None
        for child in node.get('children', []) or []:
            if not isinstance(child, dict):
                continue
            if child.get('type') in ('preproc_elif', 'preproc_else'):
                row = child.get('start_point', {}).get('row')
                if row is not None and (next_arm is None or row < next_arm):
                    next_arm = row
        end = next_arm if next_arm is not None else node.get('end_point', {}).get('row')
    start = (_directive_last_row(file_lines, own) if file_lines is not None else own) + 2
    if end is None or end < start:
        return None
    return (start, end)


def _ast_line_range(nodes):
    """Return (min_row, max_row) 0-based over all nodes. Caller adds 1 for 1-based line."""
    if not nodes:
        return None
    min_r = None
    max_r = None
    for n in nodes:
        if not isinstance(n, dict):
            continue
        sr, er = n.get('start_point', {}).get('row'), n.get('end_point', {}).get('row')
        if sr is not None:
            min_r = sr if min_r is None else min(min_r, sr)
        if er is not None:
            max_r = er if max_r is None else max(max_r, er)
        sub = _ast_line_range(n.get('children', []))
        if sub:
            min_r = sub[0] if min_r is None else min(min_r, sub[0])
            max_r = sub[1] if max_r is None else max(max_r, sub[1])
    if min_r is not None and max_r is not None:
        return (min_r, max_r)
    return None


_CONFIG_TOKEN_RE = re.compile(r'\bCONFIG_[A-Za-z0-9_]+')


def extract_config_branch(node, file_path):
    """Build a CONFIG_BRANCH node for one preprocessor arm.

    Records `negated` so that de-selection is distinguishable from selection:
    code under `#ifndef CONFIG_X`, `#if !defined(CONFIG_X)`, or in the `#else`
    of `#ifdef CONFIG_X` is compiled when CONFIG_X is *unset*, which is the
    opposite assignment from the one the positive arm requires. Without this
    flag every arm reads as "gated by CONFIG_X" and the two halves of a
    conditional are indistinguishable.

    `config_parameters` carries every CONFIG_ symbol tested by the condition;
    `config_parameter` keeps the first one so existing callers still work.
    """
    location = node.get('start_point', {})
    text = (node.get('text') or '').strip()
    node_type = node.get('type', '')
    # The directive may be split over several lines with backslash
    # continuations; taking only the first line drops every symbol after the
    # break, so `#if defined(A) || \ defined(B)` would read as testing A alone.
    condition_parts = []
    for raw_line in text.split('\n'):
        condition_parts.append(raw_line.rstrip().rstrip('\\').strip())
        if not raw_line.rstrip().endswith('\\'):
            break
    condition = ' '.join(part for part in condition_parts if part)

    if node_type == 'preproc_else':
        line, column = _line_col_1based(location)
        return {
            'type': 'CONFIG_BRANCH',
            'config_parameter': None,
            'config_parameters': [],
            'branch': 'else',
            'negated': True,
            'condition': None,
            'file': file_path,
            'line': line,
            'column': column,
        }

    config_param = None
    params = []
    negated = False

    ifndef_match = re.search(r'#\s*ifndef\s+(\w+)', condition)
    ifdef_match = re.search(r'#\s*ifdef\s+(\w+)', condition)
    if ifndef_match:
        config_param = ifndef_match.group(1)
        negated = True
        branch = 'ifndef'
        condition_expr = '!defined({})'.format(config_param)
    elif ifdef_match:
        config_param = ifdef_match.group(1)
        branch = 'ifdef'
        condition_expr = 'defined({})'.format(config_param)
    else:
        branch = 'elif' if node_type == 'preproc_elif' else 'if'
        # `#if CONFIG_MODE == 1` and `#elif CONFIG_MODE == 2` name the same
        # symbol but select different arms; keeping the expression is what
        # distinguishes them, since the symbol alone does not say which
        # assignment compiles which arm
        condition_expr = re.sub(r'^\s*#\s*(?:el)?if\s+', '', condition).strip()
        # compound conditions such as `#if defined(A) && B > 4` test several
        # symbols; the old single-match regex kept only the first
        params = list(dict.fromkeys(_CONFIG_TOKEN_RE.findall(condition)))
        if not params:
            fallback = re.search(r'#\s*(?:el)?if\s+!?\s*defined\s*\((\w+)\)', condition)
            if fallback:
                params = [fallback.group(1)]
        # `negated` means the arm is compiled when the symbol is *unset*, so it
        # only holds when the whole condition is one negated term. A negation
        # buried in a compound expression does not negate the arm:
        # `A && B && (!C || D)` still requires A and B to be defined, and no
        # single flag can express that — the condition string carries it.
        if re.fullmatch(r'!\s*\(?\s*(?:defined\s*\(\s*\w+\s*\)|\w+)\s*\)?', condition_expr.strip()):
            negated = True
        config_param = params[0] if params else None

    if config_param and not params:
        params = [config_param]

    if config_param or node_type == 'preproc_elif':
        line, column = _line_col_1based(location)
        return {
            'type': 'CONFIG_BRANCH',
            'config_parameter': config_param,
            'config_parameters': params,
            'branch': branch,
            'negated': negated,
            'condition': re.sub(r'\s+', ' ', condition_expr).strip() or None,
            'file': file_path,
            'line': line,
            'column': column,
        }
    return None

