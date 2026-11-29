import re
import sys
import time
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from tree_sitter import Language, Parser
import tree_sitter_c as tsc


from utils import save_step_output

try:
    from . import step5_extract_nodes
except ImportError:
    import step5_extract_nodes


C_KEYWORDS = {
    'auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do',
    'double', 'else', 'enum', 'extern', 'float', 'for', 'goto', 'if',
    'int', 'long', 'register', 'return', 'short', 'signed', 'sizeof', 'static',
    'struct', 'switch', 'typedef', 'union', 'unsigned', 'void', 'volatile', 'while'
}

C_OPERATORS = {
    '+', '-', '*', '/', '%', '=', '==', '!=', '<', '>', '<=', '>=',
    '&&', '||', '!', '&', '|', '^', '~', '<<', '>>', '++', '--',
    '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=',
    '->', '.', '?', ':'
}

C_PUNCTUATION = {
    '{', '}', '(', ')', '[', ']', ';', ',', '.', ':', '...'
}


def run_step4(cleaned_code, limit_files=None, max_files_to_save=None, save_ast_to_disk=True, output_dir=None, graph_name=None):
    """
    Parse AST. When save_ast_to_disk=True (e.g. CLI step4): save each file to step4 output dir and return parsed_files metadata.
    When save_ast_to_disk=False (e.g. full pipeline): keep AST in memory only, save report only, return full AST list for next step.
    """
    print("Step 1.4: Parse Code to Abstract Syntax Tree (AST)...")
    start_time = time.time()

    if not isinstance(cleaned_code, list):
        cleaned_code = [cleaned_code] if cleaned_code else []

    if limit_files:
        cleaned_code = cleaned_code[:limit_files]
        print(f"Limiting to {limit_files} files for testing")

    current_dir = Path(__file__).parent.parent
    step4_output_dir = Path(output_dir) / 'step4' if output_dir else current_dir / 'output' / 'step4'
    if save_ast_to_disk:
        step4_output_dir.mkdir(parents=True, exist_ok=True)
        print(f"AST files saved to: {step4_output_dir}")
    else:
        print("Step 4: in-memory only (no AST files written to disk)")

    parsed_files = []
    full_ast_list = []
    total_ast_nodes = 0
    files_saved = 0

    c_language, parser = _init_parser()

    for file_info in cleaned_code:
        file_path = file_info.get('path', '')
        parse_content = file_info.get('preprocessed_content') or file_info.get('cleaned_content', '')

        if not parse_content:
            print(f"Skipping {file_path}: no cleaned content")
            continue

        result = parse_single_file(file_info, parser, c_language)
        if result is None:
            parsed_files.append({
                'path': file_path,
                'absolute_path': file_info.get('absolute_path', ''),
                'error': 'skip',
                'ast_node_count': 0
            })
            continue

        ast_node_count = result['ast_node_count']
        total_ast_nodes += ast_node_count

        if save_ast_to_disk:
            file_data = {
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_tree': result['ast_tree'],
                'ast_nodes': result['ast_nodes'],
                'ast_node_count': ast_node_count
            }
            save_individual_file(step4_output_dir, file_path, file_data)
            files_saved += 1
            parsed_files.append({
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_node_count': ast_node_count,
                'output_file': get_output_filename(file_path)
            })
        else:
            full_ast_list.append({
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_tree': result['ast_tree'],
                'ast_nodes': result['ast_nodes'],
                'ast_node_count': ast_node_count
            })
            parsed_files.append({
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_node_count': ast_node_count
            })

        print(f"Parsed: {file_path} ({ast_node_count} AST nodes)")

    end_time = time.time()
    execution_time = end_time - start_time

    output_data = {
        'step': '1.4',
        'step_name': 'Parse Code to Abstract Syntax Tree (AST)',
        'total_files_processed': len(parsed_files),
        'total_ast_nodes': total_ast_nodes,
        'sample_files_saved': files_saved,
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'parsed_files': parsed_files
    }
    if graph_name is not None:
        output_data['graph_name'] = graph_name

    save_step_output(output_data, 'stage2_step4', output_dir or 'output')
    if save_ast_to_disk:
        print(f"Step 1.4 completed: {len(parsed_files)} files processed, {total_ast_nodes} total AST nodes, {files_saved} AST files saved (took {output_data['execution_time_formatted']})")
    else:
        print(f"Step 1.4 completed: {len(parsed_files)} files processed, {total_ast_nodes} total AST nodes, in-memory (took {output_data['execution_time_formatted']})")

    if save_ast_to_disk:
        return parsed_files
    return full_ast_list


def _init_parser():
    c_language = None
    parser = None
    if tsc:
        try:
            language_bytes = tsc.language()
            c_language = Language(language_bytes)
            parser = Parser(c_language)
            print("Tree-sitter C parser initialized successfully")
        except Exception as e:
            error_msg = str(e)
            print(f"Warning: Could not initialize tree-sitter C parser: {error_msg}")
            if "Incompatible Language version" in error_msg:
                print("  Note: Version incompatibility detected. AST parsing will be skipped.")
            parser = None
            c_language = None
    else:
        print("Warning: tree-sitter-c not available, AST parsing will be skipped")
    return c_language, parser


def parse_single_file(file_info, parser, c_language):
    """Parse one file to AST. Returns dict with path, absolute_path, ast_tree, ast_nodes, ast_node_count or None on skip."""
    file_path = file_info.get('path', '')
    parse_content = file_info.get('preprocessed_content') or file_info.get('cleaned_content', '')
    
    if not parse_content:
        return None
    
    try:
        ast_tree = None
        ast_nodes = []
        
        if parser and c_language:
            try:
                source_bytes = parse_content.encode('utf-8')
                if not source_bytes:
                    return None
                tree = parser.parse(source_bytes)
                if tree and tree.root_node:
                    ast_nodes = extract_ast_nodes(tree.root_node, source_bytes)
                    ast_tree = tree_to_dict(tree.root_node, source_bytes)
            except ValueError:
                pass
            except Exception:
                pass
        
        return {
            'path': file_path,
            'absolute_path': file_info.get('absolute_path', ''),
            'ast_tree': ast_tree,
            'ast_nodes': ast_nodes,
            'ast_node_count': len(ast_nodes)
        }
    except Exception:
        return None


def run_step4_and_step5(cleaned_code, limit_files=None, max_samples_to_save=3, operation_types_file=None, output_dir=None, graph_name=None, macro_call_wrappers=None):
    """Run step4 + step5 in one pass: parse each file, feed AST to step5, discard AST (saves memory).
    Step4: only final report + up to max_samples_to_save sample files. Step5: full semantic nodes output."""
    print("Step 4+5: Parse AST and Extract Semantic Nodes (single pass)...")
    start_time = time.time()

    if not isinstance(cleaned_code, list):
        cleaned_code = [cleaned_code] if cleaned_code else []

    if limit_files:
        cleaned_code = cleaned_code[:limit_files]
        print(f"Limiting to {limit_files} files for testing")

    current_dir = Path(__file__).parent.parent
    step4_output_dir = Path(output_dir) / 'step4' if output_dir else current_dir / 'output' / 'step4'
    step4_output_dir.mkdir(parents=True, exist_ok=True)
    
    c_language, parser = _init_parser()
    operation_types = step5_extract_nodes.load_operation_types(operation_types_file)
    
    semantic_nodes = {
        'functions': [],
        'variables': [],
        'operations': [],
        'statements': [],
        'config_branches': []
    }
    parsed_files = []
    total_ast_nodes = 0
    files_saved = 0
    
    for file_info in cleaned_code:
        file_path = file_info.get('path', '')
        parse_content = file_info.get('preprocessed_content') or file_info.get('cleaned_content', '')
        
        if not parse_content:
            continue
        
        result = parse_single_file(file_info, parser, c_language)
        if result is None:
            parsed_files.append({'path': file_path, 'absolute_path': file_info.get('absolute_path', ''), 'ast_node_count': 0})
            continue
        
        total_ast_nodes += result['ast_node_count']
        
        file_semantic = step5_extract_nodes.extract_semantic_nodes_from_ast(
            result['ast_tree'], result['ast_nodes'], result['path'], operation_types, macro_call_wrappers=macro_call_wrappers
        )
        semantic_nodes['functions'].extend(file_semantic['functions'])
        semantic_nodes['variables'].extend(file_semantic['variables'])
        semantic_nodes['operations'].extend(file_semantic['operations'])
        semantic_nodes['statements'].extend(file_semantic['statements'])
        semantic_nodes['config_branches'].extend(file_semantic['config_branches'])
        
        if files_saved < max_samples_to_save:
            file_data = {
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_tree': result['ast_tree'],
                'ast_nodes': result['ast_nodes'],
                'ast_node_count': result['ast_node_count']
            }
            save_individual_file(step4_output_dir, file_path, file_data)
            files_saved += 1
            parsed_files.append({
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_node_count': result['ast_node_count'],
                'output_file': get_output_filename(file_path)
            })
        else:
            parsed_files.append({
                'path': result['path'],
                'absolute_path': result['absolute_path'],
                'ast_node_count': result['ast_node_count']
            })
        
        print(f"Parsed+extracted: {file_path} ({result['ast_node_count']} AST nodes)")
    
    end_time = time.time()
    execution_time = end_time - start_time
    
    step4_report = {
        'step': '1.4',
        'step_name': 'Parse Code to Abstract Syntax Tree (AST)',
        'total_files_processed': len(parsed_files),
        'total_ast_nodes': total_ast_nodes,
        'sample_files_saved': files_saved,
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'parsed_files': parsed_files
    }
    if graph_name is not None:
        step4_report['graph_name'] = graph_name
    save_step_output(step4_report, 'stage2_step4', output_dir or 'output')

    step5_report = {
        'step': '1.5',
        'step_name': 'Extract Semantic Nodes',
        'total_files_processed': len(parsed_files),
        'total_functions': len(semantic_nodes['functions']),
        'total_variables': len(semantic_nodes['variables']),
        'total_operations': len(semantic_nodes['operations']),
        'total_statements': len(semantic_nodes['statements']),
        'total_config_branches': len(semantic_nodes['config_branches']),
        'total_nodes': (
            len(semantic_nodes['functions']) + len(semantic_nodes['variables'])
            + len(semantic_nodes['operations']) + len(semantic_nodes['statements'])
            + len(semantic_nodes['config_branches'])
        ),
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'semantic_nodes': semantic_nodes
    }
    if graph_name is not None:
        step5_report['graph_name'] = graph_name
    save_step_output(step5_report, 'stage2_step5', output_dir or 'output')

    print(f"Step 4+5 completed: {len(parsed_files)} files, {total_ast_nodes} AST nodes, {files_saved} step4 samples saved; step5: {len(semantic_nodes['functions'])} functions, {len(semantic_nodes['variables'])} variables, {len(semantic_nodes['operations'])} operations (took {step4_report['execution_time_formatted']})")
    return semantic_nodes


def tokenize_code(content):
    tokens = []
    lines = content.split('\n')
    
    token_pattern = re.compile(
        r'(?P<identifier>[a-zA-Z_][a-zA-Z0-9_]*)'
        r'|(?P<number>\d+\.?\d*)'
        r'|(?P<string>"[^"]*"|\'[^\']*\')'
        r'|(?P<operator>\+{1,2}|-{1,2}|[+\-*/%=<>!&|^~]{1,2}|->|\.\.\.)'
        r'|(?P<punctuation>[{}()\[\];,.:])'
        r'|(?P<whitespace>\s+)'
    )
    
    for line_num, line in enumerate(lines, 1):
        column = 1
        pos = 0
        
        while pos < len(line):
            match = token_pattern.match(line, pos)
            if not match:
                pos += 1
                continue
            
            token_value = match.group(0)
            token_type = None
            
            if match.group('identifier'):
                if token_value in C_KEYWORDS:
                    token_type = 'KEYWORD'
                else:
                    token_type = 'IDENTIFIER'
            elif match.group('number'):
                token_type = 'LITERAL_NUMBER'
            elif match.group('string'):
                token_type = 'LITERAL_STRING'
            elif match.group('operator'):
                token_type = 'OPERATOR'
            elif match.group('punctuation'):
                token_type = 'PUNCTUATION'
            elif match.group('whitespace'):
                pos = match.end()
                continue
            
            if token_type:
                tokens.append({
                    'value': token_value,
                    'type': token_type,
                    'line': line_num,
                    'column': column
                })
            
            column += len(token_value)
            pos = match.end()
    
    return tokens


def extract_ast_nodes(node, source_bytes, nodes_list=None):
    if nodes_list is None:
        nodes_list = []
    
    node_data = {
        'type': node.type,
        'start_byte': node.start_byte,
        'end_byte': node.end_byte,
        'start_point': {'row': node.start_point[0], 'column': node.start_point[1]},
        'end_point': {'row': node.end_point[0], 'column': node.end_point[1]},
        'text': source_bytes[node.start_byte:node.end_byte].decode('utf-8', errors='ignore'),
        'children': []
    }
    
    for child in node.children:
        child_data = extract_ast_nodes(child, source_bytes, [])
        node_data['children'].append(child_data[0] if child_data else None)
        if child_data:
            nodes_list.extend(child_data)
    
    nodes_list.append(node_data)
    return nodes_list


def tree_to_dict(node, source_bytes):
    result = {
        'type': node.type,
        'start_byte': node.start_byte,
        'end_byte': node.end_byte,
        'start_point': {'row': node.start_point[0], 'column': node.start_point[1]},
        'end_point': {'row': node.end_point[0], 'column': node.end_point[1]},
        'text': source_bytes[node.start_byte:node.end_byte].decode('utf-8', errors='ignore'),
        'children': []
    }
    
    for child in node.children:
        result['children'].append(tree_to_dict(child, source_bytes))
    
    return result


def get_output_filename(file_path):
    sanitized = file_path.replace('/', '_').replace('\\', '_').replace('..', '__')
    sanitized = re.sub(r'[<>:"|?*]', '_', sanitized)
    if sanitized.startswith('_'):
        sanitized = sanitized[1:]
    return f"{sanitized}.json"


def save_individual_file(output_dir, file_path, file_data):
    output_filename = get_output_filename(file_path)
    output_path = output_dir / output_filename
    
    try:
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(file_data, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print(f"  Warning: Could not save individual file {output_filename}: {e}")

