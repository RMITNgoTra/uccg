import os
import sys
import time
from pathlib import Path
import chardet

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output


def _has_hidden_segment(path_obj):
    return any(part.startswith('.') for part in path_obj.parts)


def run_step1(source_code_path, output_dir=None, graph_name=None):
    print("Step 1.1: Input Preparation - Filtering and preparing source files...")
    start_time = time.time()
    
    validated_files = []
    skipped_files = []
    root = Path(source_code_path)
    
    if not root.exists():
        print(f"Error: Path {source_code_path} does not exist")
        return validated_files
    
    allowed_extensions = {'.c', '.h'}
    excluded_extensions = {'.o', '.a'}
    max_file_size = 10 * 1024 * 1024
    
    for root_dir, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        for file in files:
            file_path = Path(root_dir) / file
            file_ext = file_path.suffix.lower()
            rel_path = os.path.relpath(file_path, root)
            rel_path_obj = Path(rel_path)

            if _has_hidden_segment(rel_path_obj):
                skipped_files.append({
                    'path': str(rel_path_obj),
                    'absolute_path': str(file_path),
                    'reason': 'hidden_path'
                })
                continue
            
            if file_ext not in allowed_extensions:
                skipped_files.append({
                    'path': str(rel_path),
                    'absolute_path': str(file_path),
                    'reason': 'extension_not_allowed',
                    'extension': file_ext
                })
                continue
            
            if file_ext in excluded_extensions:
                skipped_files.append({
                    'path': str(rel_path),
                    'absolute_path': str(file_path),
                    'reason': 'excluded_extension',
                    'extension': file_ext
                })
                continue
            
            if 'test' in file_path.name.lower() or 'test' in str(file_path).lower():
                skipped_files.append({
                    'path': str(rel_path),
                    'absolute_path': str(file_path),
                    'reason': 'test_file'
                })
                continue
            
            try:
                file_size = file_path.stat().st_size
                if file_size > max_file_size:
                    skipped_files.append({
                        'path': str(rel_path),
                        'absolute_path': str(file_path),
                        'reason': 'file_too_large',
                        'size': file_size
                    })
                    print(f"Skipping {file_path}: file size > 10MB")
                    continue
                
                with open(file_path, 'rb') as f:
                    raw_data = f.read()
                    detected = chardet.detect(raw_data) or {}
                    encoding = (detected.get('encoding') or '').lower()
                    
                    if encoding not in ['ascii', 'utf-8', 'utf-8-sig']:
                        skipped_files.append({
                            'path': str(rel_path),
                            'absolute_path': str(file_path),
                            'reason': 'invalid_encoding',
                            'encoding': encoding
                        })
                        print(f"Skipping {file_path}: encoding is {encoding}, not ASCII/UTF-8")
                        continue
                    
                    try:
                        decoded_content = raw_data.decode('utf-8')
                    except UnicodeDecodeError:
                        skipped_files.append({
                            'path': str(rel_path),
                            'absolute_path': str(file_path),
                            'reason': 'cannot_decode_utf8',
                            'encoding': encoding
                        })
                        print(f"Skipping {file_path}: cannot decode as UTF-8")
                        continue
                    
                    lines_of_code = len(decoded_content.splitlines())
                    
                    validated_files.append({
                        'path': str(rel_path),
                        'absolute_path': str(file_path),
                        'size': file_size,
                        'encoding': encoding,
                        'lines_of_code': lines_of_code
                    })
                    print(f"Validated: {rel_path} ({file_size} bytes, {encoding}, {lines_of_code} LoC)")
                    
            except (IOError, OSError) as e:
                skipped_files.append({
                    'path': str(rel_path),
                    'absolute_path': str(file_path),
                    'reason': 'io_error',
                    'error': str(e)
                })
                print(f"Error reading {file_path}: {e}")
                continue
    
    total_lines_of_code = sum(file_info.get('lines_of_code', 0) for file_info in validated_files)
    
    end_time = time.time()
    execution_time = end_time - start_time
    
    output_data = {
        'step': '1.1',
        'step_name': 'Input Preparation',
        'source_path': source_code_path,
        'total_validated_files': len(validated_files),
        'total_skipped_files': len(skipped_files),
        'total_lines_of_code': total_lines_of_code,
        'execution_time_seconds': round(execution_time, 2),
        'execution_time_formatted': f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
        'validated_files': validated_files,
        'skipped_files': skipped_files
    }
    if graph_name is not None:
        output_data['graph_name'] = graph_name

    save_step_output(output_data, 'stage2_step1', output_dir or 'output')
    print(f"Step 1.1 completed: {len(validated_files)} files validated, {len(skipped_files)} files skipped, {total_lines_of_code} total LoC (took {output_data['execution_time_formatted']})")
    
    return validated_files
