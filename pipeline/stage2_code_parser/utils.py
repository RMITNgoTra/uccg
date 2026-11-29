import json
from pathlib import Path
from datetime import datetime


def save_step_output(data, step_name, output_dir='output'):
    output_path = Path(output_dir)
    output_path.mkdir(exist_ok=True)
    
    date_str = datetime.now().strftime('%Y%m%d_%H%M')
    filename = f"{date_str}_{step_name}_output.json"
    file_path = output_path / filename
    
    with open(file_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    
    print(f"Output saved to: {file_path}")
    return str(file_path)


def find_latest_output(step_name, output_dir='output'):
    output_path = Path(output_dir)
    if not output_path.exists():
        return None
    
    pattern = f"*_{step_name}_output.json"
    matching_files = list(output_path.glob(pattern))
    
    if not matching_files:
        return None
    
    latest_file = max(matching_files, key=lambda p: p.stat().st_mtime)
    return str(latest_file)


def load_step_output(output_file):
    file_path = Path(output_file)
    if not file_path.exists():
        raise FileNotFoundError(f"Output file not found: {output_file}")
    
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    if 'validated_files' in data:
        return data['validated_files']
    if 'cleaned_files' in data:
        return data['cleaned_files']
    if 'preprocessed_files' in data:
        return data['preprocessed_files']
    if 'parsed_files' in data:
        return data['parsed_files']
    if 'semantic_nodes' in data:
        return data['semantic_nodes']
    return data
