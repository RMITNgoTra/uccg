"""
Step 2.2: Create Config Nodes

Purpose: Transform extracted config data into graph nodes.

Process:
1. Create CONFIG_PARAM nodes (from parameters)
2. Create CONFIG_CHOICE nodes (from choices)
3. Create CONFIG_MENU nodes (from menus)
"""

import json
from datetime import datetime
from pathlib import Path


def _param_id(name):
    """Stable id for a config parameter node (e.g. CONFIG:CONFIG_FOO)."""
    return f"CONFIG:{name}" if name else None


def _choice_id(choice_node):
    """Stable id for a choice node (name or location)."""
    name = choice_node.get("name")
    loc = choice_node.get("location", "")
    if name:
        return f"CHOICE:{name}"
    return f"CHOICE:{loc}" if loc else None


def _menu_id(menu_node):
    """Stable id for a menu node (location-based)."""
    loc = menu_node.get("location", "")
    title = menu_node.get("title", "")
    if loc:
        return f"MENU:{loc}"
    return f"MENU:{title}" if title else None


def _infer_param_type(value):
    """Infer type from value: y/n/m -> tristate, int -> int, else string."""
    if value in ("y", "n", "m"):
        return "tristate"
    if isinstance(value, int):
        return "int"
    if isinstance(value, str) and value.isdigit():
        return "int"
    return "string"


def run_step2(parsed_config, output_dir=None, graph_name=None):
    """
    Create config nodes from step 1 output.

    parsed_config: dict from step1 (config_files, parameters, choices, menus).
      - parameters: merged list (name, value, type, depends_on, selects, menu_path, in_choice, ...)

    Returns: dict with
      - config_param_nodes: list of CONFIG_PARAM nodes
      - config_choice_nodes: list of CONFIG_CHOICE nodes
      - config_menu_nodes: list of CONFIG_MENU nodes
    """
    print("Step 2.2: Create config nodes...")
    parameters = parsed_config.get("parameters") or []
    choices = parsed_config.get("choices") or []
    menus = parsed_config.get("menus") or []
    select_relations = parsed_config.get("select_relations") or []

    # --- 1. CONFIG_PARAM nodes (one list, each param already merged in step1) ---
    config_param_nodes = []
    for p in parameters:
        name = p.get("name")
        if not name:
            continue
        param_id = _param_id(name)
        value = p.get("value")
        value_type = _infer_param_type(value) if value is not None else p.get("type")
        node = {
            "id": param_id,
            "node_type": "CONFIG_PARAM",
            "name": name,
            "value": value,
            "value_type": value_type,
            "prompt": p.get("prompt"),
            "default": p.get("default"),
            "range": p.get("range"),
            "depends_on": p.get("depends_on"),
            "selects": p.get("selects"),
            "help": p.get("help"),
            "location": p.get("location"),
            "menu_path": p.get("menu_path"),
            "menuconfig": p.get("menuconfig"),
            "in_choice": p.get("in_choice"),
            "source_file": p.get("source_file"),
            "line": p.get("line"),
        }
        config_param_nodes.append(node)

    print(f"  CONFIG_PARAM nodes: {len(config_param_nodes)}")

    # --- 2. CONFIG_CHOICE nodes ---
    config_choice_nodes = []
    for c in choices:
        nid = _choice_id(c)
        if not nid:
            continue
        node = {
            "id": nid,
            "node_type": "CONFIG_CHOICE",
            "name": c.get("name"),
            "prompt": c.get("prompt"),
            "members": c.get("members") or [],
            "location": c.get("location"),
            "menu_path": c.get("menu_path") or [],
        }
        config_choice_nodes.append(node)
    print(f"  CONFIG_CHOICE nodes: {len(config_choice_nodes)}")

    # --- 3. CONFIG_MENU nodes ---
    config_menu_nodes = []
    for m in menus:
        nid = _menu_id(m)
        if not nid:
            continue
        node = {
            "id": nid,
            "node_type": "CONFIG_MENU",
            "title": m.get("title"),
            "prompt": m.get("prompt"),
            "location": m.get("location"),
            "menu_path": m.get("menu_path") or [],
        }
        config_menu_nodes.append(node)
    print(f"  CONFIG_MENU nodes: {len(config_menu_nodes)}")

    result = {
        "config_param_nodes": config_param_nodes,
        "config_choice_nodes": config_choice_nodes,
        "config_menu_nodes": config_menu_nodes,
        "select_relations": select_relations,
    }

    out_dir = Path(output_dir).resolve() if output_dir else Path(__file__).resolve().parent.parent / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")
    out_path = out_dir / f"{timestamp}_stage1_step2_output.json"
    output_data = {
        "step": "2.2",
        "step_name": "Create Config Nodes",
        "total_config_param_nodes": len(config_param_nodes),
        "total_config_choice_nodes": len(config_choice_nodes),
        "total_config_menu_nodes": len(config_menu_nodes),
        "total_select_relations": len(select_relations),
        **result,
    }
    if graph_name is not None:
        output_data["graph_name"] = graph_name
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"  Output saved to: {out_path}")

    return result
