"""
Step 2.3: Create Config Edges

Purpose: Connect config nodes to represent dependencies.

Process:
1. DEPENDS_ON: CONFIG_PARAM -> CONFIG_PARAM (source only enabled if target enabled)
2. SELECTS: CONFIG_PARAM -> CONFIG_PARAM (source enabled => target auto-enabled)
3. IN_CHOICE: CONFIG_PARAM -> CONFIG_CHOICE (param is member of choice)
4. IN_MENU: CONFIG_PARAM -> CONFIG_MENU (param is in menu)
"""

import json
import re
from datetime import datetime
from pathlib import Path


def _param_id(name):
    """Same as step2: CONFIG:name."""
    return f"CONFIG:{name}" if name else None


def _extract_config_symbols(expr):
    """Extract CONFIG_* symbols from dependency/select expression. Returns list of str (CONFIG_*)."""
    if not expr or not isinstance(expr, str):
        return []
    out = set(re.findall(r"CONFIG_\w+", expr))
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]*)\b", expr):
        w = m.group(1)
        if w.startswith("CONFIG_"):
            out.add(w)
        else:
            out.add("CONFIG_" + w)
    return list(out)


def run_step3(config_nodes, output_dir=None, graph_name=None):
    """
    Create config edges from step 2 nodes.

    config_nodes: dict with config_param_nodes, config_choice_nodes, config_menu_nodes
      (from step2 output file or run_step2 return).
    Returns: dict with DEPENDS_ON, SELECTS, IN_CHOICE, IN_MENU edge lists and saves to file.
    """
    print("Step 2.3: Create config edges...")

    # Accept full output or result-only dict
    params = config_nodes.get("config_param_nodes") or config_nodes.get("config_param_nodes") or []
    choices = config_nodes.get("config_choice_nodes") or []
    menus = config_nodes.get("config_menu_nodes") or []

    param_by_id = {n["id"]: n for n in params if n.get("id")}
    choice_by_id = {n["id"]: n for n in choices if n.get("id")}
    # Menus: by id and by title (first match for IN_MENU)
    menu_by_id = {n["id"]: n for n in menus if n.get("id")}
    menus_by_title = {}
    for n in menus:
        t = n.get("title") or n.get("prompt")
        if t and t not in menus_by_title:
            menus_by_title[t] = n

    depends_on_edges = []
    selects_edges = []
    in_choice_edges = []
    in_menu_edges = []

    # --- 1. DEPENDS_ON ---
    for node in params:
        src_id = node.get("id")
        expr = node.get("depends_on")
        if not src_id or not expr:
            continue
        for sym in _extract_config_symbols(expr):
            tgt_id = _param_id(sym)
            if tgt_id and tgt_id in param_by_id:
                depends_on_edges.append({
                    "source_id": src_id,
                    "target_id": tgt_id,
                    "properties": {"expression": expr},
                })

    # --- 2. SELECTS ---
    for node in params:
        src_id = node.get("id")
        expr = node.get("selects")
        if not src_id or not expr:
            continue
        if isinstance(expr, list):
            items = []
            for s in expr:
                if not s:
                    continue
                if isinstance(s, dict):
                    items.append({"target": s.get("target"), "depends_on": s.get("depends_on")})
                else:
                    items.append({"target": s, "depends_on": None})
        else:
            symbols = _extract_config_symbols(expr)
            items = [{"target": sym, "depends_on": None} for sym in symbols]
        for it in items:
            sym = it.get("target") if isinstance(it, dict) else it
            if not sym:
                continue
            tgt_id = _param_id(sym)
            if tgt_id and tgt_id in param_by_id:
                props = {"expression": sym}
                if isinstance(it, dict) and it.get("depends_on"):
                    props["depends_on"] = it["depends_on"]
                selects_edges.append({
                    "source_id": src_id,
                    "target_id": tgt_id,
                    "properties": props,
                })
    # Linux 2.0 shell-style: if [ "$CONFIG_X" = "y" ]; then define_bool CONFIG_Y y; fi
    for rel in config_nodes.get("select_relations") or []:
        src_id = _param_id(rel.get("source"))
        tgt_id = _param_id(rel.get("target"))
        if src_id and tgt_id and src_id in param_by_id and tgt_id in param_by_id:
            selects_edges.append({
                "source_id": src_id,
                "target_id": tgt_id,
                "properties": {"expression": "shell_select"},
            })

    # --- 3. IN_CHOICE ---
    for node in params:
        src_id = node.get("id")
        choice_name = node.get("in_choice")
        if not src_id:
            continue
        if choice_name:
            # Choice id can be CHOICE:name or CHOICE:location
            cid = f"CHOICE:{choice_name}"
            if cid in choice_by_id:
                in_choice_edges.append({
                    "source_id": src_id,
                    "target_id": cid,
                    "properties": {},
                })
    for choice in choices:
        cid = choice.get("id")
        if not cid:
            continue
        for member_name in choice.get("members") or []:
            # member_name might be symbol without CONFIG_ prefix in some config
            for prefix in ("CONFIG:", ""):
                pid = _param_id(member_name) if member_name.startswith("CONFIG_") else _param_id("CONFIG_" + member_name) if member_name else None
                if not pid:
                    pid = f"CONFIG:{member_name}" if member_name else None
                if pid and pid in param_by_id:
                    if not any(e["source_id"] == pid and e["target_id"] == cid for e in in_choice_edges):
                        in_choice_edges.append({
                            "source_id": pid,
                            "target_id": cid,
                            "properties": {},
                        })
                    break

    # --- 4. IN_MENU ---
    for node in params:
        src_id = node.get("id")
        menu_path = node.get("menu_path")
        if not src_id or not menu_path:
            continue
        # Immediate containing menu = last in path
        title = menu_path[-1] if isinstance(menu_path, list) else None
        if not title:
            continue
        menu_node = menus_by_title.get(title)
        if menu_node and menu_node.get("id"):
            in_menu_edges.append({
                "source_id": src_id,
                "target_id": menu_node["id"],
                "properties": {"menu_title": title},
            })

    result = {
        "DEPENDS_ON": depends_on_edges,
        "SELECTS": selects_edges,
        "IN_CHOICE": in_choice_edges,
        "IN_MENU": in_menu_edges,
    }

    print(f"  DEPENDS_ON: {len(depends_on_edges)}")
    print(f"  SELECTS: {len(selects_edges)}")
    print(f"  IN_CHOICE: {len(in_choice_edges)}")
    print(f"  IN_MENU: {len(in_menu_edges)}")

    out_dir = Path(output_dir).resolve() if output_dir else Path(__file__).resolve().parent.parent / "output"
    out_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M")
    out_path = out_dir / f"{timestamp}_stage1_step3_output.json"
    total_edges = sum(len(v) for v in result.values())
    output_data = {
        "step": "2.3",
        "step_name": "Create Config Edges",
        "total_edges": total_edges,
        "total_DEPENDS_ON": len(depends_on_edges),
        "total_SELECTS": len(selects_edges),
        "total_IN_CHOICE": len(in_choice_edges),
        "total_IN_MENU": len(in_menu_edges),
        **result,
    }
    if graph_name is not None:
        output_data["graph_name"] = graph_name
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    print(f"  Output saved to: {out_path}")

    return result
