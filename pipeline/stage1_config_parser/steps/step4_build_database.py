"""
Step 2.4: Build database and indexes

Insert config nodes and edges into Neo4j (or same DB as stage 1),
create indexes for config parameter names, menus, and lookups.
All nodes and edges are scoped by graph_name (same as stage1 step6).
"""

import json
import os
import time
from pathlib import Path

GRAPH_NAME_PROP = "graph_name"

try:
    from neo4j import GraphDatabase
    from neo4j.exceptions import AuthError
except ImportError:
    GraphDatabase = None
    AuthError = Exception

BATCH_SIZE = 5000

NEO4J_INT_MIN = -(1 << 63)
NEO4J_INT_MAX = (1 << 63) - 1


def _neo4j_safe_int(v):
    """Neo4j Bolt accepts only signed 64-bit integers. Coerce out-of-range to string."""
    if v is None:
        return None
    if not isinstance(v, int):
        return v
    if NEO4J_INT_MIN <= v <= NEO4J_INT_MAX:
        return v
    return str(v)


# Reuse same connection defaults as stage1 step6
NEO4J_URI = "bolt://localhost:7687"
NEO4J_USER = "neo4j"
NEO4J_PASSWORD = "12345678"


def _get_driver(uri=None, user=None, password=None):
    uri = uri or os.environ.get("NEO4J_URI") or NEO4J_URI
    user = user or os.environ.get("NEO4J_USER") or NEO4J_USER
    password = password if password is not None else os.environ.get("NEO4J_PASSWORD")
    if password is None:
        password = NEO4J_PASSWORD
    if not GraphDatabase:
        raise RuntimeError("neo4j driver not installed. Run: pip install neo4j")
    return GraphDatabase.driver(uri, auth=(user, password))


def _id_to_label(node_id):
    """Map step2 node id prefix to Neo4j label."""
    if not node_id:
        return None
    if isinstance(node_id, str) and node_id.startswith("CONFIG:"):
        return "ConfigParam"
    if isinstance(node_id, str) and node_id.startswith("CHOICE:"):
        return "ConfigChoice"
    if isinstance(node_id, str) and node_id.startswith("MENU:"):
        return "ConfigMenu"
    return None


def _sanitize_props(props):
    """Ensure prop values are Neo4j-friendly (no nested dict/list of dict)."""
    if not props:
        return {}
    out = {}
    for k, v in props.items():
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            out[k] = json.dumps(v) if v else None
        else:
            out[k] = v
    return out


def _sanitize_node_prop(v, max_len=2000):
    """Stringify and truncate long values for node properties."""
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        s = json.dumps(v, ensure_ascii=False)
    else:
        s = str(v)
    return s[:max_len] if len(s) > max_len else s


def _parse_int(value):
    """Parse int from int/str (supports hex like 0xFF). Returns int|None."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        v = value.strip()
        if not v:
            return None
        try:
            return int(v, 16) if v.lower().startswith("0x") else int(v, 10)
        except ValueError:
            return None
    return None


def _extract_range_min_max(range_value):
    """
    Extract numeric min/max from node.range.
    Accepts list/tuple [min,max], JSON-ish string '["1","100"]', or whitespace '1 100'.
    Returns (min_int|max_int) with None when not parseable.
    """
    if range_value is None:
        return None, None
    if isinstance(range_value, (list, tuple)) and len(range_value) >= 2:
        return _parse_int(range_value[0]), _parse_int(range_value[1])
    if isinstance(range_value, str):
        s = range_value.strip()
        if not s:
            return None, None
        if s.startswith("["):
            try:
                arr = json.loads(s)
                if isinstance(arr, list) and len(arr) >= 2:
                    return _parse_int(arr[0]), _parse_int(arr[1])
            except Exception:
                pass
        parts = s.replace(",", " ").split()
        if len(parts) >= 2:
            return _parse_int(parts[0]), _parse_int(parts[1])
    return None, None


def _insert_config_param_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:ConfigParam {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name,
            n.value = row.value,
            n.value_type = row.value_type,
            n.source_file = row.source_file,
            n.line = row.line,
            n.prompt = row.prompt,
            n.default = row.default,
            n.range = row.range,
            n.range_min = row.range_min,
            n.range_max = row.range_max,
            n.depends_on = row.depends_on,
            n.selects = row.selects,
            n.help = row.help,
            n.location = row.location,
            n.menu_path = row.menu_path,
            n.menuconfig = row.menuconfig,
            n.in_choice = row.in_choice
        """,
        batch=batch,
    )


def _insert_config_choice_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:ConfigChoice {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name,
            n.prompt = row.prompt,
            n.members = row.members,
            n.location = row.location,
            n.menu_path = row.menu_path
        """,
        batch=batch,
    )


def _insert_config_menu_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:ConfigMenu {id: row.id, graph_name: row.graph_name})
        SET n.title = row.title,
            n.prompt = row.prompt,
            n.location = row.location,
            n.menu_path = row.menu_path
        """,
        batch=batch,
    )


def _row_config_param(node):
    rmin, rmax = _extract_range_min_max(node.get("range"))
    return {
        "id": node.get("id"),
        "name": node.get("name"),
        "value": _sanitize_node_prop(node.get("value"), 500),
        "value_type": _sanitize_node_prop(node.get("value_type"), 50),
        "source_file": _sanitize_node_prop(node.get("source_file"), 500),
        "line": _neo4j_safe_int(node.get("line")),
        "prompt": _sanitize_node_prop(node.get("prompt"), 500),
        "default": _sanitize_node_prop(node.get("default"), 200),
        "range": _sanitize_node_prop(node.get("range"), 200),
        "range_min": _neo4j_safe_int(rmin),
        "range_max": _neo4j_safe_int(rmax),
        "depends_on": _sanitize_node_prop(node.get("depends_on"), 1000),
        "selects": _sanitize_node_prop(node.get("selects"), 1000),
        "help": _sanitize_node_prop(node.get("help"), 2000),
        "location": _sanitize_node_prop(node.get("location"), 500),
        "menu_path": _sanitize_node_prop(node.get("menu_path"), 1000),
        "menuconfig": _sanitize_node_prop(node.get("menuconfig"), 50),
        "in_choice": _sanitize_node_prop(node.get("in_choice"), 200),
    }


def _row_config_choice(node):
    return {
        "id": node.get("id"),
        "name": _sanitize_node_prop(node.get("name"), 200),
        "prompt": _sanitize_node_prop(node.get("prompt"), 500),
        "members": _sanitize_node_prop(node.get("members"), 2000),
        "location": _sanitize_node_prop(node.get("location"), 500),
        "menu_path": _sanitize_node_prop(node.get("menu_path"), 1000),
    }


def _row_config_menu(node):
    return {
        "id": node.get("id"),
        "title": _sanitize_node_prop(node.get("title"), 500),
        "prompt": _sanitize_node_prop(node.get("prompt"), 500),
        "location": _sanitize_node_prop(node.get("location"), 500),
        "menu_path": _sanitize_node_prop(node.get("menu_path"), 1000),
    }


def _create_relationship_batch(tx, rel_type, batch):
    """batch: list of { source_id, target_id, source_label, target_label, properties }."""
    if not batch:
        return
    from collections import defaultdict
    groups = defaultdict(list)
    for row in batch:
        key = (row["source_label"], row["target_label"])
        groups[key].append(row)
    for (sl, tl), rows in groups.items():
        q = f"""
        UNWIND $batch AS row
        MATCH (a:{sl} {{id: row.source_id, graph_name: row.graph_name}}), (b:{tl} {{id: row.target_id, graph_name: row.graph_name}})
        MERGE (a)-[r:{rel_type}]->(b)
        SET r += row.properties
        """
        tx.run(q, batch=rows)


def _update_dependency_closure_batch(tx, batch):
    """Update computed dependency closure fields on ConfigParam nodes."""
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MATCH (n:ConfigParam {id: row.id, graph_name: row.graph_name})
        SET n.depends_on_all = row.depends_on_all,
            n.dependency_depth = row.dependency_depth,
            n.dependents_all = row.dependents_all,
            n.dependent_count = row.dependent_count
        """,
        batch=batch,
    )


def _create_indexes(tx):
    """
    Create indexes.

    Required config indexes (per spec):
    - Index 1: Config name (B-tree): ConfigParam.name
    - Index 2: Config type: ConfigParam.value_type (Neo4j uses range/B-tree indexes; no separate hash index)
    - Index 3: Value range: ConfigParam.range_min, ConfigParam.range_max
    - Index 4: Dependency depth (computed): ConfigParam.dependent_count (plus precomputed closure arrays)

    Also keep basic lookup indexes for choice/menu ids.
    """
    index_specs = [
        ("idx_ConfigParam_graph_id", "ConfigParam", "graph_name, id"),
        ("idx_ConfigParam_name", "ConfigParam", "graph_name, name"),  # Index 1
        ("idx_ConfigParam_value_type", "ConfigParam", "graph_name, value_type"),  # Index 2
        ("idx_ConfigParam_range", "ConfigParam", "graph_name, range_min, range_max"),  # Index 3
        ("idx_ConfigParam_dependent_count", "ConfigParam", "graph_name, dependent_count"),  # Index 4 helper
        ("idx_ConfigChoice_graph_id", "ConfigChoice", "graph_name, id"),
        ("idx_ConfigChoice_name", "ConfigChoice", "graph_name, name"),
        ("idx_ConfigMenu_graph_id", "ConfigMenu", "graph_name, id"),
        ("idx_ConfigMenu_title", "ConfigMenu", "graph_name, title"),
    ]
    for name, label, key in index_specs:
        try:
            if ", " in key:
                keys = [k.strip() for k in key.split(",")]
                key_part = ", ".join(f"n.{k}" for k in keys)
                tx.run(f"CREATE INDEX {name} IF NOT EXISTS FOR (n:{label}) ON ({key_part})")
            else:
                tx.run(f"CREATE INDEX {name} IF NOT EXISTS FOR (n:{label}) ON (n.{key})")
            print(f"    Index {name}: OK")
        except Exception as e:
            print(f"    Index {name}: {e}")


def run_step4(
    config_nodes,
    config_edges,
    neo4j_uri=None,
    neo4j_user=None,
    neo4j_password=None,
    graph_name=None,
    clear_config_only=False,
    insert_nodes=True,
    insert_edges=True,
    create_indexes=True,
    compute_dependency_closure=True,
):
    """
    Insert config graph into database scoped by graph_name (same as stage1 step6).

    graph_name: required; from NEO4J_DATABASE or argument. All nodes/edges get this property.
    config_nodes, config_edges, neo4j_*, clear_config_only, etc.: as before.
    """
    print("Step 2.4: Build database and indexes...")
    start_time = time.time()

    graph_name = (graph_name or os.environ.get("NEO4J_DATABASE") or "").strip()
    if not graph_name:
        raise ValueError("graph_name required for step4. Set NEO4J_DATABASE or pass graph_name (e.g. --neo4j-database zephyr).")
    if "." in graph_name or not all(c.isalnum() or c == "_" for c in graph_name):
        raise ValueError("graph_name must be alphanumeric and underscores only, no dot.")

    if not isinstance(config_nodes, dict):
        config_nodes = {}
    if not isinstance(config_edges, dict):
        config_edges = {}

    params = config_nodes.get("config_param_nodes") or []
    choices = config_nodes.get("config_choice_nodes") or []
    menus = config_nodes.get("config_menu_nodes") or []

    if not GraphDatabase:
        print("  Skipping Neo4j: neo4j driver not installed. Run: pip install neo4j")
        return {
            "step": "2.4",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": "neo4j not installed",
            "execution_time_seconds": round(time.time() - start_time, 2),
        }

    try:
        driver = _get_driver(neo4j_uri, neo4j_user, neo4j_password)
        driver.verify_connectivity()
    except AuthError as e:
        print(f"  Neo4j authentication failed: {e}")
        print("  Edit NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD at top of step4_build_database.py")
        return {
            "step": "2.4",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": str(e),
            "execution_time_seconds": round(time.time() - start_time, 2),
        }
    except Exception as e:
        print(f"  Neo4j connection failed: {e}")
        return {
            "step": "2.4",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": str(e),
            "execution_time_seconds": round(time.time() - start_time, 2),
        }

    stats = {"nodes_created": 0, "relationships_created": 0}

    with driver.session() as session:
        if clear_config_only:
            print("  Clearing ConfigParam/ConfigChoice/ConfigMenu (graph_name)...")

            def _clear_config_graph(tx, gname):
                tx.run("MATCH (n:ConfigMenu) WHERE n.graph_name = $graph_name DETACH DELETE n", graph_name=gname)
                tx.run("MATCH (n:ConfigChoice) WHERE n.graph_name = $graph_name DETACH DELETE n", graph_name=gname)
                tx.run("MATCH (n:ConfigParam) WHERE n.graph_name = $graph_name DETACH DELETE n", graph_name=gname)

            session.execute_write(lambda tx: _clear_config_graph(tx, graph_name))

        print(f"  Using graph_name: {graph_name}")
        if insert_nodes:
            # ConfigParam
            print("  Inserting ConfigParam nodes...")
            n_batches = (len(params) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(params), BATCH_SIZE)):
                if n_batches > 1:
                    print(f"    ConfigParam batch {idx + 1}/{n_batches}...")
                batch = [_row_config_param(n) for n in params[i : i + BATCH_SIZE]]
                for row in batch:
                    row["graph_name"] = graph_name
                session.execute_write(_insert_config_param_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(params)} ConfigParam")

            # ConfigChoice
            print("  Inserting ConfigChoice nodes...")
            n_batches = (len(choices) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(choices), BATCH_SIZE)):
                if n_batches > 1:
                    print(f"    ConfigChoice batch {idx + 1}/{n_batches}...")
                batch = [_row_config_choice(n) for n in choices[i : i + BATCH_SIZE]]
                for row in batch:
                    row["graph_name"] = graph_name
                session.execute_write(_insert_config_choice_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(choices)} ConfigChoice")

            # ConfigMenu
            print("  Inserting ConfigMenu nodes...")
            n_batches = (len(menus) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(menus), BATCH_SIZE)):
                if n_batches > 1:
                    print(f"    ConfigMenu batch {idx + 1}/{n_batches}...")
                batch = [_row_config_menu(n) for n in menus[i : i + BATCH_SIZE]]
                for row in batch:
                    row["graph_name"] = graph_name
                session.execute_write(_insert_config_menu_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(menus)} ConfigMenu")

        if insert_edges:
            rel_types = ["DEPENDS_ON", "SELECTS", "IN_CHOICE", "IN_MENU"]
            for rel_type in rel_types:
                list_edges = config_edges.get(rel_type) or []
                if not list_edges:
                    continue
                print(f"  Inserting {rel_type} relationships...")
                n_batches = (len(list_edges) + BATCH_SIZE - 1) // BATCH_SIZE
                for idx, i in enumerate(range(0, len(list_edges), BATCH_SIZE)):
                    if n_batches > 1:
                        print(f"    {rel_type} batch {idx + 1}/{n_batches}...")
                    batch = []
                    for e in list_edges[i : i + BATCH_SIZE]:
                        sid = e.get("source_id")
                        tid = e.get("target_id")
                        sl = _id_to_label(sid)
                        tl = _id_to_label(tid)
                        if not sl or not tl:
                            continue
                        props = _sanitize_props(e.get("properties") or {})
                        batch.append({
                            "source_id": sid,
                            "target_id": tid,
                            "source_label": sl,
                            "target_label": tl,
                            "graph_name": graph_name,
                            "properties": props,
                        })
                    if batch:
                        session.execute_write(_create_relationship_batch, rel_type, batch)
                        stats["relationships_created"] += len(batch)
                print(f"    done: {len(list_edges)} {rel_type}")

        if compute_dependency_closure:
            # Precompute dependency closure from DEPENDS_ON edges
            depends_edges = config_edges.get("DEPENDS_ON") or []
            if depends_edges and params:
                print("  Precomputing dependency closure (transitive)...")
                param_ids = {n.get("id") for n in params if n.get("id")}
                adj = {pid: set() for pid in param_ids}
                for e in depends_edges:
                    sid = e.get("source_id")
                    tid = e.get("target_id")
                    if sid in adj and tid:
                        adj[sid].add(tid)

                memo = {}

                def _dfs(pid, visiting):
                    if pid in memo:
                        return memo[pid]
                    if pid in visiting:
                        return set()
                    visiting.add(pid)
                    out = set()
                    for t in adj.get(pid, ()):
                        out.add(t)
                        out |= _dfs(t, visiting)
                    visiting.remove(pid)
                    memo[pid] = out
                    return out

                forward = {pid: _dfs(pid, set()) for pid in param_ids}
                reverse = {pid: set() for pid in param_ids}
                for sid, targets in forward.items():
                    for tid in targets:
                        if tid in reverse:
                            reverse[tid].add(sid)

                updates = []
                for pid in param_ids:
                    depends_on_all = sorted([
                        t.replace("CONFIG:", "", 1) if isinstance(t, str) and t.startswith("CONFIG:") else str(t)
                        for t in forward.get(pid, set())
                    ])
                    dependents_all = sorted([
                        s.replace("CONFIG:", "", 1) if isinstance(s, str) and s.startswith("CONFIG:") else str(s)
                        for s in reverse.get(pid, set())
                    ])
                    updates.append({
                        "id": pid,
                        "graph_name": graph_name,
                        "depends_on_all": depends_on_all,
                        "dependency_depth": len(depends_on_all),
                        "dependents_all": dependents_all,
                        "dependent_count": len(dependents_all),
                    })

                n_batches = (len(updates) + BATCH_SIZE - 1) // BATCH_SIZE
                for idx, i in enumerate(range(0, len(updates), BATCH_SIZE)):
                    if n_batches > 1:
                        print(f"    closure batch {idx + 1}/{n_batches}...")
                    session.execute_write(_update_dependency_closure_batch, updates[i : i + BATCH_SIZE])
                print(f"    done: updated {len(updates)} ConfigParam with closure")

        if create_indexes:
            print("  Creating indexes...")
            session.execute_write(_create_indexes)

    driver.close()
    execution_time = time.time() - start_time
    output_data = {
        "step": "2.4",
        "step_name": "Build Database and Indexes",
        "nodes_created": stats["nodes_created"],
        "relationships_created": stats["relationships_created"],
        "execution_time_seconds": round(execution_time, 2),
        "execution_time_formatted": f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
    }
    print(
        f"Step 2.4 completed: {stats['nodes_created']} nodes, {stats['relationships_created']} relationships "
        f"(took {output_data['execution_time_formatted']})"
    )
    return output_data
