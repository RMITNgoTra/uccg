"""
Step 1.7: Insert into Database

Store code graph in Neo4j with nodes, relationships, and indexes.
- Nodes: FUNCTION, VARIABLE, OPERATION, STATEMENT, CONFIG_BRANCH, CONFIG_PARAM
- Relationships: CALLS, DEFINES, USES, DATA_FLOW, RESULT_FLOWS_TO, CONTAINED_IN, CONTAINS, AFFECTS, CONTROLS
- Indexes: function name, variable name, operation type/category, file+line, full-text
"""

import json
import os
import time
from collections import defaultdict
from pathlib import Path

try:
    from ..utils import save_step_output
except ImportError:
    from utils import save_step_output

try:
    from neo4j import GraphDatabase
    from neo4j.exceptions import AuthError
except ImportError:
    GraphDatabase = None
    AuthError = Exception  # no-op if driver not installed

# Default batch size for Cypher UNWIND
BATCH_SIZE = 5000

# Node id format must match previous step (F:file:line:name, V:name, O:name, S:file:line:col, C:file:line, CONFIG:name)
def _function_id(fn):
    return f"F:{fn.get('file', '')}:{fn.get('line', 0)}:{fn.get('name', '')}"


def _variable_id(name):
    return f"V:{name}"


def _variable_id_from_node(var_node):
    if isinstance(var_node, dict) and var_node.get('id'):
        return var_node['id']
    if isinstance(var_node, dict):
        return _variable_id(var_node.get('name', ''))
    return None


def _operation_id(name):
    return f"O:{name}"


def _operation_id_from_node(op_node):
    if isinstance(op_node, dict) and op_node.get("id"):
        return op_node["id"]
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


def _type_id(type_node):
    if isinstance(type_node, dict) and type_node.get("id"):
        return type_node["id"]
    return None


def _id_to_label(node_id):
    """Map node id prefix to Neo4j label."""
    if not node_id:
        return None
    if node_id.startswith("F:"):
        return "Function"
    if node_id.startswith("V:"):
        return "Variable"
    if node_id.startswith("O:"):
        return "Operation"
    if node_id.startswith("S:"):
        return "Statement"
    if node_id.startswith("C:"):
        return "ConfigBranch"
    if node_id.startswith("CONFIG:"):
        return "ConfigParam"
    if node_id.startswith("T:"):
        return "Type"
    return None


def _iter_edges_from_jsonl(file_path, batch_size):
    """Yield batches of edge dicts from a JSONL file. Each edge has source_id, target_id, properties."""
    path = Path(file_path)
    if not path.exists():
        return
    batch = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            batch.append(json.loads(line))
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch


def _sanitize_props(props):
    """Ensure prop values are Neo4j-friendly (no nested dict/list of dict)."""
    out = {}
    for k, v in props.items():
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            out[k] = json.dumps(v) if v else None
        else:
            out[k] = v
    return out


def _get_driver(uri=None, user=None, password=None):
    uri = uri or os.environ.get("NEO4J_URI") or "bolt://localhost:7687"
    user = user or os.environ.get("NEO4J_USER") or "neo4j"
    password = password if password is not None else os.environ.get("NEO4J_PASSWORD")
    if password is None:
        password = "12345678"
    if not GraphDatabase:
        raise RuntimeError("neo4j driver not installed. Run: pip install neo4j")
    return GraphDatabase.driver(uri, auth=(user, password))


GRAPH_NAME_PROP = "graph_name"


def _clear_graph(tx, graph_name):
    """Remove all nodes and relationships for this graph (optional; use for full reload)."""
    tx.run("MATCH (n) WHERE n.graph_name = $graph_name DETACH DELETE n", graph_name=graph_name)


CODE_GRAPH_REL_TYPES = [
    "CALLS",
    "DEFINES",
    "USES",
    "DATA_FLOW",
    "RESULT_FLOWS_TO",
    "CONTAINED_IN",
    "CONTAINS",
    "AFFECTS",
    "CONTROLS",
    "TYPE_CONTAINS",
    "INSTANCE_OF",
]


def _clear_code_graph(tx, graph_name):
    """Remove only code-parser graph nodes and their relationships for this graph."""
    tx.run(
        """
        MATCH (n)
        WHERE n.graph_name = $graph_name
          AND (n:Function OR n:Variable OR n:Operation OR n:Statement OR n:ConfigBranch OR n:Type)
        DETACH DELETE n
        """,
        graph_name=graph_name,
    )


def _delete_code_graph_relationships(tx, graph_name):
    """Delete only code-graph relationship types for this graph; keep all nodes."""
    for rel_type in CODE_GRAPH_REL_TYPES:
        tx.run(
            f"""
            MATCH (a)-[r:{rel_type}]->(b)
            WHERE a.graph_name = $graph_name AND b.graph_name = $graph_name
            DELETE r
            """,
            graph_name=graph_name,
        )


def _delete_stale_code_nodes(tx, valid_ids_by_label, graph_name):
    """Delete code-graph nodes whose id is not in the new data (stale after incremental update)."""
    for label, id_set in valid_ids_by_label.items():
        if not id_set:
            tx.run(f"MATCH (n:{label}) WHERE n.graph_name = $graph_name DETACH DELETE n", graph_name=graph_name)
            continue
        ids = list(id_set)
        tx.run(
            f"MATCH (n:{label}) WHERE n.graph_name = $graph_name AND NOT n.id IN $ids DETACH DELETE n",
            graph_name=graph_name,
            ids=ids,
        )


def _insert_function_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:Function {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name, n.return_type = row.return_type, n.file = row.file,
            n.line = row.line, n.column = row.column, n.end_line = row.end_line, n.parameters = row.parameters
        """,
        batch=batch,
    )


def _insert_variable_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:Variable {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name, n.variable_type = row.variable_type, n.scope = row.scope,
            n.file = row.file, n.line = row.line, n.column = row.column,
            n.reference_count = row.reference_count, n.initialization = row.initialization
        """,
        batch=batch,
    )


def _insert_operation_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:Operation {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name, n.operation_type = row.operation_type, n.sink_type = row.sink_type,
            n.file = row.file, n.line = row.line, n.column = row.column, n.call_count = row.call_count,
            n.arguments = row.arguments
        """,
        batch=batch,
    )


def _insert_statement_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:Statement {id: row.id, graph_name: row.graph_name})
        SET n.statement_type = row.statement_type, n.file = row.file, n.line = row.line,
            n.column = row.column, n.compressed_text = row.compressed_text,
            n.variable = row.variable, n.initializer = row.initializer
        """,
        batch=batch,
    )


def _insert_config_branch_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:ConfigBranch {id: row.id, graph_name: row.graph_name})
        SET n.config_parameter = row.config_parameter, n.branch = row.branch,
            n.file = row.file, n.line = row.line, n.column = row.column,
            n.negated = row.negated, n.condition = row.condition,
            n.config_parameters = row.config_parameters,
            n.block_start = row.block_start, n.block_end = row.block_end
        """,
        batch=batch,
    )


def _insert_type_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:Type {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name, n.file = row.file, n.line = row.line, n.column = row.column, n.kind = row.kind
        """,
        batch=batch,
    )


def _insert_config_param_batch(tx, batch):
    if not batch:
        return
    tx.run(
        """
        UNWIND $batch AS row
        MERGE (n:ConfigParam {id: row.id, graph_name: row.graph_name})
        SET n.name = row.name
        """,
        batch=batch,
    )


def _create_relationship_batch(tx, rel_type, batch):
    """Batch must have source_id, target_id, source_label, target_label, properties."""
    if not batch:
        return
    # Group by (source_label, target_label) so we can use label in MATCH (uses index on id per label)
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


def _create_indexes(tx):
    """Create composite (graph_name, id) and (graph_name, ...) indexes for scoped lookup."""
    for label in ("Function", "Variable", "Operation", "Statement", "ConfigBranch", "ConfigParam", "Type"):
        try:
            tx.run(f"CREATE INDEX idx_{label}_graph_id IF NOT EXISTS FOR (n:{label}) ON (n.graph_name, n.id)")
        except Exception:
            pass
    indexes = [
        ("idx_function_name", "Function", "graph_name, name", "Index 1: Function name"),
        ("idx_variable_name", "Variable", "graph_name, name", "Index 2: Variable name"),
        ("idx_operation_type", "Operation", "graph_name, operation_type", "Index 3: Operation type"),
        ("idx_operation_sink_type", "Operation", "graph_name, sink_type", "Index 3b: Operation sink_type"),
        ("idx_operation_category", "Operation", "graph_name, category", "Index 4: Operation category"),
        ("idx_function_file_line", "Function", "graph_name, file, line", "Index 5: File+line (Function)"),
        ("idx_statement_file_line", "Statement", "graph_name, file, line", "Index 5: File+line (Statement)"),
        ("idx_operation_file_line", "Operation", "graph_name, file, line", "Index 5: File+line (Operation)"),
        ("idx_type_name", "Type", "graph_name, name", "Index 5b: Type name"),
    ]
    for name, label, key, desc in indexes:
        try:
            keys = [k.strip() for k in key.split(",")]
            key_part = ", ".join(f"n.{k}" for k in keys)
            tx.run(f"CREATE INDEX {name} IF NOT EXISTS FOR (n:{label}) ON ({key_part})")
            print(f"    {desc}: OK")
        except Exception as e:
            print(f"    {desc}: {e}")
    try:
        tx.run("""
            CREATE FULLTEXT INDEX idx_fulltext IF NOT EXISTS
            FOR (n:Function|Variable|Operation|Statement) ON EACH [n.name]
        """)
        print("    Index 6: Full-text search (name): OK")
    except Exception as e:
        print(f"    Index 6: Full-text search: {e}")


def _build_valid_code_node_ids(semantic_nodes):
    """Build sets of node ids that exist in the new data (for incremental stale-node cleanup)."""
    functions = semantic_nodes.get("functions", [])
    variables_raw = semantic_nodes.get("variables") or []
    if isinstance(variables_raw, dict):
        variables = [{"name": k, **v} if isinstance(v, dict) else v for k, v in variables_raw.items()]
    else:
        variables = list(variables_raw) if variables_raw else []
    operations_raw = semantic_nodes.get("operations") or []
    if isinstance(operations_raw, dict):
        operations = list(operations_raw.values()) if operations_raw else []
    else:
        operations = list(operations_raw) if operations_raw else []
    statements = semantic_nodes.get("statements", [])
    config_branches = semantic_nodes.get("config_branches", [])
    types = semantic_nodes.get("types", []) or []
    var_ids = set()
    for v in variables:
        vid = _variable_id_from_node(v) if isinstance(v, dict) else None
        if vid:
            var_ids.add(vid)
    op_ids = set()
    for op in operations:
        oid = _operation_id_from_node(op) if isinstance(op, dict) else None
        if oid:
            op_ids.add(oid)
    return {
        "Function": {_function_id(f) for f in functions},
        "Variable": var_ids,
        "Operation": op_ids,
        "Statement": {_statement_id(s) for s in statements},
        "ConfigBranch": {_config_branch_id(cb) for cb in config_branches},
        "Type": {_type_id(t) for t in types if _type_id(t)},
    }


def run_step7(
    semantic_nodes,
    edges,
    limit_files=None,
    neo4j_uri=None,
    neo4j_user=None,
    neo4j_password=None,
    neo4j_database=None,
    clear_db=False,
    clear_code_graph=False,
    incremental=False,
    insert_nodes=True,
    insert_edges=True,
    create_indexes=True,
    output_dir=None,
    graph_name=None,
):
    """
    Insert semantic nodes/edges into Neo4j scoped by graph_name (no CREATE DATABASE).
    Every node gets property graph_name = neo4j_database; clear/insert/index are scoped by graph_name so multiple graphs coexist in one DB.

    - neo4j_database: graph name (required; from NEO4J_DATABASE or --neo4j-database). Used as node property graph_name.
    - clear_db / clear_code_graph / incremental / insert_* / create_indexes: apply only to nodes with that graph_name.
    """
    mode = []
    if insert_nodes:
        mode.append("nodes")
    if insert_edges:
        mode.append("edges")
    if create_indexes:
        mode.append("indexes")
    mode_str = "+".join(mode) if mode else "none"
    print(f"Step 1.7: Build Database and Indexes (mode: {mode_str})...")
    start_time = time.time()
    user_graph_name = graph_name

    if not isinstance(semantic_nodes, dict):
        semantic_nodes = {}
    edges_data = edges.get("edges", edges) if isinstance(edges, dict) else {}
    if not isinstance(edges_data, dict):
        edges_data = {}
    edges_dir = Path(edges["edges_dir"]) if isinstance(edges, dict) and edges.get("edges_dir") else None
    if edges_dir and not edges_data:
        edges_data = {}  # will stream from edges_dir when inserting relationships

    if insert_edges and not edges_data and not edges_dir:
        print("  Warning: insert_edges=True but no edges data (no 'edges' or 'edges_dir').")
    if insert_nodes and not semantic_nodes and not create_indexes:
        print("  Warning: insert_nodes=True but no semantic_nodes data.")

    neo4j_database = (neo4j_database or os.environ.get("NEO4J_DATABASE") or "").strip()
    if not neo4j_database:
        raise ValueError(
            "Neo4j database name required. Set NEO4J_DATABASE or pass neo4j_database (e.g. --neo4j-database mycodegraph)."
        )
    if "." in neo4j_database:
        raise ValueError("Neo4j database name must not contain a dot (.).")
    if not all(c.isalnum() or c == "_" for c in neo4j_database):
        raise ValueError("Neo4j database name must be alphanumeric and underscores only.")

    if not GraphDatabase:
        print("  Skipping Neo4j: neo4j driver not installed. Run: pip install neo4j")
        output_data = {
            "step": "1.7",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": "neo4j not installed",
            "execution_time_seconds": round(time.time() - start_time, 2),
            "execution_time_formatted": "0s",
        }
        if user_graph_name is not None:
            output_data["graph_name"] = user_graph_name
        save_step_output(output_data, "stage2_step7", output_dir or "output")
        return output_data

    graph_name = neo4j_database
    try:
        driver = _get_driver(neo4j_uri, neo4j_user, neo4j_password)
        driver.verify_connectivity()
        print(f"  Using graph_name: {graph_name}")
    except AuthError as e:
        print(f"  Neo4j authentication failed: {e}")
        print("  Check NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD (defaults: bolt://localhost:7687, neo4j, 12345678)")
        output_data = {
            "step": "1.7",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": str(e),
            "execution_time_seconds": round(time.time() - start_time, 2),
            "execution_time_formatted": "0s",
        }
        if user_graph_name is not None:
            output_data["graph_name"] = user_graph_name
        save_step_output(output_data, "stage2_step7", output_dir or "output")
        return output_data
    except ValueError as e:
        print(f"  {e}")
        output_data = {
            "step": "1.7",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": str(e),
            "execution_time_seconds": round(time.time() - start_time, 2),
            "execution_time_formatted": "0s",
        }
        if user_graph_name is not None:
            output_data["graph_name"] = user_graph_name
        save_step_output(output_data, "stage2_step7", output_dir or "output")
        return output_data
    except Exception as e:
        print(f"  Neo4j connection failed: {e}")
        output_data = {
            "step": "1.7",
            "step_name": "Build Database and Indexes",
            "skipped": True,
            "reason": str(e),
            "execution_time_seconds": round(time.time() - start_time, 2),
            "execution_time_formatted": "0s",
        }
        if user_graph_name is not None:
            output_data["graph_name"] = user_graph_name
        save_step_output(output_data, "stage2_step7", output_dir or "output")
        return output_data

    stats = {"nodes_created": 0, "relationships_created": 0}

    with driver.session() as session:
        print("  Creating indexes...")
        session.execute_write(_create_indexes)

        if clear_db:
            print("  Clearing existing graph (graph_name)...")
            session.execute_write(lambda tx: _clear_graph(tx, graph_name))
        elif clear_code_graph:
            print("  Clearing code graph only (graph_name: Function, Variable, ...)...")
            session.execute_write(lambda tx: _clear_code_graph(tx, graph_name))
        elif incremental and (insert_nodes or insert_edges):
            print("  Incremental: deleting code-graph relationships only (keep nodes)...")
            session.execute_write(lambda tx: _delete_code_graph_relationships(tx, graph_name))

        functions = semantic_nodes.get("functions", [])
        variables_raw = semantic_nodes.get("variables") or []
        if isinstance(variables_raw, dict):
            variables = list(variables_raw.values()) if variables_raw else []
        else:
            variables = list(variables_raw) if variables_raw else []
        operations_raw = semantic_nodes.get("operations") or []
        if isinstance(operations_raw, dict):
            operations = list(operations_raw.values()) if operations_raw else []
        else:
            operations = list(operations_raw) if operations_raw else []
        statements = semantic_nodes.get("statements", [])
        config_branches = semantic_nodes.get("config_branches", [])
        types = semantic_nodes.get("types", []) or []

        # --- Insert nodes ---
        if insert_nodes:
            print("  Inserting Function nodes...")
            n_batches = (len(functions) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(functions), BATCH_SIZE)):
                print(f"    Function batch {idx + 1}/{n_batches}...")
                batch = []
                for fn in functions[i : i + BATCH_SIZE]:
                    batch.append({
                        "id": _function_id(fn),
                        "graph_name": graph_name,
                        "name": fn.get("name"),
                        "return_type": fn.get("return_type"),
                        "file": fn.get("file"),
                        "line": fn.get("line"),
                        "column": fn.get("column"),
                        "end_line": fn.get("end_line"),
                        "parameters": json.dumps(fn.get("parameters", [])),
                    })
                session.execute_write(_insert_function_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(functions)} functions")

            print("  Inserting Variable nodes...")
            n_batches = (len(variables) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(variables), BATCH_SIZE)):
                print(f"    Variable batch {idx + 1}/{n_batches}...")
                batch = []
                for v in variables[i : i + BATCH_SIZE]:
                    if not v or not isinstance(v, dict):
                        continue
                    vid = _variable_id_from_node(v)
                    if not vid:
                        continue
                    batch.append({
                        "id": vid,
                        "graph_name": graph_name,
                        "name": v.get("name", ""),
                        "variable_type": v.get("variable_type"),
                        "scope": v.get("scope"),
                        "file": v.get("file"),
                        "line": v.get("line"),
                        "column": v.get("column"),
                        "reference_count": v.get("reference_count", 1),
                        "initialization": (v.get("initialization") or "")[:500],
                    })
                if batch:
                    session.execute_write(_insert_variable_batch, batch)
                    stats["nodes_created"] += len(batch)
            print(f"    done: {len(variables)} variables")

            print("  Inserting Operation nodes...")
            n_batches = (len(operations) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(operations), BATCH_SIZE)):
                print(f"    Operation batch {idx + 1}/{n_batches}...")
                batch = []
                for op in operations[i : i + BATCH_SIZE]:
                    if not op or not isinstance(op, dict):
                        continue
                    oid = _operation_id_from_node(op)
                    if not oid:
                        continue
                    batch.append({
                        "id": oid,
                        "graph_name": graph_name,
                        "name": op.get("name", ""),
                        "operation_type": op.get("operation_type", "unknown"),
                        "sink_type": op.get("sink_type", "UNKNOWN_SINK"),
                        "category": op.get("category"),
                        "file": op.get("file"),
                        "line": op.get("line"),
                        "column": op.get("column"),
                        "call_count": op.get("call_count", 1),
                        "arguments": json.dumps(op.get("arguments", [])),
                    })
                if batch:
                    session.execute_write(_insert_operation_batch, batch)
                    stats["nodes_created"] += len(batch)
            print(f"    done: {len(operations)} operations")

            print("  Inserting Statement nodes...")
            n_batches = (len(statements) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(statements), BATCH_SIZE)):
                print(f"    Statement batch {idx + 1}/{n_batches}...")
                batch = []
                for stmt in statements[i : i + BATCH_SIZE]:
                    batch.append({
                        "id": _statement_id(stmt),
                        "graph_name": graph_name,
                        "statement_type": stmt.get("statement_type"),
                        "file": stmt.get("file"),
                        "line": stmt.get("line"),
                        "column": stmt.get("column"),
                        "compressed_text": (stmt.get("compressed_text") or ""),
                        "variable": stmt.get("variable"),
                        "initializer": (stmt.get("initializer") or ""),
                    })
                session.execute_write(_insert_statement_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(statements)} statements")

            print("  Inserting ConfigBranch nodes...")
            n_batches = (len(config_branches) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(config_branches), BATCH_SIZE)):
                print(f"    ConfigBranch batch {idx + 1}/{n_batches}...")
                batch = []
                for cb in config_branches[i : i + BATCH_SIZE]:
                    batch.append({
                        "id": _config_branch_id(cb),
                        "graph_name": graph_name,
                        "config_parameter": cb.get("config_parameter"),
                        "config_parameters": list(cb.get("config_parameters") or []),
                        "branch": cb.get("branch"),
                        "negated": bool(cb.get("negated", False)),
                        "condition": cb.get("condition"),
                        "file": cb.get("file"),
                        "line": cb.get("line"),
                        "column": cb.get("column"),
                        "block_start": cb.get("block_start"),
                        "block_end": cb.get("block_end"),
                    })
                session.execute_write(_insert_config_branch_batch, batch)
                stats["nodes_created"] += len(batch)
            print(f"    done: {len(config_branches)} config_branches")

            print("  Inserting Type nodes...")
            n_batches = (len(types) + BATCH_SIZE - 1) // BATCH_SIZE
            for idx, i in enumerate(range(0, len(types), BATCH_SIZE)):
                print(f"    Type batch {idx + 1}/{n_batches}...")
                batch = []
                for t in types[i : i + BATCH_SIZE]:
                    if not t or not isinstance(t, dict):
                        continue
                    tid = _type_id(t)
                    if not tid:
                        continue
                    batch.append({
                        "id": tid,
                        "graph_name": graph_name,
                        "name": t.get("name", ""),
                        "file": t.get("file"),
                        "line": t.get("line", 0),
                        "column": t.get("column", 0),
                        "kind": t.get("kind", "struct"),
                    })
                if batch:
                    session.execute_write(_insert_type_batch, batch)
                    stats["nodes_created"] += len(batch)
            print(f"    done: {len(types)} types")

        # --- Insert relationships ---
        if insert_edges:
            rel_types = [
                "CALLS",
                "DEFINES",
                "USES",
                "DATA_FLOW",
                "RESULT_FLOWS_TO",
                "CONTAINED_IN",
                "CONTAINS",
                "AFFECTS",
                "CONTROLS",
                "TYPE_CONTAINS",
                "INSTANCE_OF",
            ]

            if edges_dir:
                # Stream from JSONL files (low RAM)
                for rel_type in rel_types:
                    path = edges_dir / f"{rel_type}.jsonl"
                    if not path.exists():
                        continue
                    print(f"  Inserting {rel_type} relationships (from file)...")
                    count = 0
                    batch_num = 0
                    for list_edges in _iter_edges_from_jsonl(path, BATCH_SIZE):
                        batch_num += 1
                        print(f"    {rel_type} batch {batch_num}...")
                        batch = []
                        for e in list_edges:
                            sid, tid = e.get("source_id"), e.get("target_id")
                            if sid is not None and tid is not None and sid == tid:
                                continue
                            sl, tl = _id_to_label(sid), _id_to_label(tid)
                            if not sl or not tl:
                                continue
                            props = _sanitize_props(e.get("properties", {}))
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
                            count += len(batch)
                            stats["relationships_created"] += len(batch)
                    print(f"    done: {count} {rel_type}")
            else:
                for rel_type in rel_types:
                    list_edges = edges_data.get(rel_type, [])
                    if not list_edges:
                        continue
                    print(f"  Inserting {rel_type} relationships...")
                    n_batches = (len(list_edges) + BATCH_SIZE - 1) // BATCH_SIZE
                    for idx, i in enumerate(range(0, len(list_edges), BATCH_SIZE)):
                        print(f"    {rel_type} batch {idx + 1}/{n_batches}...")
                        batch = []
                        for e in list_edges[i : i + BATCH_SIZE]:
                            sid, tid = e.get("source_id"), e.get("target_id")
                            if sid is not None and tid is not None and sid == tid:
                                continue
                            sl, tl = _id_to_label(sid), _id_to_label(tid)
                            if not sl or not tl:
                                continue
                            props = _sanitize_props(e.get("properties", {}))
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

        if incremental and insert_nodes and semantic_nodes:
            print("  Incremental: removing stale code-graph nodes...")
            valid_ids = _build_valid_code_node_ids(semantic_nodes)
            session.execute_write(lambda tx: _delete_stale_code_nodes(tx, valid_ids, graph_name))

        # --- Create indexes ---
        if create_indexes:
            print("  Creating indexes...")
            session.execute_write(_create_indexes)

    driver.close()
    end_time = time.time()
    execution_time = end_time - start_time

    output_data = {
        "step": "1.7",
        "step_name": "Build Database and Indexes",
        "nodes_created": stats["nodes_created"],
        "relationships_created": stats["relationships_created"],
        "execution_time_seconds": round(execution_time, 2),
        "execution_time_formatted": f"{int(execution_time // 60)}m {int(execution_time % 60)}s",
    }
    if user_graph_name is not None:
        output_data["graph_name"] = user_graph_name
    save_step_output(output_data, "stage2_step7", output_dir or "output")
    print(
        f"Step 1.7 completed: {stats['nodes_created']} nodes, {stats['relationships_created']} relationships "
        f"(took {output_data['execution_time_formatted']})"
    )
    return output_data

