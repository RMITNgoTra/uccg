"""
Delete nodes and/or relationships from Neo4j in batches.

Options:
  -e, --edges-only       Delete only relationships (use then -n to delete nodes after).
  -n, --nodes-only       Delete only nodes (use after -e; not allowed while edges exist).
  -c, --code-graph       Delete only stage1 code graph (Function, Variable, Operation, Statement, ConfigBranch). Requires -d.
  -g, --config-graph     Delete only stage2 config graph (ConfigParam, ConfigChoice, ConfigMenu). Requires -d.
  (default)              Delete relationships then nodes (full wipe in scope).
  -d, --graph-name       Scope by graph_name (required for -c/-g; optional otherwise).
  -b, --batch-size       Batch size (default 20000).
  -i, --drop-indexes     Before deleting data, drop all indexes (so they do not remain). Use for full reset including indexes.
  -r, --recreate-database [name]  Drop the Neo4j database and create it again (empty, no indexes). Default name: neo4j. Requires Neo4j 4.4+.
"""

import os
import sys

try:
    from neo4j import GraphDatabase
    from neo4j.exceptions import AuthError
except ImportError:
    GraphDatabase = None
    AuthError = Exception

DEFAULT_BATCH_SIZE = 20_000

CODE_GRAPH_LABELS = ("Function", "Variable", "Operation", "Statement", "ConfigBranch")
CONFIG_GRAPH_LABELS = ("ConfigParam", "ConfigChoice", "ConfigMenu")


def _get_driver(uri=None, user=None, password=None):
    uri = uri or os.environ.get("NEO4J_URI") or "bolt://localhost:7687"
    user = user or os.environ.get("NEO4J_USER") or "neo4j"
    password = password if password is not None else os.environ.get("NEO4J_PASSWORD")
    if password is None:
        password = "12345678"
    if not GraphDatabase:
        raise RuntimeError("neo4j driver not installed. Run: pip install neo4j")
    return GraphDatabase.driver(uri, auth=(user, password))


def _delete_relationships_batch(tx, batch_size, graph_name=None):
    if graph_name:
        result = tx.run(
            """
            MATCH (a)-[r]->(b)
            WHERE a.graph_name = $graph_name OR b.graph_name = $graph_name
            WITH r LIMIT $batch_size
            DELETE r
            """,
            graph_name=graph_name,
            batch_size=batch_size,
        )
    else:
        result = tx.run(
            """
            MATCH ()-[r]->()
            WITH r LIMIT $batch_size
            DELETE r
            """,
            batch_size=batch_size,
        )
    summary = result.consume()
    return getattr(summary.counters, "relationships_deleted", 0) or 0


def _delete_nodes_batch(tx, batch_size, graph_name=None):
    if graph_name:
        result = tx.run(
            """
            MATCH (n)
            WHERE n.graph_name = $graph_name
            WITH n LIMIT $batch_size
            DETACH DELETE n
            """,
            graph_name=graph_name,
            batch_size=batch_size,
        )
    else:
        result = tx.run(
            """
            MATCH (n)
            WITH n LIMIT $batch_size
            DETACH DELETE n
            """,
            batch_size=batch_size,
        )
    summary = result.consume()
    return getattr(summary.counters, "nodes_deleted", 0) or 0


def _delete_code_graph_relationships_batch(tx, batch_size, graph_name):
    labels_a = " OR ".join(f"a:{l}" for l in CODE_GRAPH_LABELS)
    labels_b = " OR ".join(f"b:{l}" for l in CODE_GRAPH_LABELS)
    result = tx.run(
        f"""
        MATCH (a)-[r]->(b)
        WHERE ({labels_a}) AND ({labels_b})
          AND a.graph_name = $graph_name AND b.graph_name = $graph_name
        WITH r LIMIT $batch_size
        DELETE r
        """,
        graph_name=graph_name,
        batch_size=batch_size,
    )
    summary = result.consume()
    return getattr(summary.counters, "relationships_deleted", 0) or 0


def _delete_code_graph_nodes_batch(tx, batch_size, graph_name):
    labels = " OR ".join(f"n:{l}" for l in CODE_GRAPH_LABELS)
    result = tx.run(
        f"""
        MATCH (n)
        WHERE ({labels}) AND n.graph_name = $graph_name
        WITH n LIMIT $batch_size
        DETACH DELETE n
        """,
        graph_name=graph_name,
        batch_size=batch_size,
    )
    summary = result.consume()
    return getattr(summary.counters, "nodes_deleted", 0) or 0


def _delete_config_graph_relationships_batch(tx, batch_size, graph_name):
    labels_a = " OR ".join(f"a:{l}" for l in CONFIG_GRAPH_LABELS)
    labels_b = " OR ".join(f"b:{l}" for l in CONFIG_GRAPH_LABELS)
    result = tx.run(
        f"""
        MATCH (a)-[r]->(b)
        WHERE ({labels_a}) AND ({labels_b})
          AND a.graph_name = $graph_name AND b.graph_name = $graph_name
        WITH r LIMIT $batch_size
        DELETE r
        """,
        graph_name=graph_name,
        batch_size=batch_size,
    )
    summary = result.consume()
    return getattr(summary.counters, "relationships_deleted", 0) or 0


def _delete_config_graph_nodes_batch(tx, batch_size, graph_name):
    labels = " OR ".join(f"n:{l}" for l in CONFIG_GRAPH_LABELS)
    result = tx.run(
        f"""
        MATCH (n)
        WHERE ({labels}) AND n.graph_name = $graph_name
        WITH n LIMIT $batch_size
        DETACH DELETE n
        """,
        graph_name=graph_name,
        batch_size=batch_size,
    )
    summary = result.consume()
    return getattr(summary.counters, "nodes_deleted", 0) or 0


def _list_indexes(tx):
    try:
        result = tx.run("SHOW INDEXES YIELD name")
        return [record["name"] for record in result if record.get("name")]
    except Exception:
        try:
            result = tx.run("CALL db.indexes() YIELD name")
            return [record["name"] for record in result if record.get("name")]
        except Exception:
            return []


def _drop_index(tx, name):
    try:
        tx.run("DROP INDEX $name IF EXISTS", name=name)
        return True
    except Exception:
        return False


def _drop_all_indexes(driver):
    dropped = 0
    with driver.session() as session:
        names = session.execute_read(_list_indexes)
        for name in names:
            if session.execute_write(_drop_index, name):
                dropped += 1
                print(f"  Dropped index: {name}")
    return dropped


def _recreate_database(driver, database_name="neo4j"):
    with driver.session(database="system") as session:
        session.run("DROP DATABASE $name IF EXISTS", name=database_name)
        session.run("CREATE DATABASE $name", name=database_name)
    print(f"  Dropped and recreated database: {database_name}")


def _count_relationships(tx, graph_name=None):
    if graph_name:
        result = tx.run(
            """
            MATCH (a)-[r]->(b)
            WHERE a.graph_name = $graph_name OR b.graph_name = $graph_name
            RETURN count(r) AS c
            """,
            graph_name=graph_name,
        )
    else:
        result = tx.run("MATCH ()-[r]->() RETURN count(r) AS c")
    record = result.single()
    return record["c"] if record else 0


def delete_all_graph(
    uri=None,
    user=None,
    password=None,
    graph_name=None,
    batch_size=DEFAULT_BATCH_SIZE,
    edges_only=False,
    nodes_only=False,
    code_graph=False,
    config_graph=False,
    drop_indexes=False,
    recreate_database=False,
    database_name="neo4j",
):
    """
    Delete relationships and/or nodes in batches.
    - code_graph: only stage1 code graph. Requires graph_name.
    - config_graph: only stage2 config graph. Requires graph_name.
    - drop_indexes: drop all indexes before deleting data.
    - recreate_database: drop and create the Neo4j database (empty). Uses database_name.
    """
    if not GraphDatabase:
        print("neo4j driver not installed. Run: pip install neo4j")
        return 0, 0
    if code_graph or config_graph:
        if not graph_name:
            print("Error: --code-graph and --config-graph require -d / --graph-name.")
            sys.exit(1)
    driver = _get_driver(uri, user, password)
    try:
        driver.verify_connectivity()
    except AuthError as e:
        print(f"Neo4j authentication failed: {e}")
        return 0, 0

    if recreate_database:
        print(f"Recreating database '{database_name}' (drop + create)...")
        try:
            _recreate_database(driver, database_name)
        except Exception as e:
            print(f"Error: {e}. Recreate-database may require Neo4j 4.4+ and appropriate permissions.")
            driver.close()
            sys.exit(1)
        driver.close()
        print("Done.")
        return 0, 0

    if drop_indexes:
        print("Dropping all indexes...")
        n = _drop_all_indexes(driver)
        print(f"  Dropped {n} index(es).")

    total_rels = 0
    total_nodes = 0
    with driver.session() as session:
        if code_graph:
            scope = f"code graph (graph_name={graph_name})"
            print(f"Deleting stage1 {scope} in batches of {batch_size}...")
            while True:
                deleted = session.execute_write(_delete_code_graph_relationships_batch, batch_size, graph_name)
                if deleted == 0:
                    break
                total_rels += deleted
                print(f"  Deleted {deleted} relationships (total: {total_rels})")
            while True:
                deleted = session.execute_write(_delete_code_graph_nodes_batch, batch_size, graph_name)
                if deleted == 0:
                    break
                total_nodes += deleted
                print(f"  Deleted {deleted} nodes (total: {total_nodes})")
        elif config_graph:
            scope = f"config graph (graph_name={graph_name})"
            print(f"Deleting stage2 {scope} in batches of {batch_size}...")
            while True:
                deleted = session.execute_write(_delete_config_graph_relationships_batch, batch_size, graph_name)
                if deleted == 0:
                    break
                total_rels += deleted
                print(f"  Deleted {deleted} relationships (total: {total_rels})")
            while True:
                deleted = session.execute_write(_delete_config_graph_nodes_batch, batch_size, graph_name)
                if deleted == 0:
                    break
                total_nodes += deleted
                print(f"  Deleted {deleted} nodes (total: {total_nodes})")
        else:
            scope = f"graph_name = '{graph_name}'" if graph_name else "entire database"
            if not nodes_only:
                print(f"Deleting relationships ({scope}) in batches of {batch_size}...")
                while True:
                    deleted = session.execute_write(_delete_relationships_batch, batch_size, graph_name)
                    if deleted == 0:
                        break
                    total_rels += deleted
                    print(f"  Deleted {deleted} relationships (total: {total_rels})")
                if edges_only:
                    driver.close()
                    print(f"Done (edges only). Total relationships deleted: {total_rels}")
                    return total_rels, 0
            if nodes_only:
                rel_count = session.execute_read(_count_relationships, graph_name)
                if rel_count > 0:
                    print(f"Error: --nodes-only is not allowed while relationships exist ({rel_count} found). Delete edges first (run without -n, or use -e then -n).")
                    driver.close()
                    sys.exit(1)
            print(f"Deleting nodes ({scope}) in batches of {batch_size}...")
            while True:
                deleted = session.execute_write(_delete_nodes_batch, batch_size, graph_name)
                if deleted == 0:
                    break
                total_nodes += deleted
                print(f"  Deleted {deleted} nodes (total: {total_nodes})")
    driver.close()
    print(f"Done. Total relationships deleted: {total_rels}, nodes deleted: {total_nodes}")
    return total_rels, total_nodes


def main():
    graph_name = (os.environ.get("NEO4J_DATABASE") or "").strip()
    batch_size = DEFAULT_BATCH_SIZE
    edges_only = False
    nodes_only = False
    code_graph = False
    config_graph = False
    drop_indexes = False
    recreate_database = False
    database_name = "neo4j"
    i = 1
    while i < len(sys.argv):
        if sys.argv[i] in ("-d", "--graph-name") and i + 1 < len(sys.argv):
            graph_name = sys.argv[i + 1].strip()
            i += 2
            continue
        if sys.argv[i] in ("-b", "--batch-size") and i + 1 < len(sys.argv):
            try:
                batch_size = int(sys.argv[i + 1])
            except ValueError:
                batch_size = DEFAULT_BATCH_SIZE
            i += 2
            continue
        if sys.argv[i] in ("-e", "--edges-only"):
            edges_only = True
            i += 1
            continue
        if sys.argv[i] in ("-n", "--nodes-only"):
            nodes_only = True
            i += 1
            continue
        if sys.argv[i] in ("-c", "--code-graph"):
            code_graph = True
            i += 1
            continue
        if sys.argv[i] in ("-g", "--config-graph"):
            config_graph = True
            i += 1
            continue
        if sys.argv[i] in ("-i", "--drop-indexes"):
            drop_indexes = True
            i += 1
            continue
        if sys.argv[i] in ("-r", "--recreate-database"):
            recreate_database = True
            if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("-"):
                database_name = sys.argv[i + 1].strip()
                i += 2
            else:
                i += 1
            continue
        if sys.argv[i] in ("-a", "--all"):
            edges_only = False
            nodes_only = False
            code_graph = False
            config_graph = False
            i += 1
            continue
        i += 1
    if sum([edges_only, nodes_only, code_graph, config_graph]) > 1:
        print("Error: use only one of --edges-only, --nodes-only, --code-graph, --config-graph (or none for full wipe).")
        sys.exit(1)
    if recreate_database and (drop_indexes or code_graph or config_graph or edges_only or nodes_only):
        print("Error: --recreate-database cannot be combined with other scope options.")
        sys.exit(1)
    delete_all_graph(
        graph_name=graph_name if graph_name else None,
        batch_size=batch_size,
        edges_only=edges_only,
        nodes_only=nodes_only,
        code_graph=code_graph,
        config_graph=config_graph,
        drop_indexes=drop_indexes,
        recreate_database=recreate_database,
        database_name=database_name,
    )


if __name__ == "__main__":
    main()
