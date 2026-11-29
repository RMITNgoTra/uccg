import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pipeline.stage1_config_parser.pipeline import ConfigParserPipeline
from pipeline.stage2_code_parser.pipeline import CodeParserPipeline
from pipeline.stage2_code_parser.steps import step5_extract_nodes

try:
    from neo4j import GraphDatabase
except ImportError:
    GraphDatabase = None


def _pipeline_output_dir():
    return Path(__file__).resolve().parent / "output"


def _dir_size_bytes(path):
    total = 0
    p = Path(path)
    if not p.is_dir():
        return 0
    for f in p.rglob("*"):
        if f.is_file():
            try:
                total += f.stat().st_size
            except OSError:
                pass
    return total


def _bytes_to_human(b):
    if b is None:
        return None
    b = float(b)
    return {
        "bytes": int(b),
        "mb": round(b / (1024**2), 3),
        "gb": round(b / (1024**3), 6),
    }


def _parse_jmx_total_store_bytes(attributes):
    if attributes is None:
        return None
    if isinstance(attributes, dict):
        for k, v in attributes.items():
            if "TotalStoreSize" in str(k) or str(k).endswith("TotalStoreSize"):
                if isinstance(v, dict) and "value" in v:
                    try:
                        return int(v["value"])
                    except (TypeError, ValueError):
                        pass
                try:
                    return int(v)
                except (TypeError, ValueError):
                    pass
    if isinstance(attributes, (list, tuple)):
        for item in attributes:
            if isinstance(item, dict):
                name = item.get("name") or item.get("key")
                val = item.get("value")
                if name and "TotalStoreSize" in str(name) and val is not None:
                    try:
                        return int(val)
                    except (TypeError, ValueError):
                        pass
    return None


def _neo4j_storage_estimate(driver, database):
    out = {"source": None, "note": None}
    try:
        with driver.session(database=database) as session:
            rec = session.run(
                "CALL dbms.queryJmx('org.neo4j:instance=kernel#0,name=Store sizes') YIELD attributes RETURN attributes AS attrs"
            ).single()
            if rec:
                b = _parse_jmx_total_store_bytes(rec.get("attrs"))
                if b is not None:
                    out["source"] = "jmx_store_sizes"
                    out["total_store_bytes"] = b
                    out["human"] = _bytes_to_human(b)
                    out["note"] = (
                        "JMX TotalStoreSize is the entire Neo4j database volume on this instance, "
                        "not per logical graph_name."
                    )
                    return out
    except Exception as e:
        out["jmx_error"] = str(e)
    data_root = (os.environ.get("NEO4J_DATA") or "").strip()
    if data_root:
        candidates = [
            Path(data_root) / "databases" / database,
            Path(data_root) / database,
        ]
        for path in candidates:
            if path.is_dir():
                b = _dir_size_bytes(path)
                out["source"] = "filesystem"
                out["path"] = str(path)
                out["total_store_bytes"] = b
                out["human"] = _bytes_to_human(b)
                out["note"] = (
                    "Sum of file sizes under the database directory; approximate. "
                    "Multiple logical graphs (graph_name) share one Neo4j database."
                )
                return out
    out["note"] = (
        "Storage size unavailable (JMX failed and NEO4J_DATA not set or no databases/<name> dir). "
        "Set NEO4J_DATA to your Neo4j data directory to enable filesystem size."
    )
    return out


def _neo4j_components(driver, database):
    info = {}
    try:
        with driver.session(database=database) as session:
            rec = session.run(
                "CALL dbms.components() YIELD name, versions, edition "
                "RETURN name, versions[0] AS version, edition"
            ).single()
            if rec:
                info["component_name"] = rec.get("name")
                info["version"] = rec.get("version")
                info["edition"] = rec.get("edition")
    except Exception as e:
        info["error"] = str(e)
    try:
        import neo4j as _nj

        info["neo4j_python_driver_version"] = getattr(_nj, "__version__", None)
    except Exception:
        pass
    return info


def _neo4j_graph_counts(driver, database, graph_name):
    out = {
        "nodes_by_label": {},
        "total_nodes": 0,
        "relationships_by_type": {},
        "total_relationships": 0,
    }
    with driver.session(database=database) as session:
        for rec in session.run(
            """
            MATCH (n) WHERE n.graph_name = $g
            WITH head(labels(n)) AS label, count(*) AS c
            RETURN label, c ORDER BY label
            """,
            g=graph_name,
        ):
            label = rec["label"] or "__NO_LABEL__"
            c = int(rec["c"])
            out["nodes_by_label"][label] = c
            out["total_nodes"] += c
        for rec in session.run(
            """
            MATCH (a)-[r]->(b) WHERE a.graph_name = $g AND b.graph_name = $g
            RETURN type(r) AS t, count(*) AS c ORDER BY t
            """,
            g=graph_name,
        ):
            t = rec["t"] or "__UNKNOWN__"
            c = int(rec["c"])
            out["relationships_by_type"][t] = c
            out["total_relationships"] += c
    return out


def _memory_code_node_counts(semantic_nodes):
    if not isinstance(semantic_nodes, dict):
        return {}
    return {
        "Function": len(semantic_nodes.get("functions") or []),
        "Variable": len(semantic_nodes.get("variables") or []),
        "Operation": len(semantic_nodes.get("operations") or []),
        "Statement": len(semantic_nodes.get("statements") or []),
        "ConfigBranch": len(semantic_nodes.get("config_branches") or []),
    }


def _memory_config_node_counts(config_nodes):
    if not isinstance(config_nodes, dict):
        return {}
    return {
        "ConfigParam": len(config_nodes.get("config_param_nodes") or []),
        "ConfigChoice": len(config_nodes.get("config_choice_nodes") or []),
        "ConfigMenu": len(config_nodes.get("config_menu_nodes") or []),
    }


def _memory_config_edge_counts(config_edges):
    if not isinstance(config_edges, dict):
        return {}
    out = {}
    for k in ("DEPENDS_ON", "SELECTS", "IN_CHOICE", "IN_MENU"):
        v = config_edges.get(k)
        out[k] = len(v) if isinstance(v, list) else 0
    out["total"] = sum(out.values())
    return out


def _memory_code_edge_counts(step6_meta):
    if not isinstance(step6_meta, dict):
        return {}
    out = {}
    for k, v in step6_meta.items():
        if not k.startswith("total_"):
            continue
        if k == "total_edges":
            out["total_edges"] = v
            continue
        name = k.replace("total_", "", 1)
        if isinstance(v, (int, float)):
            out[name] = int(v)
    return out


def _kconfig_parse_summary(parsed):
    if not isinstance(parsed, dict):
        return {}
    return {
        "parameters": len(parsed.get("parameters") or []),
        "choices": len(parsed.get("choices") or []),
        "menus": len(parsed.get("menus") or []),
    }


def _source_revision(source_code_path):
    """Record which commit the graph was built from.

    Node counts alone do not identify a tree, and the same pipeline run against
    two checkouts of the same project produces summaries that look alike. Without
    the revision a reported number cannot be reproduced or even matched to the
    code it describes.
    """
    import subprocess

    try:
        root = subprocess.run(
            ["git", "-C", source_code_path, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=10,
        )
        if root.returncode != 0:
            return {"available": False, "reason": "not a git checkout"}
        info = {"available": True, "toplevel": root.stdout.strip()}
        for key, args in (
            ("commit", ["rev-parse", "HEAD"]),
            ("describe", ["describe", "--tags", "--always"]),
            ("committed_at", ["log", "-1", "--format=%cI"]),
        ):
            out = subprocess.run(
                ["git", "-C", source_code_path] + args,
                capture_output=True, text=True, timeout=10,
            )
            info[key] = out.stdout.strip() if out.returncode == 0 else None
        dirty = subprocess.run(
            ["git", "-C", source_code_path, "status", "--porcelain"],
            capture_output=True, text=True, timeout=30,
        )
        info["dirty"] = bool(dirty.stdout.strip()) if dirty.returncode == 0 else None
        return info
    except (OSError, subprocess.SubprocessError):
        return {"available": False, "reason": "git unavailable"}


def _write_pipeline_summary_file(
    output_dir,
    graph_name,
    source_code_path,
    config_root_path,
    timing,
    result1,
    config_nodes,
    config_edges,
    semantic_nodes,
    step6_edges_meta,
    config_lookup_len,
    neo4j_uri,
    neo4j_user,
    neo4j_password,
    neo4j_database,
):
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    out_path = Path(output_dir) / f"{ts}_{graph_name}_pipeline_summary.json"

    memory_nodes_code = _memory_code_node_counts(semantic_nodes)
    memory_nodes_config = _memory_config_node_counts(config_nodes)
    memory_edges_config = _memory_config_edge_counts(config_edges)
    memory_edges_code = _memory_code_edge_counts(step6_edges_meta)

    total_mem_nodes = sum(memory_nodes_code.values()) + sum(memory_nodes_config.values())

    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "graph_name": graph_name,
        "paths": {
            "source_code": os.path.abspath(source_code_path),
            "config_root": os.path.abspath(config_root_path),
        },
        "source_revision": _source_revision(source_code_path),
        "timing_seconds": timing,
        "kconfig_parse": _kconfig_parse_summary(result1),
        "config_lookup_parameter_count": config_lookup_len,
        "nodes": {
            "in_memory_before_neo4j": {
                "code_by_label": memory_nodes_code,
                "config_by_label": memory_nodes_config,
                "total": total_mem_nodes,
            },
            "neo4j": None,
        },
        "edges": {
            "in_memory_before_neo4j": {
                "code_by_type": memory_edges_code,
                "config_by_type": memory_edges_config,
            },
            "neo4j": None,
        },
        "neo4j_server": None,
        "neo4j_storage": None,
    }

    if not GraphDatabase or not neo4j_database:
        payload["neo4j_server"] = {"skipped": True, "reason": "neo4j driver missing or no database name"}
        payload["nodes"]["neo4j"] = {"skipped": True}
        payload["edges"]["neo4j"] = {"skipped": True}
        payload["neo4j_storage"] = {"skipped": True}
    else:
        uri = neo4j_uri or os.environ.get("NEO4J_URI") or "bolt://localhost:7687"
        user = neo4j_user or os.environ.get("NEO4J_USER") or "neo4j"
        password = neo4j_password if neo4j_password is not None else os.environ.get("NEO4J_PASSWORD")
        if password is None:
            password = "12345678"
        try:
            driver = GraphDatabase.driver(uri, auth=(user, password))
            driver.verify_connectivity()
            payload["neo4j_server"] = _neo4j_components(driver, neo4j_database)
            payload["neo4j_storage"] = _neo4j_storage_estimate(driver, neo4j_database)
            gc = _neo4j_graph_counts(driver, neo4j_database, graph_name)
            payload["nodes"]["neo4j"] = {
                "by_label": gc.get("nodes_by_label", {}),
                "total_nodes": gc.get("total_nodes", 0),
            }
            payload["edges"]["neo4j"] = {
                "by_type": gc.get("relationships_by_type", {}),
                "total_relationships": gc.get("total_relationships", 0),
            }
            driver.close()
        except Exception as e:
            payload["neo4j_server"] = {"error": str(e)}
            payload["nodes"]["neo4j"] = {"error": str(e)}
            payload["edges"]["neo4j"] = {"error": str(e)}
            payload["neo4j_storage"] = {"error": str(e)}

    payload["summary_file"] = str(out_path.resolve())
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    print(f"Pipeline summary written to: {out_path}")
    return payload


def _clear_neo4j_graph(uri, user, password, graph_name):
    if not GraphDatabase or not graph_name:
        return
    driver = GraphDatabase.driver(
        uri or "bolt://localhost:7687",
        auth=(user or "neo4j", password or "12345678"),
    )
    try:
        with driver.session() as session:
            session.run("MATCH (n) WHERE n.graph_name = $g DETACH DELETE n", g=graph_name)
    finally:
        driver.close()


class ProcessingPipeline:
    def __init__(
        self,
        neo4j_uri=None,
        neo4j_user=None,
        neo4j_password=None,
        graph_name=None,
        output_dir=None,
    ):
        self.neo4j_uri = neo4j_uri
        self.neo4j_user = neo4j_user
        self.neo4j_password = neo4j_password
        self.graph_name = (graph_name or os.environ.get("NEO4J_DATABASE") or "").strip() or None
        self.output_dir = (Path(output_dir) if output_dir else _pipeline_output_dir()).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.stage1 = ConfigParserPipeline(output_dir=str(self.output_dir))
        self.stage2 = CodeParserPipeline(output_dir=str(self.output_dir))

    def _run_neo4j_insert(
        self,
        semantic_nodes,
        edges,
        config_nodes,
        config_edges,
        graph_name,
        pipeline_out,
        create_indexes,
        run_label,
    ):
        t1 = time.perf_counter()
        print(f"  [{run_label}] Stage 1 (config) step4 (Neo4j + indexes={create_indexes})...")
        self.stage1.run_step4(
            config_nodes=config_nodes,
            config_edges=config_edges,
            graph_name=graph_name,
            create_indexes=create_indexes,
        )
        t1_elapsed = time.perf_counter() - t1
        print(f"  [{run_label}] Stage 1 (config) step4 completed. ({t1_elapsed:.2f}s)")

        t2 = time.perf_counter()
        print(f"  [{run_label}] Stage 2 (code) step6 (Neo4j + indexes={create_indexes})...")
        self.stage2.run_step6(
            semantic_nodes=semantic_nodes,
            edges=edges,
            insert_nodes=True,
            insert_edges=True,
            create_indexes=create_indexes,
            neo4j_uri=self.neo4j_uri,
            neo4j_user=self.neo4j_user,
            neo4j_password=self.neo4j_password,
            neo4j_database=graph_name,
            output_dir=pipeline_out,
            graph_name=graph_name,
        )
        t2_elapsed = time.perf_counter() - t2
        print(f"  [{run_label}] Stage 2 (code) step6 completed. ({t2_elapsed:.2f}s)")

        total = t1_elapsed + t2_elapsed
        return {
            "stage1_config_seconds": round(t1_elapsed, 2),
            "stage2_code_seconds": round(t2_elapsed, 2),
            "total_seconds": round(total, 2),
        }

    def run(
        self,
        source_code_path,
        config_root_path=None,
        graph_name=None,
        benchmark_indexes=False,
    ):
        graph_name = (graph_name or self.graph_name or "").strip()
        if not graph_name:
            graph_name = os.environ.get("NEO4J_DATABASE", "").strip()
        if not graph_name:
            raise ValueError(
                "graph_name required for full pipeline (config step4 + code step6). "
                "Set NEO4J_DATABASE or pass -d/--neo4j-database (e.g. -d zephyr)."
            )
        config_root = config_root_path or source_code_path
        pipeline_out = str(self.output_dir)

        print("--- Phase 1: Stage 1 (config) steps 1-3, then Stage 2 (code) steps 1-5 (no Neo4j write) ---")
        t_phase1_start = time.perf_counter()
        print("  Stage 1 (config) steps 1-3: parse Kconfig, create config nodes/edges...")
        t_s1 = time.perf_counter()
        result1 = self.stage1.run_step1(config_root, output_dir=pipeline_out, graph_name=graph_name)
        result2 = self.stage1.run_step2(parsed_config=result1, output_dir=pipeline_out, graph_name=graph_name)
        result3 = self.stage1.run_step3(config_nodes=result2, output_dir=pipeline_out, graph_name=graph_name)
        config_nodes, config_edges = result2, result3
        config_lookup = self.stage1.get_config_lookup()
        t_stage1 = time.perf_counter() - t_s1
        print(f"  config_lookup: {len(config_lookup)} params (AFFECTS/CONTROLS in code stage)")
        print("  Stage 2 (code) steps 1-5: scan source, parse, extract nodes, create edges (with cross-edges)...")
        # node paths are relative to this tree, and arm extents are read back
        # from it; pin it rather than let the extractor guess
        step5_extract_nodes.set_source_root(source_code_path)
        t_s2 = time.perf_counter()
        semantic_nodes, edges = self.stage2.run_steps_1_to_5(
            source_code_path,
            output_dir=pipeline_out,
            graph_name=graph_name,
            config_lookup=config_lookup,
        )
        t_stage2 = time.perf_counter() - t_s2
        t_phase1 = time.perf_counter() - t_phase1_start
        print(f"  Phase 1 completed. ({t_phase1:.2f}s)")

        if benchmark_indexes:
            print("--- Run 1: WITHOUT indexes (config step4 + code step6) ---")
            without_indexes = self._run_neo4j_insert(
                semantic_nodes,
                edges,
                config_nodes,
                config_edges,
                graph_name,
                pipeline_out,
                create_indexes=False,
                run_label="without_indexes",
            )

            print("Clearing Neo4j graph for Run 2...")
            _clear_neo4j_graph(self.neo4j_uri, self.neo4j_user, self.neo4j_password, graph_name)

            print("--- Run 2: WITH indexes (config step4 + code step6) ---")
            with_indexes = self._run_neo4j_insert(
                semantic_nodes,
                edges,
                config_nodes,
                config_edges,
                graph_name,
                pipeline_out,
                create_indexes=True,
                run_label="with_indexes",
            )
            timing = {
                "phase1_stage1_config_steps_1_to_3": round(t_stage1, 2),
                "phase1_stage2_code_steps_1_to_5": round(t_stage2, 2),
                "phase1_total": round(t_phase1, 2),
                "neo4j_without_indexes": without_indexes,
                "neo4j_with_indexes": with_indexes,
                "neo4j_both_runs_total_seconds": round(
                    without_indexes["total_seconds"] + with_indexes["total_seconds"], 2
                ),
                "pipeline_total_including_benchmark_both_neo4j_runs": round(
                    t_phase1 + without_indexes["total_seconds"] + with_indexes["total_seconds"], 2
                ),
            }
            summary_payload = _write_pipeline_summary_file(
                pipeline_out,
                graph_name,
                source_code_path,
                config_root,
                timing,
                result1,
                config_nodes,
                config_edges,
                semantic_nodes,
                edges,
                len(config_lookup),
                self.neo4j_uri,
                self.neo4j_user,
                self.neo4j_password,
                graph_name,
            )
            stats = {
                "graph_name": graph_name,
                "neo4j_database": graph_name,
                "generated_at": datetime.now().isoformat(timespec="seconds"),
                "with_indexes": with_indexes,
                "without_indexes": without_indexes,
                "summary": {
                    "with_indexes_total_seconds": with_indexes["total_seconds"],
                    "without_indexes_total_seconds": without_indexes["total_seconds"],
                    "difference_seconds": round(without_indexes["total_seconds"] - with_indexes["total_seconds"], 2),
                },
                "pipeline_summary_file": summary_payload.get("summary_file"),
            }
            out_path = self.output_dir / f"{datetime.now().strftime('%Y%m%d_%H%M')}_{graph_name}_pipeline_index_timing_with_without_indexes.json"
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(stats, f, indent=2, ensure_ascii=False)
            print(f"Index timing summary written to: {out_path}")

            total_with = with_indexes["total_seconds"]
            total_without = without_indexes["total_seconds"]
            print(f"Full pipeline completed. With indexes: {total_with:.2f}s | Without indexes: {total_without:.2f}s | Difference: {total_without - total_with:.2f}s")
            return stats

        print("--- Run: config step4 + code step6 (with indexes) ---")
        single = self._run_neo4j_insert(
            semantic_nodes,
            edges,
            config_nodes,
            config_edges,
            graph_name,
            pipeline_out,
            create_indexes=True,
            run_label="main",
        )
        timing = {
            "phase1_stage1_config_steps_1_to_3": round(t_stage1, 2),
            "phase1_stage2_code_steps_1_to_5": round(t_stage2, 2),
            "phase1_total": round(t_phase1, 2),
            "neo4j_stage1_config_step4": single["stage1_config_seconds"],
            "neo4j_stage2_code_step6": single["stage2_code_seconds"],
            "neo4j_total": single["total_seconds"],
            "pipeline_total": round(t_phase1 + single["total_seconds"], 2),
        }
        summary_payload = _write_pipeline_summary_file(
            pipeline_out,
            graph_name,
            source_code_path,
            config_root,
            timing,
            result1,
            config_nodes,
            config_edges,
            semantic_nodes,
            edges,
            len(config_lookup),
            self.neo4j_uri,
            self.neo4j_user,
            self.neo4j_password,
            graph_name,
        )
        print(f"Full pipeline completed. ({single['total_seconds']:.2f}s)")
        return {"graph_name": graph_name, "run": single, "pipeline_summary": summary_payload}


def _parse_argv(argv):
    out = {"source_code_path": None, "config_root_path": None, "graph_name": None, "benchmark_indexes": False}
    skip_next = False
    for i, a in enumerate(argv):
        if skip_next:
            skip_next = False
            continue
        if a in ("--neo4j-database", "-d") and i + 1 < len(argv):
            out["graph_name"] = argv[i + 1].strip()
            skip_next = True
            continue
        if a in ("--benchmark", "--benchmark-indexes", "-b"):
            out["benchmark_indexes"] = True
            continue
    rest = [a for i, a in enumerate(argv) if not (i > 0 and argv[i - 1] in ("-d", "--neo4j-database")) and a not in ("-d", "--neo4j-database", "-b", "--benchmark", "--benchmark-indexes")]
    if rest:
        out["source_code_path"] = rest[0]
    if len(rest) >= 2:
        out["config_root_path"] = rest[1]
    if not out["graph_name"]:
        out["graph_name"] = (os.environ.get("NEO4J_DATABASE") or "").strip()
    return out


if __name__ == "__main__":
    args = _parse_argv(sys.argv[1:])
    if not args["source_code_path"]:
        print("Usage: python -m pipeline.main <source_code_path> [config_root_path] [-d graph_name] [-b|--benchmark]")
        print("       graph_name can also be set via NEO4J_DATABASE.")
        print("       -b/--benchmark: run twice (without/with indexes) and compare timing.")
        print("Example: python -m pipeline.main zephyr -d zephyr")
        sys.exit(1)
    if not args["graph_name"]:
        print("Error: graph_name required. Set NEO4J_DATABASE or pass -d <graph_name> (e.g. -d zephyr).")
        sys.exit(1)

    pipeline = ProcessingPipeline(graph_name=args["graph_name"])
    pipeline.run(
        source_code_path=args["source_code_path"],
        config_root_path=args["config_root_path"],
        graph_name=args["graph_name"],
        benchmark_indexes=args["benchmark_indexes"],
    )
