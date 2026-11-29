import os
import sys
import time
from pathlib import Path

_current_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(_current_dir))

try:
    from .steps import step1_parse_kconfig, step2_create_config_nodes, step3_create_config_edges, step4_build_database
except ImportError:
    from steps import step1_parse_kconfig, step2_create_config_nodes, step3_create_config_edges, step4_build_database


class ConfigParserPipeline:
    def __init__(self, output_dir=None):
        self.output_dir = output_dir
        self._last_config_nodes_result = None

    def process(self, config_files_path):
        dependency_graph = self._transform_to_dependency_graph(config_files_path)
        return dependency_graph

    def _transform_to_dependency_graph(self, config_files_path):
        pass

    def run_step1(self, config_root_path, config_files=None, output_dir=None, graph_name=None):
        out = output_dir or self.output_dir
        return step1_parse_kconfig.run_step1(config_root_path, config_files=config_files, output_dir=out, graph_name=graph_name)

    def run_step2(self, parsed_config=None, step1_output_file=None, output_dir=None, graph_name=None):
        if parsed_config is None and step1_output_file:
            import json
            with open(step1_output_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            parsed_config = {k: data[k] for k in ("config_files", "parameters", "choices", "menus", "select_relations") if k in data}
        if parsed_config is None:
            raise ValueError("Provide parsed_config or step1_output_file")
        out = output_dir or self.output_dir
        result = step2_create_config_nodes.run_step2(parsed_config, output_dir=out, graph_name=graph_name)
        self._last_config_nodes_result = result
        return result

    def run_step3(self, config_nodes=None, step2_output_file=None, output_dir=None, graph_name=None):
        if config_nodes is None and step2_output_file:
            import json
            with open(step2_output_file, "r", encoding="utf-8") as f:
                config_nodes = json.load(f)
        if config_nodes is None:
            raise ValueError("Provide config_nodes or step2_output_file")
        out = output_dir or self.output_dir
        return step3_create_config_edges.run_step3(config_nodes, output_dir=out, graph_name=graph_name)

    def run_step4(self, config_nodes=None, config_edges=None, step2_output_file=None, step3_output_file=None, graph_name=None, create_indexes=True):
        if config_nodes is None and step2_output_file:
            import json
            with open(step2_output_file, "r", encoding="utf-8") as f:
                config_nodes = json.load(f)
        if config_edges is None and step3_output_file:
            import json
            with open(step3_output_file, "r", encoding="utf-8") as f:
                config_edges = json.load(f)
        if config_nodes is None:
            config_nodes = {}
        if config_edges is None:
            config_edges = {}
        return step4_build_database.run_step4(config_nodes, config_edges, graph_name=graph_name, create_indexes=create_indexes)

    def get_config_lookup(self):
        """
        Return config_lookup dict for Stage 2 (code parser).
        Must be called after run_step2(). Keys: CONFIG_* names. Values: node_id, value_type, default, is_affects_eligible.
        """
        if self._last_config_nodes_result is None:
            return {}
        nodes = self._last_config_nodes_result.get("config_param_nodes") or []
        lookup = {}
        for node in nodes:
            name = node.get("name")
            if not name:
                continue
            vt = (node.get("value_type") or "").lower()
            lookup[name] = {
                "node_id": node.get("id"),
                "value_type": node.get("value_type"),
                "default": node.get("default"),
                "is_affects_eligible": vt in ("int", "hex"),
            }
        return lookup


def _parse_neo4j_args(argv):
    out = {}
    i = 0
    while i < len(argv):
        if argv[i] in ("--neo4j-database", "-d") and i + 1 < len(argv):
            out["graph_name"] = argv[i + 1].strip()
            i += 2
            continue
        i += 1
    return out


def _require_graph_name_for_step4_or_full(neo4j_args):
    db = (neo4j_args.get("graph_name") or os.environ.get("NEO4J_DATABASE") or "").strip()
    if not db:
        print("Error: step4 and full require graph_name. Set NEO4J_DATABASE or pass --neo4j-database (e.g. -d zephyr)")
        sys.exit(1)
    return db


if __name__ == "__main__":
    pipeline = ConfigParserPipeline()
    _neo4j = _parse_neo4j_args(sys.argv)
    if len(sys.argv) < 2:
        print("Usage (Stage 2 - Config parser):")
        print("  python pipeline.py full <config_root_path> [graph_name]   # or use -d graph_name / NEO4J_DATABASE")
        print("  python pipeline.py step1 <config_root_path>   # config_root_path required")
        print("  python pipeline.py step2 [step1_output_file]")
        print("  python pipeline.py step3 [step2_output_file]")
        print("  python pipeline.py step4 [step2_output_file] [step3_output_file]  # requires NEO4J_DATABASE or -d graph_name")
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "full":
        if len(sys.argv) < 3:
            print("Error: full requires config_root_path. Usage: python pipeline.py full <config_root_path> [graph_name]")
            sys.exit(1)
        config_root = sys.argv[2]
        if len(sys.argv) >= 4 and not sys.argv[3].startswith("-"):
            _neo4j["graph_name"] = sys.argv[3].strip()
        graph_name = _require_graph_name_for_step4_or_full(_neo4j)
        print(f"Stage 1 full pipeline (config root: {config_root}, graph_name: {graph_name})")
        t0 = time.perf_counter()
        t1 = time.perf_counter()
        result1 = pipeline.run_step1(config_root)
        elapsed1 = time.perf_counter() - t1
        print(f"Step 1.1 done in {elapsed1:.2f}s. Parameters: {len(result1.get('parameters', []))}, choices: {len(result1.get('choices', []))}, menus: {len(result1.get('menus', []))}.")
        t2 = time.perf_counter()
        result2 = pipeline.run_step2(parsed_config=result1)
        elapsed2 = time.perf_counter() - t2
        print(f"Step 1.2 done in {elapsed2:.2f}s.")
        t3 = time.perf_counter()
        result3 = pipeline.run_step3(config_nodes=result2)
        elapsed3 = time.perf_counter() - t3
        print(f"Step 1.3 done in {elapsed3:.2f}s.")
        t4 = time.perf_counter()
        result4 = pipeline.run_step4(config_nodes=result2, config_edges=result3, graph_name=graph_name)
        elapsed4 = time.perf_counter() - t4
        print(f"Step 1.4 done in {elapsed4:.2f}s.")
        elapsed = time.perf_counter() - t0
        print(f"Stage 1 full pipeline completed. Total time: {elapsed:.2f}s ({int(elapsed // 60)}m {int(elapsed % 60)}s)")
    elif cmd == "step1":
        if len(sys.argv) < 3:
            print("Error: step1 requires config_root_path. Usage: python pipeline.py step1 <config_root_path>")
            sys.exit(1)
        config_root = sys.argv[2]
        print(f"Using config root: {config_root}")
        t1 = time.perf_counter()
        result = pipeline.run_step1(config_root)
        elapsed1 = time.perf_counter() - t1
        print(f"Step 1.1 completed in {elapsed1:.2f}s. Parameters: {len(result.get('parameters', []))}, choices: {len(result.get('choices', []))}, menus: {len(result.get('menus', []))}.")
    elif cmd == "step2":
        step1_file = sys.argv[2] if len(sys.argv) >= 3 else None
        if step1_file is None:
            out_dir = _current_dir / "output"
            if out_dir.exists():
                import glob
                files = sorted(glob.glob(str(out_dir / "*_stage1_step1_output.json")), key=lambda p: Path(p).stat().st_mtime, reverse=True)
                if files:
                    step1_file = files[0]
                    print(f"Using latest step1 output: {step1_file}")
            if step1_file is None:
                print("Error: no step1 output found. Run step1 first or pass step1_output_file.")
                sys.exit(1)
        t2 = time.perf_counter()
        result = pipeline.run_step2(step1_output_file=step1_file)
        elapsed2 = time.perf_counter() - t2
        print(f"Step 1.2 completed in {elapsed2:.2f}s.")
    elif cmd == "step3":
        step2_file = sys.argv[2] if len(sys.argv) >= 3 else None
        if step2_file is None:
            out_dir = _current_dir / "output"
            if out_dir.exists():
                import glob
                step2_list = sorted(glob.glob(str(out_dir / "*_stage1_step2_output.json")), key=lambda p: Path(p).stat().st_mtime, reverse=True)
                if step2_list:
                    step2_file = step2_list[0]
                    print(f"Using latest step2 output: {step2_file}")
            if step2_file is None:
                print("Error: no step2 output found. Run step2 first or pass step2_output_file.")
                sys.exit(1)
        t3 = time.perf_counter()
        result = pipeline.run_step3(step2_output_file=step2_file)
        elapsed3 = time.perf_counter() - t3
        print(f"Step 1.3 completed in {elapsed3:.2f}s.")
    elif cmd == "step4":
        step2_file = sys.argv[2] if len(sys.argv) >= 3 else None
        step3_file = sys.argv[3] if len(sys.argv) >= 4 else None
        if step2_file is None or step3_file is None:
            out_dir = _current_dir / "output"
            if out_dir.exists():
                import glob
                step2_list = sorted(glob.glob(str(out_dir / "*_stage1_step2_output.json")), key=lambda p: Path(p).stat().st_mtime, reverse=True)
                step3_list = sorted(glob.glob(str(out_dir / "*_stage1_step3_output.json")), key=lambda p: Path(p).stat().st_mtime, reverse=True)
                if step2_file is None and step2_list:
                    step2_file = step2_list[0]
                    print(f"Using latest step2 output: {step2_file}")
                if step3_file is None and step3_list:
                    step3_file = step3_list[0]
                    print(f"Using latest step3 output: {step3_file}")
            if step2_file is None or step3_file is None:
                print("Error: step2 and step3 output files required. Run step2 and step3 first or pass paths.")
                sys.exit(1)
        graph_name = _require_graph_name_for_step4_or_full(_neo4j)
        t4 = time.perf_counter()
        result = pipeline.run_step4(step2_output_file=step2_file, step3_output_file=step3_file, graph_name=graph_name)
        elapsed4 = time.perf_counter() - t4
        print(f"Step 1.4 completed in {elapsed4:.2f}s.")
    elif cmd not in ("step1", "step2", "step3", "step4"):
        print(f"Unknown command: {cmd}")
        sys.exit(1)
