import json
import os
import sys
from pathlib import Path

current_dir = Path(__file__).parent
sys.path.insert(0, str(current_dir))
sys.path.insert(0, str(current_dir.parent.parent))

from utils import find_latest_output, load_step_output
from steps import step1_input_validation, step2_preprocessing, step3_preprocessor_light, step4_parse_ast
from steps import step5_extract_nodes, step6_create_edges, step7_build_database


class CodeParserPipeline:
    def __init__(self, output_dir=None):
        self.output_dir = output_dir

    def process(self, source_code_path, neo4j_uri=None, neo4j_user=None, neo4j_password=None, neo4j_database=None, output_dir=None, graph_name=None, create_indexes=True):
        out = output_dir or self.output_dir
        semantic_graph = self._transform_to_semantic_graph(
            source_code_path,
            neo4j_uri=neo4j_uri,
            neo4j_user=neo4j_user,
            neo4j_password=neo4j_password,
            neo4j_database=neo4j_database,
            output_dir=out,
            graph_name=graph_name,
            create_indexes=create_indexes,
        )
        return semantic_graph

    def run_step1(self, source_code_path):
        return step1_input_validation.run_step1(source_code_path)

    def run_step2(self, validated_input=None, step1_output_file=None):
        if validated_input is None:
            if step1_output_file is None:
                step1_output_file = find_latest_output('stage2_step1')
                if step1_output_file:
                    print(f"Using latest step1 output: {step1_output_file}")
                else:
                    raise ValueError("No step1 output file found. Please run step1 first or provide step1_output_file")
            validated_input = load_step_output(step1_output_file)
        return step2_preprocessing.run_step2(validated_input)

    def run_step2b(self, cleaned_code=None, step2_output_file=None, output_dir=None, graph_name=None):
        out = output_dir or self.output_dir
        if cleaned_code is None:
            if step2_output_file is None:
                step2_output_file = find_latest_output('stage2_step2', out or 'output')
                if step2_output_file:
                    print(f"Using latest step2 output: {step2_output_file}")
                else:
                    raise ValueError("No step2 output file found. Please run step2 first or provide step2_output_file")
            cleaned_code = load_step_output(step2_output_file)
        preprocessed_files, macro_call_wrappers = step3_preprocessor_light.run_preprocessor_light(
            cleaned_code,
            output_dir=out,
            graph_name=graph_name,
        )
        return preprocessed_files, macro_call_wrappers

    def run_step3(self, cleaned_code=None, step2_output_file=None, limit_files=None, max_files_to_save=3, output_dir=None, graph_name=None):
        out = output_dir or self.output_dir
        preprocessed_files, _macro_wrappers = self.run_step2b(
            cleaned_code=cleaned_code,
            step2_output_file=step2_output_file,
            output_dir=out,
            graph_name=graph_name,
        )
        return step4_parse_ast.run_step4(
            preprocessed_files,
            limit_files=limit_files,
            max_files_to_save=max_files_to_save,
            output_dir=out,
            graph_name=graph_name,
        )

    def run_step34(self, cleaned_code=None, step2_output_file=None, limit_files=None, max_samples_to_save=3, operation_types_file=None, output_dir=None, graph_name=None):
        """Run step3 + step4 in one pass: parse each file, feed AST to step4, discard AST (saves memory). Step3 saves only report + a few sample files; step4 saves full output."""
        out = output_dir or self.output_dir
        preprocessed_files, macro_call_wrappers = self.run_step2b(
            cleaned_code=cleaned_code,
            step2_output_file=step2_output_file,
            output_dir=out,
            graph_name=graph_name,
        )
        return step4_parse_ast.run_step4_and_step5(
            preprocessed_files,
            limit_files=limit_files,
            max_samples_to_save=max_samples_to_save,
            operation_types_file=operation_types_file,
            output_dir=out,
            graph_name=graph_name,
            macro_call_wrappers=macro_call_wrappers,
        )

    def run_step4(self, ast_tree=None, step3_output_file=None, limit_files=None, operation_types_file=None, macro_call_wrappers=None, output_dir=None, graph_name=None):
        out = output_dir or self.output_dir
        if ast_tree is None:
            if step3_output_file is None:
                step3_output_file = find_latest_output('stage2_step4', out or 'output')
                if step3_output_file:
                    print(f"Using latest step4 output: {step3_output_file}")
                else:
                    raise ValueError("No step4 output file found. Please run step4 first or provide step3_output_file")
            ast_tree = load_step_output(step3_output_file)
        if macro_call_wrappers is None:
            try:
                from utils import find_latest_output as _find
                import json

                step3_file = _find('stage2_step3', out or 'output')
                if step3_file:
                    with open(step3_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    macro_call_wrappers = data.get('macro_call_wrappers') or {}
            except Exception:
                macro_call_wrappers = macro_call_wrappers or {}
        return step5_extract_nodes.run_step5(ast_tree, limit_files=limit_files, operation_types_file=operation_types_file, macro_call_wrappers=macro_call_wrappers, output_dir=out, graph_name=graph_name)

    def run_step5(self, semantic_nodes=None, step4_output_file=None, config_lookup=None, macro_to_config=None, output_dir=None, graph_name=None):
        if semantic_nodes is None:
            if step4_output_file is None:
                step4_output_file = find_latest_output('stage2_step5')
                if step4_output_file:
                    print(f"Using latest step5 output: {step4_output_file}")
                else:
                    raise ValueError("No step5 output file found. Please run step5 first or provide step4_output_file")
            semantic_nodes = load_step_output(step4_output_file)
        out = output_dir or self.output_dir
        macro_defs_per_file = None
        macro_def_lines_per_file = None
        struct_field_configs_per_file = None
        struct_type_configs_per_file = None
        struct_type_deps_per_file = None
        struct_type_lines_per_file = None
        if macro_to_config is None:
            step2_file = find_latest_output('stage2_step2', out)
            if step2_file:
                with open(step2_file, 'r', encoding='utf-8') as f:
                    step2_data = json.load(f)
                macro_to_config = step2_data.get('macro_to_config', {})
                macro_defs_per_file = step2_data.get('macro_defs_per_file', {})
                macro_def_lines_per_file = step2_data.get('macro_def_lines_per_file', {})
                struct_field_configs_per_file = step2_data.get('struct_field_configs_per_file', {})
                struct_type_configs_per_file = step2_data.get('struct_type_configs_per_file', {})
                struct_type_deps_per_file = step2_data.get('struct_type_deps_per_file', {})
                struct_type_lines_per_file = step2_data.get('struct_type_lines_per_file', {})
            else:
                macro_to_config = {}
        if macro_defs_per_file is None:
            macro_defs_per_file = {}
        if macro_def_lines_per_file is None:
            macro_def_lines_per_file = {}
        if struct_field_configs_per_file is None:
            struct_field_configs_per_file = {}
        if struct_type_configs_per_file is None:
            struct_type_configs_per_file = {}
        if struct_type_deps_per_file is None:
            struct_type_deps_per_file = {}
        if struct_type_lines_per_file is None:
            struct_type_lines_per_file = {}
        return step6_create_edges.run_step6(
            semantic_nodes,
            output_dir=out,
            graph_name=graph_name,
            config_lookup=config_lookup or {},
            macro_to_config=macro_to_config,
            macro_defs_per_file=macro_defs_per_file,
            macro_def_lines_per_file=macro_def_lines_per_file,
            struct_field_configs_per_file=struct_field_configs_per_file,
            struct_type_configs_per_file=struct_type_configs_per_file,
            struct_type_deps_per_file=struct_type_deps_per_file,
            struct_type_lines_per_file=struct_type_lines_per_file,
        )

    def run_steps_1_to_5(self, source_code_path, output_dir=None, graph_name=None, config_lookup=None):
        out = output_dir or self.output_dir
        validated_input = step1_input_validation.run_step1(source_code_path, output_dir=out, graph_name=graph_name)
        cleaned_code, macro_to_config, macro_defs_per_file, macro_def_lines_per_file, struct_field_configs_per_file, struct_type_configs_per_file, struct_type_deps_per_file, struct_type_lines_per_file = step2_preprocessing.run_step2(validated_input, output_dir=out, graph_name=graph_name)
        preprocessed_files, macro_call_wrappers = step3_preprocessor_light.run_preprocessor_light(cleaned_code, output_dir=out, graph_name=graph_name)
        semantic_nodes = step4_parse_ast.run_step4_and_step5(
            preprocessed_files, max_samples_to_save=0, output_dir=out, graph_name=graph_name, macro_call_wrappers=macro_call_wrappers
        )
        edges = step6_create_edges.run_step6(
            semantic_nodes, output_dir=out, graph_name=graph_name, config_lookup=config_lookup or {}, macro_to_config=macro_to_config, macro_defs_per_file=macro_defs_per_file, macro_def_lines_per_file=macro_def_lines_per_file, struct_field_configs_per_file=struct_field_configs_per_file, struct_type_configs_per_file=struct_type_configs_per_file, struct_type_deps_per_file=struct_type_deps_per_file, struct_type_lines_per_file=struct_type_lines_per_file
        )
        return semantic_nodes, edges

    def run_step6(
        self,
        semantic_nodes=None,
        edges=None,
        step4_output_file=None,
        step5_output_file=None,
        insert_nodes=True,
        insert_edges=True,
        create_indexes=True,
        clear_db=False,
        clear_code_graph=False,
        incremental=False,
        neo4j_uri=None,
        neo4j_user=None,
        neo4j_password=None,
        neo4j_database=None,
        output_dir=None,
        graph_name=None,
    ):
        if insert_nodes and semantic_nodes is None:
            if step4_output_file is None:
                step4_output_file = find_latest_output('stage2_step5')
                if step4_output_file:
                    print(f"Using latest step5 output: {step4_output_file}")
                else:
                    raise ValueError("No step5 output file found. Please provide step4_output_file")
            semantic_nodes = load_step_output(step4_output_file)
        if insert_edges and edges is None:
            if step5_output_file is None:
                step5_output_file = find_latest_output('stage2_step6')
                if step5_output_file:
                    print(f"Using latest step6 output: {step5_output_file}")
                else:
                    raise ValueError("No step6 output file found. Please provide step5_output_file")
            edges = load_step_output(step5_output_file)
        if semantic_nodes is None:
            semantic_nodes = {}
        if edges is None:
            edges = {}
        out = output_dir or self.output_dir
        return step7_build_database.run_step7(
            semantic_nodes,
            edges,
            insert_nodes=insert_nodes,
            insert_edges=insert_edges,
            create_indexes=create_indexes,
            clear_db=clear_db,
            clear_code_graph=clear_code_graph,
            incremental=incremental,
            neo4j_uri=neo4j_uri,
            neo4j_user=neo4j_user,
            neo4j_password=neo4j_password,
            neo4j_database=neo4j_database,
            output_dir=out,
            graph_name=graph_name,
        )

    def _transform_to_semantic_graph(self, source_code_path, neo4j_uri=None, neo4j_user=None, neo4j_password=None, neo4j_database=None, output_dir=None, graph_name=None, create_indexes=True):
        validated_input = step1_input_validation.run_step1(source_code_path, output_dir=output_dir, graph_name=graph_name)
        cleaned_code, macro_to_config, macro_defs_per_file, macro_def_lines_per_file, struct_field_configs_per_file, struct_type_configs_per_file, struct_type_deps_per_file, struct_type_lines_per_file = step2_preprocessing.run_step2(validated_input, output_dir=output_dir, graph_name=graph_name)
        preprocessed_files, macro_call_wrappers = step3_preprocessor_light.run_preprocessor_light(cleaned_code, output_dir=output_dir, graph_name=graph_name)
        semantic_nodes = step4_parse_ast.run_step4_and_step5(
            preprocessed_files, max_samples_to_save=0, output_dir=output_dir, graph_name=graph_name, macro_call_wrappers=macro_call_wrappers
        )
        edges = step6_create_edges.run_step6(semantic_nodes, output_dir=output_dir, graph_name=graph_name, macro_to_config=macro_to_config, macro_defs_per_file=macro_defs_per_file, macro_def_lines_per_file=macro_def_lines_per_file, struct_field_configs_per_file=struct_field_configs_per_file, struct_type_configs_per_file=struct_type_configs_per_file, struct_type_deps_per_file=struct_type_deps_per_file, struct_type_lines_per_file=struct_type_lines_per_file)
        semantic_graph = step7_build_database.run_step7(
            semantic_nodes,
            edges,
            neo4j_uri=neo4j_uri,
            neo4j_user=neo4j_user,
            neo4j_password=neo4j_password,
            neo4j_database=neo4j_database,
            output_dir=output_dir,
            graph_name=graph_name,
            create_indexes=create_indexes,
        )
        return semantic_graph


if __name__ == '__main__':
    import sys
    
    pipeline = CodeParserPipeline()

    if len(sys.argv) < 2:
        print("Usage:")
        print("  python pipeline.py full <source_code_path>   # run step1 -> ... -> step6 (source path required)")
        print("  python pipeline.py step1 <source_code_path>  # source path required")
        print("  python pipeline.py step2 [step1_output_file]  # Uses latest step1 output if not specified")
        print("  python pipeline.py step3 [step2_output_file] [max_files_to_save]  # Saves only report + a few sample files (default 3)")
        print("  python pipeline.py step4 [step3_output_file]  # Uses latest step3 output if not specified")
        print("  python pipeline.py step34 [step2_output_file] [max_samples]  # Run step3+4 in one pass (saves memory), step4 writes full output")
        print("  python pipeline.py step5 [step4_output_file]  # Uses latest step4 output if not specified")
        print("  python pipeline.py step6 [mode] [step4_output_file] [step5_output_file]  # mode: full | code | incremental | nodes | edges | indexes | combo")
        print("  Step6 and full require database name: NEO4J_DATABASE or --neo4j-database (connection defaults: bolt://localhost:7687, neo4j/12345678)")
        sys.exit(1)

    def _parse_neo4j_args(argv):
        out = {}
        i = 0
        while i < len(argv):
            if argv[i] in ("--neo4j-uri", "-u") and i + 1 < len(argv):
                out["neo4j_uri"] = argv[i + 1]
                i += 2
                continue
            if argv[i] in ("--neo4j-user",) and i + 1 < len(argv):
                out["neo4j_user"] = argv[i + 1]
                i += 2
                continue
            if argv[i] in ("--neo4j-password", "-p") and i + 1 < len(argv):
                out["neo4j_password"] = argv[i + 1]
                i += 2
                continue
            if argv[i] in ("--neo4j-database", "-d") and i + 1 < len(argv):
                out["neo4j_database"] = argv[i + 1]
                i += 2
                continue
            i += 1
        return out

    def _require_neo4j_for_step6_or_full(neo4j_args, command):
        db = (neo4j_args.get("neo4j_database") or os.environ.get("NEO4J_DATABASE") or "").strip()
        if not db:
            print(f"Error: {command} requires Neo4j database name. Set NEO4J_DATABASE or pass --neo4j-database (e.g. -d mycodegraph)")
            sys.exit(1)

    _neo4j = _parse_neo4j_args(sys.argv)
    command = sys.argv[1]
    
    if command == 'step1':
        if len(sys.argv) < 3:
            print("Error: step1 requires source_code_path. Usage: python pipeline.py step1 <source_code_path>")
            sys.exit(1)
        source_code_path = sys.argv[2]
        print(f"Using source path: {source_code_path}")
        result = pipeline.run_step1(source_code_path)
        print(f"Step 1 completed. Validated {len(result)} files.")
    
    elif command == 'step2':
        step1_output_file = sys.argv[2] if len(sys.argv) >= 3 else None
        result = pipeline.run_step2(step1_output_file=step1_output_file)
        print("Step 2 completed.")
    
    elif command == 'step3':
        step2_output_file = None
        limit_files = None
        max_files_to_save = 3
        if len(sys.argv) >= 3:
            if sys.argv[2].isdigit():
                limit_files = int(sys.argv[2])
            else:
                step2_output_file = sys.argv[2]
        if len(sys.argv) >= 4:
            if sys.argv[3].isdigit():
                max_files_to_save = int(sys.argv[3])
        if len(sys.argv) >= 5 and sys.argv[4].isdigit():
            max_files_to_save = int(sys.argv[4])
        result = pipeline.run_step3(step2_output_file=step2_output_file, limit_files=limit_files, max_files_to_save=max_files_to_save)
        print("Step 3 completed.")
    
    elif command == 'step34':
        step2_output_file = None
        limit_files = None
        max_samples_to_save = 3
        operation_types_file = None
        if len(sys.argv) >= 3:
            if sys.argv[2].isdigit():
                limit_files = int(sys.argv[2])
            elif sys.argv[2].endswith('.json'):
                operation_types_file = sys.argv[2]
            else:
                step2_output_file = sys.argv[2]
        if len(sys.argv) >= 4:
            if sys.argv[3].isdigit():
                max_samples_to_save = int(sys.argv[3])
            elif sys.argv[3].endswith('.json'):
                operation_types_file = sys.argv[3]
        if len(sys.argv) >= 5 and sys.argv[4].endswith('.json'):
            operation_types_file = sys.argv[4]
        result = pipeline.run_step34(step2_output_file=step2_output_file, limit_files=limit_files, max_samples_to_save=max_samples_to_save, operation_types_file=operation_types_file)
        print("Step 3+4 completed.")
    
    elif command == 'step4':
        step3_output_file = None
        limit_files = None
        operation_types_file = None
        if len(sys.argv) >= 3:
            if sys.argv[2].isdigit():
                limit_files = int(sys.argv[2])
            elif sys.argv[2].endswith('.json'):
                operation_types_file = sys.argv[2]
            else:
                step3_output_file = sys.argv[2]
        if len(sys.argv) >= 4:
            if sys.argv[3].isdigit():
                limit_files = int(sys.argv[3])
            elif sys.argv[3].endswith('.json'):
                operation_types_file = sys.argv[3]
        if len(sys.argv) >= 5 and sys.argv[4].endswith('.json'):
            operation_types_file = sys.argv[4]
        result = pipeline.run_step4(step3_output_file=step3_output_file, limit_files=limit_files, operation_types_file=operation_types_file)
        print("Step 4 completed.")
    
    elif command == 'step5':
        step4_output_file = sys.argv[2] if len(sys.argv) >= 3 else None
        result = pipeline.run_step5(step4_output_file=step4_output_file)
        print("Step 5 completed.")
    
    elif command == 'step6':
        insert_nodes, insert_edges, create_indexes = True, True, True
        clear_db, clear_code_graph, incremental = False, False, False
        step4_output_file, step5_output_file = None, None
        args = sys.argv[2:]
        if args and args[0] in ('nodes', 'edges', 'indexes', 'full', 'combo', 'code', 'incremental'):
            mode = args.pop(0)
            insert_nodes = mode in ('nodes', 'full', 'combo', 'code', 'incremental')
            insert_edges = mode in ('edges', 'full', 'combo', 'code', 'incremental')
            create_indexes = mode in ('indexes', 'full', 'code', 'incremental')
            clear_code_graph = mode == 'code'
            incremental = mode == 'incremental'
        if args and args[0].endswith('.json'):
            step4_output_file = args.pop(0)
        if args and args[0].endswith('.json'):
            step5_output_file = args[0]
        _require_neo4j_for_step6_or_full(_neo4j, "step6")
        result = pipeline.run_step6(
            step4_output_file=step4_output_file,
            step5_output_file=step5_output_file,
            insert_nodes=insert_nodes,
            insert_edges=insert_edges,
            create_indexes=create_indexes,
            clear_code_graph=clear_code_graph,
            incremental=incremental,
            neo4j_uri=_neo4j.get("neo4j_uri"),
            neo4j_user=_neo4j.get("neo4j_user"),
            neo4j_password=_neo4j.get("neo4j_password"),
            neo4j_database=_neo4j.get("neo4j_database"),
        )
        print("Step 6 completed.")

    elif command in ('full', 'all'):
        if len(sys.argv) < 3:
            print("Error: full requires source_code_path. Usage: python pipeline.py full <source_code_path>")
            sys.exit(1)
        source_code_path = sys.argv[2]
        _require_neo4j_for_step6_or_full(_neo4j, "full")
        print(f"Stage 2 full pipeline (source: {source_code_path})")
        result = pipeline.process(
            source_code_path,
            neo4j_uri=_neo4j.get("neo4j_uri"),
            neo4j_user=_neo4j.get("neo4j_user"),
            neo4j_password=_neo4j.get("neo4j_password"),
            neo4j_database=_neo4j.get("neo4j_database"),
        )
        print("Stage 2 full pipeline completed.")

    else:
        print(f"Unknown command: {command}")
        sys.exit(1)
