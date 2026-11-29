# UCCG Pipeline Documentation

Unified Config–Code Graph (UCCG) pipeline: builds a property graph from C source code and Kconfig files, stores it in Neo4j, and unifies config–code references for downstream analysis (e.g. CVE impact, config-aware code navigation).

**Graph model:** The code graph is **AST + DFG**:

- **AST:** Nodes (Function, Variable, Operation, Statement, Type, ConfigBranch) and lexical structure are derived from the Abstract Syntax Tree (tree-sitter C).
- **DFG (Data Flow Graph):** DATA_FLOW (variable → variable), USES (variable → operation/statement, forward "used by" direction only), RESULT_FLOWS_TO (operation → variable for return value), and DEFINES (statement → variable) express value propagation and dependencies.
- **Conditional compilation:** CONTAINS (ConfigBranch → Statement/Operation within `#if` block), CONTAINED_IN (ConfigBranch → Function), CONTROLS (ConfigParam → ConfigBranch).

---

## 1. Overview

**Input:** Source code root (e.g. Zephyr/Linux tree) and config root (Kconfig files; can be same as source root).

**Output:** Neo4j property graph (AST + DFG) with:

- **Code nodes:** Function, Variable, Operation, Statement, Type, ConfigBranch
- **Config nodes:** ConfigParam, ConfigChoice, ConfigMenu
- **Code edges:** CALLS, DEFINES, USES, DATA_FLOW, RESULT_FLOWS_TO, CONTAINED_IN, CONTAINS, INSTANCE_OF, TYPE_CONTAINS, AFFECTS, CONTROLS
- **Config edges:** DEPENDS_ON, SELECTS, IN_CHOICE, IN_MENU

Cross-edges (config→code) are created in the Code Parser when run after Config Parser: **CONTROLS** (ConfigParam→ConfigBranch), **AFFECTS** (ConfigParam→Operation/Statement/Variable). No separate Stage 3; no CONFIGURES or ENABLED_BY.

**Run (full pipeline):**

```bash
python -m pipeline.main <source_code_path> [config_root_path] -d <graph_name>
```

Optional: `-b` or `--benchmark` to run twice (without/with indexes) and compare timing. Requires: `NEO4J_DATABASE` or `-d graph_name`, Neo4j running (bolt://localhost:7687).

---

## 2. Two-Stage Summary

Dense reference so an AI can understand the project without reading all step modules. **Stage 1** = config parser (`stage1_config_parser`), **Stage 2** = code parser (`stage2_code_parser`). In a full run via `pipeline.main`, **Config Parser runs first** (Kconfig steps 1.1–1.3), then **Code Parser** (via `run_steps_1_to_5` with `config_lookup` and `macro_to_config`), then Neo4j write: **config step 1.4**, then **code build_database** (code parser `run_step6`). AFFECTS and CONTROLS are created in the code parser edge step when `config_lookup` is provided.

### Stage 1: Config Parser (`pipeline.stage1_config_parser`)

**Purpose:** Parse Kconfig (and defconfig/.config), build config nodes and dependency/choice/menu edges, then write to Neo4j.

**Steps:**


| Step | Module / entry                    | Input         | Output                                                                                                                                             |
| ---- | --------------------------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.1  | `steps.step1_parse_kconfig`       | `config_root` | parameters, choices, menus, select_relations (Kconfig + defconfig/.config)                                                                         |
| 1.2  | `steps.step2_create_config_nodes` | parsed_config | ConfigParam, ConfigChoice, ConfigMenu (in-memory)                                                                                                  |
| 1.3  | `steps.step3_create_config_edges` | config_nodes  | DEPENDS_ON, SELECTS, IN_CHOICE, IN_MENU                                                                                                            |
| 1.4  | `steps.step4_build_database`      | nodes + edges | Neo4j: insert config nodes/edges, dependency closure (`depends_on_all`, `dependents_all`, `dependency_depth`, `dependent_count`), optional indexes |


**Important schema:** ConfigParam: `name`, `value_type` (BOOL, INT, STRING, HEX), `default` (not `default_value`), `value`, `prompt`, `range`, `depends_on`, `selects`, `help`, `location`, `menu_path`, `in_choice`, `graph_name`.

**Invocation:** `ConfigParserPipeline.run_step1(config_root, output_dir=..., graph_name=...)` … `run_step4(config_nodes=..., config_edges=..., graph_name=..., create_indexes=...)`. Step 1.4 needs `graph_name` (env `NEO4J_DATABASE` or `-d`). `get_config_lookup()` must be called after `run_step2()`; returns dict keyed by config name with `node_id`, `value_type`, `default`, `is_affects_eligible` (True only for value_type int/hex). CLI: `python -m pipeline.stage1_config_parser.pipeline step1|step2|step3|step4|full` with optional step output files; step4 and full require graph name.

---

### Stage 2: Code Parser (`pipeline.stage2_code_parser`)

**Purpose:** Turn C source (.c/.h) into a semantic graph (**AST + DFG**): nodes from AST (Function, Variable, Operation per call site, Statement, Type, ConfigBranch), and DFG edges (DATA_FLOW, USES, RESULT_FLOWS_TO, DEFINES). No Neo4j until step 1.7 (step 1.6 writes edges to disk).

**Steps:**


| Step | Module / entry                   | Input                                                    | Output                                                                                                                                                                                                                                                                                                                          |
| ---- | -------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.1  | `steps.step1_input_validation`   | `source_code_path`                                       | Validated file list (.c/.h), skip tests/samples, >10MB                                                                                                                                                                                                                                                                          |
| 1.2  | `steps.step2_preprocessing`      | validated files                                          | Cleaned content (no comments/whitespace); **macro_to_config** dict (`#define MACRO CONFIG_X` scan on raw content before strip; chain level 2 resolved); per-file `macro_defs_per_file` for safer AFFECTS via macro                                                                                                              |
| 1.3  | `steps.step3_preprocessor_light` | cleaned files                                            | Lightly preprocessed code (`preprocessed_files`): simple function-like macros expanded; `__attribute__((...))` annotations stripped; multi-line macros (body ending with `\`) skipped; **macro_call_wrappers** mapping wrapper macros to underlying sink names                                                                   |
| 1.4  | `steps.step4_parse_ast`          | preprocessed files                                       | AST per file (tree-sitter C)                                                                                                                                                                                                                                                                                                    |
| 1.5  | `steps.step5_extract_nodes`      | AST + `macro_call_wrappers`                              | functions, variables (scoped, list), operations (one per call site, list, including wrapper macros classified as real sinks), statements (including declarations; split when block contains config), config_branches, types (struct/enum/union)                                                                                   |
| 1.6  | `steps.step6_create_edges`       | semantic nodes + **config_lookup** + **macro_to_config** | CALLS, DEFINES, USES, DATA_FLOW, RESULT_FLOWS_TO, CONTAINED_IN, CONTAINS, INSTANCE_OF, TYPE_CONTAINS, AFFECTS, CONTROLS                                                                                                                                                                                                       |
| 1.7  | `steps.step7_build_database`     | nodes + edges                                            | Neo4j nodes + relationships + indexes                                                                                                                                                                                                                                                                                           |


**Important schema (Neo4j):** All nodes have `graph_name`. **CONTAINED_IN** is created only for ConfigBranch → Function (other structural containment edges were removed to prevent spurious bounce paths). **USES** direction is forward only: Variable → Operation/Statement ("used by"). **DEFINES** is Statement → Variable only. Statement uses `compressed_text`, `initializer`, `variable`. **Variable** is scoped (one per declaration/parameter); **Operation** is per call site (one node per call). Operation has `name`, `arguments`, `sink_type`, `file`, `line`.

**Invocation:** API step mapping: `run_step1` → 1.1, `run_step2` → 1.2, `run_step2b` → 1.3 (light preprocessor only), `run_step3` → 1.3+1.4, `run_step34` → 1.3+1.4+1.5, `run_step4` → 1.5 (reads from latest `stage2_step4`), `run_step5` → 1.6 (create_edges), `run_step6` → 1.7 (Neo4j insert). **Full run without Neo4j:** `run_steps_1_to_5(path, output_dir=..., graph_name=..., config_lookup=...)` runs 1.1–1.6 and returns `(semantic_nodes, edges)`; then call `run_step6(...)` to write to Neo4j. When run from `pipeline.main`, Config Parser runs first; `get_config_lookup()` and **macro_to_config** / **macro_defs_per_file** (from code step 1.2) are passed so AFFECTS and CONTROLS are created in code step 1.6.

---

## 3. Pipeline Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           PHASE 1 (no Neo4j write)                           │
├─────────────────────────────────────────────────────────────────────────────┤
│  Stage 1 (Config Parser) steps 1.1–1.3  │  Stage 2 (Code Parser) steps 1.1–1.6   │
│  Run first when using main.              │  Run second; 1.4+1.5 often combined.  │
│  ─────────────────────────────────  │  ───────────────────────────────────── │
│  1.1 Parse Kconfig                    │  1.1 Input validation                 │
│  1.2 Create config nodes              │  1.2 Preprocessing (macro_to_config)   │
│  1.3 Create config edges              │  1.3 Light preprocessor                │
│  → get_config_lookup()                │  1.4 Parse AST (tree-sitter)          │
│                                       │  1.5 Extract semantic nodes            │
│                                       │  1.6 Create edges (+ AFFECTS,         │
│                                       │      CONTROLS; config_lookup, macro_  │
│                                       │      to_config, macro_defs_per_file)  │
└─────────────────────────────────────────────────────────────────────────────┘
                                         │
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                         NEO4J WRITE                                          │
├─────────────────────────────────────────────────────────────────────────────┤
│  1.4 Build DB (Config): insert config nodes + edges + indexes (optional)    │
│  1.7 Build DB (Code): insert code nodes + edges (incl. AFFECTS, CONTROLS)  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Nodes

### 4.1 Code Nodes (Stage 2)


| Label            | ID Format                                                               | Properties                                                                                            |
| ---------------- | ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| **Function**     | `F:{file}:{line}:{name}`                                                | name, return_type, parameters, file, line, column, end_line                                           |
| **Variable**     | `V:{file}:{line}:{col}:{name}` or `V:F:{file}:{line}:{fn}:param:{name}` | name, variable_type, scope (global/local/parameter/static/extern), file, line, column, initialization |
| **Operation**    | `O:{file}:{line}:{name}`                                                | name, operation_type, sink_type, file, line, column, arguments (one node per call site)               |
| **Statement**    | `S:{file}:{line}:{col}`                                                 | statement_type, file, line, column, compressed_text, variable, initializer                            |
| **Type**         | `T:{file}:{name}`                                                       | name, kind (struct/enum/union), file, line, column                                                    |
| **ConfigBranch** | `C:{file}:{line}` or `C:{file}:{line}:else`                             | config_parameter, branch, file, line, column, block_start, block_end                                  |


- **Function:** From `function_definition` AST nodes (name, params, return type, location, end_line).
- **Variable:** From `declaration` (init_declarator and declarator; one node per declaration) and from function parameters (scope=parameter). Scoped by file/line/column so same name in different functions are distinct nodes. `initialization` text is sanitized (truncated at multi-statement boundaries and capped at 512 chars) to prevent tree-sitter misparses from leaking unrelated code.
- **Operation:** One node per **call site** (`call_expression` in AST). ID = `O:{file}:{line}:{name}`. Includes `sink_type`: ALLOC_SINK, COPY_SINK, UNKNOWN_SINK. Wrapper macros are classified by their underlying sink name (e.g. `BAP_MEMCPY` → `memcpy` → COPY_SINK). Operations with `length_arg_index` indicate which argument is the length/size parameter (from `SINK_SPECS`).
- **Statement:** From if/for/while/switch/expression/declaration/return (statement_type, compressed_text, variable, initializer for declarations). **Declaration statements** are emitted alongside Variable nodes, enabling the path CONFIG → Statement → Variable → Operation when CONFIG appears in the declaration text (e.g. array size brackets). **Granularity:** If/for/while/switch blocks are **one Statement** for the whole block when the block does not contain config; when the block **contains config** (preproc_if/ifdef/elif or `CONFIG_` in text), the block is **split** into inner statements so AFFECTS/CONTAINS attach to the correct line.
- **Type:** From `struct`, `enum`, `union` definitions in the source code. Used for type-level influence tracking via INSTANCE_OF and TYPE_CONTAINS edges.
- **ConfigBranch:** From `#ifdef`, `#if defined()`, `#elif`, `#else` (config_parameter, branch kind, block_start/block_end line range for CONTAINS matching).

### 4.2 Config Nodes (Stage 1)


| Label            | ID Format         | Properties                                                                                                                       |
| ---------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| **ConfigParam**  | `CONFIG:{name}`   | name, value, value_type, prompt, default, range, range_min, range_max, depends_on, selects, help, location, menu_path, in_choice |
| **ConfigChoice** | `CHOICE:{name}`   | name, prompt, members, location, menu_path                                                                                       |
| **ConfigMenu**   | `MENU:{location}` | title, prompt, location, menu_path                                                                                               |


- **ConfigParam:** From Kconfig `config`, `menuconfig`, merged with defconfig/.config values.
- **ConfigChoice:** From `choice` blocks (mutually exclusive options).
- **ConfigMenu:** From `menu` blocks (menu hierarchy).

All nodes include `graph_name` for multi-graph scoping.

---

## 5. Edges

### Edge Design Principles

Edges are designed to represent **forward data flow** only:

- **No structural bounce paths.** `CONTAINED_IN` (node → containing Function) was removed for Variable, Statement, and Operation to prevent spurious paths like `V → F → O` or `O → F → O` where the nodes are co-located in the same function but have no data-flow relationship. Only ConfigBranch retains CONTAINED_IN → Function (needed for CONTROLS semantics).
- **Unidirectional USES.** USES edges go from Variable → Operation/Statement only (forward "used by" direction). The reverse direction (O/S → V for "reads") was removed to prevent backward traversal in discovery paths.
- **Statement-only DEFINES.** DEFINES edges go from Statement → Variable only. Function → Variable DEFINES was removed to prevent the same bounce pattern.
- **Struct field filtering.** When extracting variable references from operation arguments or statement text, struct field names (words appearing after `.` or `->`) are excluded from USES/DATA_FLOW matching to prevent false edges (e.g. `msg.data` should not match local variable `data`; `context->options` should not match local variable `options`).
- **Closest-line def_stmt fallback.** When matching a Variable to its defining Statement by name across the file (fallback from exact line match), the Statement closest in line number is preferred to prevent matching same-named variables in different functions.

**AST / DFG mapping:**

- **AST (structure):** CONTAINED_IN (ConfigBranch → Function), DEFINES (Statement → Variable), INSTANCE_OF (Type → Variable), TYPE_CONTAINS (Type → field). Nodes come from AST traversal.
- **DFG:** DATA_FLOW (Variable → Variable; Operation → callee parameter via `callee_param_inflow`), USES (Variable → Operation/Statement), RESULT_FLOWS_TO (Operation → Variable). Express value propagation and reads/writes.
- **Conditional compilation:** CONTAINS (ConfigBranch → Statement/Operation), CONTROLS (ConfigParam → ConfigBranch).

### 5.1 Code Edges (Stage 2)


| Edge Type           | Source → Target              | Meaning                                                                                              |
| ------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------- |
| **CALLS**           | Function → Operation         | Caller function contains this call site; properties: call_file, call_line, arguments                 |
| **DEFINES**         | Statement → Variable         | Statement declares/defines a variable; properties: definition_file, definition_line, initializer     |
| **USES**            | Variable → Operation/Statement | Variable used by operation/statement (forward direction only); properties: usage_type, file, line  |
| **RESULT_FLOWS_TO** | Operation → Variable         | Call result flows to variable (e.g. `len = strlen(s)`); properties: file, line, via_var              |
| **DATA_FLOW**       | Variable → Variable; Operation → Variable | Value propagation (assignment, initializer); call sites: **Operation → callee parameter** with `transformation_type: callee_param_inflow` and `arg_index` (caller argument binds via **USES** with matching `arg_index` to the same Operation). |
| **CONTROLS**        | ConfigParam → ConfigBranch   | Config gates this branch (#ifdef / #if defined); properties: file, line                              |
| **CONTAINED_IN**    | ConfigBranch → Function      | Branch is inside function (by file+line). Only for ConfigBranch.                                     |
| **CONTAINS**        | ConfigBranch → Statement/Operation | Branch contains statement or operation (by block_start/block_end line range)                    |
| **INSTANCE_OF**     | Type → Variable              | Variable is an instance of this struct/enum/union type; properties: struct, file, line                |
| **TYPE_CONTAINS**   | Type → field info            | Struct/enum/union contains a field definition                                                        |


### 5.2 Config Edges (Stage 1)


| Edge Type      | Source → Target            | Meaning                                                   |
| -------------- | -------------------------- | --------------------------------------------------------- |
| **DEPENDS_ON** | ConfigParam → ConfigParam  | Source depends on target; properties: expression          |
| **SELECTS**    | ConfigParam → ConfigParam  | Source enables target; properties: expression, depends_on |
| **IN_CHOICE**  | ConfigParam → ConfigChoice | Param is member of choice                                 |
| **IN_MENU**    | ConfigParam → ConfigMenu   | Param is in menu                                          |


### 5.3 Cross-edges (created in Code Parser when config_lookup is provided)


| Edge Type    | Source → Target                                | Meaning                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------ | ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CONTROLS** | ConfigParam → ConfigBranch                     | Config gates this branch (#ifdef / #if defined). Created when param is in config_lookup from Kconfig.                                                                                                                                                                                                                                                                                                                       |
| **AFFECTS**  | ConfigParam → Operation / Statement / Variable | Config name (or **macro alias** from step 1.2) in operation arguments, statement text, or variable initializer. Only for params with **value_type int or hex** (`is_affects_eligible` in config_lookup). Edge properties: **hop** (1=direct, 2=via_macro), **type** (direct / initializer / via_macro / struct_type_bound_direct), **macro** (when type=via_macro). Critical for enabling CONFIG → Statement → Variable → sink operation paths. |


**Semantic rule:**

- **BOOL config:** Creates CONTROLS only (conditional inclusion via ConfigBranch).
- **INT/HEX config:** Creates AFFECTS when the config is in config_lookup with `is_affects_eligible` (value_type int or hex) and its name (or macro alias) is referenced in operation arguments, statement text, or variable initializer (subject to noise filters). **Macro propagation:** Step 1.2 scans raw source for `#define MACRO CONFIG_X` (and level-2 chains); step 1.6 creates AFFECTS when node text contains a macro name that maps to a config (hop=2, type=via_macro), using **macro_defs_per_file** so AFFECTS via macro only fires when the macro in that file resolves to a config.

---

## 6. Stage Details

### Stage 1: Config Parser


| Step | Name                | Input         | Output                                       |
| ---- | ------------------- | ------------- | -------------------------------------------- |
| 1.1  | Parse Kconfig       | config_root   | parameters, choices, menus, select_relations |
| 1.2  | Create config nodes | parsed_config | ConfigParam, ConfigChoice, ConfigMenu        |
| 1.3  | Create config edges | config_nodes  | DEPENDS_ON, SELECTS, IN_CHOICE, IN_MENU      |
| 1.4  | Build database      | nodes + edges | Neo4j insert + dependency closure + indexes  |


- Step 1.1: Discovers Kconfig, Config.in, defconfig, .config; parses config/menuconfig/choice/menu, depends on, select, range, default.
- Step 1.4: Computes `depends_on_all`, `dependents_all`, `dependency_depth`, `dependent_count` for ConfigParam.

### Stage 2: Code Parser


| Step | Name                   | Input                                            | Output                                                                                                                                                                                                                                                                                                                                                    |
| ---- | ---------------------- | ------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1.1  | Input validation       | source_code_path                                 | Validated file list (.c/.h)                                                                                                                                                                                                                                                                                                                               |
| 1.2  | Preprocessing (macros) | validated files                                  | Cleaned content (no comments/extra whitespace); **macro_to_config** (scan raw content for `#define MACRO CONFIG_X` and `#define B A` chains before strip; skip noise macros; returns `(cleaned_files, macro_to_config, macro_defs_per_file)` where `macro_defs_per_file` is per-file macro→config resolution used by step 1.6 for safe AFFECTS via macro) |
| 1.3  | Light preprocessor     | cleaned files                                    | `preprocessed_files` (simple function-like macros expanded when body does not contain `CONFIG_`*; multi-line macros with body ending `\` are skipped; `__attribute__((...))` stripped to prevent tree-sitter misparses); **macro_call_wrappers** mapping wrapper macros to underlying sink names                                                           |
| 1.4  | Parse AST              | preprocessed files                               | AST per file (tree-sitter C)                                                                                                                                                                                                                                                                                                                              |
| 1.5  | Extract nodes          | AST + macro_call_wrappers                        | functions, variables (list, scoped), operations (list, per call site), statements (including declarations), config_branches, types (struct/enum/union)                                                                                                                                                                                                     |
| 1.6  | Create edges           | semantic nodes + config_lookup + macro_to_config | CALLS, DEFINES, USES, DATA_FLOW, RESULT_FLOWS_TO, CONTAINED_IN, CONTAINS, INSTANCE_OF, TYPE_CONTAINS, AFFECTS, CONTROLS                                                                                                                                                                                                                                  |
| 1.7  | Build database         | nodes + edges                                    | Neo4j nodes + relationships + indexes                                                                                                                                                                                                                                                                                                                     |


- Step 1.1: Skip test files, non-.c/.h, files > 10MB.
- Step 1.2: Before stripping, scans raw file content for `#define MACRO ... CONFIG_X` and `#define B A` (single-token RHS); builds **macro_to_config** `{macro_name: config_name}` with chain resolution; skips self-reference and noise (IS_ENABLED, STRINGIFY, defined, LOG_*, etc.). Also records **macro_defs_per_file** (per-source resolution) so that AFFECTS via macro in step 1.6 only fires when the macro in that file truly resolves to a config symbol.
- Step 1.3: Runs a **light preprocessor** on cleaned code:
  - Detects simple function-like macros that do not contain `CONFIG_`* and have no complex operators; expands calls textually inside normal code (not in `#define` lines).
  - **Skips multi-line macros** (body ending with `\`) to prevent partial expansion.
  - **Strips `__attribute__((...))` annotations** from all files to prevent tree-sitter from mismerging adjacent declarations (e.g. `__attribute__((section(...)))` at the end of one declaration absorbed into the next).
  - Records **macro_call_wrappers** for macros that wrap known sinks such as `memcpy`, `strcpy`, `strncpy`, `memset`.
- Step 1.4: tree-sitter-c parser on preprocessed code.
- Step 1.5: Extracts semantic nodes from AST. Key behaviors:
  - **Functions:** From `function_definition` nodes (name, params, return type, end_line).
  - **Variables:** One node per declaration/parameter (scoped ID). `initialization` text is sanitized by `_sanitize_initializer`: truncated at multi-statement boundaries (detects `; static`, `; void`, `; #`, etc.) and capped at `MAX_INITIALIZER_LENGTH` (512 chars) to prevent tree-sitter misparses from leaking unrelated code into the initializer field.
  - **Operations:** One per call site; wrapper macros classified as the real sink name (e.g. `BAP_MEMCPY` → `memcpy`), marked with `called_via_macro` and `raw_name`. `length_arg_index` from `SINK_SPECS` indicates which argument is the size parameter.
  - **Statements:** Emitted for if/for/while/switch/expression/return/**declaration** nodes. Declaration statements include `variable` and `initializer` fields. `_flatten_declaration` correctly handles `pointer_declarator` and `init_declarator` for complex declarations (e.g. `struct type *ptr = (cast *)buf;`). Blocks without config = one Statement; blocks **containing config** = split into inner statements for line-precise AFFECTS/CONTAINS.
  - **ConfigBranches:** From `#ifdef`, `#if defined()`, `#elif`, `#else` with `block_start`/`block_end` line ranges.
  - **Types:** From struct/enum/union definitions (tracked for INSTANCE_OF and TYPE_CONTAINS edges).
- Step 1.6: Creates edges from nodes in 6 passes:
  - **Pass 1 (Operations):** CALLS (Function → Operation), USES (Variable → Operation with `arg_index` for each call argument; struct field names after `.`/`->` excluded via `MEMBER_ACCESS_RE`), DATA_FLOW (**Operation → callee parameter** with `transformation_type: callee_param_inflow` and `arg_index`), RESULT_FLOWS_TO (defining statement → operation via shared variable), AFFECTS (ConfigParam → Operation when CONFIG appears in operation arguments).
  - **Pass 2 (Variables):** DEFINES (Statement → Variable; fallback uses **closest-line matching** to avoid matching same-named variables in different functions), AFFECTS (ConfigParam → Variable when CONFIG found in initialization/initializer text), INSTANCE_OF (Type → Variable for struct-typed variables with include-path resolution).
  - **Pass 3 (Statements):** DATA_FLOW (declaration/assignment; struct field names excluded), USES (Variable → Statement, text-based; struct field names excluded), RESULT_FLOWS_TO (operation result → variable in declarations/assignments), AFFECTS (ConfigParam → Statement when CONFIG in text; skipped for expression statements that have an Operation on the same line to avoid duplication).
  - **Pass 4:** ConfigBranches → CONTROLS (ConfigParam → ConfigBranch).
  - **Pass 5:** ConfigBranches → CONTAINED_IN (ConfigBranch → Function).
  - **Pass 6:** ConfigBranches (with block_start/block_end) → CONTAINS (ConfigBranch → Statement/Operation within line range). Uses `bisect` for efficient range searching.
- Step 1.7: Uses `graph_name` for scoping; supports incremental and clear modes.

**Removed edges (intentional design decisions):**
- `Variable -[CONTAINED_IN]-> Function` — removed to prevent spurious bounce paths (`V → F → O`).
- `Statement -[CONTAINED_IN]-> Function` — removed for the same reason (`S → F → O`).
- `Operation -[CONTAINED_IN]-> Function` — removed for the same reason (`O → F → O`).
- `Function -[DEFINES]-> Variable` — removed; only Statement → Variable DEFINES is kept.
- `USES(read)` (Operation/Statement → Variable) — removed; only forward `Variable → Operation/Statement` direction ("used_by") is kept.
- `PARAM_USES_TYPE` (Type → Function) — removed; too broad (connected all configs affecting a struct to all operations in all functions using that struct as parameter). The more precise path through `INSTANCE_OF` (Type → Variable) + `USES` (Variable → Operation) replaces it.
- `CONTROL_FLOW` (Statement → Statement sequential) — removed; these edges connected every consecutive statement in a function, not true control flow branching (if/else/while/for). Data flow edges (DATA_FLOW, USES) already capture dependencies between statements.

**CLI vs logical steps:** Code parser CLI (`python -m pipeline.stage2_code_parser.pipeline`) commands: `step1`, `step2`, `step3`, `step34`, `step4`, `step5`, `step6`, `full`. `step3` = step 1.3 + 1.4 (light preprocessor + parse AST). `step34` = step 1.3 + 1.4 + 1.5 in one pass (parse and extract; step 1.5 output saved as stage2_step5). `step4` = step 1.5 (extract nodes; reads latest stage2_step4 AST). `step5` = step 1.6 (create edges). `step6` = step 1.7 (Neo4j insert; requires NEO4J_DATABASE or `-d`). For step6/full, Neo4j options: `--neo4j-uri`, `--neo4j-user`, `--neo4j-password`, `--neo4j-database` / `-d`.

## 7. Sink Classification (Step 1.5)

Operation nodes get `sink_type` for taxonomy and CVE path analysis. Sink specifications are defined in `SINK_SPECS` dict with optional `length_arg_index`:


| sink_type       | Source                        | Examples                                  | length_arg_index |
| --------------- | ----------------------------- | ----------------------------------------- | ---------------- |
| ALLOC_SINK      | call name in SINK_SPECS       | malloc, kmalloc, calloc, vmalloc, kzalloc | —                |
| COPY_SINK       | call name in SINK_SPECS       | memcpy, memmove, strncpy, memset          | 2                |
| COPY_SINK       | call name in SINK_SPECS       | snprintf, vsnprintf                       | 1                |
| COPY_SINK       | call name in SINK_SPECS       | strcpy, sprintf, vsprintf                 | —                |
| UNKNOWN_SINK    | default                       | other calls                               | —                |


---

## 8. Path Category Classification

For CVE impact analysis, paths are labeled:


| Category   | Condition                            | Meaning                                  |
| ---------- | ------------------------------------ | ---------------------------------------- |
| CATEGORY_3 | INT/STRING/HEX config + AFFECTS edge | Config value propagation → vulnerable op |
| CATEGORY_2 | BOOL config + CONTROLS edge          | Conditional code inclusion; code bug     |
| CATEGORY_1 | Config logic bug                     | Bug in config definition/dependency      |


---

## 9. Typical Discovery Paths

The graph supports multi-hop path discovery from ConfigParam to sink Operations. Common valid path patterns:

1. **Direct (1 hop):** `CONFIG -[AFFECTS]-> O:sink` — CONFIG name appears directly in sink's arguments.
2. **Via Statement (3 hops):** `CONFIG -[AFFECTS]-> S:declaration -[DEFINES]-> V:var -[USES]-> O:sink` — CONFIG in array size or initializer of a variable used by the sink.
3. **Via Variable initializer (2 hops):** `CONFIG -[AFFECTS]-> V:var -[USES]-> O:sink` — CONFIG in variable's `= ...` initializer.
4. **Via Type (3 hops):** `CONFIG -[AFFECTS]-> T:struct -[INSTANCE_OF]-> V:instance -[USES]-> O:sink` — CONFIG affects struct field sizing, variable is an instance of that struct, variable used in sink.
5. **Cross-function / cross-unit via call site:** `CONFIG -[AFFECTS]-> V:caller -[USES]-> O:call_site -[DATA_FLOW {callee_param_inflow}]-> V:param -[USES]-> O:sink` — caller variable used at the call; parameter receives value from the **call Operation** node, then flows into the sink.

---

## 10. Neo4j Indexes

**Code (Stage 2):**

- `(graph_name, id)` per label
- `(graph_name, name)` for Function, Variable
- `(graph_name, operation_type)` for Operation
- `(graph_name, sink_type)` for Operation
- `(graph_name, file, line)` for Function, Statement, Operation
- Full-text on `name` (Function, Variable, Operation, Statement)

**Config (Stage 1):**

- `(graph_name, id)` per label
- `(graph_name, name)` for ConfigParam, ConfigChoice
- `(graph_name, value_type)` for ConfigParam
- `(graph_name, range_min, range_max)` for ConfigParam
- `(graph_name, dependent_count)` for ConfigParam

---

## 11. File Outputs

- **Config parser (stage 1):** `{timestamp}_stage1_step1_output.json`, `{timestamp}_stage1_step2_output.json`, `{timestamp}_stage1_step3_output.json`. Config `run_step4` writes to Neo4j only (no JSON file for that step).
- **Code parser (stage 2):** `{timestamp}_stage2_step1_output.json` through `{timestamp}_stage2_step7_output.json`. Code step 1.3: `{timestamp}_stage2_step3_output.json` (report + macro_call_wrappers) and `{timestamp}_stage2_step3_preprocessed/` (preprocessed source files). Code step 1.6 also writes `{timestamp}_stage2_step6_edges/{CALLS,DEFINES,...}.jsonl` per edge type. Latest file per step is resolved by `find_latest_output('stage2_stepN', output_dir)` (pattern `*_stage2_stepN_output.json`).
- **Main pipeline** (`pipeline.main`): writes to `pipeline/output/` (single output_dir for both stages); timing/summary in run output.

---

## 12. Dependencies

- Python 3.10+
- tree-sitter, tree-sitter-c (AST parsing)
- neo4j (Neo4j Python driver)
- chardet (encoding detection)
- uv (package management)

---

## 13. Usage Examples

**Full pipeline:**

```bash
NEO4J_DATABASE=zephyr python -m pipeline.main /path/to/zephyr -d zephyr
```

**Code parser only (steps 1.1–1.6, no Neo4j):** From Python: `CodeParserPipeline(output_dir=...).run_steps_1_to_5(source_code_path, output_dir=..., graph_name=..., config_lookup=...)` returns `(semantic_nodes, edges)`; then call `run_step6(...)` to write to Neo4j. From CLI, run in order: `step1 <path>`, `step2`, `step34` (or `step3` then `step4`), `step5` to produce nodes and edges (step 1.7 is not run).

**Config parser step1:**

```bash
python -m pipeline.stage1_config_parser.pipeline step1 /path/to/config_root
```

**Cypher: config → sink (numeric config AFFECTS COPY_SINK)**

```cypher
MATCH (c:ConfigParam {graph_name:'zephyr'})
WHERE c.value_type IN ['int', 'string', 'hex']
MATCH (c)-[:AFFECTS]->(op:Operation)
WHERE op.graph_name = 'zephyr'
  AND op.sink_type = 'COPY_SINK'
RETURN c.name, op.name, op.file, op.line
LIMIT 200;
```

**Cypher: multi-hop config → sink via statement + variable**

```cypher
MATCH (c:ConfigParam {graph_name:'zephyr'})
WHERE c.value_type IN ['int', 'hex']
MATCH p = (c)-[:AFFECTS]->(s:Statement)-[:DEFINES]->(v:Variable)-[:USES]->(op:Operation)
WHERE op.graph_name = 'zephyr' AND op.sink_type = 'COPY_SINK'
RETURN c.name, s.compressed_text, v.name, op.name, op.file, op.line
LIMIT 200;
```

**Cypher: config → sink via struct type**

```cypher
MATCH (c:ConfigParam {graph_name:'zephyr'})
WHERE c.value_type IN ['int', 'hex']
MATCH p = (c)-[:AFFECTS]->(t:Type)-[:INSTANCE_OF]->(v:Variable)-[:USES]->(op:Operation)
WHERE op.graph_name = 'zephyr' AND op.sink_type = 'COPY_SINK'
RETURN c.name, t.name, v.name, op.name, op.file, op.line
LIMIT 200;
```

**Cypher: config-centric subgraph (one config, its dependency graph, and its sink impact)**

```cypher
MATCH (c:ConfigParam {graph_name:'zephyr', name: 'CONFIG_NET_INTERFACE_NAME_LEN'})

OPTIONAL MATCH pDep = (c)-[:DEPENDS_ON|SELECTS|IN_CHOICE|IN_MENU]-(dep)
WHERE (dep:ConfigParam OR dep:ConfigChoice OR dep:ConfigMenu)
  AND dep.graph_name = 'zephyr'

OPTIONAL MATCH pSink = (c)-[:AFFECTS|USES|DATA_FLOW|RESULT_FLOWS_TO|DEFINES*1..4]-(op1:Operation)
WHERE op1.graph_name = 'zephyr'
  AND op1.sink_type IN ['COPY_SINK','ARRAY_SINK','ALLOC_SINK','COMPARISON_SINK']

RETURN c, pDep, pSink, dep, op1
LIMIT 200;
```
