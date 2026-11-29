# COPY_SINK Discovery Algorithm (v2)

This document describes the algorithm implemented by `uccg_discovery/run_copy_sink_discovery_v2.py`.

---

## Overview

- **Input:** Neo4j graph, `graph_name`, `database`, `sink_type` (default `COPY_SINK`), `max_hops` (default 5), optional `value_types`, optional `file_prefix`, optional `limit`, Neo4j connection args, `query_mode` (`single` or `per_config`).
- **Output:** One JSON file per hop (`1..max_hops`) under `uccg_discovery/output/` with candidates (safe + vuln), sanitizer info, `triage`, `ground_truth`, `correctness`, path metadata, and per-hop summary.
- **Flow:** query paths -> drop spurious rows -> dedup -> neighborhood + sanitizer -> fill ground truth -> split by hop + dedup by sink location per hop -> write JSON files.

---

## Step 1: Config -> Sink Query

`run_config_to_sink_query(...)` uses:

- `MATCH (c:ConfigParam {graph_name: $graph_name})`
- `MATCH (sink:Operation {graph_name: $graph_name, operation_type: $sink_type})`
- optional `sink.file STARTS WITH $file_prefix`
- path:
  - first hop fixed: `-[:AFFECTS]->()`
  - trailing hops undirected: `-[*0..(max_hops-1)]-(sink)`

So the core form is:

`MATCH p = (c)-[:AFFECTS]->()-[*0..trailing_hops]-(sink)`

### Query mode

- `single`: one query for all configs.
- `per_config`: one query per config name, optional chunk files under `output/config_chunks_*`.

---

## Step 1b: Spurious Path Filters

Before accepting a row, v2 calls `_should_drop_spurious_path_row(...)`:

- drop rows whose relationship direction does not match node order in `path_nodes`
- drop known statement/function/operation backtracking patterns
- drop dual-operation patterns that skip an in-between control statement (`if/for/while/switch`)

This is one of the main differences vs older discovery scripts.

---

## Step 2: Dedup

`build_raw_candidates(rows)` keeps one row per key:

- `(config_name, sink_id, path_rel_count)`

so the same config-sink pair can still appear at multiple hops.

---

## Step 3: Neighborhood + Sanitizer (per unique sink)

For each unique `sink_id`, neighborhood is queried once and cached:

1. `SINK_USES_VARS_CYPHER`: `(sink)-[:USES]->(var)`
2. `DEFINES_VAR_CYPHER`: `(def:Statement)-[:DEFINES]->(var)`
3. parameter fallback:
   - `(caller_var)-[u:USES]->(op)-[df:DATA_FLOW]->(param)`
   - requires `df.transformation_type = 'callee_param_inflow'` and matching `arg_index`
4. `NEIGHBORS_IN_FUNC_CYPHER`: collect statement/operation/variable neighbors in same function context
5. `get_dst_and_len_def_nodes(...)`
6. `check_sanitized(...)` from `copy_sink_sanitizer_v2.py`

Sanitizer patterns are still P1..P7.

---

## Step 4: Triage + Ground Truth

`fill_ground_truth_from_json(...)` reads:

- `uccg_discovery/output/ground_truth.json`

and updates each row:

- `ground_truth`: matched by sink file+line (suffix-aware path match + exact line)
- `correctness`: full match by `config_name + sink file+line + path_nodes`
- `triage`: `"safe"` iff sanitizer exists, else `"vuln"`

Accuracy is computed by `compute_accuracy_metrics(...)` over labeled rows (`safe`/`vuln`).

Optional validation:

- `validate_ground_truth(...)` checks that every entry with `correctness=true` in `ground_truth.json` appears in results.

---

## Output Format

- **Directory:** `uccg_discovery/output/`
- **Filename:**
  `v2_{timestamp}_{sink_type}_maxhop{max_hops}_{safe_prefix}__{graph_name}_{limit_tag}_hop{hop}.json`
- **Top-level:** `summary`, `rows`

### Summary fields

Includes:

- graph/run settings: `graph_name`, `database`, `sink_type`, `max_hop_allow`, `hop`, `file_prefix`, `limit`
- counts: `raw_candidate_count`, `post_sanitizer_count`, `post_dedup_count`, `total_rows`, `safe_rows`, `unsafe_rows`
- GT stats: `ground_truth_safe_count`, `ground_truth_vuln_count`, `ground_truth_pending_count`
- diversity: `distinct_config_count`, `distinct_sink_count`
- accuracy: `accuracy_labeled_count`, `accuracy_correct`, `accuracy`
- timing: `discovery_elapsed_seconds`

### Row key order

- `triage`, `ground_truth`, `correctness`, `sanitizer`, `sanitizer_node`, `sanitizer_evidence`
- `config`, `sink`
- `dst_def_node`, `len_def_node`, `len_source`, `len_macro_name`
- `path_node_count`, `path_rel_count`, `path_nodes`, `path_rels`

---

## How to Run

From repo root or `uccg_discovery/`:

```bash
python3 run_copy_sink_discovery_v2.py --graph-name latest --sink-type COPY_SINK --max-hops 3 --limit 0
```

Common args:

- `--graph-name`
- `--database`
- `--sink-type`
- `--max-hops`
- `--value-types`
- `--file-prefix`
- `--limit`
- `--query-mode` (`single` or `per_config`)
- `--neo4j-uri`, `--neo4j-user`, `--neo4j-password`
- `--test-case`, `--skip-test-case`

---

## Main Modules

- `run_copy_sink_discovery_v2.py`:
  query + filter + dedup + neighborhood + sanitizer + GT fill + hop outputs.
- `copy_sink_sanitizer_v2.py`:
  sanitizer patterns and dst/len definition extraction helpers.

---

## Notes

- Even with first-hop `AFFECTS` constraint, the trailing undirected traversal can still produce noisy paths; v2 explicitly filters these.
- `ground_truth` comes from `ground_truth.json` (not `db.json`).
- `correctness` is a stricter signal than `ground_truth` because it includes full path-node matching.