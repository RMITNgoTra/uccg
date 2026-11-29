# COPY_SINK Sanitizer Patterns (v2)

This document describes the **three** pattern identifiers returned by `check_sanitized(...)` in `uccg_discovery/copy_sink_sanitizer_v2.py`. When a pattern matches, the discovery pipeline can mark the COPY_SINK candidate as safe (`sanitizer` field set to that pattern id).

Constants and order for reporting and ablation: `COPY_SINK_REPORT_PATTERN_ORDER`, `COPY_SINK_PATTERN_P_INDEX`, `SANITIZER_PATTERNS` in the same module.

---

## Context

- Entry point: `check_sanitized(sink_args, sink_name, neighbors, used_variables, variable_definitions, config_name, sink_line, dst_def_node, len_def_node, allowed_patterns)`
- Return value: `(is_safe, pattern_matched, sanitizer_node, sanitizer_evidence)`
- Typical inputs: parsed sink arguments, sink function name, neighborhood statements/operations, variable metadata, optional `config_name` from the config→sink path, and optional definition nodes for dst/len.

Optional `allowed_patterns` restricts which pattern ids may win (used for sanitizer ablation).

---

## Evaluation order in `check_sanitized`

The **first** branch that accepts a pattern wins. In code, checks run in this order:

1. **`P3_bounded_format`** — bounded format-write sink by name (see YAML).
2. **`P1_sizeof`** — sizeof-related length evidence (several sub-cases).
3. **`P2_config_size_naming`** — `CONFIG_*` size-style naming aligned with the path’s config.

Reporting and leave-one-out labels (`all-P1` … `all-P3`) use **`COPY_SINK_REPORT_PATTERN_ORDER`**, which lists patterns as **P1, P2, P3** by stable index, not necessarily the same as the runtime “first match” order above.

---

## P1 — `sizeof` and related length evidence (`P1_sizeof`)

### Goal

Treat the copy length as tied to a compile-time or struct-layout size signal, including `sizeof` on the destination, same-object `.len`-style fields, or any `sizeof` substring in the length argument (covers `sizeof(src)`, `N * sizeof(elem)`, etc.).

### How it matches

Requires a **length argument slot** for the sink (per `sink_arg_indices` / `copy_sink_sanitizer.yml` function table). Then any of:

1. **Same base, length member looks like a length field**  
   Destination and length expressions share the same base identifier; the length side’s member name contains `len` (case-insensitive), e.g. `obj.buf` with `obj.len`.

2. **Plain `sizeof(dst)` on the length argument**  
   Length is essentially `sizeof(...)` (optional outer parentheses) whose inner refers to the destination (name candidates include the raw arg, base var, array base, split base/member parts). Arithmetic inside the length string skips this branch so only the simple form matches here.

3. **Broad `sizeof` in length**  
   If the length argument contains `sizeof` anywhere (after the stricter checks), **`P1_sizeof`** matches. This is the “P1b” path in code comments: e.g. `CONFIG_N * sizeof(elem)`, `sizeof(src_string)`.

### Evidence returned

Usually `sanitizer_node` and `sanitizer_evidence` are **`null`** for these branches.

### Typical examples

```c
memcpy(dst, src, sizeof(dst));
```

```c
memcpy(obj.buf, src, obj.len);
```

---

## P2 — Config size naming (`P2_config_size_naming`)

### Goal

When the discovery row has a **`config_name`** that looks like a buffer size/length macro (`CONFIG_*_SIZE`, `_LEN`, `_BYTES`, and similar suffixes per `SIZE_CONFIG_SUFFIX_RE`), treat the sink as safe if the **length argument** is that config or is clearly bounded via a small/min idiom involving that config.

### How it matches

Requires length argument slot, `config_name`, and `_is_size_config(config_name)`.

1. **Direct config use as length**  
   `_len_matches_config(len_arg, config_name)`: length equals the config, or starts with the config followed by `+`, `-`, `*`, or `/` (e.g. `CONFIG_FOO_SIZE - 1`).

2. **Config inside a min-style expression**  
   `config_name` appears in the length string **and** the string contains `MIN(`, `min(`, or `min_t(`.

### Evidence returned

`null` / `null` in current implementation.

### Typical example

```c
memcpy(buf, src, CONFIG_ENV_SIZE);
```

---

## P3 — Bounded format-write APIs (`P3_bounded_format`)

### Goal

Sinks that are **bounded by API contract** (size parameter to `snprintf`-family functions) are treated as safe without analysing the format string.

### How it matches

Lowercased `sink_name` is in **`BOUNDED_SINK_FUNCS`**, loaded from `copy_sink_sanitizer.yml` under `sanitizer.bounded_output_functions`, with defaults in code (`snprintf`, `vsnprintf`, `snprintk`, `vsnprintk`, `snprintf_s`, `vsnprintf_s`). The pattern id string comes from `sanitizer.bounded_output_pattern_id` (default `P3_bounded_format`).

### Evidence returned

`null` / `null`.

### Typical example

```c
snprintf(buf, sizeof(buf), "%s", src);
```

---

## Auxiliary helpers (not pattern ids)

These helpers return boolean / legacy reason strings; they do **not** emit `P1_sizeof` / `P2_*` / `P3_*` by themselves in the main discovery JSON unless wired separately by the driver.

- **`is_sanitized_sink_args`**: argument-only checks (`sizeof(dst)` in args, plain `sizeof(dst)` length, same macro token vs declaration).
- **`is_sanitized_path`**: earlier statements vs sink line; safe comparison heuristics on `len_var_name` / `config_name` in conditions (`sanitized_by_comparison`). No separate pattern id is attached here in the v2 `check_sanitized` flow.

---

## Configuration files

- **`uccg_discovery/copy_sink_sanitizer.yml`**: per-function `dst_arg_index` / `len_arg_index`, and `sanitizer.bounded_output_pattern_id` / `sanitizer.bounded_output_functions`.
- **`uccg_discovery/copy_sink_sanitizer_v2.py`**: `SANITIZER_CONFIG` (currently `sizeof_pattern`), pattern constants, `SIZE_CONFIG_SUFFIX_RE`, and `check_sanitized` logic.

---

## Removed / not used as `check_sanitized` pattern ids

Older designs included separate patterns for early-exit guards, MIN/MAX clamp-only heuristics on sink args, assert keywords, pointer-destination heuristics, malloc pairing, and extended “same macro” graphs. Those are **not** active pattern strings in the current three-pattern `check_sanitized` implementation. Historical outputs or docs may still mention legacy ids; new runs should use **`P1_sizeof`**, **`P2_config_size_naming`**, and **`P3_bounded_format`** only.
