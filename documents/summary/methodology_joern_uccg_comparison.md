# Methodology: Joern vs UCCG Comparison

## Goal

This document explains the comparison methodology between Joern and UCCG for COPY_SINK analysis on the same target codebase. The focus is methodological clarity, not performance claims.

The comparison is designed to answer three practical questions:

1. Can Joern and UCCG identify overlapping COPY_SINK locations?
2. What findings appear only in Joern and not in UCCG?
3. What findings appear only in UCCG and not in Joern, and which of those are labeled as vulnerabilities?


## Fairness Principles

The comparison is built around strict fairness constraints:

- **Same source snapshot**: both tools are evaluated on the same code tree revision.
- **Same sink family**: the sink list is aligned with the pipeline COPY_SINK semantics.
- **Best-effort Joern extraction**: Joern findings are collected from the CPG call layer without ad-hoc manual filtering that would bias the result.
- **UCCG comparison scope**: UCCG entries used in this comparison are restricted to paths up to **max hop 3**.


## Data Artifacts

The method uses three output groups:

1. **Joern raw COPY_SINK findings**
   - Complete list of detected sink calls from Joern CPG.
   - Includes sink name, file, line, method, and call code.

2. **Joern CONFIG-related subset**
   - A derived subset of Joern findings where sink call code matches a CONFIG-oriented pattern.
   - This subset is used to examine config-related observability from Joern output.

3. **UCCG ground-truth-style findings**
   - UCCG entries with sink identity and correctness labeling.
   - Includes path context used to infer hop depth.


## Identity Model for Cross-Tool Matching

To compare outputs from two different systems, each finding is normalized to a common key:

- `file:line:sink`

This creates a deterministic, tool-agnostic matching unit for overlap and set-difference analysis.


## Comparison Layers

The workflow performs two comparison layers against UCCG:

### Layer A: Joern with CONFIG filtering vs UCCG

- Joern input set: CONFIG-related subset only.
- UCCG input set: full UCCG comparison set.
- Output categories:
  - overlap
  - Joern-only
  - UCCG-only
  - UCCG-only-vuln
  - overlap-vuln

### Layer B: Joern raw (without CONFIG filtering) vs UCCG

- Joern input set: all Joern COPY_SINK findings.
- UCCG input set: same as Layer A.
- Output categories are identical to Layer A.

Running both layers allows analysis of how CONFIG-based filtering changes coverage and disagreement.


## Hop Annotation in UCCG-Based Results

For any entry originating from UCCG (including overlap and UCCG-only), hop is derived from UCCG path structure and attached to the comparison output.

This supports interpretation of whether mismatches are concentrated in shallow or deeper dependency paths.


## Vulnerability-Oriented Subsets

The method explicitly extracts vulnerability-focused subsets:

- **UCCG-only-vuln**: findings present in UCCG-only where UCCG label indicates vulnerability.
- **Joern-UCCG overlap-vuln**: overlap findings where the UCCG side is labeled vulnerability.

These subsets isolate practical risk-relevant differences beyond pure set overlap.


## Integrity and Validation Logic

Before cross-tool comparison, Joern findings are validated for structural consistency:

- sink label must belong to the allowed sink family
- findings are partitioned into CONFIG-related and nonrelated sets using deterministic pattern rules

The objective is to ensure that comparison is performed on internally consistent data.


## Interpretation Scope

This methodology compares **observable findings** and **set relationships** between two analysis outputs. It does not assume that a non-overlap is automatically a false positive or false negative without further semantic triage.

The output is therefore intended as:

- a reproducible comparison structure
- a transparent disagreement map
- an input to reviewer-facing analysis of expressibility and triage effort


## Reproducibility Design

All generated reports are timestamped and saved as immutable snapshots. This preserves the exact state of each comparison run and enables side-by-side review over time without overwriting prior outputs.
