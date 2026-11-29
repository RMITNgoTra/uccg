# Candidate sets and triage labels

This directory holds the discovery output behind every number in the paper.
Two sets of files exist for the `AFFECTS` runs and they are **not** duplicates,
so read this before reproducing a figure.

## Which files back which numbers

| Paper | File |
|---|---|
| Zephyr `AFFECTS` per hop (68 / 213 / 348; safe/unsafe 46/22, 114/99, 236/112) | `resultZephyr/discovery/san/zephyr_hop{1,2,3}.json` |
| U-Boot `AFFECTS` per hop (54 / 50 / 55) | `resultUboot/discovery/uboot_triage_hop{1,2,3}.json` |
| Zephyr `CONTROLS` per hop (0 / 1{,}305 / 16) | `resultZephyr/discovery/zephyr_controls_triage_hop{1,2,3}.json` |
| U-Boot `CONTROLS` per hop (0 / 604 / 5) | `resultUboot/discovery/uboot_controls_triage_hop{1,2,3}.json` |
| Linux candidates (154 raw, 95 dedup, 32 flagged) | `resultLinux/discovery/linux_hop{1,2,3}.json` |
| Sanitizer ablation (396 safe / 233 unsafe, recall per scenario) | `*/discovery/san/*_sanitizer_ablation_table*.json` |
| Hop 4-5 sensitivity | `zephyr_notriage_hop{4,5}.json`, `uboot_no_triage_hop{4,5}.json` |

## The two `AFFECTS` sets

For Zephyr, `san/zephyr_hop*.json` and `zephyr_triage_hop*.json` cover the same
629 deduplicated candidates and carry the same `ground_truth` labels, but their
`triage` field differs (46/22, 114/99, 236/112 against 20/48, 120/93, 239/109).

`san/` is the run reported in the paper. Its `summary` block records
`raw_candidate_count: 1159` with `post_sanitizer_count: 629`, so the three
sanitizer patterns were applied; the top-level files record
`post_sanitizer_count == raw_candidate_count`, so they predate that stage and
their `triage` field comes from an earlier configuration. Use `san/` for
anything involving sanitizer verdicts, precision or the ablation.

For U-Boot the situation is reversed and the paper uses the top-level
`uboot_triage_hop*.json`, whose 54 / 50 / 55 rows total the 159 the paper
reports. `san/uboot_hop*.json` holds 158 because it lacks one hop-1 row,
`board/toradex/common/tdx-cfg-block.c:375` under
`CONFIG_TDX_CFG_BLOCK_OFFSET`. That row is a false positive and belongs to no
finding, so the discrepancy affects a candidate count and nothing else.

`ground_truth` is identical wherever a row appears in both sets. No finding in
the paper depends on which file is read.

## Label vocabulary

- `triage` is the sanitizer verdict, `safe` or `vuln`
- `ground_truth` is the manual label. `vuln` marks a confirmed defect;
  `safe (vuln in theory not reality)` marks a copy that is unbounded as written
  but unreachable in practice; `vuln (synthetic CG suite, not a real finding)`
  marks the eleven Zephyr gating cases that are defective by construction and
  are excluded from every reported count
- `correctness` carries the reason where one was recorded

`ground_truth` is complete for every candidate set listed in the table above.
The `*_notriage_*` and `*_no_triage_*` files are the hop 4-5 sensitivity runs
and are deliberately unlabelled; the paper reports only their volume and
runtime, never a finding from them.

## Two confirmed defects that are not findings

`cmd/nvedit.c:236` and `drivers/mtd/nand/raw/nand.c:63` carry
`ground_truth: vuln` but appear in no row of the paper's finding table. Both
are genuine by our criteria and neither was reported upstream, so the paper
counts only disclosed findings and says so in Section 7. The labels are left as
they are rather than softened.

## Regenerated metadata

The `summary` block of ten files claimed pending rows that their own `rows`
array did not contain, an artefact of the blocks not being rewritten after
triage finished. They were recomputed from the rows on 10 Aug 2026, as was
`resultZephyr/discovery/zephyr_triage_ground_truth_summary.json`, which had
recorded 633 candidates against an actual 629. No `ground_truth` or `triage`
label was changed by that pass.

Two labels were corrected separately on the same date, each with its reason
recorded in the row:

- `common/cli_hush.c:1030` in the U-Boot `CONTROLS` set, `safe` to `vuln`.
  This is UCCG-UBOOT-04, which had been disclosed upstream and carries a
  maintainer's `Reviewed-by`, so `safe` was wrong.
- `board/toradex/common/tdx-cfg-block.c:375` in the U-Boot `AFFECTS` set,
  `pending` to `safe`. The destination is allocated by the caller with exactly
  `TDX_CFG_BLOCK_MAX_SIZE`, a bound that sits outside the two-hop sanitizer
  neighbourhood. It was the only untriaged row in any reported candidate set.
