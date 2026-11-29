/*
 * UCCG Correctness Benchmark — toy_copy_sink
 * ===========================================
 * Seven synthetic test cases (SC-01 … SC-07) that cover every pattern the
 * UCCG graph must handle.  Each case documents:
 *   • hop count from CONFIG node to sink
 *   • whether a plain grep "CONFIG_UCCG_*" in the sink line would find it
 *
 * EXPECTED RESULTS
 * ┌──────┬──────────────────────────────────────────────┬──────┬────────────┐
 * │  ID  │ Pattern                                      │ Hops │ grep finds │
 * ├──────┼──────────────────────────────────────────────┼──────┼────────────┤
 * │SC-01 │ Direct CONFIG in memcpy size arg             │  1   │     ✓      │
 * │SC-02 │ Macro alias  #define BUF_SZ CONFIG_UCCG_X   │  1   │     ✗      │
 * │SC-03 │ Struct field[CONFIG_UCCG_ADDR_LEN] (inline) │  2   │     ✗      │
 * │SC-04 │ Same struct defined in sc04_struct.h         │  2   │     ✗      │
 * │SC-05 │ 2-hop value chain  CONFIG→var→memcpy         │  2   │     ✗      │
 * │SC-06 │ Inter-procedural   CONFIG→var→param→memcpy  │  3   │     ✗      │
 * │SC-07 │ #ifdef control gate (bool CONFIG)            │  1   │     ✓      │
 * └──────┴──────────────────────────────────────────────┴──────┴────────────┘
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <string.h>
#include <stdint.h>
#include "sc04_struct.h"

/* ── SC-02: macro alias ────────────────────────────────────────────────────
 * The macro BUF_SZ is defined here; no CONFIG token appears at the call site.
 * grep "CONFIG_UCCG_X" on the memcpy line → no match.
 */
#define BUF_SZ CONFIG_UCCG_X

/* ── SC-03: inline struct with CONFIG-sized array ──────────────────────────
 * The struct is defined in this same file.  A developer grepping memcpy in
 * this file would still need to know that sc03_addr.addr is CONFIG-sized.
 */
struct sc03_addr {
    uint8_t addr[CONFIG_UCCG_ADDR_LEN];
};

/* ── SC-01: Direct CONFIG in memcpy size argument ──────────────────────────
 * 1-hop.  grep "CONFIG_UCCG_X" on this line → match (baseline catches it).
 */
static void sc01_direct(uint8_t *dst, const uint8_t *src)
{
    memcpy(dst, src, CONFIG_UCCG_X);          /* Hop1: SC-01 ✓ grep-visible */
}

/* ── SC-02: Macro alias one level above CONFIG ─────────────────────────────
 * 1-hop in the CPG (BUF_SZ is a literal after preprocessing), but the CONFIG
 * token does not appear in this line.
 * grep "CONFIG_UCCG_X" on the memcpy line → no match.
 */
static void sc02_macro_alias(uint8_t *dst, const uint8_t *src)
{
    memcpy(dst, src, BUF_SZ);                 /* Hop2: SC-02 ✗ grep-invisible */
}

/* ── SC-03: Struct field sized by CONFIG (defined in same file) ────────────
 * 2-hop: CONFIG_UCCG_ADDR_LEN → sc03_addr.addr → memcpy destination.
 * grep "CONFIG_UCCG_ADDR_LEN" on the memcpy line → no match.
 */
static void sc03_struct_field_inline(const uint8_t *src)
{
    struct sc03_addr ctx;

    memcpy(ctx.addr, src, sizeof(ctx.addr));  /* hop3 or hop4 SC-03 ✗ grep-invisible */
}

/* ── SC-04: Cross-file struct (struct defined in sc04_struct.h) ────────────
 * 2-hop: CONFIG_UCCG_ADDR_LEN lives in sc04_struct.h; this file never
 * mentions any CONFIG token.
 * grep "CONFIG_UCCG_ADDR_LEN" in main.c → no match at all.
 */
static void sc04_cross_file_struct(struct sc04_link_addr *lnk,
                                   const uint8_t *src)
{
    memcpy(lnk->raw, src, sizeof(lnk->raw));  /* hop3 or hop4 SC-04 ✗ grep-invisible */
}

/* ── SC-05: 2-hop value chain  CONFIG → local var → memcpy ────────────────
 * The CONFIG value is first assigned to a local variable; the variable is
 * then used as the size argument.
 * grep "CONFIG_UCCG_X" on the memcpy line → no match.
 */
static void sc05_value_chain_2hop(uint8_t *dst, const uint8_t *src)
{
    int sz = CONFIG_UCCG_X;

    memcpy(dst, src, (size_t)sz);             /* hop2: SC-05 ✗ grep-invisible */
}

/* SC-06 helper: receives the size as a parameter */
static void sc06_leaf(uint8_t *dst, const uint8_t *src, int length)
{
    memcpy(dst, src, (size_t)length);         /* hop3 or hop4 SC-06 ✗ grep-invisible */
}

/* ── SC-06: Inter-procedural  CONFIG → var → param → memcpy ───────────────
 * 3-hop: CONFIG is read in sc06_caller, propagated via a function parameter
 * into sc06_leaf where the actual memcpy resides.
 */
static void sc06_interprocedural(uint8_t *dst, const uint8_t *src)
{
    int sz = CONFIG_UCCG_X;

    sc06_leaf(dst, src, sz);                  /* SC-06 call site */
}

/* ── SC-07: #ifdef control gate (bool CONFIG) ──────────────────────────────
 * 1-hop control dependency: if CONFIG_UCCG_BOOL_Y is not set the memcpy is
 * compiled out entirely.  grep "CONFIG_UCCG_BOOL_Y" → match (baseline
 * catches it), but the *relationship* between the bool and the copy is what
 * UCCG models.
 */
static void sc07_ifdef_gate(uint8_t *dst, const uint8_t *src)
{
#ifdef CONFIG_UCCG_BOOL_Y
    memcpy(dst, src, 8);                      /* SC-07 ✓ grep-visible */
#endif
}

/* ─── main ─────────────────────────────────────────────────────────────────
 * Call every SC function so all nodes appear in the CPG.
 */
int main(void)
{
    uint8_t buf[64];
    uint8_t src[64];
    struct sc04_link_addr link;

    printk("UCCG correctness benchmark\n");

    sc01_direct(buf, src);
    sc02_macro_alias(buf, src);
    sc03_struct_field_inline(src);
    sc04_cross_file_struct(&link, src);
    sc05_value_chain_2hop(buf, src);
    sc06_interprocedural(buf, src);
    sc07_ifdef_gate(buf, src);

    return 0;
}
