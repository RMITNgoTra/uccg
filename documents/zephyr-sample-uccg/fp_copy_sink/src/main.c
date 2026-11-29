/*
 * UCCG False-Positive & Cross-Config Isolation Regression Test
 * =============================================================
 * Two CONFIG symbols, each controlling a different struct field.
 * Tests that:
 *   (a) struct-field propagation fires ONLY for the correct CONFIG
 *   (b) unrelated structs with same-named fields are NOT matched
 *   (c) one CONFIG does not contaminate results of the other
 *
 * EXPECTED RESULTS
 * ┌──────┬──────────────────────────────────────────────────────────────┬────────┐
 * │  ID  │ Pattern                                                      │ Match? │
 * ├──────┼──────────────────────────────────────────────────────────────┼────────┤
 * │FP-01 │ TRUE POS:  sc03_addr.addr[CONFIG_UCCG_ADDR_LEN] → memcpy   │  YES   │
 * │FP-02 │ FALSE bait: net_addr.addr (fixed, no CONFIG) → memcpy       │   NO   │
 * │FP-03 │ FALSE bait: chained ctx->linkaddr.addr (net_addr) → memcpy  │   NO   │
 * │CI-01 │ TRUE POS:  test_packet.data[CONFIG_UCCG_PKT_LEN] → memcpy  │  YES   │
 * │CI-02 │ ISOLATION: pkt.data must NOT appear under ADDR_LEN          │   NO   │
 * │CI-03 │ ISOLATION: ctx.addr must NOT appear under PKT_LEN           │   NO   │
 * └──────┴──────────────────────────────────────────────────────────────┴────────┘
 *
 * CI-02 / CI-03 are verified by inspecting discovery output per-config:
 *   CONFIG_UCCG_ADDR_LEN → should see FP-01 only (not CI-01)
 *   CONFIG_UCCG_PKT_LEN  → should see CI-01 only (not FP-01)
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <string.h>
#include <stdint.h>

/* ── Struct #1: controlled by CONFIG_UCCG_ADDR_LEN ─────────────────────── */
struct sc03_addr {
    uint8_t addr[CONFIG_UCCG_ADDR_LEN];    /* CONFIG_UCCG_ADDR_LEN controls this */
};

/* ── Struct #2: controlled by CONFIG_UCCG_PKT_LEN ──────────────────────── */
struct test_packet {
    uint8_t data[CONFIG_UCCG_PKT_LEN];     /* CONFIG_UCCG_PKT_LEN controls this */
    uint16_t seq;
};

/* ── Unrelated: fixed-size addr, no CONFIG ──────────────────────────────── */
struct net_addr {
    uint8_t addr[8];                        /* fixed — NOT CONFIG-controlled */
};

/* ── Wrapper: ctx->linkaddr.addr chained access bait ────────────────────── */
struct net_ctx {
    struct net_addr linkaddr;               /* type: net_addr, NOT sc03_addr */
    uint32_t flags;
};

/* ── FP-01: TRUE POSITIVE (CONFIG_UCCG_ADDR_LEN) ──────────────────────────
 * Must appear under CONFIG_UCCG_ADDR_LEN only, NOT under CONFIG_UCCG_PKT_LEN.
 */
static void fp01_addr_true_positive(const uint8_t *src)
{
    struct sc03_addr ctx;
    memcpy(ctx.addr, src, sizeof(ctx.addr));    /* FP-01 ✓ ADDR_LEN only */
}

/* ── FP-02: FALSE POSITIVE bait — direct, no CONFIG ───────────────────────
 * net_addr.addr is fixed — must NOT appear under any CONFIG.
 */
static void fp02_false_positive_direct(struct net_addr *na, const uint8_t *src)
{
    memcpy(na->addr, src, 8);                   /* FP-02 ✗ no match */
}

/* ── FP-03: FALSE POSITIVE bait — chained ctx->linkaddr.addr ──────────────
 * Mirrors ieee802154.c:676.  linkaddr has type net_addr, NOT sc03_addr.
 * Must NOT appear under any CONFIG.
 */
static void fp03_false_positive_chained(struct net_ctx *ctx, const uint8_t *src)
{
    memcpy(ctx->linkaddr.addr, src, 8);         /* FP-03 ✗ no match */
}

/* ── CI-01: TRUE POSITIVE (CONFIG_UCCG_PKT_LEN) ───────────────────────────
 * Must appear under CONFIG_UCCG_PKT_LEN only, NOT under CONFIG_UCCG_ADDR_LEN.
 */
static void ci01_pkt_true_positive(const uint8_t *src)
{
    struct test_packet pkt;
    memcpy(pkt.data, src, sizeof(pkt.data));    /* CI-01 ✓ PKT_LEN only */
}

/* ── CI-02 / CI-03: cross-contamination visible via per-config output ──────
 * No extra functions needed:
 *   fp01_addr_true_positive must NOT appear under CONFIG_UCCG_PKT_LEN  (CI-03)
 *   ci01_pkt_true_positive  must NOT appear under CONFIG_UCCG_ADDR_LEN (CI-02)
 * This is verified by inspecting the discovery JSON output per config.
 */

/* ─── main ──────────────────────────────────────────────────────────────── */
int main(void)
{
    uint8_t src[128];
    struct sc03_addr a;
    struct net_addr na;
    struct net_ctx ctx;

    (void)a;
    fp01_addr_true_positive(src);
    fp02_false_positive_direct(&na, src);
    fp03_false_positive_chained(&ctx, src);
    ci01_pkt_true_positive(src);

    return 0;
}
