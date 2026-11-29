/*
 * UCCG CONTROLS-gating correctness benchmark.
 *
 * The AFFECTS suite (samples/uccg/toy_copy_sink and friends) exercises value
 * propagation: a configuration value flows into a copy length. This suite
 * exercises the other cross-layer edge type, CONTROLS: a configuration symbol
 * decides whether a copy sink is compiled at all.
 *
 * Every case below contains a genuine out-of-bounds write, reachable only under
 * the assignment named in the table. Cases are ordered so that the arms which
 * de-select code (#ifndef, #else, #elif) follow the plain positive gate: those
 * are the arms whose vulnerable assignment is the *negation* of the symbol, and
 * a model that records only "gated by CONFIG_X" cannot tell them apart.
 *
 * ┌───────┬────────────────────────────────────────┬────────────────────────────┐
 * │ Case  │ Gating construct                       │ Vulnerable assignment      │
 * ├───────┼────────────────────────────────────────┼────────────────────────────┤
 * │ CG-01 │ #ifdef CONFIG_X                        │ X=y                        │
 * │ CG-02 │ #ifndef CONFIG_X                       │ X=n          (negated)     │
 * │ CG-03 │ #else of #ifdef CONFIG_X               │ X=n          (negated)     │
 * │ CG-04 │ #elif chain on an int symbol           │ MODE=2                     │
 * │ CG-05 │ #ifdef nested inside #ifdef            │ OUTER=y AND INNER=y        │
 * │ CG-06 │ #if defined(A) && defined(B)           │ A=y AND B=y                │
 * │ CG-07 │ sink gated by S, bounds check gated by │ S=y AND G=n  (asymmetric)  │
 * │       │ a different symbol G                   │                            │
 * │ CG-08 │ gated helper called from ungated code  │ CROSSFN=y   (cross-fn)     │
 * └───────┴────────────────────────────────────────┴────────────────────────────┘
 */

#include <string.h>
#include <stdint.h>
#include <stdio.h>

#define CG_DST_LEN 16
#define CG_SRC_LEN 32

static uint8_t cg_src[CG_SRC_LEN];

/* ── CG-01: plain positive gate ──────────────────────────────────────────────
 * The memcpy exists only when CONFIG_UCCG_CG_BASIC is set. This is the shape
 * the original SC-07 test covers, and the baseline every model should find.
 */
static void cg01_positive_gate(void)
{
	uint8_t dst[CG_DST_LEN];

#ifdef CONFIG_UCCG_CG_BASIC
	/* copies 32 bytes into 16: overflow whenever this arm is compiled */
	memcpy(dst, cg_src, CG_SRC_LEN);
#endif
	(void)dst;
}

/* ── CG-02: negative gate ────────────────────────────────────────────────────
 * The bounded path is compiled when CONFIG_UCCG_CG_SAFE_MODE is set; the
 * unbounded fallback is compiled when it is NOT. Reporting this sink as
 * "gated by CONFIG_UCCG_CG_SAFE_MODE" without a negation flag inverts the
 * assignment an analyst must set to reproduce it.
 */
static void cg02_negative_gate(void)
{
	uint8_t dst[CG_DST_LEN];

#ifndef CONFIG_UCCG_CG_SAFE_MODE
	memcpy(dst, cg_src, CG_SRC_LEN);
#endif
	(void)dst;
}

/* ── CG-03: #else arm ────────────────────────────────────────────────────────
 * Same inversion as CG-02, expressed through #else instead of #ifndef. The
 * safe copy is in the #ifdef arm, the overflow in the #else.
 */
static void cg03_else_arm(void)
{
	uint8_t dst[CG_DST_LEN];

#ifdef CONFIG_UCCG_CG_FAST
	memcpy(dst, cg_src, sizeof(dst));
#else
	memcpy(dst, cg_src, CG_SRC_LEN);
#endif
	(void)dst;
}

/* ── CG-04: #elif chain ──────────────────────────────────────────────────────
 * The vulnerable arm is neither the #if nor the #else but the middle of a
 * chain, so its condition is "MODE != 1 AND MODE == 2".
 */
static void cg04_elif_chain(void)
{
	uint8_t dst[CG_DST_LEN];

#if CONFIG_UCCG_CG_MODE == 1
	memcpy(dst, cg_src, sizeof(dst));
#elif CONFIG_UCCG_CG_MODE == 2
	memcpy(dst, cg_src, CG_SRC_LEN);
#else
	memset(dst, 0, sizeof(dst));
#endif
	(void)dst;
}

/* ── CG-05: nested gates ─────────────────────────────────────────────────────
 * The sink is inside two regions. Attributing it to only the innermost symbol
 * loses the fact that the outer one must hold too.
 */
static void cg05_nested_gates(void)
{
	uint8_t dst[CG_DST_LEN];

#ifdef CONFIG_UCCG_CG_OUTER
#ifdef CONFIG_UCCG_CG_INNER
	memcpy(dst, cg_src, CG_SRC_LEN);
#endif
#endif
	(void)dst;
}

/* ── CG-06: compound condition ───────────────────────────────────────────────
 * One directive, two symbols. A regex that keeps only the first match records
 * half the condition.
 */
static void cg06_compound_condition(void)
{
	uint8_t dst[CG_DST_LEN];

#if defined(CONFIG_UCCG_CG_A) && defined(CONFIG_UCCG_CG_B)
	memcpy(dst, cg_src, CG_SRC_LEN);
#endif
	(void)dst;
}

/* ── CG-07: asymmetric gating ────────────────────────────────────────────────
 * The bounds check and the sink it protects are governed by *different*
 * symbols. With ASYM_SINK=y and ASYM_GUARD=n the sink is compiled and its
 * check is not, so a configuration that is valid on both symbols individually
 * produces an unguarded copy. Deciding this needs both symbols evaluated
 * together; neither one alone identifies the defect.
 */
static void cg07_asymmetric_gate(size_t len)
{
	uint8_t dst[CG_DST_LEN];

#ifdef CONFIG_UCCG_CG_ASYM_GUARD
	if (len > sizeof(dst)) {
		return;
	}
#endif

#ifdef CONFIG_UCCG_CG_ASYM_SINK
	memcpy(dst, cg_src, len);
#endif
	(void)dst;
}

/* ── CG-08: gated helper reached across a call ───────────────────────────────
 * The sink is not lexically inside a gated region in the calling function; the
 * whole helper is gated, and the call site is not. Reaching it requires one
 * traversal hop past the region.
 */
#ifdef CONFIG_UCCG_CG_CROSSFN
static void cg08_gated_helper(uint8_t *dst)
{
	memcpy(dst, cg_src, CG_SRC_LEN);
}
#endif

static void cg08_crossfn_caller(void)
{
	uint8_t dst[CG_DST_LEN];

#ifdef CONFIG_UCCG_CG_CROSSFN
	cg08_gated_helper(dst);
#endif
	(void)dst;
}

int main(void)
{
	memset(cg_src, 0xAA, sizeof(cg_src));

	cg01_positive_gate();
	cg02_negative_gate();
	cg03_else_arm();
	cg04_elif_chain();
	cg05_nested_gates();
	cg06_compound_condition();
	cg07_asymmetric_gate(CG_SRC_LEN);
	cg08_crossfn_caller();

	printf("UCCG controls gate\n");
	return 0;
}
