/*
 * UCCG ZS-01: strlen-chain pattern
 * =================================
 * Models the real vulnerability where a CONFIG string is used as both the
 * source and the strlen() argument passed as size to memcpy().
 *
 * EXPECTED RESULTS
 * ┌──────┬──────────────────────────────────────────────────────┬──────┐
 * │  ID  │ Pattern                                              │ Hops │
 * ├──────┼──────────────────────────────────────────────────────┼──────┤
 * │ZS-01 │ CONFIG string → strlen(CONFIG) → memcpy size arg    │  2   │
 * └──────┴──────────────────────────────────────────────────────┴──────┘
 *
 * grep "CONFIG_ZS01_SSID" on the memcpy line → partial match (source arg),
 * but the *length* dependency via strlen is what UCCG must detect.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <string.h>
#include <stdint.h>

#define SSID_MAX_LEN 32

struct zs01_creds {
	char ssid[SSID_MAX_LEN];
	uint8_t ssid_len;
};

/* ── ZS-01: strlen-chain ───────────────────────────────────────────────────
 * CONFIG_ZS01_SSID is used as both the memcpy source and (via strlen) as the
 * length argument.  If CONFIG_ZS01_SSID is longer than SSID_MAX_LEN (32) the
 * memcpy overflows creds->ssid.
 *
 * Pattern detected:
 *   CONFIG_ZS01_SSID → strlen(CONFIG_ZS01_SSID) → memcpy(..., ..., strlen(...))
 *
 * grep "CONFIG_ZS01_SSID" on the memcpy line → finds the source arg only;
 * the overflow comes from the strlen() result in the size position.
 */
static void zs01_strlen_chain(struct zs01_creds *creds)
{
	memcpy(creds->ssid, CONFIG_ZS01_SSID, strlen(CONFIG_ZS01_SSID)); /* ZS-01 */
	creds->ssid_len = (uint8_t)strlen(CONFIG_ZS01_SSID);
}

int main(void)
{
	struct zs01_creds creds;

	printk("UCCG ZS-01 strlen-chain benchmark\n");

	zs01_strlen_chain(&creds);

	return 0;
}
