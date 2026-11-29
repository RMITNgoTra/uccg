/*
 * UCCG ZS-02: buffer-size-through-conditional-macro (network-style)
 * ==================================================================
 * Single benchmark: CONFIG reaches a struct field dimension only through
 * #if / #elif / #else, mirroring real Zephyr net/l2 style:
 *
 *   #if CONFIG_ZS02_LINK_ADDR_LEN > 0
 *   #define ZS02_COND_MAX CONFIG_ZS02_LINK_ADDR_LEN
 *   #elif defined(CONFIG_ZS02_USE_EXTENDED)
 *   #define ZS02_COND_MAX 8
 *   #else
 *   #define ZS02_COND_MAX 6
 *   #endif
 *
 * EXPECTED (static / norm-affects): MEMBER dimension tends to be a literal after
 * preprocessing, so CONFIG→field→memcpy is often a coverage gap; the memcpy line
 * still has no textual CONFIG (grep-invisible).
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <string.h>
#include <stdint.h>


#if CONFIG_ZS02_LINK_ADDR_LEN > 0
#define ZS02_COND_MAX CONFIG_ZS02_LINK_ADDR_LEN
#elif defined(CONFIG_ZS02_USE_EXTENDED)
#define ZS02_COND_MAX 8
#else
#define ZS02_COND_MAX 6
#endif

struct zs02_link_addr {
	uint8_t addr[ZS02_COND_MAX];
	uint8_t len;
};

struct zs02_iface_ctx {
	struct zs02_link_addr linkaddr;
};

static void zs02_buf_size_chain(struct zs02_iface_ctx *ctx, const uint8_t *eui64)
{
	memcpy(ctx->linkaddr.addr, eui64, 8);
	ctx->linkaddr.len = 8;
}

int main(void)
{
	struct zs02_iface_ctx iface;
	uint8_t eui64[8] = {0x02, 0x00, 0x00, 0xff, 0xfe, 0x00, 0x00, 0x01};

	printk("UCCG ZS-02 buf-size-through-const benchmark\n");

	zs02_buf_size_chain(&iface, eui64);

	return 0;
}
