/*
 * sc04_struct.h — Cross-file struct definition for SC-04 correctness test.
 *
 * SC-04 tests that UCCG detects CONFIG→sink links even when the struct
 * carrying a CONFIG-sized array is defined in a *different* translation unit
 * from the sink call.  A plain grep of the sink file would never see the
 * CONFIG token.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef UCCG_SC04_STRUCT_H
#define UCCG_SC04_STRUCT_H

#include <stdint.h>
#include <autoconf.h>   /* pulls in CONFIG_UCCG_ADDR_LEN */

/**
 * SC-04 struct: array dimension is CONFIG_UCCG_ADDR_LEN.
 * Defined here (separate header), used in main.c.
 * grep "CONFIG_UCCG_ADDR_LEN" inside main.c → no match.
 */
struct sc04_link_addr {
    uint8_t raw[CONFIG_UCCG_ADDR_LEN];
};

#endif /* UCCG_SC04_STRUCT_H */
