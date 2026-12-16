/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* hash16.h - HASH160 (RIPEMD-160 of SHA-256) of 16 short messages at once, one per 32-bit lane of an AVX-512 register.
 *
 * The address stage hashes every derived key in up to three forms (33-byte compressed key, 65-byte uncompressed key,
 * 22-byte P2SH script); one key at a time that is a quarter of the stage.  Sixteen at once cost about as much as two. */
#ifndef SH_HASH16_H
#define SH_HASH16_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SH_H16_LANES 16
#define SH_H16_MAXLEN 119              /* two SHA-256 blocks at most */

/* true when the CPU has AVX-512 F and BW; sh_hash160_x16 may only be called then */
bool sh_hash16_available(void);
/* out[l] = HASH160 of the len bytes at msg + l * stride, for l = 0..15; len <= SH_H16_MAXLEN */
void sh_hash160_x16(const uint8_t *msg, size_t stride, size_t len, uint8_t out[SH_H16_LANES][20]);

#endif
