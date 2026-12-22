/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* hash.h - SHA-256, double SHA-256, RIPEMD-160 and HASH160 (RIPEMD-160 of SHA-256, the hash of a Bitcoin public key) of byte strings.
 *
 * One-shot functions: the whole message is given at once. data may be NULL only when len is 0, and the message may be of any length
 * (the length counter wraps above 2^61 bytes, as the hash definitions do). out never overlaps data. Thread-safe, no allocation.
 * The 16-lane hash160 of many public keys at a time is in hash16.c. */
#ifndef SH_CRYPTO_HASH_H
#define SH_CRYPTO_HASH_H

#include <stdbool.h>
#include "defs.h"

void sh_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
/* the same digest as sh_sha256, with the SHA instructions where the processor has them: for hashing by the million (the ids of
 * the units of a plan).  The reference route does not use it. */
void sh_sha256_quick(const uint8_t *data, size_t len, uint8_t out[32]);
/* true when sh_sha256_quick runs on the SHA instructions (they are there and its self-check against sh_sha256 passed) */
bool sh_sha256_quick_fast(void);
void sh_sha256d(const uint8_t *data, size_t len, uint8_t out[32]);       /* SHA-256 of the SHA-256 */
void sh_hash160(const uint8_t *data, size_t len, uint8_t out[20]);       /* RIPEMD-160 of the SHA-256 */

/* The SHA-256 compression function on one 64-byte block, for callers that manage the padding themselves (mid-states,
 * fixed-size messages): w_in holds the sixteen words of the block already converted from big-endian; state is H0..H7 (start
 * from the initial values of FIPS 180-4). */
void sh_sha256_compress(uint32_t state[8], const uint32_t w_in[16]);

#endif
