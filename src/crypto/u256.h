/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* u256.h - 256-bit unsigned integers: four 64-bit limbs, least significant first, plus the arithmetic modulo the order of
 * the secp256k1 group.
 *
 * Everything small is static inline. Nothing here allocates, reads global state or fails: an operation either has a result for
 * every input or documents the one input it cannot take. All functions are thread-safe and none is constant-time. */
#ifndef SH_CRYPTO_U256_H
#define SH_CRYPTO_U256_H

#include "defs.h"

typedef struct { uint64_t w[4]; } sh_u256;

static inline sh_u256 sh_u256_zero(void) { sh_u256 r = {{0, 0, 0, 0}}; return r; }
static inline sh_u256 sh_u256_from_u64(uint64_t v) { sh_u256 r = {{v, 0, 0, 0}}; return r; }
static inline bool sh_u256_is_zero(const sh_u256 *a) { return (a->w[0] | a->w[1] | a->w[2] | a->w[3]) == 0; }

/* -1, 0 or 1 as a is below, equal to or above b */
static inline int sh_u256_cmp(const sh_u256 *a, const sh_u256 *b)
{
    for (int i = 3; i >= 0; i--) {
        if (a->w[i] != b->w[i]) return a->w[i] > b->w[i] ? 1 : -1;
    }
    return 0;
}

/* r = a + b mod 2^256; returns the carry out (0 or 1). r may alias a or b. */
static inline uint64_t sh_u256_add(sh_u256 *r, const sh_u256 *a, const sh_u256 *b)
{
    sh_u128 c = 0;
    for (int i = 0; i < 4; i++) {
        c += (sh_u128)a->w[i] + b->w[i];
        r->w[i] = (uint64_t)c;
        c >>= 64;
    }
    return (uint64_t)c;
}

/* r = a - b mod 2^256; returns the borrow out (0 or 1). r may alias a or b. */
static inline uint64_t sh_u256_sub(sh_u256 *r, const sh_u256 *a, const sh_u256 *b)
{
    uint64_t br = 0;
    for (int i = 0; i < 4; i++) {
        sh_u128 d = (sh_u128)a->w[i] - b->w[i] - br;
        r->w[i] = (uint64_t)d;
        br = (uint64_t)(d >> 64) & 1;
    }
    return br;
}

/* 32 bytes, most significant first */
static inline void sh_u256_to_be(const sh_u256 *a, uint8_t out[32])
{
    for (int i = 0; i < 4; i++) {
        const uint64_t v = a->w[3 - i];
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(v >> (56 - 8 * j));
    }
}

static inline void sh_u256_from_be(sh_u256 *r, const uint8_t in[32])
{
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = v << 8 | in[i * 8 + j];
        r->w[3 - i] = v;
    }
}

/* The order n of the secp256k1 group. */
extern const sh_u256 sh_secp256k1_n;

/* r = a + b mod n and r = a - b mod n. Both operands must already be below n. r may alias a or b. */
void sh_u256_addmod_n(sh_u256 *r, const sh_u256 *a, const sh_u256 *b);
void sh_u256_submod_n(sh_u256 *r, const sh_u256 *a, const sh_u256 *b);

#endif
