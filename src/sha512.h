/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* sha512.h - SHA-512, HMAC-SHA512 and the PBKDF2 of BIP39 / Electrum: scalar, on 4 lanes (AVX2) and on 8 lanes (AVX-512). */
#ifndef SH_SHA512_H
#define SH_SHA512_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SH_LANES 8

extern const uint64_t sh_sha512_iv[8];

/* one compression: st = st (+) block; m holds the 16 big-endian words of the block */
void sh_sha512_block(uint64_t st[8], const uint64_t m[16]);
void sh_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void sh_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[64]);

/* What the 2047 later rounds of PBKDF2-HMAC-SHA512 need: the two key states and U1 (also the running xor T). */
typedef struct { uint64_t ist[8], ost[8], u1[8]; } sh_pbkdf2_prep;

/* password = the mnemonic text, salt = prefix + passphrase ("mnemonic" for BIP39, "electrum" for Electrum v2).
 * The phrase has any length; the passphrase is given as it is hashed (sh_pass_hashed), at most SH_PASS_BYTES long. */
void sh_pbkdf2_prepare(sh_pbkdf2_prep *p, const uint8_t *pw, size_t pwlen, const char *prefix, const uint8_t *pass, size_t passlen);
/* rounds 2..2048 of one prepared item; out = the 64-byte seed as 8 big-endian words */
void sh_pbkdf2_finish_scalar(const sh_pbkdf2_prep *p, uint64_t out[8]);
/* the same for n items, by the route in use */
void sh_pbkdf2_finish(const sh_pbkdf2_prep *p, uint64_t (*out)[8], size_t n);

/* The routes of sh_pbkdf2_finish, sh_hmac_block_x8 and sh_block_x8, slowest first: a CPU that runs one runs those before it. */
enum { SH_ROUTE_AUTO, SH_ROUTE_SCALAR, SH_ROUTE_AVX2, SH_ROUTE_AVX512 };
bool sh_sha512_route_ok(int route);                    /* whether this CPU runs it */
/* choose a route (tests); SH_ROUTE_AUTO, the setting at start, is the last one this CPU runs.  A route it does not run is
 * not taken.  Returns the previous setting. */
int sh_sha512_route(int route);
int sh_sha512_route_used(void);                        /* the route in use: never SH_ROUTE_AUTO */
const char *sh_sha512_route_text(void);                /* the same for a message: "scalar", "on 4 lanes (AVX2)" or "on 8 lanes (AVX-512)" */

/* 8 single-block HMACs at once: key states already absorbed (ist / ost per lane), message = one padded block per lane.
 * blk[w][l] = word w of lane l; out[l] = the 64-byte tag of lane l as 8 words. */
void sh_hmac_block_x8(const uint64_t ist[SH_LANES][8], const uint64_t ost[SH_LANES][8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8]);
/* one generic compression on 8 lanes: out[l] = init[l] (+) block of lane l (out may alias init) */
void sh_block_x8(const uint64_t init[SH_LANES][8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8]);
/* key states of an HMAC key of any length */
void sh_hmac_key_states(const uint8_t *key, size_t keylen, uint64_t ist[8], uint64_t ost[8]);

static inline uint64_t sh_be64(const uint8_t *p)
{
    return (uint64_t)p[0] << 56 | (uint64_t)p[1] << 48 | (uint64_t)p[2] << 40 | (uint64_t)p[3] << 32 | (uint64_t)p[4] << 24 | (uint64_t)p[5] << 16 |
           (uint64_t)p[6] << 8 | p[7];
}
static inline void sh_put_be64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

#endif
