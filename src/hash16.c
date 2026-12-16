/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* hash16.c - see hash16.h.  The functions that use AVX-512 carry a target attribute, so the file needs no build flags
 * of its own; they run only when the CPU has the instructions. */
#include "hash16.h"
#include <pzcore/defs.h>
#include <pzcore/impl/hash_tables.h>
#include <string.h>

#if defined(__x86_64__)
#include <immintrin.h>

#define F512 __attribute__((target("avx512f,avx512bw")))
#define I512 __attribute__((target("avx512f,avx512bw"), always_inline)) static inline
typedef __m512i v16;

bool sh_hash16_available(void)
{
    static int have = -1;
    if (have < 0) { __builtin_cpu_init(); have = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw"); }
    return have;
}

I512 v16 set1(uint32_t x) { return _mm512_set1_epi32((int)x); }
I512 v16 add(v16 a, v16 b) { return _mm512_add_epi32(a, b); }
I512 v16 xor3(v16 a, v16 b, v16 c) { return _mm512_ternarylogic_epi32(a, b, c, 0x96); }
#define ROR(x, n) _mm512_ror_epi32(x, n)

/* one SHA-256 compression of 16 blocks; w[j] holds word j of every lane (already big-endian values) */
I512 void sha256_block(v16 st[8], v16 w[16])
{
    v16 a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
#pragma GCC unroll 64
    for (int i = 0; i < 64; i++) {
        v16 wi;
        if (i < 16) wi = w[i];
        else {
            v16 w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            v16 s0 = xor3(ROR(w15, 7), ROR(w15, 18), _mm512_srli_epi32(w15, 3));
            v16 s1 = xor3(ROR(w2, 17), ROR(w2, 19), _mm512_srli_epi32(w2, 10));
            wi = add(add(w[i & 15], s0), add(w[(i + 9) & 15], s1));
            w[i & 15] = wi;
        }
        v16 t1 = add(add(add(h, xor3(ROR(e, 6), ROR(e, 11), ROR(e, 25))), add(_mm512_ternarylogic_epi32(e, f, g, 0xCA), wi)), set1(pz_sha256_k[i]));
        v16 t2 = add(xor3(ROR(a, 2), ROR(a, 13), ROR(a, 22)), _mm512_ternarylogic_epi32(a, b, c, 0xE8));
        h = g; g = f; f = e; e = add(d, t1); d = c; c = b; b = a; a = add(t1, t2);
    }
    st[0] = add(st[0], a); st[1] = add(st[1], b); st[2] = add(st[2], c); st[3] = add(st[3], d);
    st[4] = add(st[4], e); st[5] = add(st[5], f); st[6] = add(st[6], g); st[7] = add(st[7], h);
}

/* the five boolean functions of RIPEMD-160 as one instruction each */
I512 v16 rmd_f(int rd, v16 x, v16 y, v16 z)
{
    switch (rd) {
    case 0: return _mm512_ternarylogic_epi32(x, y, z, 0x96);      /* x ^ y ^ z */
    case 1: return _mm512_ternarylogic_epi32(x, y, z, 0xCA);      /* (x & y) | (~x & z) */
    case 2: return _mm512_ternarylogic_epi32(x, y, z, 0x59);      /* (x | ~y) ^ z */
    case 3: return _mm512_ternarylogic_epi32(x, y, z, 0xE4);      /* (x & z) | (y & ~z) */
    default: return _mm512_ternarylogic_epi32(x, y, z, 0x2D);     /* x ^ (y | ~z) */
    }
}

/* RIPEMD-160 of the 32-byte digests; m[0..7] are the digest words as little-endian values */
I512 void ripemd160_32(v16 m[16], v16 out[5])
{
    const uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    m[8] = set1(0x80);
    for (int i = 9; i < 16; i++) m[i] = _mm512_setzero_si512();
    m[14] = set1(256);
    v16 a = set1(h0), b = set1(h1), c = set1(h2), d = set1(h3), e = set1(h4);
    v16 a2 = a, b2 = b, c2 = c, d2 = d, e2 = e;
#pragma GCC unroll 80
    for (int j = 0; j < 80; j++) {
        const int rd = j / 16;
        v16 t = add(_mm512_rolv_epi32(add(add(a, rmd_f(rd, b, c, d)), add(m[pz_rmd_rl[j]], set1(pz_rmd_kl[rd]))), set1(pz_rmd_sl[j])), e);
        a = e; e = d; d = _mm512_rol_epi32(c, 10); c = b; b = t;
        t = add(_mm512_rolv_epi32(add(add(a2, rmd_f(4 - rd, b2, c2, d2)), add(m[pz_rmd_rr[j]], set1(pz_rmd_kr[rd]))), set1(pz_rmd_sr[j])), e2);
        a2 = e2; e2 = d2; d2 = _mm512_rol_epi32(c2, 10); c2 = b2; b2 = t;
    }
    out[0] = add(set1(h1), add(c, d2));
    out[1] = add(set1(h2), add(d, e2));
    out[2] = add(set1(h3), add(e, a2));
    out[3] = add(set1(h4), add(a, b2));
    out[4] = add(set1(h0), add(b, c2));
}

F512 void sh_hash160_x16(const uint8_t *msg, size_t stride, size_t len, uint8_t out[SH_H16_LANES][20])
{
    /* padded messages, then the same words lane by lane: W[block][word][lane] */
    uint8_t pad[128];
    uint32_t W[2][16][SH_H16_LANES], R[5][SH_H16_LANES];           /* read and written with unaligned moves on purpose */
    const int nblk = len + 9 > 64 ? 2 : 1;
    const size_t total = (size_t)nblk * 64;
    if (len > SH_H16_MAXLEN) return;
    for (int l = 0; l < SH_H16_LANES; l++) {
        memcpy(pad, msg + (size_t)l * stride, len);
        memset(pad + len, 0, total - len);
        pad[len] = 0x80;
        pad[total - 2] = (uint8_t)((len * 8) >> 8); pad[total - 1] = (uint8_t)(len * 8);
        for (size_t w = 0; w < total / 4; w++) memcpy(&W[w / 16][w % 16][l], pad + 4 * w, 4);
    }
    const v16 swap = _mm512_broadcast_i32x4(_mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12));
    v16 st[8], w[16], r[5];
    for (int i = 0; i < 8; i++) st[i] = set1(pz_sha256_h0[i]);
    for (int k = 0; k < nblk; k++) {
        for (int i = 0; i < 16; i++) w[i] = _mm512_shuffle_epi8(_mm512_loadu_si512((const void *)W[k][i]), swap);
        sha256_block(st, w);
    }
    for (int i = 0; i < 8; i++) w[i] = _mm512_shuffle_epi8(st[i], swap);     /* the digest bytes, read as little-endian words */
    ripemd160_32(w, r);
    for (int i = 0; i < 5; i++) _mm512_storeu_si512((void *)R[i], r[i]);
    for (int l = 0; l < SH_H16_LANES; l++)
        for (int i = 0; i < 5; i++) memcpy(out[l] + 4 * i, &R[i][l], 4);
}

#else

bool sh_hash16_available(void) { return false; }
void sh_hash160_x16(const uint8_t *msg, size_t stride, size_t len, uint8_t out[SH_H16_LANES][20]) { (void)msg; (void)stride; (void)len; (void)out; }

#endif
