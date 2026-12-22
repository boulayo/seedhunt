/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* hash.c - SHA-256, RIPEMD-160 and HASH160 (portable scalar code). */
#include "hash.h"
#include "hash_tables.h"
#include "bytes.h"

static inline uint32_t rotr32(uint32_t x, int n) { return x >> n | x << (32 - n); }
static inline uint32_t rotl32(uint32_t x, int n) { return x << n | x >> (32 - n); }

/* The rounds are unrolled by the compiler (the tables and the round constants then fold into immediates), and the message schedule
 * is computed in a 16-word window as the rounds consume it: this takes a block from 255 ns to 205 ns on the machine it was
 * tuned on. The result is the same bit for bit (checked against the plain loop on 100000 random blocks, and by the tests). */
void sh_sha256_compress(uint32_t st[8], const uint32_t win[16])
{
    uint32_t w[16];
    memcpy(w, win, 64);
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
#pragma GCC unroll 64
    for (int i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = w[i];
        } else {
            const uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            wi = w[i & 15] + (rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3)) + w[(i + 9) & 15] + (rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10));
            w[i & 15] = wi;
        }
        const uint32_t t1 = h + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + (g ^ (e & (f ^ g))) + sh_sha256_k[i] + wi;
        const uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) | (c & (a | b)));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/* the compression function over nblocks consecutive 64-byte blocks of data */
static void sha256_blocks(uint32_t st[8], const uint8_t *data, size_t nblocks)
{
    for (size_t i = 0; i < nblocks; i++) {
        uint32_t w[16];
        for (int j = 0; j < 16; j++) w[j] = load_be32(data + i * 64 + j * 4);
        sh_sha256_compress(st, w);
    }
}

void sh_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t st[8];
    memcpy(st, sh_sha256_h0, sizeof st);
    uint8_t blk[128];
    const size_t full = len / 64;
    sha256_blocks(st, data, full);
    const size_t rem = len - full * 64;
    memset(blk, 0, sizeof blk);
    if (rem) memcpy(blk, data + full * 64, rem);
    blk[rem] = 0x80;
    const size_t nb = rem + 9 > 64 ? 2 : 1;
    const uint64_t bits = (uint64_t)len * 8;
    for (int j = 0; j < 8; j++) blk[nb * 64 - 1 - j] = (uint8_t)(bits >> (8 * j));
    sha256_blocks(st, blk, nb);
    for (int j = 0; j < 8; j++) store_be32(out + j * 4, st[j]);
}

#if defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
/* The compression with the SHA instructions, for sh_sha256_quick alone: a block in a fifth of the time.  sh_sha256 and the
 * reference route stay on the portable code above. */
__attribute__((target("sha,sse4.1,ssse3")))
static void sha256_blocks_ni(uint32_t st[8], const uint8_t *data, size_t nblocks)
{
    const __m128i swap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    __m128i s0 = _mm_set_epi32((int)st[0], (int)st[1], (int)st[4], (int)st[5]);   /* ABEF */
    __m128i s1 = _mm_set_epi32((int)st[2], (int)st[3], (int)st[6], (int)st[7]);   /* CDGH */
    for (size_t b = 0; b < nblocks; b++, data += 64) {
        const __m128i i0 = s0, i1 = s1;
        __m128i m[4];
        for (int i = 0; i < 4; i++) m[i] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 16 * i)), swap);
        for (int r = 0; r < 16; r++) {
            const __m128i t = _mm_add_epi32(m[r & 3], _mm_loadu_si128((const __m128i *)(sh_sha256_k + 4 * r)));
            s1 = _mm_sha256rnds2_epu32(s1, s0, t);
            s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(t, 0x0E));
            if (r < 12) {                                   /* the next four words of the schedule */
                __m128i a = _mm_sha256msg1_epu32(m[r & 3], m[(r + 1) & 3]);
                a = _mm_add_epi32(a, _mm_alignr_epi8(m[(r + 3) & 3], m[(r + 2) & 3], 4));
                m[r & 3] = _mm_sha256msg2_epu32(a, m[(r + 3) & 3]);
            }
        }
        s0 = _mm_add_epi32(s0, i0); s1 = _mm_add_epi32(s1, i1);
    }
    st[0] = (uint32_t)_mm_extract_epi32(s0, 3); st[1] = (uint32_t)_mm_extract_epi32(s0, 2); st[4] = (uint32_t)_mm_extract_epi32(s0, 1); st[5] = (uint32_t)_mm_extract_epi32(s0, 0);
    st[2] = (uint32_t)_mm_extract_epi32(s1, 3); st[3] = (uint32_t)_mm_extract_epi32(s1, 2); st[6] = (uint32_t)_mm_extract_epi32(s1, 1); st[7] = (uint32_t)_mm_extract_epi32(s1, 0);
}
static void sha256_ni(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t st[8];
    memcpy(st, sh_sha256_h0, sizeof st);
    uint8_t blk[128];
    const size_t full = len / 64, rem = len - full * 64, nb = rem + 9 > 64 ? 2 : 1;
    sha256_blocks_ni(st, data, full);
    memset(blk, 0, sizeof blk);
    if (rem) memcpy(blk, data + full * 64, rem);
    blk[rem] = 0x80;
    const uint64_t bits = (uint64_t)len * 8;
    for (int j = 0; j < 8; j++) blk[nb * 64 - 1 - j] = (uint8_t)(bits >> (8 * j));
    sha256_blocks_ni(st, blk, nb);
    for (int j = 0; j < 8; j++) store_be32(out + j * 4, st[j]);
}

/* 0: not asked yet, 1: the processor has SHA, SSE4.1 and SSSE3 and the fast code agrees with the portable one, -1: not so */
static int g_sha_ni;
static int sha_ni_ask(void)
{
    unsigned a, b, c, d;
    int have = -1;
    if (__get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 29 & 1) && __get_cpuid(1, &a, &b, &c, &d) && (c >> 19 & 1) && (c >> 9 & 1)) have = 1;
    /* The self-check of this fast path, before its first use: the names of the units of a journal come from it.  Texts of
     * every length around the block borders, against the portable code; one difference and the portable code serves. */
    uint8_t text[200], fast[32], slow[32];
    for (size_t i = 0; i < sizeof text; i++) text[i] = (uint8_t)(i * 151 + 7);
    for (size_t len = 0; have > 0 && len <= sizeof text; len++) {
        sha256_ni(text, len, fast);
        sh_sha256(text, len, slow);
        if (memcmp(fast, slow, 32)) have = -1;
    }
    return g_sha_ni = have;                                 /* the same value whichever thread writes it */
}
#endif

bool sh_sha256_quick_fast(void)
{
#if defined(__x86_64__)
    int ni = g_sha_ni;
    if (!ni) ni = sha_ni_ask();
    return ni > 0;
#else
    return false;
#endif
}

void sh_sha256_quick(const uint8_t *data, size_t len, uint8_t out[32])
{
#if defined(__x86_64__)
    int ni = g_sha_ni;
    if (!ni) ni = sha_ni_ask();
    if (ni > 0) { sha256_ni(data, len, out); return; }
#endif
    sh_sha256(data, len, out);
}

void sh_sha256d(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint8_t t[32];
    sh_sha256(data, len, t);
    sh_sha256(t, 32, out);
}

/* ---- RIPEMD-160 ---- */

static inline uint32_t rmd_f(int round, uint32_t x, uint32_t y, uint32_t z)
{
    switch (round) {
    case 0: return x ^ y ^ z;
    case 1: return (x & y) | (~x & z);
    case 2: return (x | ~y) ^ z;
    case 3: return (x & z) | (y & ~z);
    default: return x ^ (y | ~z);
    }
}

static void ripemd160_compress(uint32_t h[5], const uint32_t x[16])
{
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    uint32_t a2 = a, b2 = b, c2 = c, d2 = d, e2 = e;
#pragma GCC unroll 80    /* with the 80 steps unrolled the index tables, the shifts and the choice of the round function are constants: 311 ns to 139 ns */
    for (int j = 0; j < 80; j++) {
        const int rd = j / 16;
        uint32_t t = rotl32(a + rmd_f(rd, b, c, d) + x[sh_rmd_rl[j]] + sh_rmd_kl[rd], (int)sh_rmd_sl[j]) + e;
        a = e; e = d; d = rotl32(c, 10); c = b; b = t;
        t = rotl32(a2 + rmd_f(4 - rd, b2, c2, d2) + x[sh_rmd_rr[j]] + sh_rmd_kr[rd], (int)sh_rmd_sr[j]) + e2;
        a2 = e2; e2 = d2; d2 = rotl32(c2, 10); c2 = b2; b2 = t;
    }
    uint32_t t = h[1] + c + d2;
    h[1] = h[2] + d + e2;
    h[2] = h[3] + e + a2;
    h[3] = h[4] + a + b2;
    h[4] = h[0] + b + c2;
    h[0] = t;
}

static void ripemd160(const uint8_t *data, size_t len, uint8_t out[20])
{
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint8_t blk[128];
    size_t full = len / 64;
    for (size_t i = 0; i < full; i++) {
        uint32_t x[16];
        for (int j = 0; j < 16; j++) x[j] = load_le32(data + i * 64 + j * 4);
        ripemd160_compress(h, x);
    }
    size_t rem = len - full * 64;
    memset(blk, 0, sizeof blk);
    if (rem) memcpy(blk, data + full * 64, rem);
    blk[rem] = 0x80;
    size_t nb = rem + 9 > 64 ? 2 : 1;
    uint64_t bits = (uint64_t)len * 8;
    for (int j = 0; j < 8; j++) blk[nb * 64 - 8 + j] = (uint8_t)(bits >> (8 * j));
    for (size_t i = 0; i < nb; i++) {
        uint32_t x[16];
        for (int j = 0; j < 16; j++) x[j] = load_le32(blk + i * 64 + j * 4);
        ripemd160_compress(h, x);
    }
    for (int j = 0; j < 5; j++) store_le32(out + j * 4, h[j]);
}

void sh_hash160(const uint8_t *data, size_t len, uint8_t out[20])
{
    uint8_t t[32];
    sh_sha256(data, len, t);
    ripemd160(t, 32, out);
}

