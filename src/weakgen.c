/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* weakgen.c - see weakgen.h. */
#include "weakgen.h"
#include <pzcore/hash.h>
#include <stdio.h>
#include <string.h>

/* ---- MD5 (RFC 1321), for entropies taken from the MD5 of a text ---- */
void sh_md5(const uint8_t *msg, size_t len, uint8_t out[16])
{
    static const uint32_t K[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122,
        0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6,
        0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60,
        0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391 };
    static const uint8_t S[64] = { 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                                   4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21 };
    uint32_t h[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    uint8_t block[64];
    size_t total = (len + 9 + 63) / 64 * 64;
    for (size_t off = 0; off < total; off += 64) {
        for (size_t i = 0; i < 64; i++) {
            size_t p = off + i;
            block[i] = p < len ? msg[p] : p == len ? 0x80 : p >= total - 8 ? (uint8_t)(((uint64_t)len * 8) >> (8 * (p - (total - 8)))) : 0;
        }
        uint32_t m[16], a = h[0], b = h[1], c = h[2], d = h[3];
        for (int i = 0; i < 16; i++) m[i] = (uint32_t)block[4 * i] | (uint32_t)block[4 * i + 1] << 8 | (uint32_t)block[4 * i + 2] << 16 | (uint32_t)block[4 * i + 3] << 24;
        for (int i = 0; i < 64; i++) {
            uint32_t f;
            int g;
            if (i < 16) { f = (b & c) | (~b & d); g = i; }
            else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
            else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
            else { f = c ^ (b | ~d); g = (7 * i) & 15; }
            f += a + K[i] + m[g];
            a = d; d = c; c = b;
            b += f << S[i] | f >> (32 - S[i]);
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    }
    for (int i = 0; i < 16; i++) out[i] = (uint8_t)(h[i / 4] >> (8 * (i % 4)));
}

/* ---- MT19937 ---- */
typedef struct { uint32_t mt[624]; int at; } mt;

static void mt_init(mt *m, uint32_t seed)                 /* init_genrand: what C++ std::mt19937(seed) and numpy RandomState(seed) do */
{
    m->mt[0] = seed;
    for (int i = 1; i < 624; i++) m->mt[i] = 1812433253u * (m->mt[i - 1] ^ (m->mt[i - 1] >> 30)) + (uint32_t)i;
    m->at = 0;
}

static void mt_init_python(mt *m, uint32_t seed)          /* init_by_array of one word: what Python's random.seed(n) does for n < 2^32 */
{
    mt_init(m, 19650218u);
    int i = 1;
    for (int k = 624; k; k--) {
        m->mt[i] = (m->mt[i] ^ ((m->mt[i - 1] ^ (m->mt[i - 1] >> 30)) * 1664525u)) + seed;      /* key[0] + 0 */
        if (++i >= 624) { m->mt[0] = m->mt[623]; i = 1; }
    }
    for (int k = 623; k; k--) {
        m->mt[i] = (m->mt[i] ^ ((m->mt[i - 1] ^ (m->mt[i - 1] >> 30)) * 1566083941u)) - (uint32_t)i;
        if (++i >= 624) { m->mt[0] = m->mt[623]; i = 1; }
    }
    m->mt[0] = 0x80000000u;
}

/* The next output.  Only the first few outputs of a freshly seeded generator are ever asked for (at most 32, far below
 * 227), so each one is twisted on its own from the three state words it depends on. */
static uint32_t mt_next(mt *m)
{
    int i = m->at++;
    uint32_t y = (m->mt[i] & 0x80000000u) | (m->mt[i + 1] & 0x7fffffffu);
    y = m->mt[i + 397] ^ (y >> 1) ^ (y & 1 ? 0x9908b0dfu : 0);
    y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680u; y ^= (y << 15) & 0xefc60000u; y ^= y >> 18;
    return y;
}

enum { MT_HIGH, MT_LOW, MT_WORD_LE, MT_WORD_BE, PY_BITS8, PY_RANDBYTES, PY_BITS_BE, JAVA_RANDOM, MSVC_RAND, SHA256_DEC, SHA256_DEC_NL, MD5_DEC, MD5_DEC_NL, NGEN };

static const struct { const char *name, *about; uint64_t last; } G[NGEN] = {
    [MT_HIGH]      = { "mt19937-high", "MT19937 seeded with a 32-bit number, one byte from the top of each output (libbitcoin `bx seed`, the Milk Sad flaw)", 0xffffffffu },
    [MT_LOW]       = { "mt19937-low", "MT19937 seeded with a 32-bit number, one byte from the bottom of each output (rng() & 0xff)", 0xffffffffu },
    [MT_WORD_LE]   = { "mt19937-words-le", "MT19937 seeded with a 32-bit number, whole outputs, low byte first (numpy RandomState(seed).bytes)", 0xffffffffu },
    [MT_WORD_BE]   = { "mt19937-words-be", "MT19937 seeded with a 32-bit number, whole outputs, high byte first", 0xffffffffu },
    [PY_BITS8]     = { "python-getrandbits8", "Python: random.seed(n), then one random.getrandbits(8) per byte", 0xffffffffu },
    [PY_RANDBYTES] = { "python-randbytes", "Python: random.seed(n), then random.randbytes(len)", 0xffffffffu },
    [PY_BITS_BE]   = { "python-getrandbits-be", "Python: random.seed(n), then random.getrandbits(8 * len) written high byte first", 0xffffffffu },
    [JAVA_RANDOM]  = { "java-random", "Java: new java.util.Random(n).nextBytes(entropy)", UINT64_MAX },
    [MSVC_RAND]    = { "msvc-rand", "Microsoft C: srand(n), then one rand() & 0xff per byte", 0xffffffffu },
    [SHA256_DEC]   = { "sha256-decimal", "the first bytes of the SHA-256 of the number written in decimal digits", UINT64_MAX },
    [SHA256_DEC_NL]= { "sha256-decimal-nl", "the same with a line feed after the digits (echo 123 | sha256sum)", UINT64_MAX },
    [MD5_DEC]      = { "md5-decimal", "the MD5 of the number written in decimal digits (twelve words only)", UINT64_MAX },
    [MD5_DEC_NL]   = { "md5-decimal-nl", "the same with a line feed after the digits (echo 123 | md5sum)", UINT64_MAX },
};

int sh_gen_count(void) { return NGEN; }
const char *sh_gen_name(int g) { return G[g].name; }
const char *sh_gen_about(int g) { return G[g].about; }
uint64_t sh_gen_last(int g) { return G[g].last; }
bool sh_gen_takes(int g, int nbytes) { return nbytes >= 16 && nbytes <= 32 && nbytes % 4 == 0 && !((g == MD5_DEC || g == MD5_DEC_NL) && nbytes != 16); }

int sh_gen_find(const char *name)
{
    for (int g = 0; g < NGEN; g++) if (!strcmp(G[g].name, name)) return g;
    return -1;
}

void sh_gen_entropy(int g, uint64_t index, uint8_t *out, int nbytes)
{
    mt m;
    switch (g) {
    case MT_HIGH: case MT_LOW:
        mt_init(&m, (uint32_t)index);
        for (int i = 0; i < nbytes; i++) { uint32_t y = mt_next(&m); out[i] = (uint8_t)(g == MT_HIGH ? y >> 24 : y); }
        break;
    case MT_WORD_LE: case MT_WORD_BE:
        mt_init(&m, (uint32_t)index);
        for (int i = 0; i < nbytes; i += 4) {
            uint32_t y = mt_next(&m);
            for (int b = 0; b < 4; b++) out[i + b] = (uint8_t)(y >> (g == MT_WORD_LE ? 8 * b : 24 - 8 * b));
        }
        break;
    case PY_BITS8:
        mt_init_python(&m, (uint32_t)index);
        for (int i = 0; i < nbytes; i++) out[i] = (uint8_t)(mt_next(&m) >> 24);
        break;
    case PY_RANDBYTES: case PY_BITS_BE:                     /* getrandbits(8 * n): the outputs are the 32-bit digits of the number, lowest first */
        mt_init_python(&m, (uint32_t)index);
        for (int i = 0; i < nbytes; i += 4) {
            uint32_t y = mt_next(&m);
            for (int b = 0; b < 4; b++) out[g == PY_RANDBYTES ? i + b : nbytes - 1 - i - b] = (uint8_t)(y >> (8 * b));
        }
        break;
    case JAVA_RANDOM: {
        uint64_t s = (index ^ 0x5DEECE66DULL) & ((1ULL << 48) - 1);
        for (int i = 0; i < nbytes; i += 4) {
            s = (s * 0x5DEECE66DULL + 0xBULL) & ((1ULL << 48) - 1);
            uint32_t r = (uint32_t)(s >> 16);
            for (int b = 0; b < 4; b++) out[i + b] = (uint8_t)(r >> (8 * b));
        }
        break;
    }
    case MSVC_RAND: {
        uint32_t s = (uint32_t)index;
        for (int i = 0; i < nbytes; i++) { s = s * 214013u + 2531011u; out[i] = (uint8_t)((s >> 16) & 0x7fff); }
        break;
    }
    default: {
        char text[24];
        uint8_t h[32];
        int l = snprintf(text, sizeof text, "%llu%s", (unsigned long long)index, g == SHA256_DEC_NL || g == MD5_DEC_NL ? "\n" : "");
        if (g == SHA256_DEC || g == SHA256_DEC_NL) pz_sha256((const uint8_t *)text, (size_t)l, h);
        else { memset(h, 0, sizeof h); sh_md5((const uint8_t *)text, (size_t)l, h); }
        memcpy(out, h, (size_t)nbytes);
    }
    }
}

bool sh_gen_selfcheck(void)
{
    /* published values: the reference MT19937 with its default seed; java.util.Random(0) and (42); Microsoft's rand() after srand(1); MD5 of "abc" */
    mt m;
    uint8_t e[32], d[16];
    bool ok = true;
    mt_init(&m, 5489u);
    ok = ok && mt_next(&m) == 3499211612u && mt_next(&m) == 581869302u;
    sh_gen_entropy(JAVA_RANDOM, 0, e, 16);
    ok = ok && ((uint32_t)e[0] | (uint32_t)e[1] << 8 | (uint32_t)e[2] << 16 | (uint32_t)e[3] << 24) == (uint32_t)-1155484576;
    sh_gen_entropy(JAVA_RANDOM, 42, e, 16);
    ok = ok && ((uint32_t)e[0] | (uint32_t)e[1] << 8 | (uint32_t)e[2] << 16 | (uint32_t)e[3] << 24) == (uint32_t)-1170105035;
    sh_gen_entropy(MSVC_RAND, 1, e, 16);
    ok = ok && e[0] == (41 & 0xff) && e[1] == (18467 & 0xff) && e[2] == (6334 & 0xff) && e[3] == (26500 & 0xff);
    sh_md5((const uint8_t *)"abc", 3, d);
    static const uint8_t abc[16] = { 0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72 };
    ok = ok && !memcmp(d, abc, 16);
    /* seed 0 of `bx seed -b 256` gives the phrase "milk sad wage cup reward umbrella ...": the start of its entropy */
    static const uint8_t milk[8] = { 0x8c, 0x97, 0xb7, 0xd8, 0x9a, 0xdb, 0x8b, 0xd8 };
    sh_gen_entropy(MT_HIGH, 0, e, 32);
    ok = ok && !memcmp(e, milk, 8);
    /* what Python itself returns: random.seed(0), getrandbits(8) four times; random.seed(7), randbytes(16) */
    static const uint8_t py0[4] = { 0xd8, 0x62, 0xc2, 0xe3 }, py7[4] = { 0x38, 0xb4, 0xe6, 0x52 };
    sh_gen_entropy(PY_BITS8, 0, e, 16);
    ok = ok && !memcmp(e, py0, 4);
    sh_gen_entropy(PY_RANDBYTES, 7, e, 16);
    ok = ok && !memcmp(e, py7, 4);
    return ok;
}
