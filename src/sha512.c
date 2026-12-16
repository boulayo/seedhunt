/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* sha512.c - see sha512.h.  The lane code keeps one item per 64-bit lane of a vector register.  It is one text for the two vector
 * widths: this file includes itself once for each, with ZY set (see "lanes").  On 8 lanes (AVX-512) rotations are VPRORQ and the
 * three-input functions VPTERNLOGQ, about 26 512-bit operations per round on the two ports that run them.  On 4 lanes (AVX2) a
 * rotation is two shifts and an OR and a three-input function three operations: about 49 256-bit operations per round on three ports. */
#ifndef ZY
#include "sha512.h"
#include "unicode.h"
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define SH_X86 1
#endif

static const uint64_t K[80] = {
0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,
0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,
0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,
0x06ca6351e003826fULL,0x142929670a0e6e70ULL,0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,
0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,
0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,0xca273eceea26619cULL,0xd186b8c721c0c207ULL,
0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,
0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };
const uint64_t sh_sha512_iv[8] = { 0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                                   0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL };

#define ROR(x,n) (((x) >> (n)) | ((x) << (64 - (n))))
#define PAD8 0x8000000000000000ULL
#define LEN_DIGEST_BLOCK 1536            /* bits hashed when a 64-byte digest follows the 128-byte key block */

void sh_sha512_block(uint64_t st[8], const uint64_t m[16])
{
    uint64_t w[80], a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 16; i++) w[i] = m[i];
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROR(w[i-15], 1) ^ ROR(w[i-15], 8) ^ (w[i-15] >> 7), s1 = ROR(w[i-2], 19) ^ ROR(w[i-2], 61) ^ (w[i-2] >> 6);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 80; i++) {
        uint64_t t1 = h + (ROR(e, 14) ^ ROR(e, 18) ^ ROR(e, 41)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint64_t t2 = (ROR(a, 28) ^ ROR(a, 34) ^ ROR(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/* absorbs data after `done` bytes already hashed into st, and finishes; out = digest words */
static void sha512_tail(uint64_t st[8], size_t done, const uint8_t *data, size_t len)
{
    uint8_t blk[128];
    uint64_t m[16];
    size_t total = done + len;
    while (len >= 128) {
        for (int i = 0; i < 16; i++) m[i] = sh_be64(data + 8 * i);
        sh_sha512_block(st, m); data += 128; len -= 128;
    }
    memset(blk, 0, 128); memcpy(blk, data, len); blk[len] = 0x80;
    if (len >= 112) {
        for (int i = 0; i < 16; i++) m[i] = sh_be64(blk + 8 * i);
        sh_sha512_block(st, m); memset(blk, 0, 128);
    }
    for (int i = 0; i < 15; i++) m[i] = sh_be64(blk + 8 * i);
    m[15] = (uint64_t)total * 8;
    sh_sha512_block(st, m);
}

void sh_sha512(const uint8_t *data, size_t len, uint8_t out[64])
{
    uint64_t st[8];
    memcpy(st, sh_sha512_iv, 64);
    sha512_tail(st, 0, data, len);
    for (int i = 0; i < 8; i++) sh_put_be64(out + 8 * i, st[i]);
}

void sh_hmac_key_states(const uint8_t *key, size_t keylen, uint64_t ist[8], uint64_t ost[8])
{
    uint8_t k[128] = {0}, hk[64];
    uint64_t m[16];
    if (keylen > 128) { sh_sha512(key, keylen, hk); key = hk; keylen = 64; }
    memcpy(k, key, keylen);
    memcpy(ist, sh_sha512_iv, 64); memcpy(ost, sh_sha512_iv, 64);
    for (int i = 0; i < 16; i++) m[i] = sh_be64(k + 8 * i) ^ 0x3636363636363636ULL;
    sh_sha512_block(ist, m);
    for (int i = 0; i < 16; i++) m[i] = sh_be64(k + 8 * i) ^ 0x5c5c5c5c5c5c5c5cULL;
    sh_sha512_block(ost, m);
}

static void hmac_from_states(const uint64_t ist[8], const uint64_t ost[8], const uint8_t *msg, size_t msglen, uint64_t out[8])
{
    uint64_t st[8], m[16];
    memcpy(st, ist, 64);
    sha512_tail(st, 128, msg, msglen);
    memcpy(m, st, 64); m[8] = PAD8; memset(m + 9, 0, 48); m[15] = LEN_DIGEST_BLOCK;
    memcpy(out, ost, 64);
    sh_sha512_block(out, m);
}

void sh_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen, uint8_t out[64])
{
    uint64_t ist[8], ost[8], o[8];
    sh_hmac_key_states(key, keylen, ist, ost);
    hmac_from_states(ist, ost, msg, msglen, o);
    for (int i = 0; i < 8; i++) sh_put_be64(out + 8 * i, o[i]);
}

void sh_pbkdf2_prepare(sh_pbkdf2_prep *p, const uint8_t *pw, size_t pwlen, const char *prefix, const uint8_t *pass, size_t passlen)
{
    uint8_t salt[8 + SH_PASS_BYTES + 4];
    size_t pl = strlen(prefix);
    if (passlen > SH_PASS_BYTES) passlen = SH_PASS_BYTES;
    memcpy(salt, prefix, pl); if (passlen) memcpy(salt + pl, pass, passlen);
    salt[pl + passlen] = 0; salt[pl + passlen + 1] = 0; salt[pl + passlen + 2] = 0; salt[pl + passlen + 3] = 1;
    sh_hmac_key_states(pw, pwlen, p->ist, p->ost);
    hmac_from_states(p->ist, p->ost, salt, pl + passlen + 4, p->u1);
}

void sh_pbkdf2_finish_scalar(const sh_pbkdf2_prep *p, uint64_t out[8])
{
    uint64_t u[8], t[8], m[16], st[8];
    memcpy(u, p->u1, 64); memcpy(t, p->u1, 64);
    m[8] = PAD8; memset(m + 9, 0, 48); m[15] = LEN_DIGEST_BLOCK;
    for (int r = 1; r < 2048; r++) {
        memcpy(m, u, 64); memcpy(st, p->ist, 64); sh_sha512_block(st, m);
        memcpy(m, st, 64); memcpy(u, p->ost, 64); sh_sha512_block(u, m);
        for (int i = 0; i < 8; i++) t[i] ^= u[i];
    }
    memcpy(out, t, 64);
}

/* ---------------------------------------------------------------- routes ---- */
static int g_route = SH_ROUTE_AUTO;

static int best_route(void)
{
#ifdef SH_X86
    static int best;                                       /* 0 until the CPU has been asked */
    if (!best) {
        __builtin_cpu_init();
        best = __builtin_cpu_supports("avx512f") ? SH_ROUTE_AVX512 : __builtin_cpu_supports("avx2") ? SH_ROUTE_AVX2 : SH_ROUTE_SCALAR;
    }
    return best;
#else
    return SH_ROUTE_SCALAR;
#endif
}

bool sh_sha512_route_ok(int route) { return route >= SH_ROUTE_AUTO && route <= best_route(); }
int sh_sha512_route_used(void) { return g_route == SH_ROUTE_AUTO ? best_route() : g_route; }
int sh_sha512_route(int route) { int was = g_route; if (sh_sha512_route_ok(route)) g_route = route; return was; }

const char *sh_sha512_route_text(void)
{
    static const char *const text[] = { [SH_ROUTE_SCALAR] = "scalar", [SH_ROUTE_AVX2] = "on 4 lanes (AVX2)", [SH_ROUTE_AVX512] = "on 8 lanes (AVX-512)" };
    return text[sh_sha512_route_used()];
}
#endif

/* ---------------------------------------------------------------- lanes ---- */
#ifdef ZY
/* ZY(z, y) is z where this code is compiled for ZMM registers (AVX-512, 8 lanes) and y where it is for YMM registers (AVX2, 4 lanes) */
#define LANES ZY(8, 4)
#define FN(f) ZY(f##_x8, f##_x4)
#define VINL __attribute__((target(ZY("avx512f", "avx2")), always_inline)) static inline
#define VFUN __attribute__((target(ZY("avx512f", "avx2")))) static
#define v ZY(__m512i, __m256i)
#define VADD(a,b) ZY(_mm512_add_epi64(a, b), _mm256_add_epi64(a, b))
#define VXOR(a,b) ZY(_mm512_xor_si512(a, b), _mm256_xor_si256(a, b))
#define VSHR(x,n) ZY(_mm512_srli_epi64(x, n), _mm256_srli_epi64(x, n))
/* AVX2 has no 64-bit rotation: two shifts and an OR, or one shuffle of bytes when it is by 8 bits */
#define ROR8Y _mm256_set_epi64x(0x080f0e0d0c0b0a09LL, 0x0007060504030201LL, 0x080f0e0d0c0b0a09LL, 0x0007060504030201LL)
#define VRORY(x,n) ((n) == 8 ? _mm256_shuffle_epi8(x, ROR8Y) : _mm256_or_si256(_mm256_srli_epi64(x, n), _mm256_slli_epi64(x, 64 - (n))))
#define VROR(x,n) ZY(_mm512_ror_epi64(x, n), VRORY(x, n))
/* ... and no three-input logic.  In Maj, b ^ c is the a ^ b of the round before, which the compiler keeps: one XOR less */
#define VXOR3(a,b,c) ZY(_mm512_ternarylogic_epi64(a, b, c, 0x96), VXOR(VXOR(a, b), c))
#define VCH(e,f,g)   ZY(_mm512_ternarylogic_epi64(e, f, g, 0xCA), VXOR(_mm256_and_si256(VXOR(f, g), e), g))
#define VMAJ(a,b,c)  ZY(_mm512_ternarylogic_epi64(a, b, c, 0xE8), VXOR(_mm256_and_si256(VXOR(a, b), VXOR(b, c)), b))
#define C64(x) ZY(_mm512_set1_epi64((long long)(x)), _mm256_set1_epi64x((long long)(x)))
#define VSET(L) ZY(_mm512_set_epi64(L(7), L(6), L(5), L(4), L(3), L(2), L(1), L(0)), _mm256_set_epi64x(L(3), L(2), L(1), L(0)))
#define VLOAD(p) ZY(_mm512_loadu_si512((const void *)(p)), _mm256_loadu_si256((const void *)(p)))
#define VSTORE(p,x) ZY(_mm512_storeu_si512((void *)(p), x), _mm256_storeu_si256((void *)(p), x))
#define BS0(x) VXOR3(VROR(x, 28), VROR(x, 34), VROR(x, 39))
#define BS1(x) VXOR3(VROR(x, 14), VROR(x, 18), VROR(x, 41))
#define LS0(x) VXOR3(VROR(x, 1), VROR(x, 8), VSHR(x, 7))
#define LS1(x) VXOR3(VROR(x, 19), VROR(x, 61), VSHR(x, 6))
#define RND(a,b,c,d,e,f,g,h,kw) do { v t1_ = VADD(VADD(h, BS1(e)), VADD(VCH(e, f, g), kw)); \
    d = VADD(d, t1_); h = VADD(t1_, VADD(BS0(a), VMAJ(a, b, c))); } while (0)
#define KV(i) C64(K[i])
#define RND8(i, W) do { \
    RND(a,b,c,d,e,f,g,h,VADD(KV(i), W(i)));     RND(h,a,b,c,d,e,f,g,VADD(KV(i+1), W(i+1))); \
    RND(g,h,a,b,c,d,e,f,VADD(KV(i+2), W(i+2))); RND(f,g,h,a,b,c,d,e,VADD(KV(i+3), W(i+3))); \
    RND(e,f,g,h,a,b,c,d,VADD(KV(i+4), W(i+4))); RND(d,e,f,g,h,a,b,c,VADD(KV(i+5), W(i+5))); \
    RND(c,d,e,f,g,h,a,b,VADD(KV(i+6), W(i+6))); RND(b,c,d,e,f,g,h,a,VADD(KV(i+7), W(i+7))); } while (0)
#define SCHED(t) (x[(t) & 15] = VADD(VADD(x[(t) & 15], LS0(x[((t) + 1) & 15])), VADD(x[((t) + 9) & 15], LS1(x[((t) + 14) & 15]))))

/* generic block */
VINL void FN(block)(v out[8], const v init[8], const v m[16])
{
    v x[16], a = init[0], b = init[1], c = init[2], d = init[3], e = init[4], f = init[5], g = init[6], h = init[7];
    for (int i = 0; i < 16; i++) x[i] = m[i];
#define W0(t) x[t]
    RND8(0, W0); RND8(8, W0);
#define W1(t) SCHED(t)
    for (int i = 16; i < 80; i += 8) RND8(i, W1);
    out[0] = VADD(init[0], a); out[1] = VADD(init[1], b); out[2] = VADD(init[2], c); out[3] = VADD(init[3], d);
    out[4] = VADD(init[4], e); out[5] = VADD(init[5], f); out[6] = VADD(init[6], g); out[7] = VADD(init[7], h);
}

/* block = 8 digest words + 0x80.. + zeros + length 1536: words 8..15 are constants */
VINL void FN(digest_block)(v out[8], const v init[8], const v dg[8])
{
#define CS0(x) (ROR((uint64_t)(x), 1) ^ ROR((uint64_t)(x), 8) ^ ((uint64_t)(x) >> 7))
#define CS1(x) (ROR((uint64_t)(x), 19) ^ ROR((uint64_t)(x), 61) ^ ((uint64_t)(x) >> 6))
    v w[32], a = init[0], b = init[1], c = init[2], d = init[3], e = init[4], f = init[5], g = init[6], h = init[7];
    for (int i = 0; i < 8; i++) w[i] = dg[i];
#define W0x(t) w[t]
    RND8(0, W0x);
    RND(a,b,c,d,e,f,g,h,C64(K[8] + PAD8)); RND(h,a,b,c,d,e,f,g,KV(9));
    RND(g,h,a,b,c,d,e,f,KV(10)); RND(f,g,h,a,b,c,d,e,KV(11));
    RND(e,f,g,h,a,b,c,d,KV(12)); RND(d,e,f,g,h,a,b,c,KV(13));
    RND(c,d,e,f,g,h,a,b,KV(14)); RND(b,c,d,e,f,g,h,a,C64(K[15] + LEN_DIGEST_BLOCK));
    w[16] = VADD(w[0], LS0(w[1]));
    w[17] = VADD(VADD(w[1], LS0(w[2])), C64(CS1(LEN_DIGEST_BLOCK)));
    w[18] = VADD(VADD(w[2], LS0(w[3])), LS1(w[16]));
    w[19] = VADD(VADD(w[3], LS0(w[4])), LS1(w[17]));
    w[20] = VADD(VADD(w[4], LS0(w[5])), LS1(w[18]));
    w[21] = VADD(VADD(w[5], LS0(w[6])), LS1(w[19]));
    w[22] = VADD(VADD(w[6], LS0(w[7])), VADD(LS1(w[20]), C64(LEN_DIGEST_BLOCK)));
    w[23] = VADD(VADD(w[7], C64(CS0(PAD8))), VADD(LS1(w[21]), w[16]));
    w[24] = VADD(VADD(LS1(w[22]), w[17]), C64(PAD8));
    w[25] = VADD(LS1(w[23]), w[18]);
    w[26] = VADD(LS1(w[24]), w[19]);
    w[27] = VADD(LS1(w[25]), w[20]);
    w[28] = VADD(LS1(w[26]), w[21]);
    w[29] = VADD(LS1(w[27]), w[22]);
    w[30] = VADD(VADD(LS1(w[28]), w[23]), C64(CS0(LEN_DIGEST_BLOCK)));
    w[31] = VADD(VADD(LS1(w[29]), w[24]), VADD(LS0(w[16]), C64(LEN_DIGEST_BLOCK)));
    v *x = w + 16;                                   /* x[0..15] = w[16..31], then the rolling window */
#define W2(t) x[(t) & 15]
    RND8(16, W2); RND8(24, W2);
    for (int i = 32; i < 80; i += 8) RND8(i, W1);
    out[0] = VADD(init[0], a); out[1] = VADD(init[1], b); out[2] = VADD(init[2], c); out[3] = VADD(init[3], d);
    out[4] = VADD(init[4], e); out[5] = VADD(init[5], f); out[6] = VADD(init[6], g); out[7] = VADD(init[7], h);
}

VINL void FN(load)(v dst[8], const uint64_t (*src)[8])           /* src[lane][word] -> dst[word] */
{
#define IN(l) (long long)src[l][i]
    for (int i = 0; i < 8; i++) dst[i] = VSET(IN);
}
VINL void FN(store)(uint64_t (*dst)[8], const v src[8])
{
    uint64_t tmp[LANES] __attribute__((aligned(8 * LANES)));
    for (int i = 0; i < 8; i++) { VSTORE(tmp, src[i]); for (int l = 0; l < LANES; l++) dst[l][i] = tmp[l]; }
}

/* rounds 2..2048 of n items, a register of them at a time */
VFUN void FN(pbkdf2_finish)(const sh_pbkdf2_prep *p, uint64_t (*out)[8], size_t n)
{
    for (size_t i = 0; i < n; i += LANES) {
        uint64_t a[3][LANES][8], o[LANES][8];
        v ist[8], ost[8], u[8], t[8], st[8];
        for (size_t l = 0; l < LANES; l++) {               /* pad the last group with copies of its first item */
            const sh_pbkdf2_prep *q = &p[i + l < n ? i + l : i];
            memcpy(a[0][l], q->ist, 64); memcpy(a[1][l], q->ost, 64); memcpy(a[2][l], q->u1, 64);
        }
        FN(load)(ist, a[0]); FN(load)(ost, a[1]); FN(load)(u, a[2]);
        for (int k = 0; k < 8; k++) t[k] = u[k];
        for (int r = 1; r < 2048; r++) {
            FN(digest_block)(st, ist, u);
            FN(digest_block)(u, ost, st);
            for (int k = 0; k < 8; k++) t[k] = VXOR(t[k], u[k]);
        }
        FN(store)(o, t);
        memcpy(out[i], o, (n - i < LANES ? n - i : LANES) * 64);
    }
}

/* the 8 lanes, a register of them at a time: one block on init, then (with ost) the digest block of the result on ost */
VFUN void FN(blocks)(const uint64_t init[SH_LANES][8], const uint64_t (*ost)[8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8])
{
    for (int l = 0; l < SH_LANES; l += LANES) {
        v s[8], m[16], o[8], t[8];
        FN(load)(s, init + l);
        for (int i = 0; i < 16; i++) m[i] = VLOAD(blk[i] + l);
        FN(block)(o, s, m);
        if (!ost) { FN(store)(out + l, o); continue; }
        FN(load)(s, ost + l);
        FN(digest_block)(t, s, o);
        FN(store)(out + l, t);
    }
}
#else
#ifdef SH_X86                                              /* the lane code above, once for each vector width */
#define ZY(z, y) z
#include "sha512.c"
#undef ZY
#define ZY(z, y) y
#include "sha512.c"
#undef ZY
#endif

/* one block per lane on init; with ost, then the digest block of the result on ost: the tag of a one-block HMAC */
static void lane_blocks(const uint64_t init[SH_LANES][8], const uint64_t (*ost)[8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8])
{
#ifdef SH_X86
    int route = sh_sha512_route_used();
    if (route == SH_ROUTE_AVX512) { blocks_x8(init, ost, blk, out); return; }
    if (route == SH_ROUTE_AVX2) { blocks_x4(init, ost, blk, out); return; }
#endif
    for (int l = 0; l < SH_LANES; l++) {
        uint64_t st[8], m[16];
        memcpy(st, init[l], 64);
        for (int i = 0; i < 16; i++) m[i] = blk[i][l];
        sh_sha512_block(st, m);
        if (ost) {
            memcpy(m, st, 64); m[8] = PAD8; memset(m + 9, 0, 48); m[15] = LEN_DIGEST_BLOCK;
            memcpy(st, ost[l], 64);
            sh_sha512_block(st, m);
        }
        memcpy(out[l], st, 64);
    }
}

void sh_block_x8(const uint64_t init[SH_LANES][8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8])
{
    lane_blocks(init, NULL, blk, out);
}

void sh_hmac_block_x8(const uint64_t ist[SH_LANES][8], const uint64_t ost[SH_LANES][8], const uint64_t blk[16][SH_LANES], uint64_t out[SH_LANES][8])
{
    lane_blocks(ist, ost, blk, out);
}

void sh_pbkdf2_finish(const sh_pbkdf2_prep *p, uint64_t (*out)[8], size_t n)
{
#ifdef SH_X86
    int route = sh_sha512_route_used();
    if (route == SH_ROUTE_AVX512) { pbkdf2_finish_x8(p, out, n); return; }
    if (route == SH_ROUTE_AVX2) { pbkdf2_finish_x4(p, out, n); return; }
#endif
    for (size_t i = 0; i < n; i++) sh_pbkdf2_finish_scalar(p + i, out[i]);
}
#endif
