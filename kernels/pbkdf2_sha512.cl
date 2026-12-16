/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* pbkdf2_sha512.cl - rounds 2..2048 of PBKDF2-HMAC-SHA512 for many items at once.
 *
 * Per item the host uploads the two HMAC key states and U1 (24 words).  Every round is two compressions whose message
 * block is "64-byte digest, 0x80, zeros, length 1536 bits": the schedule below is written out so the compiler folds the
 * constant words.  A batch is run as several short calls (`rounds` each) so the display stays responsive. */

#define ROR(x, n) rotate((ulong)(x), (ulong)(64 - (n)))
#define BS0(x) (ROR(x, 28) ^ ROR(x, 34) ^ ROR(x, 39))
#define BS1(x) (ROR(x, 14) ^ ROR(x, 18) ^ ROR(x, 41))
#define SS0(x) (ROR(x, 1) ^ ROR(x, 8) ^ ((x) >> 7))
#define SS1(x) (ROR(x, 19) ^ ROR(x, 61) ^ ((x) >> 6))
#define CH(e, f, g) bitselect(g, f, e)
#define MAJ(a, b, c) bitselect(a, b, (a) ^ (c))

#define RND(a, b, c, d, e, f, g, h, k, w) { ulong t1 = h + BS1(e) + CH(e, f, g) + k + (w); d += t1; h = t1 + BS0(a) + MAJ(a, b, c); }
#define EXP(i) (w##i += SS1(w##i##m2) + w##i##m7 + SS0(w##i##m15))

/* the 16 rolling schedule words are w0..w15; the neighbours of each are named by these aliases */
#define w0m2 w14
#define w0m7 w9
#define w0m15 w1
#define w1m2 w15
#define w1m7 w10
#define w1m15 w2
#define w2m2 w0
#define w2m7 w11
#define w2m15 w3
#define w3m2 w1
#define w3m7 w12
#define w3m15 w4
#define w4m2 w2
#define w4m7 w13
#define w4m15 w5
#define w5m2 w3
#define w5m7 w14
#define w5m15 w6
#define w6m2 w4
#define w6m7 w15
#define w6m15 w7
#define w7m2 w5
#define w7m7 w0
#define w7m15 w8
#define w8m2 w6
#define w8m7 w1
#define w8m15 w9
#define w9m2 w7
#define w9m7 w2
#define w9m15 w10
#define w10m2 w8
#define w10m7 w3
#define w10m15 w11
#define w11m2 w9
#define w11m7 w4
#define w11m15 w12
#define w12m2 w10
#define w12m7 w5
#define w12m15 w13
#define w13m2 w11
#define w13m7 w6
#define w13m15 w14
#define w14m2 w12
#define w14m7 w7
#define w14m15 w15
#define w15m2 w13
#define w15m7 w8
#define w15m15 w0

#define R16(k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15) \
    RND(a, b, c, d, e, f, g, h, k0, w0)  RND(h, a, b, c, d, e, f, g, k1, w1)  RND(g, h, a, b, c, d, e, f, k2, w2)  RND(f, g, h, a, b, c, d, e, k3, w3) \
    RND(e, f, g, h, a, b, c, d, k4, w4)  RND(d, e, f, g, h, a, b, c, k5, w5)  RND(c, d, e, f, g, h, a, b, k6, w6)  RND(b, c, d, e, f, g, h, a, k7, w7) \
    RND(a, b, c, d, e, f, g, h, k8, w8)  RND(h, a, b, c, d, e, f, g, k9, w9)  RND(g, h, a, b, c, d, e, f, k10, w10) RND(f, g, h, a, b, c, d, e, k11, w11) \
    RND(e, f, g, h, a, b, c, d, k12, w12) RND(d, e, f, g, h, a, b, c, k13, w13) RND(c, d, e, f, g, h, a, b, k14, w14) RND(b, c, d, e, f, g, h, a, k15, w15)
#define X16 EXP(0); EXP(1); EXP(2); EXP(3); EXP(4); EXP(5); EXP(6); EXP(7); EXP(8); EXP(9); EXP(10); EXP(11); EXP(12); EXP(13); EXP(14); EXP(15);

/* out = init (+) compress(block = m[0..7], 0x80, 0, ..., 1536) */
#define COMPRESS(init, m, out) { \
    ulong a = init[0], b = init[1], c = init[2], d = init[3], e = init[4], f = init[5], g = init[6], h = init[7]; \
    ulong w0 = m[0], w1 = m[1], w2 = m[2], w3 = m[3], w4 = m[4], w5 = m[5], w6 = m[6], w7 = m[7]; \
    ulong w8 = 0x8000000000000000UL, w9 = 0, w10 = 0, w11 = 0, w12 = 0, w13 = 0, w14 = 0, w15 = 1536; \
    R16(0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL, 0x3956c25bf348b538UL, 0x59f111f1b605d019UL, 0x923f82a4af194f9bUL, 0xab1c5ed5da6d8118UL, \
        0xd807aa98a3030242UL, 0x12835b0145706fbeUL, 0x243185be4ee4b28cUL, 0x550c7dc3d5ffb4e2UL, 0x72be5d74f27b896fUL, 0x80deb1fe3b1696b1UL, 0x9bdc06a725c71235UL, 0xc19bf174cf692694UL) \
    X16 \
    R16(0xe49b69c19ef14ad2UL, 0xefbe4786384f25e3UL, 0x0fc19dc68b8cd5b5UL, 0x240ca1cc77ac9c65UL, 0x2de92c6f592b0275UL, 0x4a7484aa6ea6e483UL, 0x5cb0a9dcbd41fbd4UL, 0x76f988da831153b5UL, \
        0x983e5152ee66dfabUL, 0xa831c66d2db43210UL, 0xb00327c898fb213fUL, 0xbf597fc7beef0ee4UL, 0xc6e00bf33da88fc2UL, 0xd5a79147930aa725UL, 0x06ca6351e003826fUL, 0x142929670a0e6e70UL) \
    X16 \
    R16(0x27b70a8546d22ffcUL, 0x2e1b21385c26c926UL, 0x4d2c6dfc5ac42aedUL, 0x53380d139d95b3dfUL, 0x650a73548baf63deUL, 0x766a0abb3c77b2a8UL, 0x81c2c92e47edaee6UL, 0x92722c851482353bUL, \
        0xa2bfe8a14cf10364UL, 0xa81a664bbc423001UL, 0xc24b8b70d0f89791UL, 0xc76c51a30654be30UL, 0xd192e819d6ef5218UL, 0xd69906245565a910UL, 0xf40e35855771202aUL, 0x106aa07032bbd1b8UL) \
    X16 \
    R16(0x19a4c116b8d2d0c8UL, 0x1e376c085141ab53UL, 0x2748774cdf8eeb99UL, 0x34b0bcb5e19b48a8UL, 0x391c0cb3c5c95a63UL, 0x4ed8aa4ae3418acbUL, 0x5b9cca4f7763e373UL, 0x682e6ff3d6b2b8a3UL, \
        0x748f82ee5defb2fcUL, 0x78a5636f43172f60UL, 0x84c87814a1f0ab72UL, 0x8cc702081a6439ecUL, 0x90befffa23631e28UL, 0xa4506cebde82bde9UL, 0xbef9a3f7b2c67915UL, 0xc67178f2e372532bUL) \
    X16 \
    R16(0xca273eceea26619cUL, 0xd186b8c721c0c207UL, 0xeada7dd6cde0eb1eUL, 0xf57d4f7fee6ed178UL, 0x06f067aa72176fbaUL, 0x0a637dc5a2c898a6UL, 0x113f9804bef90daeUL, 0x1b710b35131c471bUL, \
        0x28db77f523047d84UL, 0x32caab7b40c72493UL, 0x3c9ebe0a15c9bebcUL, 0x431d67c49c100d4cUL, 0x4cc5d4becb3e42b6UL, 0x597f299cfc657e2aUL, 0x5fcb6fab3ad6faecUL, 0x6c44198c4a475817UL) \
    out[0] = init[0] + a; out[1] = init[1] + b; out[2] = init[2] + c; out[3] = init[3] + d; \
    out[4] = init[4] + e; out[5] = init[5] + f; out[6] = init[6] + g; out[7] = init[7] + h; }

__kernel void pbkdf2_rounds(__global const ulong *in, __global ulong *u, __global ulong *t, const uint rounds, const uint first)
{
    const size_t i = get_global_id(0);
    ulong ist[8], ost[8], U[8], T[8], X[8];
    for (int j = 0; j < 8; j++) { ist[j] = in[i * 24 + j]; ost[j] = in[i * 24 + 8 + j]; }
    if (first) { for (int j = 0; j < 8; j++) U[j] = T[j] = in[i * 24 + 16 + j]; }
    else { for (int j = 0; j < 8; j++) { U[j] = u[i * 8 + j]; T[j] = t[i * 8 + j]; } }
    for (uint r = 0; r < rounds; r++) {
        COMPRESS(ist, U, X)
        COMPRESS(ost, X, U)
        T[0] ^= U[0]; T[1] ^= U[1]; T[2] ^= U[2]; T[3] ^= U[3]; T[4] ^= U[4]; T[5] ^= U[5]; T[6] ^= U[6]; T[7] ^= U[7];
    }
    for (int j = 0; j < 8; j++) { u[i * 8 + j] = U[j]; t[i * 8 + j] = T[j]; }
}
