/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* fev52.h - lane-parallel arithmetic in GF(p), p = 2^256 - 2^32 - 977 (secp256k1), with AVX-512 IFMA.
 *
 * For 8 lanes of 64 bits: the k*G of ecmul8.c computes eight points at once with it. One lane holds one field element in
 * 5 limbs of 52 bits: vpmadd52luq / vpmadd52huq add the low / high 52 bits of a 52x52-bit product to a 64-bit accumulator,
 * so a full product takes 25 + 25 multiply-adds.
 *
 * The multipliers read only the low 52 bits of their operands, so every value that may reach a product must have
 * exact limbs. Every operation here therefore returns a "tight" element:
 *   limbs 0..3 < 2^52, limb 4 <= SH_FEV_TOP_MAX = 2^49    (value < 2^257)
 * and every operation accepts tight operands (there is no loose form: sh_fev_add carries too).
 *
 * Constants: 2^256 = c (mod p) with c = 2^32 + 977, and the product columns of weight 2^260 = 16 c = SH_FEV_R. */
#ifndef SH_CRYPTO_FEV52_H
#define SH_CRYPTO_FEV52_H

#include "fe.h"
#include <immintrin.h>

#if !defined(SH_VBYTES) || SH_VBYTES != 64
#error "fev52.h needs SH_VBYTES == 64 (AVX-512 IFMA)"
#endif

#define SH_FEV_LANES 8
/* The includer may define SH_FEV_INLINE (as __attribute__((always_inline))) to have the products inlined at every call; by
 * default the compiler decides, and in a large loop it keeps them out of line. */
#ifndef SH_FEV_INLINE
#define SH_FEV_INLINE
#endif
#define SH_FEV_NLIMB 5
#define SH_FEV_BITS 52
#define SH_FEV_MASK (((uint64_t)1 << SH_FEV_BITS) - 1)
#define SH_FEV_TOPBITS 48                  /* bits of limb 4 in a canonical element (4 * 52 + 48 = 256) */
#define SH_FEV_TOP_MAX ((uint64_t)1 << 49)
#define SH_FEV_C 0x1000003D1ULL            /* 2^256 mod p */
#define SH_FEV_R 0x1000003D10ULL           /* 2^260 mod p */
typedef uint64_t sh_vl __attribute__((vector_size(64)));
typedef struct { sh_vl l[SH_FEV_NLIMB]; } sh_fev;

/* Multiples of p (4p and 8p) written with limbs that dominate a tight (K1) or the sum of two tight (K2) subtrahends;
 * checked by t_fev52. */
static const uint64_t sh_fev_k1[5] SH_UNUSED = {0x1ffffbfffff0bcULL, 0x1ffffffffffffeULL, 0x1ffffffffffffeULL, 0x1ffffffffffffeULL, 0x3fffffffffffeULL};
static const uint64_t sh_fev_k2[5] SH_UNUSED = {0x2ffff7ffffe178ULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x2ffffffffffffdULL, 0x7fffffffffffdULL};

static inline SH_VABI sh_vl sh_vl_set(uint64_t x) { return (sh_vl)_mm512_set1_epi64((long long)x); }
/* acc + low / high 52 bits of the 104-bit product of the low 52 bits of a and b */
static inline SH_VABI sh_vl sh_vl_mlo(sh_vl acc, sh_vl a, sh_vl b) { return (sh_vl)_mm512_madd52lo_epu64((__m512i)acc, (__m512i)a, (__m512i)b); }
static inline SH_VABI sh_vl sh_vl_mhi(sh_vl acc, sh_vl a, sh_vl b) { return (sh_vl)_mm512_madd52hi_epu64((__m512i)acc, (__m512i)a, (__m512i)b); }

/* ---- conversion from / to the scalar representation ---- */

static inline SH_VABI void sh_fev_set_lane(sh_fev *r, int lane, const sh_fe *x)
{
    sh_fe t = *x;
    sh_fe_normalize(&t);
    r->l[0][lane] = t.n[0] & SH_FEV_MASK;
    r->l[1][lane] = (t.n[0] >> 52 | t.n[1] << 12) & SH_FEV_MASK;
    r->l[2][lane] = (t.n[1] >> 40 | t.n[2] << 24) & SH_FEV_MASK;
    r->l[3][lane] = (t.n[2] >> 28 | t.n[3] << 36) & SH_FEV_MASK;
    r->l[4][lane] = t.n[3] >> 16;
}

/* canonical lane value back to the scalar form */
static inline SH_VABI void sh_fev_get_lane(sh_fe *x, const sh_fev *v, int lane)
{
    const uint64_t a = v->l[0][lane], b = v->l[1][lane], c = v->l[2][lane], d = v->l[3][lane], e = v->l[4][lane];
    x->n[0] = a | b << 52;
    x->n[1] = b >> 12 | c << 40;
    x->n[2] = c >> 24 | d << 28;
    x->n[3] = d >> 36 | e << 16;
}

/* ---- carry handling ---- */

/* x[0..4] with limbs below 2^63 and limb 4 below 2^60: folds the bits of limb 4 at and above 2^48 (weight 2^256 = c)
 * into limb 0, then one carry ripple. Result tight (limb 4 < 2^48 + 2^12). */
static inline SH_VABI void sh_fev_settle(sh_vl *x)
{
    const sh_vl M = sh_vl_set(SH_FEV_MASK);
    const sh_vl t = x[4] >> SH_FEV_TOPBITS;            /* < 2^12, so t * c < 2^45 fits the low half of the product */
    x[4] &= sh_vl_set(((uint64_t)1 << SH_FEV_TOPBITS) - 1);
    x[0] = sh_vl_mlo(x[0], t, sh_vl_set(SH_FEV_C));
#pragma GCC unroll 4
    for (int i = 0; i < 4; i++) {
        x[i + 1] += x[i] >> SH_FEV_BITS;
        x[i] &= M;
    }
}

/* ---- arithmetic ---- */

static inline SH_VABI void sh_fev_add(sh_fev *r, const sh_fev *a, const sh_fev *b)
{
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++) r->l[i] = a->l[i] + b->l[i];
    sh_fev_settle(r->l);
}

/* r = a - b */
static inline SH_VABI void sh_fev_sub(sh_fev *r, const sh_fev *a, const sh_fev *b)
{
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++) r->l[i] = a->l[i] + sh_vl_set(sh_fev_k1[i]) - b->l[i];
    sh_fev_settle(r->l);
}

/* r = a - b - c; a may also be three times a canonical element (limbs below 2^54) */
static inline SH_VABI void sh_fev_sub2(sh_fev *r, const sh_fev *a, const sh_fev *b, const sh_fev *c)
{
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++) r->l[i] = a->l[i] + sh_vl_set(sh_fev_k2[i]) - b->l[i] - c->l[i];
    sh_fev_settle(r->l);
}

/* Reduces the product columns t[0..9] (t[k] < 2^57, value = a*b with a, b < 2^257) to a tight element. */
static inline __attribute__((always_inline)) SH_VABI void sh_fev_reduce_cols(sh_fev *r, sh_vl *t)
{
    const sh_vl M = sh_vl_set(SH_FEV_MASK), R = sh_vl_set(SH_FEV_R);
    /* the high half (weight 2^260) as 52-bit limbs: its value is at most a*b / 2^260 < 2^254, so t[9] ends < 2^46. The carried bits
     * are not cleared from t[5..8]: these limbs only go to the multiply-adds below, which read the low 52 bits of their operands. */
#pragma GCC unroll 4
    for (int k = 5; k < 9; k++) t[k + 1] += t[k] >> SH_FEV_BITS;
    /* h_k * 2^(52 k) * 2^260 = h_k * R * 2^(52 k); h_4 * R < 2^83, so the last high half (weight 2^260) is < 2^31 */
    sh_vl top = sh_vl_set(0);
#pragma GCC unroll 4
    for (int k = 0; k < 4; k++) {
        t[k] = sh_vl_mlo(t[k], t[k + 5], R);
        t[k + 1] = sh_vl_mhi(t[k + 1], t[k + 5], R);
    }
    t[4] = sh_vl_mlo(t[4], t[9], R);
    top = sh_vl_mhi(top, t[9], R);
    /* bits at and above 2^256: limb 4 above bit 48 plus top * 16; their product with c can exceed 52 bits */
    const sh_vl hi = (t[4] >> SH_FEV_TOPBITS) + (top << 4), C = sh_vl_set(SH_FEV_C);
    t[4] &= sh_vl_set(((uint64_t)1 << SH_FEV_TOPBITS) - 1);
    t[0] = sh_vl_mlo(t[0], hi, C);
    t[1] = sh_vl_mhi(t[1], hi, C);
#pragma GCC unroll 4
    for (int i = 0; i < 4; i++) {
        t[i + 1] += t[i] >> SH_FEV_BITS;
        r->l[i] = t[i] & M;
    }
    r->l[4] = t[4];
}

/* The columns and the reduction are the parts of the products: always inlined into them, so that the 10 columns never go
 * through memory and the inlining of the products themselves is one decision (the engines make it with SH_FEV_INLINE). */
#define SH_FEV_PART __attribute__((always_inline))

/* the 10 columns of a*b, added to t[0..9] */
static inline SH_FEV_PART SH_VABI void sh_fev_mul_cols_acc(sh_vl *t, const sh_fev *a, const sh_fev *b)
{
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++)
#pragma GCC unroll 5
        for (int j = 0; j < 5; j++) {
            t[i + j] = sh_vl_mlo(t[i + j], a->l[i], b->l[j]);
            t[i + j + 1] = sh_vl_mhi(t[i + j + 1], a->l[i], b->l[j]);
        }
}

/* the 10 columns of a*b */
static inline SH_FEV_PART SH_VABI void sh_fev_mul_cols(sh_vl *t, const sh_fev *a, const sh_fev *b)
{
#pragma GCC unroll 10
    for (int k = 0; k < 10; k++) t[k] = sh_vl_set(0);
    sh_fev_mul_cols_acc(t, a, b);
}

/* the 10 columns of a^2 */
static inline SH_FEV_PART SH_VABI void sh_fev_sqr_cols(sh_vl *t, const sh_fev *a)
{
#pragma GCC unroll 10
    for (int k = 0; k < 10; k++) t[k] = sh_vl_set(0);
    /* the cross products once, doubled afterwards (doubling an operand would break the 52-bit input limit) */
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++)
#pragma GCC unroll 5
        for (int j = i + 1; j < 5; j++) {
            t[i + j] = sh_vl_mlo(t[i + j], a->l[i], a->l[j]);
            t[i + j + 1] = sh_vl_mhi(t[i + j + 1], a->l[i], a->l[j]);
        }
#pragma GCC unroll 10
    for (int k = 1; k < 10; k++) t[k] += t[k];
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++) {
        t[2 * i] = sh_vl_mlo(t[2 * i], a->l[i], a->l[i]);
        t[2 * i + 1] = sh_vl_mhi(t[2 * i + 1], a->l[i], a->l[i]);
    }
}

static inline SH_FEV_INLINE SH_VABI void sh_fev_mul(sh_fev *r, const sh_fev *a, const sh_fev *b)
{
    sh_vl t[10];
    sh_fev_mul_cols(t, a, b);
    sh_fev_reduce_cols(r, t);
}

static inline SH_FEV_INLINE SH_VABI void sh_fev_sqr(sh_fev *r, const sh_fev *a)
{
    sh_vl t[10];
    sh_fev_sqr_cols(t, a);
    sh_fev_reduce_cols(r, t);
}

/* Canonical reduction: every lane in [0, p), limbs 0..3 < 2^52 and limb 4 < 2^48. */
static inline SH_VABI void sh_fev_normalize(sh_fev *r)
{
    const sh_vl M = sh_vl_set(SH_FEV_MASK), M48 = sh_vl_set(((uint64_t)1 << SH_FEV_TOPBITS) - 1);
    /* one fold leaves limb 4 below 2^48 + 2^11 (limbs below 2^63; at most 2^48 for tight ones), so r < 2^256 + 2^219; then r >= p  <=>
     * r + c reaches 2^256 (and r - p < p) */
    sh_fev_settle(r->l);
    sh_vl t[5];
    t[0] = r->l[0] + sh_vl_set(SH_FEV_C);
#pragma GCC unroll 4
    for (int i = 1; i < 5; i++) t[i] = r->l[i];
#pragma GCC unroll 4
    for (int i = 0; i < 4; i++) {
        t[i + 1] += t[i] >> SH_FEV_BITS;
        t[i] &= M;
    }
    const sh_vl sel = sh_vl_set(0) - (t[4] >> SH_FEV_TOPBITS);     /* all ones where r >= p */
    t[4] &= M48;
#pragma GCC unroll 5
    for (int i = 0; i < 5; i++) r->l[i] = (t[i] & sel) | (r->l[i] & ~sel);
}

#include "fev_chain.inc"

#endif
