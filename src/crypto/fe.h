/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* fe.h - arithmetic in GF(p), p = 2^256 - 2^32 - 977 (the secp256k1 field).
 *
 * Field elements are four 64-bit limbs (least significant first). Values are "lazy": any 256-bit pattern is a valid
 * representative of its residue, and the operations accept and return such values; sh_fe_normalize() produces the canonical
 * value in [0, p). The functions that need a canonical value (is_zero, is_odd, eq, to_be, the comparisons) say so.
 *
 * Everything but sh_fe_sqrt is static inline, so every translation unit gets code compiled for its own instruction set. The
 * program is built with -mbmi2 -madx: the addition and the subtraction are straight-line assembly, the squaring uses MULX, and the
 * multiplication is assembly when GCC optimizes (see there). The output may alias any input of a function. Nothing here is
 * constant-time, so do not use it with secret values where a side channel matters. */
#ifndef SH_CRYPTO_FE_H
#define SH_CRYPTO_FE_H

#include "defs.h"
#include "u256.h"
#include <immintrin.h>

#ifndef __BMI2__
#error "seedhunt is built with -mbmi2 -madx (see the Makefile)"
#endif

typedef struct { uint64_t n[4]; } sh_fe;

#define SH_FE_C 0x1000003D1ULL   /* 2^256 mod p */

static const sh_fe sh_fe_p SH_UNUSED = {{0xFFFFFFFEFFFFFC2FULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL}};

static inline void sh_fe_set_u64(sh_fe *r, uint64_t v) { r->n[0] = v; r->n[1] = r->n[2] = r->n[3] = 0; }
static inline void sh_fe_zero(sh_fe *r) { sh_fe_set_u64(r, 0); }

/* r += c * SH_FE_C with full carry propagation, c small. Keeps r < 2^256. */
static inline void sh_fe_fold_(uint64_t r[4], uint64_t c)
{
    sh_u128 t = (sh_u128)c * SH_FE_C + r[0];
    r[0] = (uint64_t)t;
    uint64_t k = (uint64_t)(t >> 64);
    t = (sh_u128)r[1] + k; r[1] = (uint64_t)t; k = (uint64_t)(t >> 64);
    t = (sh_u128)r[2] + k; r[2] = (uint64_t)t; k = (uint64_t)(t >> 64);
    t = (sh_u128)r[3] + k; r[3] = (uint64_t)t; k = (uint64_t)(t >> 64);
    if (SH_UNLIKELY(k)) {
        /* wrapped past 2^256: the remaining value is tiny, adding SH_FE_C is safe */
        t = (sh_u128)r[0] + SH_FE_C; r[0] = (uint64_t)t; k = (uint64_t)(t >> 64);
        t = (sh_u128)r[1] + k; r[1] = (uint64_t)t; k = (uint64_t)(t >> 64);
        t = (sh_u128)r[2] + k; r[2] = (uint64_t)t; k = (uint64_t)(t >> 64);
        r[3] += k;
    }
}

/* Straight-line x86-64 versions of sh_fe_add / sh_fe_sub (add, adc, sbb: every x86-64 CPU has them): the compiler's sh_u128 carry chains cost about twice as much.
 * A carry (borrow) out of bit 256 is folded back as +-C with a mask; if that fold wraps again the value is tiny
 * (< C), so a second mask-and-add of a single limb is exact and needs no carry propagation. */
static inline void sh_fe_add(sh_fe *r, const sh_fe *a, const sh_fe *b)
{
    uint64_t o0, o1, o2, o3, m, c;
    __asm__(
        "movq %[a0], %[o0]\n\t"
        "movq %[a1], %[o1]\n\t"
        "movq %[a2], %[o2]\n\t"
        "movq %[a3], %[o3]\n\t"
        "addq %[b0], %[o0]\n\t"
        "adcq %[b1], %[o1]\n\t"
        "adcq %[b2], %[o2]\n\t"
        "adcq %[b3], %[o3]\n\t"
        "sbbq %[m], %[m]\n\t"
        "movabsq $0x1000003D1, %[c]\n\t"
        "andq %[m], %[c]\n\t"
        "addq %[c], %[o0]\n\t"
        "adcq $0, %[o1]\n\t"
        "adcq $0, %[o2]\n\t"
        "adcq $0, %[o3]\n\t"
        "sbbq %[m], %[m]\n\t"
        "movabsq $0x1000003D1, %[c]\n\t"
        "andq %[m], %[c]\n\t"
        "addq %[c], %[o0]\n\t"
        : [o0] "=&r"(o0), [o1] "=&r"(o1), [o2] "=&r"(o2), [o3] "=&r"(o3), [m] "=&r"(m), [c] "=&r"(c)
        : [a0] "m"(a->n[0]), [a1] "m"(a->n[1]), [a2] "m"(a->n[2]), [a3] "m"(a->n[3]), [b0] "m"(b->n[0]), [b1] "m"(b->n[1]), [b2] "m"(b->n[2]),
          [b3] "m"(b->n[3])
        : "cc");
    r->n[0] = o0; r->n[1] = o1; r->n[2] = o2; r->n[3] = o3;
}

static inline void sh_fe_sub(sh_fe *r, const sh_fe *a, const sh_fe *b)
{
    uint64_t o0, o1, o2, o3, m, c;
    __asm__(
        "movq %[a0], %[o0]\n\t"
        "movq %[a1], %[o1]\n\t"
        "movq %[a2], %[o2]\n\t"
        "movq %[a3], %[o3]\n\t"
        "subq %[b0], %[o0]\n\t"
        "sbbq %[b1], %[o1]\n\t"
        "sbbq %[b2], %[o2]\n\t"
        "sbbq %[b3], %[o3]\n\t"
        "sbbq %[m], %[m]\n\t"
        "movabsq $0x1000003D1, %[c]\n\t"
        "andq %[m], %[c]\n\t"
        "subq %[c], %[o0]\n\t"
        "sbbq $0, %[o1]\n\t"
        "sbbq $0, %[o2]\n\t"
        "sbbq $0, %[o3]\n\t"
        "sbbq %[m], %[m]\n\t"
        "movabsq $0x1000003D1, %[c]\n\t"
        "andq %[m], %[c]\n\t"
        "subq %[c], %[o0]\n\t"
        : [o0] "=&r"(o0), [o1] "=&r"(o1), [o2] "=&r"(o2), [o3] "=&r"(o3), [m] "=&r"(m), [c] "=&r"(c)
        : [a0] "m"(a->n[0]), [a1] "m"(a->n[1]), [a2] "m"(a->n[2]), [a3] "m"(a->n[3]), [b0] "m"(b->n[0]), [b1] "m"(b->n[1]), [b2] "m"(b->n[2]),
          [b3] "m"(b->n[3])
        : "cc");
    r->n[0] = o0; r->n[1] = o1; r->n[2] = o2; r->n[3] = o3;
}

static inline void sh_fe_neg(sh_fe *r, const sh_fe *a)
{
    sh_fe z;
    sh_fe_zero(&z);
    sh_fe_sub(r, &z, a);
}

/* Reduce a 512-bit product l[0..7] modulo p into r. */
static inline void sh_fe_reduce512_(sh_fe *r, const uint64_t l[8])
{
    uint64_t o[4];
    sh_u128 t = (sh_u128)l[4] * SH_FE_C + l[0];
    o[0] = (uint64_t)t;
    t = (t >> 64) + (sh_u128)l[5] * SH_FE_C + l[1]; o[1] = (uint64_t)t;
    t = (t >> 64) + (sh_u128)l[6] * SH_FE_C + l[2]; o[2] = (uint64_t)t;
    t = (t >> 64) + (sh_u128)l[7] * SH_FE_C + l[3]; o[3] = (uint64_t)t;
    uint64_t c = (uint64_t)(t >> 64);   /* < 2^34 */
    sh_fe_fold_(o, c);
    r->n[0] = o[0]; r->n[1] = o[1]; r->n[2] = o[2]; r->n[3] = o[3];
}

static inline void sh_fe_mul_c(sh_fe *r, const sh_fe *a, const sh_fe *b)
{
    uint64_t l[8];
    sh_u128 t;
    uint64_t c;
    const uint64_t b0 = b->n[0], b1 = b->n[1], b2 = b->n[2], b3 = b->n[3];
    /* row 0 */
    t = (sh_u128)a->n[0] * b0; l[0] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[0] * b1 + c; l[1] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[0] * b2 + c; l[2] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[0] * b3 + c; l[3] = (uint64_t)t; l[4] = (uint64_t)(t >> 64);
    /* row 1 */
    t = (sh_u128)a->n[1] * b0 + l[1]; l[1] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[1] * b1 + l[2] + c; l[2] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[1] * b2 + l[3] + c; l[3] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[1] * b3 + l[4] + c; l[4] = (uint64_t)t; l[5] = (uint64_t)(t >> 64);
    /* row 2 */
    t = (sh_u128)a->n[2] * b0 + l[2]; l[2] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[2] * b1 + l[3] + c; l[3] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[2] * b2 + l[4] + c; l[4] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[2] * b3 + l[5] + c; l[5] = (uint64_t)t; l[6] = (uint64_t)(t >> 64);
    /* row 3 */
    t = (sh_u128)a->n[3] * b0 + l[3]; l[3] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[3] * b1 + l[4] + c; l[4] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[3] * b2 + l[5] + c; l[5] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (sh_u128)a->n[3] * b3 + l[6] + c; l[6] = (uint64_t)t; l[7] = (uint64_t)(t >> 64);
    sh_fe_reduce512_(r, l);
}

/* Not with clang (Apple clang on Intel Macs): this asm needs 14 registers at once and clang fails with "inline assembly requires
 * more registers than available" when the function around it also needs a frame pointer or a realigned stack. Not without
 * optimization either: GCC at -O0 keeps every variable in memory and rejects the asm for the same reason ("impossible constraints"),
 * so a debug build of a program that includes this header with -mbmi2 -madx uses the C multiplication. */
#if defined(__ADX__) && defined(__OPTIMIZE__) && !defined(__clang__)
/* 4x4-limb multiplication with MULX and the two independent carry chains of ADX
 * (ADCX/ADOX), followed by the secp256k1 reduction 2^256 = 2^32 + 977. Inputs are
 * read before outputs are written, so r may alias a or b. */
static inline void sh_fe_mul(sh_fe *r, const sh_fe *a, const sh_fe *b)
{
    uint64_t l0, l1, l2, l3, l4, l5, l6, l7, t0, t1, rdx_;
    __asm__ volatile(
        /* row 0 */
        "movq %[b0], %%rdx\n\t"
        "mulxq %[a0], %[l0], %[l1]\n\t"
        "mulxq %[a1], %[t0], %[l2]\n\t"
        "addq %[t0], %[l1]\n\t"
        "mulxq %[a2], %[t0], %[l3]\n\t"
        "adcq %[t0], %[l2]\n\t"
        "mulxq %[a3], %[t0], %[l4]\n\t"
        "adcq %[t0], %[l3]\n\t"
        "adcq $0, %[l4]\n\t"
        /* row 1 */
        "movq %[b1], %%rdx\n\t"
        "xorl %k[l5], %k[l5]\n\t"
        "mulxq %[a0], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l1]\n\t"
        "adoxq %[t1], %[l2]\n\t"
        "mulxq %[a1], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l2]\n\t"
        "adoxq %[t1], %[l3]\n\t"
        "mulxq %[a2], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l3]\n\t"
        "adoxq %[t1], %[l4]\n\t"
        "mulxq %[a3], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l4]\n\t"
        "adoxq %[t1], %[l5]\n\t"
        "movl $0, %k[t0]\n\t"
        "adcxq %[t0], %[l5]\n\t"
        /* row 2 */
        "movq %[b2], %%rdx\n\t"
        "xorl %k[l6], %k[l6]\n\t"
        "mulxq %[a0], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l2]\n\t"
        "adoxq %[t1], %[l3]\n\t"
        "mulxq %[a1], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l3]\n\t"
        "adoxq %[t1], %[l4]\n\t"
        "mulxq %[a2], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l4]\n\t"
        "adoxq %[t1], %[l5]\n\t"
        "mulxq %[a3], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l5]\n\t"
        "adoxq %[t1], %[l6]\n\t"
        "movl $0, %k[t0]\n\t"
        "adcxq %[t0], %[l6]\n\t"
        /* row 3 */
        "movq %[b3], %%rdx\n\t"
        "xorl %k[l7], %k[l7]\n\t"
        "mulxq %[a0], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l3]\n\t"
        "adoxq %[t1], %[l4]\n\t"
        "mulxq %[a1], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l4]\n\t"
        "adoxq %[t1], %[l5]\n\t"
        "mulxq %[a2], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l5]\n\t"
        "adoxq %[t1], %[l6]\n\t"
        "mulxq %[a3], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l6]\n\t"
        "adoxq %[t1], %[l7]\n\t"
        "movl $0, %k[t0]\n\t"
        "adcxq %[t0], %[l7]\n\t"
        /* reduction: low + high * 0x1000003D1 */
        "movabsq $0x1000003D1, %%rdx\n\t"
        "xorl %k[t0], %k[t0]\n\t"
        "mulxq %[l4], %[t0], %[t1]\n\t"
        "movl $0, %k[l4]\n\t"
        "adcxq %[t0], %[l0]\n\t"
        "adoxq %[t1], %[l1]\n\t"
        "mulxq %[l5], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l1]\n\t"
        "adoxq %[t1], %[l2]\n\t"
        "mulxq %[l6], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l2]\n\t"
        "adoxq %[t1], %[l3]\n\t"
        "mulxq %[l7], %[t0], %[t1]\n\t"
        "adcxq %[t0], %[l3]\n\t"
        "adoxq %[t1], %[l4]\n\t"
        "movl $0, %k[t0]\n\t"
        "adcxq %[t0], %[l4]\n\t"
        /* fold the top limb (< 2^34) once more */
        "mulxq %[l4], %[t0], %[t1]\n\t"
        "addq %[t0], %[l0]\n\t"
        "adcq %[t1], %[l1]\n\t"
        "adcq $0, %[l2]\n\t"
        "adcq $0, %[l3]\n\t"
        "sbbq %[t0], %[t0]\n\t"
        "andq %%rdx, %[t0]\n\t"
        "addq %[t0], %[l0]\n\t"
        "adcq $0, %[l1]\n\t"
        "adcq $0, %[l2]\n\t"
        "adcq $0, %[l3]\n\t"
        "movq %[l0], %[r0]\n\t"
        "movq %[l1], %[r1]\n\t"
        "movq %[l2], %[r2]\n\t"
        "movq %[l3], %[r3]\n\t"
        : [l0] "=&r"(l0), [l1] "=&r"(l1), [l2] "=&r"(l2), [l3] "=&r"(l3), [l4] "=&r"(l4), [l5] "=&r"(l5), [l6] "=&r"(l6), [l7] "=&r"(l7),
          [t0] "=&r"(t0), [t1] "=&r"(t1), "=&d"(rdx_), [r0] "=m"(r->n[0]), [r1] "=m"(r->n[1]), [r2] "=m"(r->n[2]), [r3] "=m"(r->n[3])
        : [a0] "m"(a->n[0]), [a1] "m"(a->n[1]), [a2] "m"(a->n[2]), [a3] "m"(a->n[3]), [b0] "m"(b->n[0]), [b1] "m"(b->n[1]), [b2] "m"(b->n[2]),
          [b3] "m"(b->n[3])
        : "cc");
}
#else
static inline void sh_fe_mul(sh_fe *r, const sh_fe *a, const sh_fe *b) { sh_fe_mul_c(r, a, b); }
#endif

/* Squaring with MULX: the six different products once, doubled, plus the four squares, then the reduction. It takes 11.5 ns where the
 * product of a number with itself takes 15.8 ns and a squaring in plain C 13.9 (an inversion is 255 squarings). Written with
 * intrinsics, so it also builds with clang, where the assembly multiplication above is not used. r may alias a. */
static inline void sh_fe_sqr(sh_fe *r, const sh_fe *a)
{
    typedef unsigned long long ull;
    const ull a0 = a->n[0], a1 = a->n[1], a2 = a->n[2], a3 = a->n[3];
    ull h01, h02, h03, h12, h13, h23, d0h, d1h, d2h, d3h;
    ull l[8];
    const ull l01 = _mulx_u64(a0, a1, &h01), l02 = _mulx_u64(a0, a2, &h02), l03 = _mulx_u64(a0, a3, &h03);
    const ull l12 = _mulx_u64(a1, a2, &h12), l13 = _mulx_u64(a1, a3, &h13), l23 = _mulx_u64(a2, a3, &h23);
    ull s2, s3, s4, s5, s6, p3, p4, p5, p6;
    unsigned char c;
    c = _addcarry_u64(0, h01, l02, &s2);                  /* a0a1 + a0a2 + a0a3, columns 1 to 4 (column 1 is l01) */
    c = _addcarry_u64(c, h02, l03, &s3);
    (void)_addcarry_u64(c, h03, 0, &s4);
    p3 = l12;                                             /* a1a2 + a1a3 + a2a3, columns 3 to 6 */
    c = _addcarry_u64(0, h12, l13, &p4);
    c = _addcarry_u64(c, h13, l23, &p5);
    (void)_addcarry_u64(c, h23, 0, &p6);
    c = _addcarry_u64(0, s3, p3, &s3);                    /* the two sums together: columns 1 to 6 */
    c = _addcarry_u64(c, s4, p4, &s4);
    c = _addcarry_u64(c, 0, p5, &s5);
    (void)_addcarry_u64(c, 0, p6, &s6);
    l[7] = s6 >> 63;                                      /* twice that, ... */
    l[6] = s6 << 1 | s5 >> 63;
    l[5] = s5 << 1 | s4 >> 63;
    l[4] = s4 << 1 | s3 >> 63;
    l[3] = s3 << 1 | s2 >> 63;
    l[2] = s2 << 1 | l01 >> 63;
    l[1] = l01 << 1;
    l[0] = _mulx_u64(a0, a0, &d0h);                       /* ... plus the squares of the limbs */
    const ull d1l = _mulx_u64(a1, a1, &d1h), d2l = _mulx_u64(a2, a2, &d2h), d3l = _mulx_u64(a3, a3, &d3h);
    c = _addcarry_u64(0, l[1], d0h, &l[1]);
    c = _addcarry_u64(c, l[2], d1l, &l[2]);
    c = _addcarry_u64(c, l[3], d1h, &l[3]);
    c = _addcarry_u64(c, l[4], d2l, &l[4]);
    c = _addcarry_u64(c, l[5], d2h, &l[5]);
    c = _addcarry_u64(c, l[6], d3l, &l[6]);
    (void)_addcarry_u64(c, l[7], d3h, &l[7]);
    uint64_t w[8];
    for (int i = 0; i < 8; i++) w[i] = l[i];
    sh_fe_reduce512_(r, w);
}

static inline void sh_fe_sqr_n(sh_fe *r, const sh_fe *a, int n)
{
    sh_fe_sqr(r, a);
    for (int i = 1; i < n; i++) sh_fe_sqr(r, r);
}

/* Canonical reduction into [0, p). */
static inline void sh_fe_normalize(sh_fe *r)
{
    sh_u128 t = (sh_u128)r->n[0] + SH_FE_C;
    uint64_t o0 = (uint64_t)t;
    t = (t >> 64) + r->n[1]; uint64_t o1 = (uint64_t)t;
    t = (t >> 64) + r->n[2]; uint64_t o2 = (uint64_t)t;
    t = (t >> 64) + r->n[3]; uint64_t o3 = (uint64_t)t;
    if ((uint64_t)(t >> 64)) {   /* r >= p  <=>  r + C overflows 2^256 */
        r->n[0] = o0; r->n[1] = o1; r->n[2] = o2; r->n[3] = o3;
    }
}

static inline bool sh_fe_is_zero(const sh_fe *a)   /* a must be normalized */
{
    return (a->n[0] | a->n[1] | a->n[2] | a->n[3]) == 0;
}
static inline bool sh_fe_is_odd(const sh_fe *a) { return a->n[0] & 1; }   /* a must be normalized */
static inline bool sh_fe_eq(const sh_fe *a, const sh_fe *b)   /* both normalized */
{
    return ((a->n[0] ^ b->n[0]) | (a->n[1] ^ b->n[1]) | (a->n[2] ^ b->n[2]) | (a->n[3] ^ b->n[3])) == 0;
}
/* true if a == b mod p regardless of representation */
static inline bool sh_fe_equiv(const sh_fe *a, const sh_fe *b)
{
    sh_fe x = *a, y = *b;
    sh_fe_normalize(&x);
    sh_fe_normalize(&y);
    return sh_fe_eq(&x, &y);
}

static inline void sh_fe_from_u256(sh_fe *r, const sh_u256 *v)
{
    for (int i = 0; i < 4; i++) r->n[i] = v->w[i];
    sh_fe_normalize(r);
}
static inline void sh_fe_to_u256(sh_u256 *v, const sh_fe *a)
{
    sh_fe t = *a;
    sh_fe_normalize(&t);
    for (int i = 0; i < 4; i++) v->w[i] = t.n[i];
}

/* big-endian 32-byte serialization (normalizes). */
static inline void sh_fe_to_be(uint8_t out[32], const sh_fe *a)
{
    sh_u256 v;
    sh_fe_to_u256(&v, a);
    sh_u256_to_be(&v, out);
}

/* r = a^-1 mod p (0 for a = 0) by the divsteps of Bernstein and Yang, in variable time: about a quarter of the time of the addition
 * chain of 255 squarings it replaces (1.4 to 2 microseconds against 6 to 9 on an x86-64 server core). Out of line. */
void sh_fe_inv(sh_fe *r, const sh_fe *a);

/* r = a^((p+1)/4) mod p, normalized. Returns true if r*r == a, that is when a is a square (r is then one of its two roots, the
 * one that is a square itself); on false r is unspecified. Out of line: 253 squarings and 13 multiplications. */
bool sh_fe_sqrt(sh_fe *r, const sh_fe *a);

/* Montgomery batch inversion of the n elements of a, in place, with a single inversion; tmp must hold n elements and not overlap
 * a. If some element is zero (mod p) it returns false and leaves a[] untouched (tmp is overwritten); n == 0 is fine. The products
 * run in two chains, the elements of even and of odd index: each chain waits for its own last product only, so the pace is the
 * multiplier's throughput and not its latency (a quarter less time for two products more). Not inlined: once per batch, and the
 * assembly product needs registers that a large caller does not have left. */
static __attribute__((noinline, unused)) bool sh_fe_inv_batch(sh_fe *a, sh_fe *tmp, size_t n)
{
    if (n == 0) return true;
    for (size_t i = 0; i < n; i++) {
        if (i < 2) tmp[i] = a[i];
        else sh_fe_mul(&tmp[i], &tmp[i - 2], &a[i]);            /* a[i] * a[i-2] * a[i-4] ... */
    }
    sh_fe inv[2], all, last = tmp[n - 1], other = tmp[n > 1 ? n - 2 : 0];   /* the products of the two chains (copies: see above) */
    if (n > 1) sh_fe_mul(&all, &last, &other);
    else all = last;
    sh_fe chk = all;
    sh_fe_normalize(&chk);
    if (SH_UNLIKELY(sh_fe_is_zero(&chk))) return false;
    sh_fe_inv(&all, &all);
    sh_fe_mul(&last, &all, &last), sh_fe_mul(&other, &all, &other);   /* 1/other chain, 1/last chain */
    inv[(n - 1) & 1] = n > 1 ? other : all;                     /* inv[j]: the inverse of what is left of chain j */
    inv[n & 1] = last;
    for (size_t i = n - 1; i >= 2; i--) {
        sh_fe *v = &inv[i & 1], t;
        sh_fe_mul(&t, v, &tmp[i - 2]);
        sh_fe_mul(v, v, &a[i]);
        a[i] = t;
    }
    a[0] = inv[0];
    if (n > 1) a[1] = inv[1];
    return true;
}

#endif
