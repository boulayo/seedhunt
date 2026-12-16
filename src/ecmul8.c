/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ecmul8.c - see ecmul8.h.  This file is compiled with the AVX-512 IFMA flags, so the compiler may use those instructions in
 * any of its functions, even in the entry and exit code of one that only asks what the CPU has: nothing here may be
 * called on a CPU without them.  core.c asks first (pz_cpu_has_ifma); the other files ask sh_core_ec8_ready().
 *
 * k = sum of d_i * 2^(w i) with unsigned digits; table[i][d-1] = d * 2^(w i) * G in affine form, 5 limbs of 52 bits per
 * coordinate (80 bytes a point).  The partial sums are k_low * G with k_low < 2^(w i) <= the next term < n, so the
 * addition never meets the doubling or the opposite point: only a zero digit and a still-empty accumulator need care,
 * and both are handled with lane masks. */
#define PZ_VBYTES 64
#define PZ_FEV_INLINE __attribute__((always_inline))
#include "ecmul8.h"
#include "core.h"
#include <pzcore/fev52.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t *g_tab;            /* [nwin][2^w - 1][10] */
static int g_w, g_nwin;
static size_t g_bytes;

bool sh_ecmul8_available(void) { return g_tab != NULL; }
int sh_ecmul8_window(void) { return g_w; }
size_t sh_ecmul8_table_bytes(void) { return g_bytes; }

static void to52(uint64_t out[5], const pz_fe *x)
{
    pz_fe t = *x;
    pz_fe_normalize(&t);
    out[0] = t.n[0] & PZ_FEV_MASK;
    out[1] = (t.n[0] >> 52 | t.n[1] << 12) & PZ_FEV_MASK;
    out[2] = (t.n[1] >> 40 | t.n[2] << 24) & PZ_FEV_MASK;
    out[3] = (t.n[2] >> 28 | t.n[3] << 36) & PZ_FEV_MASK;
    out[4] = t.n[3] >> 16;
}

static void release(uint64_t *tab)
{
#ifdef _WIN32
    _aligned_free(tab);
#else
    free(tab);
#endif
}

static bool build(int w)
{
    int nwin = (256 + w - 1) / w;
    size_t per = ((size_t)1 << w) - 1, bytes = (size_t)nwin * per * 80;
    uint64_t *tab = NULL;
#ifdef _WIN32
    tab = _aligned_malloc(bytes, 64);
#else
    if (posix_memalign((void **)&tab, 64, bytes)) tab = NULL;
#endif
    pz_gej *j = malloc(per * sizeof *j);
    pz_ge *a = malloc(per * sizeof *a);
    if (!tab || !j || !a) { release(tab); free(j); free(a); return false; }
    for (int i = 0; i < nwin; i++) {
        pz_u256 s = {{0, 0, 0, 0}};
        pz_ge base;
        int bit = w * i;
        s.w[bit >> 6] = (uint64_t)1 << (bit & 63);
        pz_ec_mul_g(&base, &s);
        memset(&j[0], 0, sizeof j[0]);
        j[0].x = base.x; j[0].y = base.y; j[0].z = (pz_fe){{1, 0, 0, 0}}; j[0].inf = false;
        for (size_t d = 1; d < per; d++) pz_gej_add_ge(&j[d], &j[d - 1], &base);
        pz_gej_to_ge_batch(a, j, per);
        for (size_t d = 0; d < per; d++) {
            uint64_t *e = tab + ((size_t)i * per + d) * 10;
            to52(e, &a[d].x); to52(e + 5, &a[d].y);
        }
    }
    free(j); free(a);
    release(g_tab);
    g_tab = tab; g_w = w; g_nwin = nwin; g_bytes = bytes;
    return true;
}

static inline __attribute__((always_inline)) pz_vl blend(__mmask8 m, pz_vl a, pz_vl b)   /* b where m is set */
{
    return (pz_vl)_mm512_mask_blend_epi64(m, (__m512i)a, (__m512i)b);
}

void sh_ecmul8(pz_ge out[8], const pz_u256 k[8])
{
    const int w = g_w, nwin = g_nwin;
    const uint64_t dmask = ((uint64_t)1 << w) - 1, per = dmask;
    uint64_t idx[32][8] __attribute__((aligned(64)));
    __mmask8 nzm[32];
    for (int i = 0; i < nwin; i++) {
        int bit = w * i, q = bit >> 6, sft = bit & 63;
        __mmask8 nz = 0;
        for (int l = 0; l < 8; l++) {
            uint64_t d = k[l].w[q] >> sft;
            if (sft + w > 64 && q < 3) d |= k[l].w[q + 1] << (64 - sft);
            d &= dmask;
            if (d) nz |= (__mmask8)(1u << l);
            idx[i][l] = ((uint64_t)i * per + (d ? d - 1 : 0)) * 10;
            __builtin_prefetch(g_tab + idx[i][l]);
            __builtin_prefetch(g_tab + idx[i][l] + 8);
        }
        nzm[i] = nz;
    }
    pz_fev X, Y, Z, one;
    for (int q = 0; q < 5; q++) one.l[q] = pz_vl_set(q == 0);
    X = Y = Z = one;
    __mmask8 inf = 0xFF;
    for (int i = 0; i < nwin; i++) {
        const __mmask8 nz = nzm[i];
        if (!nz) continue;
        const __m512i vi = _mm512_loadu_si512((const void *)idx[i]);     /* unaligned on purpose: the stack of a Windows build may not be 64-byte aligned */
        pz_fev x2, y2;
        for (int q = 0; q < 5; q++) {
            x2.l[q] = (pz_vl)_mm512_i64gather_epi64(_mm512_add_epi64(vi, _mm512_set1_epi64(q)), (const void *)g_tab, 8);
            y2.l[q] = (pz_vl)_mm512_i64gather_epi64(_mm512_add_epi64(vi, _mm512_set1_epi64(q + 5)), (const void *)g_tab, 8);
        }
        const __mmask8 first = nz & inf, add = nz & (__mmask8)~inf;
        if (add) {
            pz_fev zz, u2, s2, h, r, hh, hhh, v, t, x3, y3, z3;
            pz_fev_sqr(&zz, &Z);
            pz_fev_mul(&u2, &x2, &zz);
            pz_fev_mul(&s2, &Z, &zz);
            pz_fev_mul(&s2, &s2, &y2);
            pz_fev_sub(&h, &u2, &X);
            pz_fev_sub(&r, &s2, &Y);
            pz_fev_sqr(&hh, &h);
            pz_fev_mul(&hhh, &hh, &h);
            pz_fev_mul(&v, &X, &hh);
            pz_fev_sqr(&x3, &r);
            pz_fev_add(&t, &v, &v);
            pz_fev_sub2(&x3, &x3, &hhh, &t);
            pz_fev_sub(&t, &v, &x3);
            pz_fev_mul(&t, &t, &r);
            pz_fev_mul(&y3, &Y, &hhh);
            pz_fev_sub(&y3, &t, &y3);
            pz_fev_mul(&z3, &Z, &h);
            for (int q = 0; q < 5; q++) { X.l[q] = blend(add, X.l[q], x3.l[q]); Y.l[q] = blend(add, Y.l[q], y3.l[q]); Z.l[q] = blend(add, Z.l[q], z3.l[q]); }
        }
        if (first) {
            for (int q = 0; q < 5; q++) { X.l[q] = blend(first, X.l[q], x2.l[q]); Y.l[q] = blend(first, Y.l[q], y2.l[q]); Z.l[q] = blend(first, Z.l[q], one.l[q]); }
            inf &= (__mmask8)~first;
        }
    }
    pz_fev zi, zi2;
    pz_fev_inv(&zi, &Z);
    pz_fev_sqr(&zi2, &zi);
    pz_fev_mul(&X, &X, &zi2);
    pz_fev_mul(&zi2, &zi2, &zi);
    pz_fev_mul(&Y, &Y, &zi2);
    pz_fev_normalize(&X);
    pz_fev_normalize(&Y);
    for (int l = 0; l < 8; l++) { pz_fev_get_lane(&out[l].x, &X, l); pz_fev_get_lane(&out[l].y, &Y, l); }
}

/* the result against the scalar route, on keys with zero digits, small and large values */
static bool agrees(void)
{
    pz_u256 k[8];
    pz_ge a[8], b;
    uint64_t x = 0x243f6a8885a308d3ULL;
    for (int rep = 0; rep < 24; rep++) {
        for (int l = 0; l < 8; l++) {
            for (int q = 0; q < 4; q++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; k[l].w[q] = x; }
            k[l].w[3] >>= 1 + (l & 3) * 16;                              /* below n; some with empty top windows */
            if (rep == 0) { k[l] = (pz_u256){{0, 0, 0, 0}}; k[l].w[l & 3] = (uint64_t)1 << (l * 7); }   /* one digit only */
            if (rep == 1) k[l].w[1] = k[l].w[2] = 0;                       /* runs of zero digits */
        }
        sh_ecmul8(a, k);
        for (int l = 0; l < 8; l++) {
            if (!pz_ec_mul_g(&b, &k[l])) return false;
            uint8_t p[65], q[65];
            pz_ge_to_pub65(p, &a[l]); pz_ge_to_pub65(q, &b);
            if (memcmp(p, q, 65)) return false;
        }
    }
    return true;
}

bool sh_ecmul8_init(int w)
{
    if (!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512ifma") || !__builtin_cpu_supports("avx512dq")) return false;
    pz_ec_init();
    if (w < 8) w = 8;
    if (w > 14) w = 14;
    if (!build(w)) return false;
    if (!agrees()) { release(g_tab); g_tab = NULL; return false; }
    return true;
}

/* seconds for one call of sh_ecmul8 with the table in use: the quickest of three short slices, so that a moment in which
 * the machine was busy with something else does not decide */
static double one_call(void)
{
    pz_u256 k[8];
    pz_ge o[8];
    uint64_t x = 88172645463325252ULL;
    double best = 1e9;
    for (int slice = 0; slice < 3; slice++) {
        double t0 = sh_now();
        int n = 0;
        while (sh_now() - t0 < 0.02) {
            for (int rep = 0; rep < 64; rep++, n++) {
                for (int l = 0; l < 8; l++) for (int q = 0; q < 4; q++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; k[l].w[q] = q == 3 ? x >> 1 : x; }
                sh_ecmul8(o, k);
            }
        }
        double t = (sh_now() - t0) / n;
        if (t < best) best = t;
    }
    return best;
}

bool sh_ecmul8_fastest(void)
{
    static const int cand[] = { SH_ECMUL8_QUICK, 12, 13 };
    int best = 0;
    double bt = 1e9;
    for (size_t c = 0; c < sizeof cand / sizeof *cand; c++) {
        if (!sh_ecmul8_init(cand[c])) continue;
        double t = one_call();
        if (t < bt) { bt = t; best = cand[c]; }
    }
    return best && (g_w == best || sh_ecmul8_init(best));
}
