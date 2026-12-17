/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ec.c - secp256k1 point arithmetic. */
#include "ec.h"
#include <sched.h>
#include <stdatomic.h>

const sh_ge sh_ec_g = {
    {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
    {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}}
};

/* Comb table for k*G with signed digits: k = sum of d_i * 2^(COMB_B*i), d_i in [-COMB_D, COMB_D], and g_comb[i][d-1] = d * 2^(COMB_B*i) * G
 * for d = 1..COMB_D (a negative digit adds the negated point). The last window takes the carry out of the top bits. With windows of 8 bits:
 * 33 windows of 128 points (264 KB), and at most 32 additions for a 256-bit k (half those of unsigned windows of 4 bits). */
#define COMB_B 8
#define COMB_D (1 << (COMB_B - 1))
#define COMB_W ((256 + COMB_B - 1) / COMB_B + (256 % COMB_B == 0))
static sh_ge g_comb[COMB_W][COMB_D];
static _Atomic int g_comb_state;      /* 0: not built, 1: a thread is building it, 2: ready */

static void gej_set_inf(sh_gej *r)
{
    sh_fe_zero(&r->x);
    sh_fe_zero(&r->y);
    sh_fe_zero(&r->z);
    r->inf = true;
}

static void gej_set_ge(sh_gej *r, const sh_ge *a)
{
    r->x = a->x;
    r->y = a->y;
    sh_fe_set_u64(&r->z, 1);
    r->inf = false;
}

static void gej_double(sh_gej *r, const sh_gej *a)
{
    if (a->inf) { *r = *a; return; }
    sh_fe A, B, C, D, E, F, t;
    sh_fe_sqr(&A, &a->x);
    sh_fe_sqr(&B, &a->y);
    sh_fe_sqr(&C, &B);
    sh_fe_add(&t, &a->x, &B);
    sh_fe_sqr(&D, &t);
    sh_fe_sub(&D, &D, &A);
    sh_fe_sub(&D, &D, &C);
    sh_fe_add(&D, &D, &D);
    sh_fe_add(&E, &A, &A);
    sh_fe_add(&E, &E, &A);
    sh_fe_sqr(&F, &E);
    sh_fe nz;
    sh_fe_mul(&nz, &a->y, &a->z);
    sh_fe_add(&nz, &nz, &nz);
    sh_fe nx, ny;
    sh_fe_add(&t, &D, &D);
    sh_fe_sub(&nx, &F, &t);
    sh_fe_sub(&t, &D, &nx);
    sh_fe_mul(&ny, &E, &t);
    sh_fe_add(&C, &C, &C);
    sh_fe_add(&C, &C, &C);
    sh_fe_add(&C, &C, &C);
    sh_fe_sub(&ny, &ny, &C);
    r->x = nx; r->y = ny; r->z = nz;
    r->inf = false;
}

void sh_gej_add_ge(sh_gej *r, const sh_gej *a, const sh_ge *b)
{
    if (a->inf) { gej_set_ge(r, b); return; }
    sh_fe z1z1, u2, s2, h, hh, i, j, rr, v, t;
    sh_fe_sqr(&z1z1, &a->z);
    sh_fe_mul(&u2, &b->x, &z1z1);
    sh_fe_mul(&s2, &b->y, &a->z);
    sh_fe_mul(&s2, &s2, &z1z1);
    sh_fe_sub(&h, &u2, &a->x);
    sh_fe_sub(&rr, &s2, &a->y);
    sh_fe hn = h, rn = rr;
    sh_fe_normalize(&hn);
    if (SH_UNLIKELY(sh_fe_is_zero(&hn))) {
        sh_fe_normalize(&rn);
        if (sh_fe_is_zero(&rn)) { gej_double(r, a); return; }
        gej_set_inf(r);
        return;
    }
    sh_fe_sqr(&hh, &h);
    sh_fe_add(&i, &hh, &hh);
    sh_fe_add(&i, &i, &i);
    sh_fe_mul(&j, &h, &i);
    sh_fe_add(&rr, &rr, &rr);
    sh_fe_mul(&v, &a->x, &i);
    sh_fe nx, ny, nz;
    sh_fe_sqr(&nx, &rr);
    sh_fe_sub(&nx, &nx, &j);
    sh_fe_sub(&nx, &nx, &v);
    sh_fe_sub(&nx, &nx, &v);
    sh_fe_sub(&t, &v, &nx);
    sh_fe_mul(&ny, &rr, &t);
    sh_fe_mul(&t, &a->y, &j);
    sh_fe_add(&t, &t, &t);
    sh_fe_sub(&ny, &ny, &t);
    sh_fe_add(&t, &a->z, &h);
    sh_fe_sqr(&nz, &t);
    sh_fe_sub(&nz, &nz, &z1z1);
    sh_fe_sub(&nz, &nz, &hh);
    r->x = nx; r->y = ny; r->z = nz;
    r->inf = false;
}

static void gej_add(sh_gej *r, const sh_gej *a, const sh_gej *b)
{
    if (a->inf) { *r = *b; return; }
    if (b->inf) { *r = *a; return; }
    sh_fe z1z1, z2z2, u1, u2, s1, s2, h, i, j, rr, v, t;
    sh_fe_sqr(&z1z1, &a->z);
    sh_fe_sqr(&z2z2, &b->z);
    sh_fe_mul(&u1, &a->x, &z2z2);
    sh_fe_mul(&u2, &b->x, &z1z1);
    sh_fe_mul(&s1, &a->y, &b->z);
    sh_fe_mul(&s1, &s1, &z2z2);
    sh_fe_mul(&s2, &b->y, &a->z);
    sh_fe_mul(&s2, &s2, &z1z1);
    sh_fe_sub(&h, &u2, &u1);
    sh_fe_sub(&rr, &s2, &s1);
    sh_fe hn = h, rn = rr;
    sh_fe_normalize(&hn);
    if (SH_UNLIKELY(sh_fe_is_zero(&hn))) {
        sh_fe_normalize(&rn);
        if (sh_fe_is_zero(&rn)) { gej_double(r, a); return; }
        gej_set_inf(r);
        return;
    }
    sh_fe_add(&t, &h, &h);
    sh_fe_sqr(&i, &t);
    sh_fe_mul(&j, &h, &i);
    sh_fe_add(&rr, &rr, &rr);
    sh_fe_mul(&v, &u1, &i);
    sh_fe nx, ny, nz;
    sh_fe_sqr(&nx, &rr);
    sh_fe_sub(&nx, &nx, &j);
    sh_fe_sub(&nx, &nx, &v);
    sh_fe_sub(&nx, &nx, &v);
    sh_fe_sub(&t, &v, &nx);
    sh_fe_mul(&ny, &rr, &t);
    sh_fe_mul(&t, &s1, &j);
    sh_fe_add(&t, &t, &t);
    sh_fe_sub(&ny, &ny, &t);
    sh_fe_add(&t, &a->z, &b->z);
    sh_fe_sqr(&nz, &t);
    sh_fe_sub(&nz, &nz, &z1z1);
    sh_fe_sub(&nz, &nz, &z2z2);
    sh_fe_mul(&nz, &nz, &h);
    r->x = nx; r->y = ny; r->z = nz;
    r->inf = false;
}

bool sh_gej_to_ge_batch(sh_ge *out, const sh_gej *in, size_t n)
{
    if (!n) return true;
    for (size_t i = 0; i < n; i++)
        if (in[i].inf) return false;
    /* out[i].x holds the product z_0 * ... * z_i until the backward pass has used it; out is not otherwise needed before */
    sh_fe acc = in[0].z;
    out[0].x = acc;
    for (size_t i = 1; i < n; i++) {
        sh_fe_mul(&acc, &acc, &in[i].z);
        out[i].x = acc;
    }
    sh_fe chk = acc;
    sh_fe_normalize(&chk);
    if (SH_UNLIKELY(sh_fe_is_zero(&chk))) return false;      /* some z is zero: not a point */
    sh_fe inv, zi, zi2, zi3;
    sh_fe_inv(&inv, &acc);
    for (size_t i = n - 1; i > 0; i--) {
        sh_fe_mul(&zi, &inv, &out[i - 1].x);                 /* 1 / z_i */
        sh_fe_mul(&inv, &inv, &in[i].z);                     /* 1 / (z_0 ... z_{i-1}) */
        sh_fe_sqr(&zi2, &zi);
        sh_fe_mul(&zi3, &zi2, &zi);
        sh_fe_mul(&out[i].x, &in[i].x, &zi2);
        sh_fe_mul(&out[i].y, &in[i].y, &zi3);
        sh_fe_normalize(&out[i].x);
        sh_fe_normalize(&out[i].y);
    }
    sh_fe_sqr(&zi2, &inv);
    sh_fe_mul(&zi3, &zi2, &inv);
    sh_fe_mul(&out[0].x, &in[0].x, &zi2);
    sh_fe_mul(&out[0].y, &in[0].y, &zi3);
    sh_fe_normalize(&out[0].x);
    sh_fe_normalize(&out[0].y);
    return true;
}

static bool gej_to_ge(sh_ge *r, const sh_gej *a)
{
    if (a->inf) return false;
    sh_fe zi, zi2, zi3;
    sh_fe_inv(&zi, &a->z);
    sh_fe_sqr(&zi2, &zi);
    sh_fe_mul(&zi3, &zi2, &zi);
    sh_fe_mul(&r->x, &a->x, &zi2);
    sh_fe_mul(&r->y, &a->y, &zi3);
    sh_fe_normalize(&r->x);
    sh_fe_normalize(&r->y);
    return true;
}

static bool ge_on_curve(const sh_ge *p)
{
    sh_fe y2, x3, seven;
    sh_fe_sqr(&y2, &p->y);
    sh_fe_sqr(&x3, &p->x);
    sh_fe_mul(&x3, &x3, &p->x);
    sh_fe_set_u64(&seven, 7);
    sh_fe_add(&x3, &x3, &seven);
    return sh_fe_equiv(&y2, &x3);
}

/* Builds the table a few windows at a time, so that the Jacobian points of a group fit in a small buffer on the stack and are brought to
 * affine with one inversion per group. */
static void comb_build(void)
{
    enum { GROUP = 128 / COMB_D > 0 ? 128 / COMB_D : 1 };
    sh_gej pts[GROUP * COMB_D];
    sh_gej base;
    gej_set_ge(&base, &sh_ec_g);
    for (int w0 = 0; w0 < COMB_W; w0 += GROUP) {
        const int nw = COMB_W - w0 < GROUP ? COMB_W - w0 : GROUP;
        for (int i = 0; i < nw; i++) {
            sh_gej cur = base;
            pts[i * COMB_D] = cur;
            for (int j = 1; j < COMB_D; j++) {
                gej_add(&cur, &cur, &base);
                pts[i * COMB_D + j] = cur;
            }
            for (int k = 0; k < COMB_B; k++) gej_double(&base, &base);
        }
        sh_gej_to_ge_batch(&g_comb[w0][0], pts, (size_t)nw * COMB_D);   /* cannot fail: n is prime and divides none of the multiples */
    }
}

void sh_ec_init(void)
{
    if (atomic_load_explicit(&g_comb_state, memory_order_acquire) == 2) return;
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(&g_comb_state, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
        comb_build();
        atomic_store_explicit(&g_comb_state, 2, memory_order_release);
        return;
    }
    while (atomic_load_explicit(&g_comb_state, memory_order_acquire) != 2) sched_yield();
}

void sh_ec_mul_g_j(sh_gej *r, const sh_u256 *k)
{
    sh_ec_init();
    sh_gej acc;
    gej_set_inf(&acc);
    unsigned carry = 0;
    for (int i = 0; i < COMB_W; i++) {
        const int bit = COMB_B * i;
        uint64_t v = bit < 256 ? k->w[bit >> 6] >> (bit & 63) : 0;
        if ((bit & 63) + COMB_B > 64 && bit + 64 - (bit & 63) < 256) v |= k->w[(bit >> 6) + 1] << (64 - (bit & 63));
        const unsigned d = (unsigned)(v & ((1u << COMB_B) - 1)) + carry;
        if (d == 0 || d == 1u << COMB_B) { carry = d != 0; continue; }
        if (d <= COMB_D) {
            carry = 0;
            sh_gej_add_ge(&acc, &acc, &g_comb[i][d - 1]);
        } else {                                            /* d - 2^COMB_B: the negated point, and a carry into the next window */
            carry = 1;
            sh_ge t = g_comb[i][(1u << COMB_B) - d - 1];
            sh_fe_neg(&t.y, &t.y);
            sh_gej_add_ge(&acc, &acc, &t);
        }
    }
    *r = acc;
}

bool sh_ec_mul_g(sh_ge *r, const sh_u256 *k)
{
    sh_gej j;
    sh_ec_mul_g_j(&j, k);
    return gej_to_ge(r, &j);
}

bool sh_ge_add(sh_ge *r, const sh_ge *a, const sh_ge *b)
{
    sh_gej j;
    gej_set_ge(&j, a);
    sh_gej_add_ge(&j, &j, b);
    return gej_to_ge(r, &j);
}

void sh_ge_to_pub33(uint8_t out[33], const sh_ge *p)
{
    sh_fe y = p->y;
    sh_fe_normalize(&y);
    out[0] = sh_fe_is_odd(&y) ? 3 : 2;
    sh_fe_to_be(out + 1, &p->x);
}

void sh_ge_to_pub65(uint8_t out[65], const sh_ge *p)
{
    out[0] = 4;
    sh_fe_to_be(out + 1, &p->x);
    sh_fe_to_be(out + 33, &p->y);
}

bool sh_ge_from_pubkey(sh_ge *r, const uint8_t *b, size_t len)
{
    if (!b) return false;
    sh_u256 xv, yv;
    sh_ge t;
    if (len == 33 && (b[0] == 2 || b[0] == 3)) {
        sh_u256_from_be(&xv, b + 1);
        sh_u256 pv;
        for (int i = 0; i < 4; i++) pv.w[i] = sh_fe_p.n[i];
        if (sh_u256_cmp(&xv, &pv) >= 0) return false;
        sh_fe y2, seven;
        sh_fe_from_u256(&t.x, &xv);
        sh_fe_sqr(&y2, &t.x);
        sh_fe_mul(&y2, &y2, &t.x);
        sh_fe_set_u64(&seven, 7);
        sh_fe_add(&y2, &y2, &seven);
        if (!sh_fe_sqrt(&t.y, &y2)) return false;
        if ((sh_fe_is_odd(&t.y) ? 1 : 0) != (b[0] & 1)) { sh_fe_neg(&t.y, &t.y); sh_fe_normalize(&t.y); }
        *r = t;
        return true;
    }
    if (len == 65 && b[0] == 4) {
        sh_u256 pv;
        for (int i = 0; i < 4; i++) pv.w[i] = sh_fe_p.n[i];
        sh_u256_from_be(&xv, b + 1);
        sh_u256_from_be(&yv, b + 33);
        if (sh_u256_cmp(&xv, &pv) >= 0 || sh_u256_cmp(&yv, &pv) >= 0) return false;   /* not the canonical encoding of a coordinate */
        sh_fe_from_u256(&t.x, &xv);
        sh_fe_from_u256(&t.y, &yv);
        if (!ge_on_curve(&t)) return false;
        *r = t;
        return true;
    }
    return false;
}
