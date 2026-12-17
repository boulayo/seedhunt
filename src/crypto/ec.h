/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ec.h - the secp256k1 curve y^2 = x^3 + 7: points in affine (sh_ge) and Jacobian (sh_gej) form, their sums, and the
 * multiplication of the generator G by a scalar.
 *
 * Affine points are never the point at infinity; a Jacobian point carries an explicit flag for it. Coordinates are lazy field
 * elements (see fe.h), so two equal points need not have the same bytes. The group has prime order n and cofactor 1: every
 * point on the curve is in the group.
 *
 * Nothing here allocates or can fail except by the documented return values. sh_ec_mul_g and sh_ec_init build a table of 264 KB on
 * first use; both may be called from any number of threads at any time. The code is not constant-time (table lookups and
 * branches depend on the scalar): do not use it with secret scalars where a side channel matters. */
#ifndef SH_CRYPTO_EC_H
#define SH_CRYPTO_EC_H

#include "fe.h"

typedef struct { sh_fe x, y; } sh_ge;                  /* affine point (never infinity) */
typedef struct { sh_fe x, y, z; bool inf; } sh_gej;    /* Jacobian point: (x/z^2, y/z^3), or infinity when inf is set */

/* Builds the table of sh_ec_mul_g now (a few milliseconds). Optional: the multiplication does it on first use. Idempotent and
 * thread-safe; threads that arrive while another one is building wait for it. */
void sh_ec_init(void);

/* the generator G */
extern const sh_ge sh_ec_g;

void sh_gej_add_ge(sh_gej *r, const sh_gej *a, const sh_ge *b);
/* Converts n points to affine with a single inversion (Montgomery's trick); out holds n points and is used as scratch space.
 * Returns false if some input is the point at infinity, and then the contents of out are unspecified. n == 0 is fine. */
bool sh_gej_to_ge_batch(sh_ge *out, const sh_gej *in, size_t n);

/* r = a + b in affine form (one inversion). Returns false if the result is the point at infinity. r may alias a or b. */
bool sh_ge_add(sh_ge *r, const sh_ge *a, const sh_ge *b);

/* r = k*G for any 256-bit k (taken modulo n). Returns false when k is a multiple of n, i.e. the result is the point at infinity. */
bool sh_ec_mul_g(sh_ge *r, const sh_u256 *k);
void sh_ec_mul_g_j(sh_gej *r, const sh_u256 *k);

/* Serialization (SEC1). The compressed form is 02/03 (parity of y) and x; the uncompressed form is 04, x and y. */
void sh_ge_to_pub33(uint8_t out[33], const sh_ge *p);
void sh_ge_to_pub65(uint8_t out[65], const sh_ge *p);
/* Parses a 33-byte compressed or a 65-byte uncompressed public key. Returns false, and leaves *r untouched, for any other length
 * or prefix (hybrid 06/07 included), for coordinates that are not below the field prime, and for a point that is not on the curve. */
bool sh_ge_from_pubkey(sh_ge *r, const uint8_t *bytes, size_t len);

#endif
