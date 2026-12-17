/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* u256.c - the arithmetic modulo the order of the secp256k1 group. */
#include "u256.h"

const sh_u256 sh_secp256k1_n = {{0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL}};

void sh_u256_addmod_n(sh_u256 *r, const sh_u256 *a, const sh_u256 *b)
{
    uint64_t c = sh_u256_add(r, a, b);
    if (c || sh_u256_cmp(r, &sh_secp256k1_n) >= 0) sh_u256_sub(r, r, &sh_secp256k1_n);
}

void sh_u256_submod_n(sh_u256 *r, const sh_u256 *a, const sh_u256 *b)
{
    if (sh_u256_sub(r, a, b)) sh_u256_add(r, r, &sh_secp256k1_n);
}
