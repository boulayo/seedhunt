/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* ecmul8.h - k*G for 8 keys at once with AVX-512 IFMA: a fixed-base table of w-bit windows, mixed additions on 8 lanes
 * of 52-bit limbs, one shared inversion.  This is the processor-side bottleneck of the search (one k*G per BIP32 node). */
#ifndef SH_ECMUL8_H
#define SH_ECMUL8_H

#include <pzcore/ec.h>
#include <stdbool.h>

/* Every function below is compiled for AVX-512: call none of them on a CPU without AVX-512 IFMA (pz_cpu_has_ifma), not even
 * the first two.  Outside core.c, ask sh_core_ec8_ready() instead. */
/* true when the table is built */
bool sh_ecmul8_available(void);
/* builds the table for windows of w bits (8..14) and checks it against the scalar route; false without IFMA or when the
 * check fails.  Not thread-safe, like sh_ecmul8_fastest: call them before the workers start. */
bool sh_ecmul8_init(int w);
/* the window a command that derives a handful of keys asks for: its table (2 MB) is built in a hundredth of a second */
#define SH_ECMUL8_QUICK 10
/* measures a few window sizes on this machine (a quarter of a second) and keeps the fastest: for the commands that
 * derive keys by the million.  A larger table saves additions and costs cache: which wins depends on the processor. */
bool sh_ecmul8_fastest(void);
int sh_ecmul8_window(void);
size_t sh_ecmul8_table_bytes(void);
/* out[l] = k[l] * G for l = 0..7; every k must be in [1, n-1] */
void sh_ecmul8(pz_ge out[8], const pz_u256 k[8]);

#endif
