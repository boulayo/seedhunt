/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* cpu.h - whether the processor can run the 8-lane k*G of ecmul8.c. Safe to call from any thread at any time. */
#ifndef SH_CRYPTO_CPU_H
#define SH_CRYPTO_CPU_H

#include "defs.h"

/* AVX2, BMI2, ADX and AVX-512 F, VL, BW, DQ and IFMA (Ice Lake, Zen 4 and later). */
bool sh_cpu_has_ifma(void);

#endif
