/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* cpu.c - the processor check of cpu.h. */
#include "cpu.h"
#include <cpuid.h>

bool sh_cpu_has_ifma(void)
{
    unsigned a, b, c, d;
    __builtin_cpu_init();
    /* ADX is CPUID leaf 7, EBX bit 19. Not __builtin_cpu_supports("adx"): clang rejects that feature name. */
    const bool adx = __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 19 & 1);
    return adx && __builtin_cpu_supports("avx2") && __builtin_cpu_supports("bmi2") && __builtin_cpu_supports("avx512f") &&
           __builtin_cpu_supports("avx512vl") && __builtin_cpu_supports("avx512bw") && __builtin_cpu_supports("avx512dq") &&
           __builtin_cpu_supports("avx512ifma");
}
