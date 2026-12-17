/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* defs.h - what every file of src/crypto needs: fixed-width types, the 128-bit integer type and a few attribute macros.
 * The code is written for GCC and Clang on x86-64 (it uses unsigned __int128, GNU vector types and inline assembly), so it
 * builds with MinGW-w64 but not with MSVC. */
#ifndef SH_CRYPTO_DEFS_H
#define SH_CRYPTO_DEFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef __SIZEOF_INT128__
#error "seedhunt needs a compiler with unsigned __int128 (GCC or Clang on a 64-bit target)"
#endif

__extension__ typedef unsigned __int128 sh_u128;

#define SH_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define SH_UNUSED      __attribute__((unused))

/* Win64: the hot lane routines use the System V calling convention, so a call the compiler did not inline does not have to save
 * and restore xmm6-xmm15 (callee-saved in the Microsoft ABI) - worth ~20% in the SIMD-lane engines. Empty everywhere else. */
#if defined(_WIN32) && defined(__x86_64__)
#define SH_VABI __attribute__((sysv_abi))
#else
#define SH_VABI
#endif

#endif
