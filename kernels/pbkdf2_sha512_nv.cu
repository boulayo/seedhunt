/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* pbkdf2_sha512_nv.cu - the same rounds as pbkdf2_sha512.cl, built for NVIDIA cards as PTX and run through the CUDA driver.
 *
 * The computation is the one of the OpenCL kernel, included below word for word; what is written for NVIDIA is the way to
 * the card: 64-bit rotations as the shift pairs the PTX compiler of the driver turns into funnel shifts, selections as
 * the and/xor it folds into one three-input instruction, one thread per item in blocks of a fixed size, and a wait that
 * does not spin a processor core.  tools/embed_kernel.py compiles this file to PTX with clang (no CUDA toolkit needed)
 * and stores the text in src/kernel_ptx.h; with SH_HOST the file builds for the processor, which is how the tests run it. */
typedef unsigned long long sh_u64;
#define ulong sh_u64
#define uint unsigned int
#define rotate(x, n) (((x) << (n)) | ((x) >> (64 - (n))))
#define bitselect(a, b, c) ((a) ^ ((c) & ((b) ^ (a))))
#define __global

#ifdef SH_HOST
#include <stddef.h>
extern "C" { extern thread_local unsigned sh_nv_block, sh_nv_blocksize, sh_nv_thread; }
#define get_global_id(d) ((size_t)sh_nv_block * sh_nv_blocksize + sh_nv_thread)
#define __kernel extern "C"
#else
typedef unsigned long size_t;
#define get_global_id(d) ((size_t)__nvvm_read_ptx_sreg_ctaid_x() * __nvvm_read_ptx_sreg_ntid_x() + __nvvm_read_ptx_sreg_tid_x())
#define __kernel extern "C" __attribute__((global))
#endif

#include "pbkdf2_sha512.cl"
