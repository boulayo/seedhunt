/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* gpu.h - the PBKDF2 rounds on an OpenCL device, or on an NVIDIA card through the CUDA driver.  Both libraries are
 * loaded at run time: the program builds and runs without them, and simply has no GPU then. */
#ifndef SH_GPU_H
#define SH_GPU_H

#include "sha512.h"
#include <stdio.h>

typedef struct sh_gpu sh_gpu;

/* prints the devices (index, type, name, memory); returns their number, 0 when there is no OpenCL */
int sh_gpu_list(FILE *out);
int sh_gpu_count(void);
/* work-group size for the devices opened from now on (default 256, lowered to what the device allows) */
void sh_gpu_set_local(size_t n);
size_t sh_gpu_local(const sh_gpu *g);
bool sh_gpu_is_gpu(int index);
/* what a device is: OpenCL device number `index`, or card number `index` of the CUDA driver */
typedef struct { char name[160]; bool is_gpu, nvidia; } sh_gpu_info;
bool sh_gpu_describe(int index, sh_gpu_info *out);
bool sh_gpu_cuda_describe(int index, sh_gpu_info *out);
/* on an open device: another group size (false when the device or its buffers do not take it), fewer items per call
 * than it was opened for */
bool sh_gpu_set_group(sh_gpu *g, size_t n);
bool sh_gpu_set_batch(sh_gpu *g, size_t n);
/* index < 0: the first device of type GPU (or, with allow_cpu, the first device of any type) */
sh_gpu *sh_gpu_open(int index, bool allow_cpu, size_t batch, char *err, size_t errcap);
/* the NVIDIA cards the CUDA driver shows (0 when it is not installed), and one of them opened: the same work as the OpenCL
 * route, sent as PTX.  index < 0: the first card. */
int sh_gpu_cuda_count(void);
sh_gpu *sh_gpu_open_cuda(int index, size_t batch, char *err, size_t errcap);
const char *sh_gpu_name(const sh_gpu *g);
size_t sh_gpu_batch(const sh_gpu *g);
/* seeds of n <= batch prepared items.  Every call carries a hidden known item: false means the device returned a
 * wrong result for it (or an OpenCL error), and nothing in `out` may be trusted. */
bool sh_gpu_pbkdf2(sh_gpu *g, const sh_pbkdf2_prep *in, size_t n, uint64_t (*out)[8]);
void sh_gpu_close(sh_gpu *g);

#endif
