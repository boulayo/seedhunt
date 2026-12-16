/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* mock_cuda.cpp - a stand-in for the CUDA driver library, for machines without an NVIDIA card (tests only).
 *
 * Built as libcuda.so.1 and put on the library path, it lets the tests run the whole CUDA route of the program: loading
 * the library, contexts and their per-thread stack, the PTX image and its header, memory, launches and copies.  A launch
 * runs the kernel source itself, built for the processor (kernels/pbkdf2_sha512_nv.cu with SH_HOST), once per thread of
 * every block.  What it cannot stand in for is the compiler of the real driver reading the PTX.
 *
 * It is strict where the real driver is strict: calls without a current context fail, copies and launches past the end
 * of an allocation fail, a pop without a place for the result fails.  Environment switches for the failure tests:
 *   MOCK_CUDA_REJECT=sm_75   refuse an image whose header names this target (the program must retry with the other header)
 *   MOCK_CUDA_REJECT=all     refuse every image
 *   MOCK_CUDA_WRONG=K        return wrong results from the K-th batch on (the control item of every call must catch it)
 *   MOCK_CUDA_DEVICES=N      number of cards (default 1)
 *   MOCK_CUDA_RATE=R         timing mode, to study how the program feeds a fast card on a machine that has none: a launch of
 *                            2048 items or more takes the time a card doing R seeds per second would take and computes only
 *                            the control item (the last item that is not all zero); the other results are NOT computed.
 *                            Only for speed measurements: a search in this mode finds nothing. */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

typedef int CUresult, CUdevice;
typedef unsigned long long CUdeviceptr;
struct ctx { int dev; unsigned flags; };
struct mod { int ok; };
enum { OK = 0, INVALID_VALUE = 1, INVALID_DEVICE = 101, INVALID_CONTEXT = 201, INVALID_PTX = 218, NOT_FOUND = 500 };

extern "C" { thread_local unsigned sh_nv_block, sh_nv_blocksize, sh_nv_thread; }
extern "C" void pbkdf2_rounds(const unsigned long long *in, unsigned long long *u, unsigned long long *t, const unsigned rounds, const unsigned first);

static thread_local ctx *stack[16];
static thread_local int depth;
static struct { void *p; size_t n; } allocs[64];

static int devices(void) { const char *e = getenv("MOCK_CUDA_DEVICES"); return e ? atoi(e) : 1; }
static bool current(void) { return depth > 0; }
static size_t size_of(CUdeviceptr p)
{
    for (auto &a : allocs) if (a.p && (CUdeviceptr)(size_t)a.p == p) return a.n;
    return 0;
}

extern "C" {

CUresult cuInit(unsigned flags) { return flags ? INVALID_VALUE : OK; }
CUresult cuDeviceGetCount(int *n) { *n = devices(); return OK; }
CUresult cuDeviceGet(CUdevice *d, int i) { if (i < 0 || i >= devices()) return INVALID_DEVICE; *d = i; return OK; }
CUresult cuDeviceGetName(char *name, int len, CUdevice d) { snprintf(name, (size_t)len, "Mock card %d", d); return OK; }
CUresult cuDeviceTotalMem_v2(size_t *bytes, CUdevice) { *bytes = (size_t)4 << 30; return OK; }

CUresult cuCtxCreate_v2(ctx **p, unsigned flags, CUdevice d)
{
    if (d < 0 || d >= devices() || depth >= 16) return INVALID_VALUE;
    *p = new ctx{ d, flags };
    stack[depth++] = *p;                                    /* a new context is current in the thread that made it */
    return OK;
}
CUresult cuCtxPushCurrent_v2(ctx *c) { if (!c || depth >= 16) return INVALID_VALUE; stack[depth++] = c; return OK; }
CUresult cuCtxPopCurrent_v2(ctx **p) { if (!p) return INVALID_VALUE; if (!current()) return INVALID_CONTEXT; *p = stack[--depth]; return OK; }
CUresult cuCtxDestroy_v2(ctx *c)
{
    if (!c) return INVALID_VALUE;
    for (int i = 0; i < depth; i++) if (stack[i] == c) { fprintf(stderr, "mock CUDA: a context is destroyed while it is on the stack of the thread\n"); abort(); }
    delete c;
    return OK;
}
CUresult cuCtxSynchronize(void) { return current() ? OK : INVALID_CONTEXT; }

CUresult cuModuleLoadDataEx(mod **m, const void *image, unsigned nopt, int *opt, void **val)
{
    if (!current()) return INVALID_CONTEXT;
    const char *text = (const char *)image, *why = NULL, *rej = getenv("MOCK_CUDA_REJECT");
    char target[32] = "";
    if (strncmp(text, ".version ", 9)) why = "the image does not start with .version";
    else if (sscanf(strchr(text, '\n') + 1, ".target %31s", target) != 1) why = "no .target line";
    else if (!strstr(text, "\n.address_size 64\n.visible .entry pbkdf2_rounds(")) why = "no .address_size 64 line followed by the entry point";
    else if (rej && (!strcmp(rej, "all") || !strcmp(rej, target))) why = "target refused";
    if (why) {
        for (unsigned i = 0; i + 1 < nopt; i++)
            if (opt[i] == 5 && opt[i + 1] == 6) snprintf((char *)val[i], (size_t)val[i + 1], "mock CUDA: %s (%s)", why, target);
        return INVALID_PTX;
    }
    *m = new mod{ 1 };
    return OK;
}
CUresult cuModuleGetFunction(void **f, mod *m, const char *name)
{
    if (!current()) return INVALID_CONTEXT;
    if (!m || strcmp(name, "pbkdf2_rounds")) return NOT_FOUND;
    *f = (void *)m;
    return OK;
}
CUresult cuModuleUnload(mod *m) { if (!current()) return INVALID_CONTEXT; delete m; return OK; }

CUresult cuMemAlloc_v2(CUdeviceptr *p, size_t n)
{
    if (!current()) return INVALID_CONTEXT;
    for (auto &a : allocs) if (!a.p) { a.p = malloc(n); a.n = n; *p = (CUdeviceptr)(size_t)a.p; return OK; }
    return INVALID_VALUE;
}
CUresult cuMemFree_v2(CUdeviceptr p)
{
    if (!current()) return INVALID_CONTEXT;
    for (auto &a : allocs) if (a.p && (CUdeviceptr)(size_t)a.p == p) { free(a.p); a.p = NULL; return OK; }
    return INVALID_VALUE;
}
CUresult cuMemcpyHtoD_v2(CUdeviceptr d, const void *s, size_t n) { if (!current()) return INVALID_CONTEXT; if (n > size_of(d)) return INVALID_VALUE; memcpy((void *)(size_t)d, s, n); return OK; }
CUresult cuMemcpyDtoH_v2(void *d, CUdeviceptr s, size_t n) { if (!current()) return INVALID_CONTEXT; if (n > size_of(s)) return INVALID_VALUE; memcpy(d, (void *)(size_t)s, n); return OK; }

CUresult cuLaunchKernel(void *f, unsigned gx, unsigned gy, unsigned gz, unsigned bx, unsigned by, unsigned bz, unsigned shared, void *stream, void **params, void **extra)
{
    if (!current()) return INVALID_CONTEXT;
    if (!f || gy != 1 || gz != 1 || by != 1 || bz != 1 || shared || stream || extra || !gx || !bx || bx > 1024) return INVALID_VALUE;
    CUdeviceptr in = *(CUdeviceptr *)params[0], u = *(CUdeviceptr *)params[1], t = *(CUdeviceptr *)params[2];
    unsigned rounds = *(unsigned *)params[3], first = *(unsigned *)params[4];
    size_t items = (size_t)gx * bx;
    if (size_of(in) < items * 192 || size_of(u) < items * 64 || size_of(t) < items * 64) return INVALID_VALUE;
    const char *rate = getenv("MOCK_CUDA_RATE");
    if (rate && items >= 2048) {                            /* timing mode: the control item only, and the time of a card */
        const unsigned long long *w = (const unsigned long long *)(size_t)in;
        size_t last = items;
        while (last > 0) { bool zero = true; for (int k = 0; k < 24 && zero; k++) zero = w[(last - 1) * 24 + k] == 0; if (!zero) break; last--; }
        if (last) {
            sh_nv_block = (unsigned)((last - 1) / bx); sh_nv_blocksize = bx; sh_nv_thread = (unsigned)((last - 1) % bx);
            pbkdf2_rounds(w, (unsigned long long *)(size_t)u, (unsigned long long *)(size_t)t, rounds, first);
        }
        double secs = (double)items * rounds / 2047.0 / atof(rate);
        struct timespec ts = { (time_t)secs, (long)((secs - (double)(time_t)secs) * 1e9) };
        nanosleep(&ts, NULL);
        return OK;
    }
    for (unsigned b = 0; b < gx; b++)
        for (unsigned i = 0; i < bx; i++) {
            sh_nv_block = b; sh_nv_blocksize = bx; sh_nv_thread = i;
            pbkdf2_rounds((const unsigned long long *)(size_t)in, (unsigned long long *)(size_t)u, (unsigned long long *)(size_t)t, rounds, first);
        }
    static int batches;                                     /* a batch starts with the launch that carries `first` */
    const char *wrong = getenv("MOCK_CUDA_WRONG");
    if (first && wrong && ++batches >= atoi(wrong))          /* once per batch: an even number of flips would cancel */
        for (size_t i = 0; i < items; i++) ((unsigned long long *)(size_t)t)[i * 8] ^= 1;
    return OK;
}

}

#define SH_HOST
#include "../kernels/pbkdf2_sha512_nv.cu"
