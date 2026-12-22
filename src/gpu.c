/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* gpu.c - see gpu.h.  Only the handful of OpenCL 1.2 and CUDA driver entry points used here are declared, and they are
 * looked up in the system libraries at run time. */
#include "gpu.h"
#include "core.h"
#include "kernel_cl.h"
#include "kernel_ptx.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <mmsystem.h>
#else
#include <dlfcn.h>
#endif

typedef int32_t cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong, cl_bitfield;
typedef void *cl_platform_id, *cl_device_id, *cl_context, *cl_command_queue, *cl_program, *cl_kernel, *cl_mem, *cl_event;
#define CL_DEVICE_TYPE_GPU (1 << 2)
#define CL_DEVICE_TYPE_ALL 0xFFFFFFFF
#define CL_DEVICE_TYPE 0x1000
#define CL_DEVICE_NAME 0x102B
#define CL_DEVICE_GLOBAL_MEM_SIZE 0x101F
#define CL_DEVICE_MAX_WORK_GROUP_SIZE 0x1004
#define CL_PLATFORM_NAME 0x0902
#define CL_PROGRAM_BUILD_LOG 0x1183
#define CL_MEM_READ_WRITE (1 << 0)
#define CL_MEM_READ_ONLY (1 << 2)

static struct {
    bool tried, ok;
    cl_int (*GetPlatformIDs)(cl_uint, cl_platform_id *, cl_uint *);
    cl_int (*GetPlatformInfo)(cl_platform_id, cl_uint, size_t, void *, size_t *);
    cl_int (*GetDeviceIDs)(cl_platform_id, cl_bitfield, cl_uint, cl_device_id *, cl_uint *);
    cl_int (*GetDeviceInfo)(cl_device_id, cl_uint, size_t, void *, size_t *);
    cl_context (*CreateContext)(const intptr_t *, cl_uint, const cl_device_id *, void *, void *, cl_int *);
    cl_command_queue (*CreateCommandQueue)(cl_context, cl_device_id, cl_bitfield, cl_int *);
    cl_program (*CreateProgramWithSource)(cl_context, cl_uint, const char **, const size_t *, cl_int *);
    cl_int (*BuildProgram)(cl_program, cl_uint, const cl_device_id *, const char *, void *, void *);
    cl_int (*GetProgramBuildInfo)(cl_program, cl_device_id, cl_uint, size_t, void *, size_t *);
    cl_kernel (*CreateKernel)(cl_program, const char *, cl_int *);
    cl_mem (*CreateBuffer)(cl_context, cl_bitfield, size_t, void *, cl_int *);
    cl_int (*SetKernelArg)(cl_kernel, cl_uint, size_t, const void *);
    cl_int (*EnqueueWriteBuffer)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, const void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*EnqueueReadBuffer)(cl_command_queue, cl_mem, cl_uint, size_t, size_t, void *, cl_uint, const cl_event *, cl_event *);
    cl_int (*EnqueueNDRangeKernel)(cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *, const size_t *, cl_uint, const cl_event *, cl_event *);
    cl_int (*Flush)(cl_command_queue);
    cl_int (*Finish)(cl_command_queue);
    cl_int (*ReleaseMemObject)(cl_mem);
    cl_int (*ReleaseKernel)(cl_kernel);
    cl_int (*ReleaseProgram)(cl_program);
    cl_int (*ReleaseCommandQueue)(cl_command_queue);
    cl_int (*ReleaseContext)(cl_context);
} cl;

static void *sym(void *lib, const char *name)
{
#ifdef _WIN32
    return (void *)GetProcAddress((HMODULE)lib, name);
#else
    return dlsym(lib, name);
#endif
}

static bool cl_load(void)
{
    if (cl.tried) return cl.ok;
    cl.tried = true;
    void *lib = NULL;
#ifdef _WIN32
    lib = (void *)LoadLibraryA("OpenCL.dll");
#else
    const char *names[] = { "libOpenCL.so.1", "libOpenCL.so", "/System/Library/Frameworks/OpenCL.framework/OpenCL" };
    for (size_t i = 0; i < sizeof names / sizeof *names && !lib; i++) lib = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
#endif
    if (!lib) return false;
    bool ok = true;
#define L(f) ok = ok && (*(void **)&cl.f = sym(lib, "cl" #f)) != NULL
    L(GetPlatformIDs); L(GetPlatformInfo); L(GetDeviceIDs); L(GetDeviceInfo); L(CreateContext); L(CreateCommandQueue); L(CreateProgramWithSource);
    L(BuildProgram); L(GetProgramBuildInfo); L(CreateKernel); L(CreateBuffer); L(SetKernelArg); L(EnqueueWriteBuffer); L(EnqueueReadBuffer);
    L(EnqueueNDRangeKernel); L(Flush); L(Finish); L(ReleaseMemObject); L(ReleaseKernel); L(ReleaseProgram); L(ReleaseCommandQueue); L(ReleaseContext);
#undef L
    return cl.ok = ok;
}

/* ---- the CUDA driver interface (nvcuda.dll / libcuda.so.1, installed with the NVIDIA driver; no toolkit needed) ---- */
typedef int CUresult, CUdevice;
typedef void *CUcontext, *CUmodule, *CUfunction;
typedef unsigned long long CUdeviceptr;
#define CU_CTX_SCHED_BLOCKING_SYNC 0x04        /* wait for the card on a lock instead of spinning a core */
#define CU_JIT_ERROR_LOG_BUFFER 5
#define CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES 6

static struct {
    bool tried, ok;
    char why[96];
    CUresult (*Init)(unsigned);
    CUresult (*DeviceGetCount)(int *);
    CUresult (*DeviceGet)(CUdevice *, int);
    CUresult (*DeviceGetName)(char *, int, CUdevice);
    CUresult (*DeviceTotalMem_v2)(size_t *, CUdevice);
    CUresult (*CtxCreate_v2)(CUcontext *, unsigned, CUdevice);
    CUresult (*CtxDestroy_v2)(CUcontext);
    CUresult (*CtxPushCurrent_v2)(CUcontext);
    CUresult (*CtxPopCurrent_v2)(CUcontext *);
    CUresult (*CtxSynchronize)(void);
    CUresult (*ModuleLoadDataEx)(CUmodule *, const void *, unsigned, int *, void **);
    CUresult (*ModuleGetFunction)(CUfunction *, CUmodule, const char *);
    CUresult (*ModuleUnload)(CUmodule);
    CUresult (*MemAlloc_v2)(CUdeviceptr *, size_t);
    CUresult (*MemFree_v2)(CUdeviceptr);
    CUresult (*MemcpyHtoD_v2)(CUdeviceptr, const void *, size_t);
    CUresult (*MemcpyDtoH_v2)(void *, CUdeviceptr, size_t);
    CUresult (*LaunchKernel)(CUfunction, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, unsigned, void *, void **, void **);
} cu;

static bool cu_load(void)
{
    if (cu.tried) return cu.ok;
    cu.tried = true;
    void *lib = NULL;
#ifdef _WIN32
    lib = (void *)LoadLibraryA("nvcuda.dll");
#else
    const char *names[] = { "libcuda.so.1", "libcuda.so" };
    for (size_t i = 0; i < sizeof names / sizeof *names && !lib; i++) lib = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
#endif
    if (!lib) { snprintf(cu.why, sizeof cu.why, "the CUDA driver library is not installed"); return false; }
    bool ok = true;
#define L(f) if (ok && (*(void **)&cu.f = sym(lib, "cu" #f)) == NULL) { ok = false; snprintf(cu.why, sizeof cu.why, "the CUDA driver library has no cu" #f); }
    L(Init) L(DeviceGetCount) L(DeviceGet) L(DeviceGetName) L(DeviceTotalMem_v2) L(CtxCreate_v2) L(CtxDestroy_v2) L(CtxPushCurrent_v2) L(CtxPopCurrent_v2)
    L(CtxSynchronize) L(ModuleLoadDataEx) L(ModuleGetFunction) L(ModuleUnload) L(MemAlloc_v2) L(MemFree_v2) L(MemcpyHtoD_v2) L(MemcpyDtoH_v2) L(LaunchKernel)
#undef L
    if (ok) { CUresult e = cu.Init(0); if (e) { ok = false; snprintf(cu.why, sizeof cu.why, "cuInit failed with CUDA error %d", e); } }
    return cu.ok = ok;
}

int sh_gpu_cuda_count(void)
{
    int n = 0;
    if (!cu_load() || cu.DeviceGetCount(&n) != 0) return 0;
    return n;
}

typedef struct { cl_device_id id; cl_ulong type, mem; size_t maxwg; char name[160]; bool nvidia; } devinfo;

static size_t g_local = 256;       /* work-group size asked for; see sh_gpu_set_local */
void sh_gpu_set_local(size_t n) { g_local = n; }

static int devices(devinfo *d, int cap)
{
    if (!cl_load()) return 0;
    cl_platform_id pf[16];
    cl_uint np = 0;
    int n = 0;
    if (cl.GetPlatformIDs(16, pf, &np) != 0) return 0;
    for (cl_uint p = 0; p < np && p < 16; p++) {
        cl_device_id dv[16];
        cl_uint nd = 0;
        if (cl.GetDeviceIDs(pf[p], CL_DEVICE_TYPE_ALL, 16, dv, &nd) != 0) continue;
        char pname[64] = "";
        cl.GetPlatformInfo(pf[p], CL_PLATFORM_NAME, sizeof pname - 1, pname, NULL);
        for (cl_uint i = 0; i < nd && i < 16 && n < cap; i++) {
            char dname[96] = "";
            d[n].id = dv[i]; d[n].type = 0; d[n].mem = 0;
            cl.GetDeviceInfo(dv[i], CL_DEVICE_TYPE, sizeof d[n].type, &d[n].type, NULL);
            cl.GetDeviceInfo(dv[i], CL_DEVICE_GLOBAL_MEM_SIZE, sizeof d[n].mem, &d[n].mem, NULL);
            d[n].maxwg = 1;
            cl.GetDeviceInfo(dv[i], CL_DEVICE_MAX_WORK_GROUP_SIZE, sizeof d[n].maxwg, &d[n].maxwg, NULL);
            cl.GetDeviceInfo(dv[i], CL_DEVICE_NAME, sizeof dname - 1, dname, NULL);
            snprintf(d[n].name, sizeof d[n].name, "%.90s (%.60s)", dname, pname);
            d[n].nvidia = strstr(pname, "NVIDIA") != NULL;
            n++;
        }
    }
    return n;
}

int sh_gpu_list(FILE *out)
{
    devinfo d[32];
    int n = devices(d, 32);
    if (!n) fprintf(out, "no OpenCL device (is the graphics driver installed?)\n");
    for (int i = 0; i < n; i++)
    {
        char line[320];
        snprintf(line, sizeof line, "%d  %s  %.1f GB  %s", i, d[i].type & CL_DEVICE_TYPE_GPU ? "GPU" : "CPU/other", (double)d[i].mem / 1073741824.0, d[i].name);
        sh_fit(line, SH_WIDTH);
        fprintf(out, "%s\n", line);
    }
    int nc = sh_gpu_cuda_count();                           /* the same NVIDIA cards again, reached through the CUDA driver: --gpu cuda0 ... */
    for (int i = 0; i < nc; i++) {
        CUdevice dev;
        char name[96] = "";
        size_t mem = 0;
        if (cu.DeviceGet(&dev, i) != 0) continue;
        cu.DeviceGetName(name, sizeof name - 1, dev);
        cu.DeviceTotalMem_v2(&mem, dev);
        fprintf(out, "cuda%d  GPU  %.1f GB  %.80s (CUDA driver)\n", i, (double)mem / 1073741824.0, name);
    }
    return n;
}

int sh_gpu_count(void) { devinfo d[32]; return devices(d, 32); }

bool sh_gpu_describe(int index, sh_gpu_info *out)
{
    devinfo d[32];
    int n = devices(d, 32);
    if (index < 0 || index >= n) return false;
    snprintf(out->name, sizeof out->name, "%s", d[index].name);
    out->is_gpu = (d[index].type & CL_DEVICE_TYPE_GPU) != 0; out->nvidia = d[index].nvidia;
    return true;
}

bool sh_gpu_cuda_describe(int index, sh_gpu_info *out)
{
    CUdevice dev;
    char name[96] = "";
    if (index < 0 || index >= sh_gpu_cuda_count() || cu.DeviceGet(&dev, index) != 0) return false;
    cu.DeviceGetName(name, sizeof name - 1, dev);
    snprintf(out->name, sizeof out->name, "%.90s (CUDA driver)", name);
    out->is_gpu = out->nvidia = true;
    return true;
}
bool sh_gpu_is_gpu(int index) { devinfo d[32]; int n = devices(d, 32); return index >= 0 && index < n && (d[index].type & CL_DEVICE_TYPE_GPU) != 0; }

struct sh_gpu {
    cl_context ctx; cl_command_queue q; cl_program prog; cl_kernel k;
    cl_mem in, u, t;
    bool cuda;                     /* the device is driven through the CUDA driver; the OpenCL fields above are unused */
    CUcontext cctx, cold; CUmodule cmod; CUfunction cfn;
    CUdeviceptr cin, cu_, ct;
    size_t batch, batch_max;       /* items per call now; the most the buffers were made for */
    size_t maxwg;                  /* the largest group the device takes */
    size_t local, cap;             /* work-group size; items the buffers hold (batch + control item, rounded up to whole groups) */
    cl_uint slice;                 /* rounds per call, tuned to about a tenth of a second */
    double slice_secs;
    char name[160];
    sh_pbkdf2_prep sentinel[4]; uint64_t sentinel_out[4][8]; unsigned calls;   /* the control item changes from call to call */
    sh_pbkdf2_prep *buf;
};

static void nap(double secs)
{
    if (secs <= 0) return;
    struct timespec ts = { (time_t)secs, (long)((secs - (double)(time_t)secs) * 1e9) };
    nanosleep(&ts, NULL);
}

/* the control items: known phrases whose seeds the processor computes once; one of them rides in every call */
static void sentinels(sh_gpu *g)
{
    static const char text[] = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    for (int i = 0; i < 4; i++) {
        uint8_t salt[9] = "sentinel";
        salt[8] = (uint8_t)('0' + i);
        sh_pbkdf2_prepare(&g->sentinel[i], (const uint8_t *)text, sizeof text - 1, "mnemonic", salt, 9);
        sh_pbkdf2_finish_scalar(&g->sentinel[i], g->sentinel_out[i]);
    }
}

/* items the buffers hold: the batch and its control item, rounded up to whole groups of the size asked for and of every
 * power of two up to 1024, so that the group size can be changed on an open device */
static size_t buffer_items(size_t batch, size_t local)
{
    size_t step = 1024;
    while (step % local) step += 1024;
    return (batch + 1 + step - 1) / step * step;
}

sh_gpu *sh_gpu_open(int index, bool allow_cpu, size_t batch, char *err, size_t errcap)
{
    devinfo d[32];
    int n = devices(d, 32), pick = -1;
    if (!n) { snprintf(err, errcap, "no OpenCL device"); return NULL; }
    if (index >= 0) { if (index >= n) { snprintf(err, errcap, "no OpenCL device number %d", index); return NULL; } pick = index; }
    else for (int i = 0; i < n && pick < 0; i++) if (d[i].type & CL_DEVICE_TYPE_GPU || allow_cpu) pick = i;
    if (pick < 0) { snprintf(err, errcap, "no GPU among the OpenCL devices"); return NULL; }
    sh_gpu *g = sh_xcalloc(1, sizeof *g);
    cl_int e = 0;
    snprintf(g->name, sizeof g->name, "%s", d[pick].name);
    g->batch = g->batch_max = batch; g->slice = 32;
    g->ctx = cl.CreateContext(NULL, 1, &d[pick].id, NULL, NULL, &e);
    if (!e) g->q = cl.CreateCommandQueue(g->ctx, d[pick].id, 0, &e);
    const char *src = sh_kernel_cl;
    if (!e) g->prog = cl.CreateProgramWithSource(g->ctx, 1, &src, NULL, &e);
    if (!e && (e = cl.BuildProgram(g->prog, 1, &d[pick].id, "", NULL, NULL)) != 0) {
        char log[2048] = "";
        cl.GetProgramBuildInfo(g->prog, d[pick].id, CL_PROGRAM_BUILD_LOG, sizeof log - 1, log, NULL);
        snprintf(err, errcap, "OpenCL build failed on %s: %.1500s", g->name, log);
        sh_gpu_close(g);
        return NULL;
    }
    if (!e) g->k = cl.CreateKernel(g->prog, "pbkdf2_rounds", &e);
    /* The number of items of a call must be a multiple of the work-group size.  Left to itself the driver takes a divisor
     * of the item count as the group size, and batch + 1 has hardly any: groups of 1 or 3 threads waste the device. */
    g->local = g_local ? g_local : 256;
    if (g->local > d[pick].maxwg) g->local = d[pick].maxwg ? d[pick].maxwg : 1;
    g->maxwg = d[pick].maxwg ? d[pick].maxwg : 1;
    g->cap = buffer_items(batch, g->local);
    size_t items = g->cap;
    if (!e) g->in = cl.CreateBuffer(g->ctx, CL_MEM_READ_ONLY, items * 192, NULL, &e);
    if (!e) g->u = cl.CreateBuffer(g->ctx, CL_MEM_READ_WRITE, items * 64, NULL, &e);
    if (!e) g->t = cl.CreateBuffer(g->ctx, CL_MEM_READ_WRITE, items * 64, NULL, &e);
    if (e) { snprintf(err, errcap, "OpenCL error %d while setting up %s", e, g->name); sh_gpu_close(g); return NULL; }
    g->buf = sh_xmalloc(items * sizeof *g->buf);
#ifdef _WIN32
    timeBeginPeriod(1);                                     /* sleeps of a millisecond instead of the default 15.6 ms tick */
#endif
    sentinels(g);
    return g;
}

/* The PTX text is stored without its three header lines.  They name the oldest card the code is for; the driver compiles
 * for the card it finds.  Cards from the RTX 20 series on are tried first, then the older ones a legacy driver serves. */
static const char *const ptx_head[2] = { ".version 6.3\n.target sm_75\n.address_size 64\n", ".version 4.2\n.target sm_50\n.address_size 64\n" };

sh_gpu *sh_gpu_open_cuda(int index, size_t batch, char *err, size_t errcap)
{
    CUdevice dev;
    CUresult e;
    char name[96] = "", log[2][600] = { "", "" };
    if (!cu_load()) { snprintf(err, errcap, "no CUDA: %s", cu.why); return NULL; }
    if (index < 0) index = 0;
    if (index >= sh_gpu_cuda_count() || cu.DeviceGet(&dev, index) != 0) { snprintf(err, errcap, "no CUDA device number %d", index); return NULL; }
    sh_gpu *g = sh_xcalloc(1, sizeof *g);
    g->cuda = true; g->batch = g->batch_max = batch; g->slice = 32; g->maxwg = 1024;      /* the limit of a CUDA block */
    cu.DeviceGetName(name, sizeof name - 1, dev);
    snprintf(g->name, sizeof g->name, "%.90s (CUDA driver)", name);
    if ((e = cu.CtxCreate_v2(&g->cctx, CU_CTX_SCHED_BLOCKING_SYNC, dev)) != 0) { snprintf(err, errcap, "CUDA error %d while creating a context on %s", e, g->name); free(g); return NULL; }
    /* the context is now current in this thread; every later call makes it current for its own duration, so any thread may use the device */
    size_t bodylen = strlen(sh_kernel_ptx);
    char *image = sh_xmalloc(bodylen + 128);
    e = 1;
    for (int v = 0; v < 2 && e; v++) {
        size_t hl = strlen(ptx_head[v]);
        memcpy(image, ptx_head[v], hl); memcpy(image + hl, sh_kernel_ptx, bodylen + 1);
        int opt[2] = { CU_JIT_ERROR_LOG_BUFFER, CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES };
        void *val[2] = { log[v], (void *)(uintptr_t)(sizeof log[v] - 1) };
        e = cu.ModuleLoadDataEx(&g->cmod, image, 2, opt, val);
        if (e) g->cmod = NULL;
        log[v][sizeof log[v] - 1] = 0;
    }
    free(image);
    if (e) {                                                /* what the driver said about each of the two headers */
        snprintf(err, errcap, "CUDA error %d while compiling the kernel for %s: %.500s | with the older header: %.500s", e, g->name, log[0], log[1]);
        goto fail;
    }
    if ((e = cu.ModuleGetFunction(&g->cfn, g->cmod, "pbkdf2_rounds")) != 0) { snprintf(err, errcap, "CUDA error %d: the kernel has no entry point on %s", e, g->name); goto fail; }
    g->local = g_local ? g_local : 256;
    if (g->local > g->maxwg) g->local = g->maxwg;
    g->cap = buffer_items(batch, g->local);
    if ((e = cu.MemAlloc_v2(&g->cin, g->cap * 192)) != 0 || (e = cu.MemAlloc_v2(&g->cu_, g->cap * 64)) != 0 || (e = cu.MemAlloc_v2(&g->ct, g->cap * 64)) != 0) {
        snprintf(err, errcap, "CUDA error %d while reserving memory on %s", e, g->name);
        goto fail;
    }
    g->buf = sh_xmalloc(g->cap * sizeof *g->buf);
    sentinels(g);
    cu.CtxPopCurrent_v2(&g->cold);
    return g;
fail:
    cu.CtxPopCurrent_v2(&g->cold);
    sh_gpu_close(g);
    return NULL;
}

/* the CUDA route of sh_gpu_pbkdf2: the same slices of rounds, one thread per item, blocks of g->local threads */
static bool cuda_pbkdf2(sh_gpu *g, size_t n, size_t items, unsigned si, uint64_t (*out)[8])
{
    if (cu.CtxPushCurrent_v2(g->cctx) != 0) return false;
    CUresult e = cu.MemcpyHtoD_v2(g->cin, g->buf, items * 192);
    unsigned left = 2047, first = 1;
    while (!e && left) {
        unsigned r = left < g->slice ? left : g->slice;
        void *args[5] = { &g->cin, &g->cu_, &g->ct, &r, &first };
        double t0 = sh_now();
        e = cu.LaunchKernel(g->cfn, (unsigned)(items / g->local), 1, 1, (unsigned)g->local, 1, 1, 0, NULL, args, NULL);
        e = e ? e : cu.CtxSynchronize();
        double dt = sh_now() - t0;
        if (n == g->batch && r == g->slice) {               /* aim at ~80 ms per call, as on the OpenCL route */
            g->slice_secs = dt;
            if (dt < 0.08 && g->slice < 2047) { g->slice *= 2; g->slice_secs *= 2; }
            else if (dt > 0.25 && g->slice > 8) { g->slice /= 2; g->slice_secs /= 2; }
        }
        left -= r; first = 0;
    }
    e = e ? e : cu.MemcpyDtoH_v2(g->buf, g->ct, items * 64);
    cu.CtxPopCurrent_v2(&g->cold);
    if (e) return false;
    const uint64_t (*res)[8] = (const uint64_t (*)[8])(const void *)g->buf;
    if (memcmp(res[n], g->sentinel_out[si], 64)) return false;
    memcpy(out, res, n * 64);
    return true;
}

const char *sh_gpu_name(const sh_gpu *g) { return g->name; }
size_t sh_gpu_batch(const sh_gpu *g) { return g->batch; }
size_t sh_gpu_local(const sh_gpu *g) { return g->local; }

bool sh_gpu_set_group(sh_gpu *g, size_t n)
{
    if (!n || n > g->maxwg || g->cap % n) return false;
    g->local = n;
    return true;
}

bool sh_gpu_set_batch(sh_gpu *g, size_t n)
{
    if (!n || n > g->batch_max) return false;
    g->batch = n; g->slice = 32; g->slice_secs = 0;         /* the length of a call is tuned again for the new size */
    return true;
}

bool sh_gpu_pbkdf2(sh_gpu *g, const sh_pbkdf2_prep *in, size_t n, uint64_t (*out)[8])
{
    if (n > g->batch) return false;
    size_t items = (n + 1 + g->local - 1) / g->local * g->local;    /* whole work groups; the items past the control one are idle */
    memcpy(g->buf, in, n * sizeof *in);
    memset(g->buf + n + 1, 0, (items - n - 1) * sizeof *in);
    unsigned si = g->calls++ & 3;                           /* a stale result of the previous call cannot pass */
    g->buf[n] = g->sentinel[si];
    if (g->cuda) return cuda_pbkdf2(g, n, items, si, out);
    cl_int e = cl.EnqueueWriteBuffer(g->q, g->in, 1, 0, items * 192, g->buf, 0, NULL, NULL);
    e = e ? e : cl.SetKernelArg(g->k, 0, sizeof(cl_mem), &g->in);
    e = e ? e : cl.SetKernelArg(g->k, 1, sizeof(cl_mem), &g->u);
    e = e ? e : cl.SetKernelArg(g->k, 2, sizeof(cl_mem), &g->t);
    cl_uint left = 2047, first = 1;
    while (!e && left) {
        cl_uint r = left < g->slice ? left : g->slice;
        double t0 = sh_now();
        e = e ? e : cl.SetKernelArg(g->k, 3, sizeof r, &r);
        e = e ? e : cl.SetKernelArg(g->k, 4, sizeof first, &first);
        e = e ? e : cl.EnqueueNDRangeKernel(g->q, g->k, 1, NULL, &items, &g->local, 0, NULL, NULL);
        e = e ? e : cl.Flush(g->q);
        /* some drivers spin a whole core inside clFinish: sleep through part of the wait, but never so long that the
         * device stands idle (a sleep can overrun by a timer tick) */
        if (n == g->batch && g->slice_secs > 0.03) nap(g->slice_secs * 0.7 * r / g->slice - 0.004);
        e = e ? e : cl.Finish(g->q);
        double dt = sh_now() - t0;
        if (n == g->batch && r == g->slice) {               /* aim at ~80 ms per call */
            g->slice_secs = dt;
            if (dt < 0.08 && g->slice < 2047) { g->slice *= 2; g->slice_secs *= 2; }
            else if (dt > 0.25 && g->slice > 8) { g->slice /= 2; g->slice_secs /= 2; }
        }
        left -= r; first = 0;
    }
    e = e ? e : cl.EnqueueReadBuffer(g->q, g->t, 1, 0, items * 64, g->buf, 0, NULL, NULL);
    if (e) return false;
    const uint64_t (*res)[8] = (const uint64_t (*)[8])(const void *)g->buf;
    if (memcmp(res[n], g->sentinel_out[si], 64)) return false;
    memcpy(out, res, n * 64);
    return true;
}

void sh_gpu_close(sh_gpu *g)
{
    if (!g) return;
    if (g->cuda) {
        if (g->cctx && cu.CtxPushCurrent_v2(g->cctx) == 0) {
            if (g->cin) cu.MemFree_v2(g->cin);
            if (g->cu_) cu.MemFree_v2(g->cu_);
            if (g->ct) cu.MemFree_v2(g->ct);
            if (g->cmod) cu.ModuleUnload(g->cmod);
            cu.CtxPopCurrent_v2(&g->cold);
            cu.CtxDestroy_v2(g->cctx);
        }
        free(g->buf);
        free(g);
        return;
    }
    if (g->in) cl.ReleaseMemObject(g->in);
    if (g->u) cl.ReleaseMemObject(g->u);
    if (g->t) cl.ReleaseMemObject(g->t);
    if (g->k) cl.ReleaseKernel(g->k);
    if (g->prog) cl.ReleaseProgram(g->prog);
    if (g->q) cl.ReleaseCommandQueue(g->q);
    if (g->ctx) cl.ReleaseContext(g->ctx);
    free(g->buf);
    free(g);
}
