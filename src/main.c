/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* main.c - the command line of seedhunt. */
#include "run.h"
#include "selftest_vectors.h"
#include "ecmul8.h"
#include "weakgen.h"
#include "ui.h"
#include "crypto/address.h"
#include "crypto/hash.h"
#include "crypto/ec.h"
#include <pthread.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <sys/stat.h>
#include <dirent.h>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#else
#include <unistd.h>
#endif
#include <cpuid.h>

#define VERSION "1.1.0"

static const char USAGE[] =
    "seedhunt " VERSION " - weighted search of a seed phrase behind known addresses\n"
    "\n"
    "usage: seedhunt COMMAND [MODEL] [options]\n"
    "MODEL is a model file, or its name: blm is campaigns/blm/blm.model, one-word-missing is in examples/\n"
    "\n"
    "a search\n"
    "  plan MODEL               the units in the order they will run, with their time and probability\n"
    "  run MODEL                search; Ctrl+C stops cleanly, and the same command takes the search up again\n"
    "  status MODEL             where the search stands, from its journal\n"
    "  where MODEL \"phrase\"     is this phrase in the plan: in which units, after how long\n"
    "  overlap MODEL            how much of the plan is work done twice, and between which rules\n"
    "  merge OUT IN [IN ...]    one journal out of several (the parts of a search split with --shard)\n"
    "one phrase\n"
    "  check \"phrase\"           the addresses of one phrase, by the reference route\n"
    "this machine\n"
    "  selftest                 check the fast paths against the reference vectors\n"
    "  gpus                     list the graphics cards\n"
    "  tune [MODEL]             measure this machine and save the best configuration (`run`: once per machine)\n"
    "  bench                    the speed of the parts of this machine, one by one\n"
    "for the author of a model\n"
    "  ids MODEL                the id of every unit: compare two versions of a model to see what a journal keeps\n"
    "  dump MODEL --unit N      the phrases of one unit\n"
    "  generators               the weak generators a `generator` line can name\n"
    "  version                  version, copyright and license\n"
    "\n"
    "the plan (plan, run, status, where, overlap, ids)\n"
    "  --target A[,B]     search these addresses in place of the model's targets (the journal follows the first)\n"
    "  --horizon Y        plan the units that fit in Y years of work (default: the model's `horizon`, else 0.5)\n"
    "  --rate R           seeds a second of this machine, used to order the units (default: the tuning, else 75000)\n"
    "  --min-prob P       leave out the units below this probability (default 0)\n"
    "  --max-units N      the most units a plan may hold, 20 bytes each (default 30e6)\n"
    "  --shard I/N        run, status: part I of N of the plan, for a search split among machines\n"
    "  --top K            plan: how many units to list (default 40)\n"
    "  --done P           plan: what a search that covered P% of the plan without a hit has behind it, rule by rule\n"
    "  --pins             plan: list the pins that can never act in a rule\n"
    "\n"
    "the machine (run, tune, bench, selftest)\n"
    "  --threads N        worker threads (default: the tuning, else every logical processor)\n"
    "  --gpu G            auto (default: the tuning, else the first GPU), all, off, cuda (the first NVIDIA card,\n"
    "                     by the CUDA driver), cpu (any OpenCL device), or names from `seedhunt gpus`: 0,1 cuda0.\n"
    "                     A name may carry group size and phrases a call, as the tuning writes them: 0:256:131072\n"
    "                     (`tune` measures every card, whatever this says)\n"
    "  --gpu-batch N      phrases in one call to a GPU (default 131072; 2048 at least)\n"
    "  --gpu-local N      threads in a work group (default 256)\n"
    "  --routes both      tune, bench, selftest: also the CUDA route to NVIDIA cards\n"
    "  --tune FILE        the tuning to read and write (default: seedhunt.tune in the home folder; none: no tuning)\n"
    "  --tune-secs S      seconds of each measurement (default 8)\n"
    "  --tune-loss P      tune: the fewest threads that lose at most P percent of speed (default 3; 0: the fastest)\n"
    "\n"
    "a run\n"
    "  --journal FILE     run, status: the journal of the progress.  Default: journals/seedhunt-<start of the first\n"
    "                     target>.journal in the home folder, so every puzzle has its own; none: keep nothing\n"
    "  --found FILE       where a hit is written (default: FOUND.txt in the home folder)\n"
    "  --checkpoint S     seconds between two saves of the journal (default 300)\n"
    "  --max-time S       stop after S seconds\n"
    "  --units A-B        only the units A to B of the plan, as `plan` numbers them (A: that unit; A-: from A on)\n"
    "  --ui MODE          auto (default: a fixed report in a terminal, lines elsewhere), plain (no colours), lines\n"
    "  --report S         seconds between two report lines (default 10)\n"
    "  --priority P       low (default: the workers give way to other programs) or normal\n"
    "  --canary off       skip the known phrase sent through the whole pipeline before every save\n"
    "\n"
    "one phrase (check, where)\n"
    "  --pass TEXT | --pass-file FILE | --pass-hex HEX     the passphrase\n"
    "  --target A[,B]     check: the addresses to look for among those of the phrase\n"
    "  --scheme S         check: bip39 (default), electrum2, electrum2-segwit, electrum1 or brain\n"
    "  --rounds N         check: a brain wallet with SHA-256 applied N times (default 1)\n"
    "  --wordlist L       check: the word list of the phrase (default english)\n"
    "  --plan \"PATHS\"     check, tune, bench: the paths, for example \"m/44'/0'/0'/0/0-2 m/0/0-3\"\n"
    "  --model MODEL      check: take paths, targets and word list from a model\n"
    "\n"
    "other\n"
    "  --unit N  --limit K  --block B     dump: the unit, how many phrases, the size of the blocks it is read in\n"
    "  --samples N  --seed S              overlap: how many phrases to draw, and the seed of the draw\n"
    "  --width N          the longest line printed; longer ones end with \"...\" (default 110)\n"
    "\n"
    "The home folder holds journals/, FOUND.txt and seedhunt.tune: it is the folder of the program, or the one the\n"
    "environment variable SEEDHUNT_HOME names.  Exit codes: 0 done, 10 found, 2 stopped, 1 error;\n"
    "`where`: 0 in the plan, 3 not in it.\n"
    "The guides: README.md, docs/USAGE.md (the program), docs/LANGUAGE.md (the language of the models).\n";

static int ncpu(void)
{
#ifdef _WIN32
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n ? (int)n : 1;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 1;
#endif
}

/* Every option takes a value, but --pins.  A name that is not here is a typing mistake, and is said to be one: left alone it
 * would be an option that silently does nothing.  A number must be one, within its bounds: "5m" is not read as 5; a word
 * must be one of those listed, where they are. */
#define TXT 1, 0
static const struct { const char *name; double lo, hi; } OPTIONS[] = {
    { "--block", 1, 1e18 }, { "--canary", TXT }, { "--checkpoint", 0, 1e9 }, { "--done", 0.001, 100 }, { "--found", TXT }, { "--gpu", TXT },
    { "--gpu-batch", 1, 1e8 }, { "--gpu-local", 0, 65536 }, { "--horizon", 1e-12, 1e12 }, { "--journal", TXT }, { "--limit", -1, 1e18 },
    { "--max-time", 0, 1e12 }, { "--max-units", 1, 4e9 }, { "--min-prob", 0, 1 }, { "--model", TXT }, { "--pass", TXT }, { "--pass-file", TXT },
    { "--pass-hex", TXT }, { "--plan", TXT }, { "--priority", TXT }, { "--rate", 1e-9, 1e15 }, { "--report", 0.1, 1e9 }, { "--rounds", 1, 1e9 },
    { "--routes", TXT }, { "--samples", 1, 1e7 }, { "--scheme", TXT }, { "--seed", 0, 1.8e19 }, { "--shard", TXT }, { "--target", TXT },
    { "--threads", 0, 1024 }, { "--top", 0, 1e9 }, { "--tune", TXT }, { "--tune-loss", 0, 100 }, { "--tune-secs", 0.1, 3600 }, { "--ui", TXT },
    { "--unit", 1, 1e18 }, { "--units", TXT }, { "--width", 60, 100000 }, { "--wordlist", TXT } };

static const struct { const char *name, *words; } CHOICES[] = {
    { "--canary", "on off" }, { "--priority", "low normal" }, { "--routes", "opencl both" }, { "--ui", "auto plain lines" } };

static bool check_options(int argc, char **argv)
{
    for (int i = 2; i < argc; i++) {
        if (strncmp(argv[i], "--", 2) || !strcmp(argv[i], "--pins")) continue;
        size_t k = 0, n = sizeof OPTIONS / sizeof *OPTIONS;
        while (k < n && strcmp(argv[i], OPTIONS[k].name)) k++;
        if (k == n) { fprintf(stderr, "unknown option %.60s (seedhunt --help lists them)\n", argv[i]); return false; }
        if (++i >= argc) { fprintf(stderr, "option %s needs a value\n", argv[i - 1]); return false; }
        if (OPTIONS[k].lo > OPTIONS[k].hi) {
            const char *words = NULL;
            for (size_t c = 0; c < sizeof CHOICES / sizeof *CHOICES; c++) if (!strcmp(CHOICES[c].name, argv[i - 1])) words = CHOICES[c].words;
            size_t l = strlen(argv[i]);
            bool ok = !words;
            for (const char *w = words; w && *w && !ok; w += strcspn(w, " "), w += *w == ' ') ok = l && strcspn(w, " ") == l && !strncmp(w, argv[i], l);
            if (ok) continue;
            fprintf(stderr, "%s %.40s: one of these is expected: %s\n", argv[i - 1], argv[i], words);
            return false;
        }
        char *end;
        double v = strtod(argv[i], &end);
        if (end == argv[i] || *end || !(v >= OPTIONS[k].lo && v <= OPTIONS[k].hi)) {
            fprintf(stderr, "%s %.40s: a number from %g to %g is expected\n", OPTIONS[k].name, argv[i], OPTIONS[k].lo, OPTIONS[k].hi);
            return false;
        }
    }
    return true;
}

static const char *opt(int argc, char **argv, const char *name, const char *def)
{
    for (int i = 2; i + 1 < argc; i++) {
        if (!strcmp(argv[i], name)) return argv[i + 1];
        if (!strncmp(argv[i], "--", 2) && strcmp(argv[i], "--pins")) i++;      /* the value of another option is not a name */
    }
    return def;
}

/* the first argument after the command that is neither an option nor the value of one */
static const char *positional_n(int argc, char **argv, int n)
{
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--pins")) continue;           /* the only option without a value */
        if (argv[i][0] == '-' && argv[i][1] == '-') { i++; continue; }
        if (n-- == 0) return argv[i];
    }
    return NULL;
}

static const char *positional(int argc, char **argv) { return positional_n(argc, argv, 0); }

static const char *g_argv0 = "";
static FILE *g_notes;                                      /* where a command says what it took: beside its answer, not in it */

/* loads a model, and says what its reader accepted but the author should look at (a last rule without its `end`) */
static bool model_load(sh_model *m, const char *path, char *err, size_t errcap)
{
    if (!sh_model_load(m, path, err, errcap)) return false;
    if (m->warning[0]) { sh_fit(m->warning, SH_WIDTH); fprintf(stderr, "%s\n", m->warning); }
    return true;
}

/* The folder of the program, with its separator at the end ("" when it cannot be known).  Asked of the system, not read
 * from argv[0]: started through the PATH, or from another folder, the program must still find what lives next to it -
 * its models, and above all its journals, so that a search is never begun anew for having been started elsewhere. */
static const char *exe_dir(void)
{
    static char dir[1100];
    static bool done;
    if (done) return dir;
    done = true;
#ifdef _WIN32
    wchar_t w[1024];
    DWORD n = GetModuleFileNameW(NULL, w, 1024);
    if (n == 0 || n >= 1024 || WideCharToMultiByte(CP_UTF8, 0, w, -1, dir, (int)sizeof dir - 1, NULL, NULL) <= 0) dir[0] = 0;
#else
    ssize_t n = readlink("/proc/self/exe", dir, sizeof dir - 1);
    dir[n > 0 ? n : 0] = 0;
#endif
    if (!dir[0]) snprintf(dir, sizeof dir, "%s", g_argv0);
    char *sl = strrchr(dir, '/'), *bs = strrchr(dir, '\\');
    if (bs > sl) sl = bs;
    if (sl) sl[1] = 0; else dir[0] = 0;
    return dir;
}

/* Where the state of the searches lives - journals/, the tuning, FOUND.txt: the folder of the program, or the folder named
 * by the environment variable SEEDHUNT_HOME (a program installed where it cannot write; several machines sharing a disk). */
static const char *home_dir(void)
{
    static char dir[1100];
    static bool done;
    if (done) return dir;
    done = true;
#ifdef _WIN32
    char h[1100] = "";
    const wchar_t *w = _wgetenv(L"SEEDHUNT_HOME");
    if (w && WideCharToMultiByte(CP_UTF8, 0, w, -1, h, (int)sizeof h, NULL, NULL) <= 0) h[0] = 0;
#else
    const char *h = getenv("SEEDHUNT_HOME");
    if (!h) h = "";
#endif
    size_t l = strlen(h);
    if (l > sizeof dir - 100) { fprintf(stderr, "SEEDHUNT_HOME is too long a path\n"); exit(1); }
    if (l) snprintf(dir, sizeof dir, "%s%s", h, h[l - 1] == '/' || h[l - 1] == '\\' ? "" : "/");
    else snprintf(dir, sizeof dir, "%s", exe_dir());
    return dir;
}

static void make_dir(const char *path)
{
#ifdef _WIN32
    wchar_t w[1200];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1200) > 0) CreateDirectoryW(w, NULL);
#else
    mkdir(path, 0777);
#endif
}

static bool file_there(const char *path) { FILE *f = fopen(path, "rb"); if (f) fclose(f); return f != NULL; }

/* A model may be named without its folder or its ending: `blm` is campaigns/blm/blm.model.  It is looked for as given,
 * then in campaigns/, campaigns/<name>/ and examples/, from the current folder, from the folder of the program and from
 * the one above it (the program in bin/), each time with and without ".model". */
static const char *find_model(const char *name)
{
    static char found[8][1100];
    static int slot;
    const char *base = name, *exe = exe_dir();
    for (const char *c = name; *c; c++) if (*c == '/' || *c == '\\') base = c + 1;
    char up[1110];
    snprintf(up, sizeof up, "%s../", exe);
    const char *root[] = { "", exe, up }, *end[] = { "", ".model" };
    char *out = found[slot++ & 7];
    for (int r = 0; r < 3; r++)
        for (int d = 0; d < 4; d++)
            for (int e = 0; e < 2; e++) {
                if (d == 0) snprintf(out, sizeof found[0], "%s%s%s", root[r], name, end[e]);
                else if (d == 1) snprintf(out, sizeof found[0], "%scampaigns/%s%s", root[r], name, end[e]);
                else if (d == 2) snprintf(out, sizeof found[0], "%scampaigns/%s/%s%s", root[r], name, base, end[e]);
                else snprintf(out, sizeof found[0], "%sexamples/%s%s", root[r], name, end[e]);
                struct stat st;
                if (stat(out, &st) || !S_ISREG(st.st_mode)) continue;      /* a folder may bear the name of its model */
                if (r || d || e) fprintf(g_notes, "model: %s\n", out);
                return out;
            }
    /* Not found: name the campaigns that are there, from the first of the three folders campaigns/ that has any. */
    for (int r = 0; r < 3; r++) {
        char dir[1120], list[24][130];
        int n = 0;
        snprintf(dir, sizeof dir, "%scampaigns/", root[r]);
        DIR *top = opendir(dir);
        if (!top) continue;
        for (struct dirent *c; (c = readdir(top)); ) {
            char sub[1400];
            snprintf(sub, sizeof sub, "%s%s", dir, c->d_name);
            DIR *in = c->d_name[0] == '.' ? NULL : opendir(sub);
            if (!in) continue;
            for (struct dirent *f; n < 24 && (f = readdir(in)); ) {
                int k = (int)strlen(f->d_name) - 6;
                if (k <= 0 || strcmp(f->d_name + k, ".model")) continue;
                f->d_name[k] = 0;
                if (!strcmp(f->d_name, c->d_name)) snprintf(list[n++], sizeof list[0], "%.60s", c->d_name);
                else snprintf(list[n++], sizeof list[0], "%.60s/%.60s", c->d_name, f->d_name);
            }
            closedir(in);
        }
        closedir(top);
        if (!n) continue;
        qsort(list, (size_t)n, sizeof list[0], (int (*)(const void *, const void *))strcmp);
        fprintf(stderr, "no model %s here, in campaigns/ or in examples/; the campaigns:", name);
        for (int i = 0; i < n; i++) fprintf(stderr, "%s %s", i ? "," : "", list[i]);
        fprintf(stderr, "\n");
        break;
    }
    return name;
}

/* sel: off | auto (the first GPU) | all (every GPU) | cpu (the first device of any kind) | cuda (the first NVIDIA card,
 * through the CUDA driver) | a list of names from `seedhunt gpus`, "0,2" or "cuda0,cuda1".
 * Fills g[] and returns how many devices were opened. */
static int open_gpus(const char *sel, size_t batch, bool verbose, sh_gpu **g)
{
    char err[2400];
    int n = 0;
    if (!strcmp(sel, "off")) return 0;
    if (!strcmp(sel, "cuda")) {
        g[0] = sh_gpu_open_cuda(-1, batch, err, sizeof err);
        if (!g[0]) { fprintf(stderr, "GPU: %.1500s\n", err); exit(1); }
        return 1;
    }
    if (!strcmp(sel, "auto") || !strcmp(sel, "cpu")) {
        g[0] = sh_gpu_open(-1, !strcmp(sel, "cpu"), batch, err, sizeof err);
        if (!g[0]) {
            if (strcmp(sel, "auto")) { fprintf(stderr, "GPU: %s\n", err); exit(1); }
            if (verbose) printf("GPU: none (%s) - running on the CPU only\n", err);
            return 0;
        }
        return 1;
    }
    if (!strcmp(sel, "all")) {
        int nd = sh_gpu_count();
        for (int i = 0; i < nd && n < 8; i++) {
            if (!sh_gpu_is_gpu(i)) continue;
            g[n] = sh_gpu_open(i, false, batch, err, sizeof err);
            if (g[n]) n++; else if (verbose) printf("GPU %d: %s - skipped\n", i, err);
        }
        if (!n && verbose) printf("GPU: none - running on the CPU only\n");
        return n;
    }
    for (const char *q = sel; *q && n < 8;) {
        char *e;
        bool cuda = !strncmp(q, "cuda", 4);
        if (cuda) q += 4;
        long i = strtol(q, &e, 10);
        if (e == q) { fprintf(stderr, "bad --gpu %s\n", sel); exit(1); }
        size_t grp = 0, bt = batch;                         /* name[:group[:batch]], as the tuning writes it */
        if (*e == ':') { grp = (size_t)strtoul(e + 1, &e, 10); if (*e == ':') bt = (size_t)strtoul(e + 1, &e, 10); }
        if ((*e && *e != ',') || bt < 2048) { fprintf(stderr, "bad --gpu %s\n", sel); exit(1); }
        g[n] = cuda ? sh_gpu_open_cuda((int)i, bt, err, sizeof err) : sh_gpu_open((int)i, true, bt, err, sizeof err);
        if (!g[n]) { fprintf(stderr, "GPU %s%ld: %.1500s\n", cuda ? "cuda" : "", i, err); exit(1); }
        if (grp && !sh_gpu_set_group(g[n], grp)) { fprintf(stderr, "GPU %s%ld does not take groups of %zu\n", cuda ? "cuda" : "", i, grp); exit(1); }
        n++;
        q = *e == ',' ? e + 1 : e;
    }
    return n;
}

static bool g_both_routes;                                 /* --routes both: also the CUDA route to the NVIDIA cards */

/* selftest and bench with --gpu auto and --routes both: the first NVIDIA card is also opened through the CUDA driver, to be
 * checked and measured next to the OpenCL route.  Returns the new number of devices; *alt is the index of the added one, or -1. */
static int add_cuda_twin(const char *sel, size_t batch, sh_gpu **g, int n, int *alt)
{
    char err[2400];
    *alt = -1;
    if (strcmp(sel, "auto") || !g_both_routes || n >= 8 || sh_gpu_cuda_count() == 0) return n;
    g[n] = sh_gpu_open_cuda(0, batch, err, sizeof err);
    if (!g[n]) { sh_fit(err, SH_WIDTH - 30); printf("CUDA route: not usable (%s)\n", err); return n; }
    *alt = n;
    return n + 1;
}

/* the passphrase of check and where: --pass TEXT, --pass-file FILE (the bytes of its first line), --pass-hex HEX (exact
 * bytes: the way to give characters the command line of the shell would alter) */
static int hexval(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }

static bool read_pass(int argc, char **argv, char *pass, size_t cap, size_t *len)
{
    const char *pv = opt(argc, argv, "--pass", NULL), *pf = opt(argc, argv, "--pass-file", NULL), *ph = opt(argc, argv, "--pass-hex", NULL);
    *len = 0;
    if (pv && strlen(pv) >= cap) { fprintf(stderr, "a passphrase of more than %zu bytes\n", cap - 1); return false; }
    if (pv) { *len = strlen(pv); memcpy(pass, pv, *len); }
    if (pf) {
        FILE *f = fopen(pf, "rb");
        if (!f) { fprintf(stderr, "cannot open %s\n", pf); return false; }
        *len = fread(pass, 1, cap, f);
        fclose(f);
        if (*len >= 3 && !memcmp(pass, "\xEF\xBB\xBF", 3)) memmove(pass, pass + 3, *len -= 3);      /* a byte-order mark is not text */
        for (size_t i = 0; i < *len; i++) if (pass[i] == '\n' || pass[i] == '\r') { *len = i; break; }
        if (*len >= cap) { fprintf(stderr, "%s: a passphrase of more than %zu bytes\n", pf, cap - 1); return false; }
    }
    if (ph) {
        size_t n = strlen(ph);
        if (n / 2 >= cap) { fprintf(stderr, "a passphrase of more than %zu bytes\n", cap - 1); return false; }
        for (size_t i = 0; i < n || n % 2; i++)
            if (i == n || !isxdigit((unsigned char)ph[i])) { fprintf(stderr, "--pass-hex: pairs of hexadecimal digits are expected\n"); return false; }
        for (size_t i = 0; i < n / 2; i++) pass[i] = (char)(hexval(ph[2 * i]) << 4 | hexval(ph[2 * i + 1]));
        *len = n / 2;
    }
    pass[*len] = 0;
    return true;
}

/* ---------- selftest ---------- */

static bool selftest_en(sh_gpu *gpu, bool verbose);
/* the vectors are English phrases: the check runs with the English list, whatever list the model uses, and puts it back */
static bool selftest(sh_gpu *gpu, bool verbose)
{
    char was[40];
    snprintf(was, sizeof was, "%s", sh_wordlist_name());
    sh_set_wordlist("english");
    bool ok = selftest_en(gpu, verbose);
    sh_set_wordlist(was);
    return ok;
}

static bool selftest_en(sh_gpu *gpu, bool verbose)
{
    int bad = 0, nv = (int)(sizeof sh_vectors / sizeof *sh_vectors);
    sh_plan pl;
    char err[200];
    if (!sh_plan_parse(&pl, SH_VEC_PLAN, err, sizeof err)) return false;
    sh_pbkdf2_prep *prep = sh_xcalloc((size_t)nv + 8, sizeof *prep);
    uint64_t (*lane)[8] = sh_xcalloc((size_t)nv + 8, 64), (*gout)[8] = sh_xcalloc((size_t)nv + 8, 64);
    for (int v = 0; v < nv; v++) {
        sh_phrase p;
        char text[SH_MAXTEXT + 1];
        uint8_t want[64], seed[64];
        for (int i = 0; i < 64; i++) want[i] = (uint8_t)(hexval(sh_vectors[v].seed_hex[2 * i]) << 4 | hexval(sh_vectors[v].seed_hex[2 * i + 1]));
        if (!sh_phrase_parse(&p, sh_vectors[v].phrase)) { bad++; continue; }
        size_t len = sh_phrase_text(&p, text);
        text[len] = 0;
        if (strcmp(text, sh_vectors[v].phrase)) bad++;
        bool valid = sh_vectors[v].scheme == SH_BIP39 ? sh_bip39_valid(&p) : sh_electrum2_version(text, len) == 1;
        if (!valid) { bad++; if (verbose) printf("  vector %d: checksum\n", v); }
        p.w[p.n - 1] ^= 1;                                 /* a changed last word must fail the BIP39 checksum */
        if (sh_vectors[v].scheme == SH_BIP39 && sh_bip39_valid(&p)) bad++;
        const char *pass = sh_vectors[v].pass;
        sh_seed_from_text(sh_vectors[v].scheme, text, len, (const uint8_t *)pass, strlen(pass), seed);
        if (memcmp(seed, want, 64)) { bad++; if (verbose) printf("  vector %d: scalar PBKDF2\n", v); }
        uint8_t np[SH_PASS_BYTES];
        size_t nl = sh_pass_hashed(sh_vectors[v].scheme, (const uint8_t *)pass, strlen(pass), np);
        sh_pbkdf2_prepare(&prep[v], (const uint8_t *)text, len, sh_salt_prefix(sh_vectors[v].scheme), np, nl);
        /* addresses: reference route, then the lane route with each expected address as the only target */
        sh_targets tg = {0};
        const char *exp[4] = { sh_vectors[v].a44c, sh_vectors[v].a44u, sh_vectors[v].a0c, sh_vectors[v].a0u };
        for (int i = 0; i < 4; i++) if (!sh_targets_add(&tg, exp[i])) bad++;
        static uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], priv[SH_MAXNODES][32];
        sh_derive_reference(want, &pl, NULL, h, priv);
        int k = 0;
        for (int i = 0; i < pl.n; i++) {
            if (!pl.node[i].check) continue;
            if (memcmp(h[i][0], tg.h160[k], 20) || memcmp(h[i][1], tg.h160[k + 1], 20)) { bad++; if (verbose) printf("  vector %d: reference addresses\n", v); }
            k += 2;
        }
        uint64_t seeds[SH_LANES][8];
        for (int l = 0; l < SH_LANES; l++) for (int w = 0; w < 8; w++) seeds[l][w] = sh_be64(want + 8 * w);
        seeds[3][0] ^= 1;                                   /* one lane with another seed: it must not hit */
        sh_hit hits[64];
        for (int mode = 0; mode < 12; mode++) {             /* each SHA-512 route of this CPU, with the 8-lane k*G and the 16-lane hash160 and without */
            int route = SH_ROUTE_SCALAR + mode / 4;
            if (!sh_sha512_route_ok(route)) continue;
            int prev = sh_sha512_route(route);
            bool was = sh_core_ec8((mode & 1) == 0), was16 = sh_core_hash16((mode & 2) == 0);
            int nh = sh_derive_check_x8((const uint64_t (*)[8])seeds, SH_LANES, &pl, &tg, hits, 64);
            sh_core_ec8(was); sh_core_hash16(was16); sh_sha512_route(prev);
            if (nh != 4 * (SH_LANES - 1)) { bad++; if (verbose) printf("  vector %d: lane addresses (%d hits)\n", v, nh); }
            for (int i = 0; i < nh; i++) if (hits[i].lane == 3 || memcmp(hits[i].priv, priv[hits[i].node], 32)) bad++;
        }
        sh_targets_free(&tg);
    }
    /* PBKDF2: each SHA-512 route of this CPU, then the GPU */
    for (int route = SH_ROUTE_SCALAR; route <= SH_ROUTE_AVX512; route++) {
        if (!sh_sha512_route_ok(route)) continue;
        int prev = sh_sha512_route(route);
        sh_pbkdf2_finish(prep, lane, (size_t)nv);
        sh_sha512_route(prev);
        for (int v = 0; v < nv; v++) {
            uint8_t b[64];
            for (int i = 0; i < 8; i++) sh_put_be64(b + 8 * i, lane[v][i]);
            for (int i = 0; i < 64; i++) if (b[i] != (uint8_t)(hexval(sh_vectors[v].seed_hex[2 * i]) << 4 | hexval(sh_vectors[v].seed_hex[2 * i + 1]))) { bad++; break; }
        }
    }
    bool ec8 = sh_core_ec8(true), h16 = sh_core_hash16(true);
    sh_core_ec8(ec8); sh_core_hash16(h16);
    if (!sh_hash16_check()) { bad++; if (verbose) printf("  16-lane hash160 differs from the reference\n"); }
    if (!sh_gen_selfcheck()) { bad++; if (verbose) printf("  a weak generator gives a wrong known answer\n"); }
    {   /* brain wallets: the keys of two strings whose addresses are public knowledge, by the lanes (both ways) and by the reference */
        static const char *const text[2] = { "", "password" };
        static const char *const addr[2] = { "1HZwkjkeaoZfTSaJxDw6aKkxp45agDiEzN", "16ga2uqnF1NqpAuQeeg7sTCAdtDUwDyJav" };   /* uncompressed keys */
        sh_targets tg;
        memset(&tg, 0, sizeof tg);
        uint8_t keys[SH_LANES][32], h[SH_NFORMS][SH_HLEN];
        memset(keys, 0, sizeof keys);
        int before = bad;
        for (int i = 0; i < 2; i++) {
            sh_targets_add(&tg, addr[i]);
            sh_sha256((const uint8_t *)text[i], strlen(text[i]), keys[i]);
            sh_direct_reference(keys[i], h);
            if (memcmp(h[SH_FORM_UNCOMP], tg.h160[i], 20)) bad++;
        }
        for (int mode = 0; mode < 2; mode++) {
            bool was = sh_core_ec8(mode == 0), was16 = sh_core_hash16(mode == 0);
            sh_hit hits[8];
            int nh = sh_direct_check_x8((const uint8_t (*)[32])keys, 2, &tg, hits, 8);
            sh_core_ec8(was); sh_core_hash16(was16);
            if (nh != 2) bad++;
            for (int i = 0; i < nh && i < 2; i++) if (hits[i].target != hits[i].lane || hits[i].form != SH_FORM_UNCOMP || memcmp(hits[i].priv, keys[hits[i].lane], 32)) bad++;
        }
        sh_targets_free(&tg);
        if (bad != before && verbose) printf("  brain wallet: a known address is not found\n");
    }
    {   /* Taproot (the vector of BIP 86) and Ethereum (the first address of the same phrase), by the reference and by the lanes */
        static const char phrase[] = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        static const char *const addr[2] = { "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "0x9858EfFD232B4033E47d90003D41EC34EcaEda94" };
        static const int form[2] = { SH_FORM_TAPROOT, SH_FORM_ETH };
        sh_plan tp;
        char e2[120];
        uint8_t sd[64];
        static uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], priv[SH_MAXNODES][32];
        sh_targets tg;
        memset(&tg, 0, sizeof tg);
        int before = bad;
        if (!sh_plan_parse(&tp, "m/86'/0'/0'/0/0 m/44'/60'/0'/0/0", e2, sizeof e2)) bad++;
        for (int i = 0; i < 2; i++) if (!sh_targets_add(&tg, addr[i])) bad++;
        sh_seed_from_text(SH_BIP39, phrase, strlen(phrase), (const uint8_t *)"", 0, sd);
        sh_derive_reference(sd, &tp, &tg, h, priv);
        int nodes[2], q = 0;
        for (int i = 0; i < tp.n && q < 2; i++) if (tp.node[i].check) nodes[q++] = i;
        for (int i = 0; i < 2 && q == 2; i++) if (memcmp(h[nodes[i]][form[i]], tg.prog[i], (size_t)sh_form_len(form[i]))) bad++;
        uint64_t seeds[SH_LANES][8];
        for (int l = 0; l < SH_LANES; l++) for (int w = 0; w < 8; w++) seeds[l][w] = sh_be64(sd + 8 * w);
        for (int mode = 0; mode < 2; mode++) {
            bool was = sh_core_ec8(mode == 0), was16 = sh_core_hash16(mode == 0);
            sh_hit hits[32];
            int nh = sh_derive_check_x8((const uint64_t (*)[8])seeds, 1, &tp, &tg, hits, 32);
            sh_core_ec8(was); sh_core_hash16(was16);
            if (nh != 2) bad++;
            for (int i = 0; i < nh; i++) if (hits[i].form != form[hits[i].target] || hits[i].node != nodes[hits[i].target]) bad++;
        }
        sh_targets_free(&tg);
        if (bad != before && verbose) printf("  Taproot or Ethereum: a known address is not found\n");
    }
    {   /* Electrum 1.x: a phrase whose addresses bip_utils gives; the stretching both ways, then the keys */
        static const char phrase[] = "stay game corner forward mask dirt holy misery childhood remove savior defense";
        static const char *const addr[2] = { "1NzMYKaFAtFqLcCKNATXdJRf4t92pgNWeq", "1H5RZetwxTkL4bu8rBdroS731XMhSD7zYF" };
        int before = bad;
        sh_set_wordlist("electrum1");
        sh_phrase ph;
        uint8_t a[32], b[32];
        sh_plan ep;
        char e2[120];
        sh_targets tg;
        memset(&tg, 0, sizeof tg);
        if (!sh_phrase_parse(&ph, phrase) || !sh_plan_parse(&ep, "m/0/0 m/1/3", e2, sizeof e2)) bad++;
        else {
            sh_electrum1_secexp(&ph, a); sh_electrum1_secexp_ref(&ph, b);
            if (memcmp(a, b, 32)) bad++;
            for (int i = 0; i < 2; i++) sh_targets_add(&tg, addr[i]);
            sh_hit hits[8];
            int nh = sh_electrum1_check(a, &ep, &tg, hits, 8);
            if (nh != 2) bad++;
            for (int i = 0; i < nh; i++) if (hits[i].form != SH_FORM_UNCOMP) bad++;
        }
        sh_targets_free(&tg);
        sh_set_wordlist("english");
        if (bad != before && verbose) printf("  Electrum 1.x: a known address is not found\n");
    }
    {                                                       /* the SHA-256 that names the units of a plan, against the portable one */
        uint8_t text[300], quick[32], plain[32];
        int before = bad;
        for (size_t i = 0; i < sizeof text; i++) text[i] = (uint8_t)(i * 37 + 11);
        for (size_t len = 0; len <= sizeof text; len += len < 130 ? 1 : 17) {
            sh_sha256_quick(text, len, quick);
            sh_sha256(text, len, plain);
            if (memcmp(quick, plain, 32)) { bad++; break; }
        }
        if (bad != before && verbose) printf("  SHA-256 for the names of the units: differs from the reference\n");
    }
    if (verbose) printf("  %d vectors (checksum, PBKDF2, BIP32) against the reference: %s\n  fast paths: SHA-512 %s%s%s%s\n", nv, bad ? "FAILED" : "ok",
                        sh_sha512_route_text(), ec8 ? ", k*G on 8 lanes (IFMA)" : "", h16 ? ", hash160 on 16 lanes" : "",
                        sh_sha256_quick_fast() ? ", SHA-256 by SHA-NI" : "");
    if (gpu) {
        int before = bad;
        if (!sh_gpu_pbkdf2(gpu, prep, (size_t)nv, gout) || memcmp(gout, lane, (size_t)nv * 64)) bad++;
        if (verbose) printf("  GPU %.90s: %s\n", sh_gpu_name(gpu), bad == before ? "ok" : "FAILED");
    }
    free(prep); free(lane); free(gout);
    return bad == 0;
}

/* ---------- bench ---------- */
typedef struct { double secs; size_t n; } bench_arg;
static void *bench_pbkdf2(void *arg)
{
    bench_arg *a = arg;
    sh_pbkdf2_prep p[64];
    uint64_t out[64][8];
    for (int i = 0; i < 64; i++) { char t[32]; int l = sprintf(t, "bench %d", i); sh_pbkdf2_prepare(&p[i], (const uint8_t *)t, (size_t)l, "mnemonic", NULL, 0); }
    double t0 = sh_now();
    while (sh_now() - t0 < a->secs) { sh_pbkdf2_finish(p, out, 64); a->n += 64; }
    a->secs = sh_now() - t0;
    return NULL;
}

static int cmd_bench(int argc, char **argv)
{
    sh_core_bulk();
    int threads = atoi(opt(argc, argv, "--threads", "0"));
    if (threads <= 0) threads = ncpu();
    size_t batch = (size_t)atol(opt(argc, argv, "--gpu-batch", "131072"));
    sh_gpu *gpus[8] = {0};
    int alt, ngpu = open_gpus(opt(argc, argv, "--gpu", "auto"), batch, true, gpus);
    ngpu = add_cuda_twin(opt(argc, argv, "--gpu", "auto"), batch, gpus, ngpu, &alt);
    printf("CPU: %d thread%s, SHA-512 %s", threads, S(threads), sh_sha512_route_text());
    if (sh_core_ec8_ready()) printf(", IFMA k*G with %d-bit windows (table %.1f MB)", sh_ecmul8_window(), (double)sh_ecmul8_table_bytes() / 1048576.0);
    printf("\n");
    /* checksum filter */
    sh_phrase p = { .n = 12 };
    uint32_t x = 12345;
    size_t ok = 0, n = 0;
    double t0 = sh_now();
    while (sh_now() - t0 < 0.5) for (int k = 0; k < 4096; k++, n++) { for (int i = 0; i < 12; i++) { x = x * 1664525u + 1013904223u; p.w[i] = (uint16_t)(x >> 21); } ok += sh_bip39_valid(&p); }
    double t_enum = (sh_now() - t0) / (double)n;
    printf("checksum filter      %6.1f M phrases/s per thread (%.2f%% valid)\n", 1e-6 / t_enum, 100.0 * (double)ok / (double)n);
    /* PBKDF2 on the processor */
    bench_arg one = { 1.5, 0 };
    bench_pbkdf2(&one);
    pthread_t *th = sh_xmalloc((size_t)threads * sizeof *th);
    bench_arg *a = sh_xcalloc((size_t)threads, sizeof *a);
    for (int i = 0; i < threads; i++) { a[i].secs = 2.0; pthread_create(&th[i], NULL, bench_pbkdf2, &a[i]); }
    double all = 0;
    for (int i = 0; i < threads; i++) { pthread_join(th[i], NULL); all += (double)a[i].n / a[i].secs; }
    printf("PBKDF2 on the CPU    %6.0f seeds/s on one thread, %.0f on %d thread%s\n", (double)one.n / one.secs, all, threads, S(threads));
    /* BIP32 + addresses */
    sh_plan pl;
    char err[200];
    const char *paths = opt(argc, argv, "--plan", "m/44'/0'/0'/0/0-2 m/0'/0/0-2");
    if (!sh_plan_parse(&pl, paths, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    sh_targets tg = {0};
    sh_targets_add(&tg, "1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ");
    uint64_t seeds[SH_LANES][8];
    sh_hit hits[4];
    for (int l = 0; l < SH_LANES; l++) for (int w = 0; w < 8; w++) seeds[l][w] = 0x9e3779b97f4a7c15ULL * (uint64_t)(l * 8 + w + 1);
    n = 0; t0 = sh_now();
    while (sh_now() - t0 < 1.0) { seeds[0][0]++; sh_derive_check_x8((const uint64_t (*)[8])seeds, SH_LANES, &pl, &tg, hits, 4); n += SH_LANES; }
    double t_post = (sh_now() - t0) / (double)n;
    {
        char line[400];
        snprintf(line, sizeof line, "BIP32 + addresses    %6.1f us per seed on one thread (%d keys: %s)", 1e6 * t_post, pl.nkeys, paths);
        sh_fit(line, SH_WIDTH);
        puts(line);
    }
    /* the same with many targets of all three kinds: every derived key costs one table probe per form, whatever their number */
    {
        sh_targets many = {0};
        uint8_t hh[20];
        uint64_t s = 88172645463325252ULL;
        for (int i = 0; i < 100000; i++) {
            for (int b = 0; b < 20; b++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; hh[b] = (uint8_t)(s >> 24); }
            sh_targets_add_hash(&many, hh, i % 3);
        }
        double tm[2];
        for (int k = 0; k < 2; k++) {
            sh_targets *t = k ? &many : &tg;
            size_t m = 0;
            double t1 = sh_now();
            while (sh_now() - t1 < 0.6) { seeds[0][0]++; sh_derive_check_x8((const uint64_t (*)[8])seeds, SH_LANES, &pl, t, hits, 4); m += SH_LANES; }
            tm[k] = (sh_now() - t1) / (double)m;
        }
        many.any_p2sh = false;                              /* the same table probed for the two forms of 1... addresses only */
        size_t m = 0;
        double t1 = sh_now();
        while (sh_now() - t1 < 0.6) { seeds[0][0]++; sh_derive_check_x8((const uint64_t (*)[8])seeds, SH_LANES, &pl, &many, hits, 4); m += SH_LANES; }
        printf("  with 1 target %.2f us; with 100000 of one kind %.2f us; of the three kinds %.2f us\n",
               1e6 * tm[0], 1e6 * (sh_now() - t1) / (double)m, 1e6 * tm[1]);
        sh_targets_free(&many);
    }
    double gpu_rate = 0, alt_rate = 0, first_rate = 0;
    for (int gi = 0; gi < ngpu; gi++) {
        sh_gpu *gpu = gpus[gi];
        double best = 0;
        sh_pbkdf2_prep *in = sh_xmalloc(batch * sizeof *in);
        uint64_t (*out)[8] = sh_xmalloc(batch * 64);
        for (size_t i = 0; i < batch; i++) { char t[40]; int l = sprintf(t, "gpu bench %zu", i); sh_pbkdf2_prepare(&in[i], (const uint8_t *)t, (size_t)l, "mnemonic", NULL, 0); }
        bool good = sh_gpu_pbkdf2(gpu, in, batch, out);     /* the first calls also compile and tune */
        for (int rep = 0; rep < 6 && good; rep++) {
            t0 = sh_now();
            good = sh_gpu_pbkdf2(gpu, in, batch, out);
            double r = (double)batch / (sh_now() - t0);
            if (r > best) best = r;
        }
        printf("PBKDF2 on the GPU    %6.0f seeds/s  (%zu per call, groups of %zu)%s\n                     %.85s\n", best, batch, sh_gpu_local(gpu), good ? "" : "  FAILED", sh_gpu_name(gpu));
        if (good && gi == alt) alt_rate = best;             /* a second route to a card already counted */
        else if (good) { gpu_rate += best; if (!gi) first_rate = best; }
        free(in); free(out);
    }
    if (alt == 0) { gpu_rate = alt_rate; alt_rate = 0; }    /* no OpenCL device: the CUDA route is the only one */
    else if (alt > 0 && alt_rate > 0) {
        if (alt_rate > first_rate * 1.01) {
            printf("  the CUDA route is %.1f%% faster on this card: run with  --gpu cuda\n", 100.0 * (alt_rate / first_rate - 1));
            gpu_rate += alt_rate - first_rate;
        } else printf("  the CUDA route is not faster on this card (%.1f%%): keep the default\n", 100.0 * (alt_rate / first_rate - 1));
    }
    /* what the whole machine does: the card (if any) plus the cores left after deriving the addresses */
    double rate;
    if (gpu_rate > 0) {
        double cores_left = threads - gpu_rate * t_post;
        rate = cores_left > 0 ? gpu_rate + cores_left / (1.0 / ((double)one.n / one.secs) + t_post) * (all / threads) / ((double)one.n / one.secs) : threads / t_post;
    } else rate = threads / (threads / all + t_post);
    printf("\nthe parts added up   %6.0f seeds/s: an upper bound.  The parts share the cores (hyper-threads above all),\n"
           "so the whole is slower: `seedhunt tune MODEL` measures it, chooses cards, routes and threads, and saves them.\n", rate);
    for (int gi = 0; gi < ngpu; gi++) sh_gpu_close(gpus[gi]);
    return 0;
}

/* ---------- tuning: the program measures this machine and keeps what it found ---------- */
/* The tuning file, in the home folder: the machine it was measured on, then one measurement for each number of keys a plan
 * derives from a seed (more paths lean more on the processor, and have their own best configuration). */
static const char *tune_file(void)
{
    static char path[1200];
    snprintf(path, sizeof path, "%sseedhunt.tune", home_dir());
    return path;
}
#define TUNE_MAX 16
/* failed: measured, nothing usable.  e1: seconds of one Electrum 1.x stretching on one thread (0: a file from before it was kept) */
typedef struct { bool ok, failed; char machine[900], gpu[200]; int threads, keys, ec8, h16; double rate, e1; } tune_cfg;
static tune_cfg g_tune;                                    /* the tuning in use, when .ok */

/* PBKDF2 of 64 items on a device against the processor lanes */
static bool device_check(sh_gpu *g)
{
    sh_pbkdf2_prep p[64];
    uint64_t a[64][8], b[64][8];
    for (int q = 0; q < 64; q++) { char t[32]; int l = sprintf(t, "device check %d", q); sh_pbkdf2_prepare(&p[q], (const uint8_t *)t, (size_t)l, "mnemonic", NULL, 0); }
    sh_pbkdf2_finish(p, a, 64);
    return sh_gpu_pbkdf2(g, p, 64, b) && !memcmp(a, b, sizeof a);
}

/* what the tuning was made on: processor, logical processors, devices.  One line.  Not the version of the program: a new
 * version does not make the machine another one (`seedhunt tune MODEL` measures again by hand). */
static void machine_signature(char *out, size_t cap)
{
    char brand[64] = "unknown processor";
#if defined(__x86_64__)
    unsigned r[12] = {0}, a, b, c, d;
    __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000000u), "c"(0));
    if (a >= 0x80000004u) {
        for (unsigned i = 0; i < 3; i++) __asm__("cpuid" : "=a"(r[4 * i]), "=b"(r[4 * i + 1]), "=c"(r[4 * i + 2]), "=d"(r[4 * i + 3]) : "a"(0x80000002u + i), "c"(0));
        char t[49];
        memcpy(t, r, 48); t[48] = 0;
        size_t n = 0;
        for (const char *q = t; *q && n + 1 < sizeof brand; q++) if (*q != ' ' || (n && brand[n - 1] != ' ')) brand[n++] = *q;
        while (n && brand[n - 1] == ' ') n--;
        brand[n] = 0;
    }
    (void)b; (void)c; (void)d;
#endif
    size_t l = (size_t)snprintf(out, cap, "%s | %d logical processors", brand, ncpu());
    sh_gpu_info gi;
    for (int i = 0; l < cap && sh_gpu_describe(i, &gi); i++) l += (size_t)snprintf(out + l, cap - l, " | %d %.100s", i, gi.name);
    for (int i = 0; l < cap && sh_gpu_cuda_describe(i, &gi); i++) l += (size_t)snprintf(out + l, cap - l, " | cuda%d %.100s", i, gi.name);
    for (char *q = out; *q; q++) if (*q == '\n' || *q == '\r') *q = ' ';
}

/* the same machine: signatures equal once the version that files of 1.0.0 begin with ("seedhunt 1.0.0 | ") is left out */
static const char *without_version(const char *sig) { return !strncmp(sig, "seedhunt ", 9) && strstr(sig, " | ") ? strstr(sig, " | ") + 3 : sig; }
static bool same_machine(const char *a, const char *b) { return !strcmp(without_version(a), without_version(b)); }

/* the measurements of a file, oldest first */
static int tune_read_all(const char *path, tune_cfg *t)
{
    FILE *f = fopen(path, "rb");
    char line[1200], machine[900] = "";
    int n = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = 0;
        char *v = strchr(line, ' ');
        if (line[0] == '#' || !v) continue;
        *v++ = 0;
        if (!strcmp(line, "machine")) snprintf(machine, sizeof machine, "%s", v);
        else if (!strcmp(line, "keys")) {                    /* a measurement begins */
            if (n == TUNE_MAX) memmove(t, t + 1, (size_t)--n * sizeof *t);
            memset(&t[n], 0, sizeof *t);
            snprintf(t[n].machine, sizeof t[n].machine, "%s", machine);
            t[n].ec8 = t[n].h16 = 1;
            t[n++].keys = atoi(v);
        } else if (!n) continue;
        else if (!strcmp(line, "gpu")) snprintf(t[n - 1].gpu, sizeof t[n - 1].gpu, "%s", v);
        else if (!strcmp(line, "threads")) t[n - 1].threads = atoi(v);
        else if (!strcmp(line, "rate")) t[n - 1].rate = atof(v);
        else if (!strcmp(line, "ec8")) t[n - 1].ec8 = atoi(v);
        else if (!strcmp(line, "hash16")) t[n - 1].h16 = atoi(v);
        else if (!strcmp(line, "electrum1")) t[n - 1].e1 = atof(v);
    }
    fclose(f);
    return n;
}

/* the measurement for a plan of `keys` keys a seed: the one made with as many, else the nearest */
static bool tune_read(const char *path, int keys, tune_cfg *t)
{
    tune_cfg all[TUNE_MAX];
    int n = tune_read_all(path, all), best = -1;
    for (int i = 0; i < n; i++)
        if (all[i].machine[0] && all[i].gpu[0] && all[i].threads > 0 && all[i].rate > 0 && (best < 0 || abs(all[i].keys - keys) <= abs(all[best].keys - keys))) best = i;
    memset(t, 0, sizeof *t);
    if (best >= 0) { *t = all[best]; t->ok = true; }
    return t->ok;
}

/* alone: the file holds this measurement only; else it joins the others of this machine, in place of one with as many keys */
static bool tune_write(const char *path, const tune_cfg *t, bool alone)
{
    tune_cfg all[TUNE_MAX + 1];
    int n = alone ? 0 : tune_read_all(path, all), k = 0;
    for (int i = 0; i < n; i++) if (same_machine(all[i].machine, t->machine) && all[i].keys != t->keys) all[k++] = all[i];
    all[k++] = *t;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    fprintf(f, "# seedhunt tuning: what was measured on this machine, for each number of keys a plan derives from a seed.\n"
               "# `run`, `plan` and `where` read it, for any model and any version of the program.  To measure again (new drivers,\n"
               "# other power settings, a plan with many more keys): `seedhunt tune MODEL`.\n"
               "machine %s\n", t->machine);
    for (int i = 0; i < k; i++) {
        fprintf(f, "keys %d\ngpu %s\nthreads %d\nrate %.0f\nec8 %d\nhash16 %d\n", all[i].keys, all[i].gpu, all[i].threads, all[i].rate, all[i].ec8, all[i].h16);
        if (all[i].e1 > 0) fprintf(f, "electrum1 %.6f\n", all[i].e1);     /* seconds; a measurement of before it was kept has none */
    }
    return fclose(f) == 0;
}

/* seconds of the address stage per seed, one thread, with the processor paths as they are switched now */
static double time_addresses(const sh_plan *pl, double secs)
{
    sh_targets tg = {0};
    uint8_t zero[20] = {0};
    uint64_t seeds[SH_LANES][8];
    sh_hit hits[4];
    size_t n = 0;
    sh_targets_add_hash(&tg, zero, SH_P2PKH);
    for (int l = 0; l < SH_LANES; l++) for (int w = 0; w < 8; w++) seeds[l][w] = 0x9e3779b97f4a7c15ULL * (uint64_t)(l * 8 + w + 1);
    double t0 = sh_now();
    while (sh_now() - t0 < secs) { seeds[0][0]++; sh_derive_check_x8((const uint64_t (*)[8])seeds, SH_LANES, pl, &tg, hits, 4); n += SH_LANES; }
    double t = (sh_now() - t0) / (double)n;
    sh_targets_free(&tg);
    return t;
}

/* seeds per second of a device at its present batch and group size: the best of `reps` calls after one that warms up */
static double time_gpu(sh_gpu *g, const sh_pbkdf2_prep *in, uint64_t (*out)[8], int reps)
{
    size_t n = sh_gpu_batch(g);
    double best = 0;
    if (!sh_gpu_pbkdf2(g, in, n, out)) return 0;
    for (int i = 0; i < reps; i++) {
        double t0 = sh_now();
        if (!sh_gpu_pbkdf2(g, in, n, out)) return 0;
        double r = (double)n / (sh_now() - t0);
        if (r > best) best = r;
    }
    return best;
}

typedef struct { int cl, cuda; char spec[64], name[160]; double rate; } tune_card;

/* Measures one route to a card (OpenCL device number, or CUDA card number): opens it, checks it against the processor,
 * sizes the batch to about 0.7 s of work, tries the group sizes.  Returns the best speed (0: not usable) and its spec. */
static double tune_route(bool cuda, int index, size_t batch, bool quick, char *spec, size_t speccap, char *name, size_t namecap)
{
    char err[2400];
    sh_gpu *g = cuda ? sh_gpu_open_cuda(index, batch, err, sizeof err) : sh_gpu_open(index, false, batch, err, sizeof err);
    if (!g) { sh_fit(err, SH_WIDTH - 30); printf("    %s%d: not usable (%s)\n", cuda ? "cuda" : "", index, err); return 0; }
    snprintf(name, namecap, "%s", sh_gpu_name(g));
    double best = 0;
    size_t bestgrp = 0, n = 0;
    if (!device_check(g)) printf("    %.60s: WRONG RESULTS against the processor - not used\n", name);
    else {
        sh_pbkdf2_prep *in = sh_xmalloc(batch * sizeof *in);
        uint64_t (*out)[8] = sh_xmalloc(batch * 64);
        for (size_t i = 0; i < batch; i++) { char t[40]; int l = sprintf(t, "tune %zu", i); sh_pbkdf2_prepare(&in[i], (const uint8_t *)t, (size_t)l, "mnemonic", NULL, 0); }
        /* A first look, to size the batch: slow devices get small ones.  A short call is mostly fixed costs and says
         * little about the speed, so the calls grow until one lasts a quarter of a second. */
        double r0 = 0;
        for (size_t np = 2048;; np = np * 4 < batch ? np * 4 : batch) {
            sh_gpu_set_batch(g, np);
            double t0 = sh_now();
            if (!sh_gpu_pbkdf2(g, in, np, out)) { r0 = 0; break; }
            double dt = sh_now() - t0;
            r0 = (double)np / dt;
            if (dt >= 0.25 || np >= batch) break;
        }
        n = (size_t)(r0 * 0.7) / 2048 * 2048;                /* about 0.7 s of work per call, the full batch when that is close */
        if (n < 2048) n = 2048;
        if (n > batch || 4 * n > 3 * batch) n = batch;
        sh_gpu_set_batch(g, n);
        static const size_t groups[] = { 256, 64, 128, 512, 1024 };     /* 256 first: another size must beat it clearly */
        double r256 = 0;
        for (size_t k = 0; k < (quick ? 1 : sizeof groups / sizeof *groups) && r0 > 0; k++) {
            if (!sh_gpu_set_group(g, groups[k])) continue;
            double r = time_gpu(g, in, out, quick ? 1 : 2);
            if (groups[k] == 256) r256 = r;
            if (r > best * (bestgrp ? 1.015 : 1.0)) { best = r; bestgrp = groups[k]; }
        }
        if (bestgrp != 256 && r256 > 0) {                    /* a winner other than 256 must win a second time */
            sh_gpu_set_group(g, 256);
            double a = time_gpu(g, in, out, 2);
            sh_gpu_set_group(g, bestgrp);
            double b = time_gpu(g, in, out, 2);
            if (a > r256) r256 = a;
            if (b <= r256 * 1.015) { best = r256; bestgrp = 256; } else best = b < best ? b : best;
        }
        free(in); free(out);
        if (best > 0) {
            char line[320];
            snprintf(line, sizeof line, "    %7.0f seeds/s  %s  (groups of %zu, %zu per call)", best, name, bestgrp, n);
            sh_fit(line, SH_WIDTH);
            puts(line);
        } else printf("    %.70s: failed while measuring - not used\n", name);
    }
    sh_gpu_close(g);
    snprintf(spec, speccap, "%s%d:%zu:%zu", cuda ? "cuda" : "", index, bestgrp, n);
    return best;
}

/* One short run of the whole pipeline on a made-up search with the given devices and threads; the speed, -1 on Ctrl+C,
 * -2 when the run could not be made.  No file of hits is named: the target is an address no phrase leads to, and a
 * measurement must work from any folder, also one that cannot be written. */
static double tune_run(const sh_model *m, const sh_units *us, const char *gpus, int threads, double secs, sh_run_stats *st)
{
    sh_run_opts o = { .m = m, .us = us, .threads = threads, .checkpoint_secs = 1e9, .report_secs = 1e9, .quiet = true, .stats = st };
    o.last_unit = us->n;
    o.warm_secs = secs < 3 ? 0.3 * secs : 2.0;
    o.max_secs = o.warm_secs + secs;
    o.no_canary = true;                                     /* a measurement, not a search */
    o.ngpu = open_gpus(gpus, 131072, false, o.gpu);
    memset(st, 0, sizeof *st);                              /* a run that ends before it starts fills nothing in */
    int rc = sh_run(&o);
    for (int i = 0; i < o.ngpu; i++) sh_gpu_close(o.gpu[i]);
    if (st->interrupted) return -1;
    if (rc == SH_RUN_ERROR) return -2;
    char line[256];
    snprintf(line, sizeof line, "    %7.0f seeds/s  %2d thread%s, GPU %s%s  (GPU busy %.0f%%; workers: addresses %.0f%%, PBKDF2 %.0f%%)", st->rate, threads, S(threads), gpus,
             st->gpu_faults ? "  DEVICE FAULTS" : "", 100 * st->gpu_busy, 100 * st->addresses, 100 * st->cpu_pbkdf2);
    sh_fit(line, SH_WIDTH);
    puts(line);
    return st->gpu_faults ? 0 : st->rate;
}

/* what tune_run gave says the tuning must end: interrupted, or (t->failed) the run could not be made */
static bool tune_gave_up(double r, tune_cfg *t)
{
    if (r < -1) { fprintf(stderr, "tuning: the trial run could not be made\n"); t->failed = true; }
    return r < 0;
}

/* The whole tuning.  paths: the derivation paths to measure with (those of the model that derive the most keys).
 * Fills t and returns true; false when interrupted or when the made-up search cannot be set up (then t->failed). */
static bool tune_measure_english(const char *paths, const char *tunefile, double secs, int maxthreads, size_t batch, double loss, tune_cfg *t)
{
    sh_core_bulk();
    char err[400];
    sh_plan pl;
    bool quick = secs < 3;
    memset(t, 0, sizeof *t);
    if (!sh_plan_parse(&pl, paths, err, sizeof err)) { fprintf(stderr, "%s\n", err); t->failed = true; return false; }
    machine_signature(t->machine, sizeof t->machine);
    t->keys = pl.nkeys;
    printf("tuning for %d keys per seed (%.80s)\n", pl.nkeys, paths);

    /* 1. the processor paths: each fast one stays only if it is not slower than what it replaces */
    printf("  processor: SHA-512 %s\n", sh_sha512_route_text());
    sh_core_ec8(true); sh_core_hash16(true);
    bool ec8 = sh_core_ec8(true), h16 = sh_core_hash16(true);    /* what the processor has */
    double ta = time_addresses(&pl, 0.3);
    t->ec8 = ec8; t->h16 = h16;
    if (ec8) { sh_core_ec8(false); double x = time_addresses(&pl, 0.3); if (x < ta * 0.98) { t->ec8 = 0; ta = x; } else sh_core_ec8(true); }
    if (h16) { sh_core_hash16(false); double x = time_addresses(&pl, 0.3); if (x < ta * 0.98) { t->h16 = 0; ta = x; } else sh_core_hash16(true); }
    printf("    addresses: %.1f us per seed on one thread\n    k*G on 8 lanes (IFMA): %s; hash160 on 16 lanes: %s\n", 1e6 * ta,
           !ec8 ? "not on this processor" : t->ec8 ? "in use" : "slower here, switched off", !h16 ? "not on this processor" : t->h16 ? "in use" : "slower here, switched off");
    t->e1 = sh_electrum1_measure();                         /* kept in the file: a plan with such seeds is then the same plan at every start */
    printf("    a seed of Electrum 1.x: %.1f ms on one thread\n", 1e3 * t->e1);

    /* 2. the cards, and for each the faster of its routes */
    tune_card card[8];
    int ncard = 0, nvcl = 0, ncu = sh_gpu_cuda_count();
    sh_gpu_info gi;
    for (int i = 0; sh_gpu_describe(i, &gi); i++) nvcl += gi.is_gpu && gi.nvidia;
    if (nvcl && !g_both_routes) ncu = 0;                    /* the CUDA route to a card OpenCL reaches is measured only on request */
    if (ncu && nvcl && ncu != nvcl) { printf("  the CUDA driver shows %d cards, OpenCL %d NVIDIA cards: no pairing, the CUDA route is left out\n", ncu, nvcl); ncu = 0; }
    printf("  graphics cards, PBKDF2 alone:%s\n", sh_gpu_count() || ncu ? "" : " none");
    int nv = 0;
    for (int i = 0; sh_gpu_describe(i, &gi) && ncard < 8; i++) {
        if (!gi.is_gpu) continue;
        tune_card *c = &card[ncard];
        char spec2[64], name2[160];
        c->cl = i; c->cuda = gi.nvidia && ncu ? nv++ : -1;
        c->rate = tune_route(false, i, batch, quick, c->spec, sizeof c->spec, c->name, sizeof c->name);
        if (c->cuda >= 0) {
            double r2 = tune_route(true, c->cuda, batch, quick, spec2, sizeof spec2, name2, sizeof name2);
            if (r2 > c->rate * 1.015) { printf("    -> the CUDA route is %.1f%% faster on this card\n", c->rate > 0 ? 100 * (r2 / c->rate - 1) : 100.0); c->rate = r2; strcpy(c->spec, spec2); strcpy(c->name, name2); }
            else if (r2 > 0) printf("    -> the CUDA route is not faster on this card (%+.1f%%): OpenCL stays\n", 100 * (r2 / c->rate - 1));
        }
        if (c->rate > 0) ncard++;
    }
    for (int i = 0; !nvcl && i < ncu && ncard < 8; i++) {     /* cards only the CUDA driver shows */
        tune_card *c = &card[ncard];
        c->cl = -1; c->cuda = i;
        c->rate = tune_route(true, i, batch, quick, c->spec, sizeof c->spec, c->name, sizeof c->name);
        if (c->rate > 0) ncard++;
    }
    for (int i = 1; i < ncard; i++) for (int j = i; j > 0 && card[j].rate > card[j - 1].rate; j--) { tune_card x = card[j]; card[j] = card[j - 1]; card[j - 1] = x; }

    /* 3. the whole pipeline on a made-up search: which cards together, how many threads */
    char mpath[600], text[1400];
    snprintf(mpath, sizeof mpath, "%s.model", tunefile);
    snprintf(text, sizeof text, "target 1111111111111111111114oLvT2\nplan p %s\npasses a\n  none 1\nend\nschemes s\n  bip39 p 1\nend\norders o\n  free 1\nend\n"
             "use orders o\nuse passes a\nuse schemes s\nrule tune 1\n  pick 12 from abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid\nend\n", paths);
    FILE *f = fopen(mpath, "wb");
    if (!f || fputs(text, f) < 0 || fclose(f) != 0) { fprintf(stderr, "cannot write %s\n", mpath); t->failed = true; return false; }
    static sh_model m; static sh_units us;
    sh_costs c;
    sh_costs_default(&c);
    bool good = sh_model_load(&m, mpath, err, sizeof err) && sh_units_build(&us, &m, &c, 0, 1000, err, sizeof err);
    remove(mpath);
    if (!good) { fprintf(stderr, "tuning: %s\n", err); t->failed = true; return false; }
    printf("  the whole pipeline, %g s each:\n", secs);
    sh_run_stats st = {0};
    char set[200] = "off", trial[200];
    int N = maxthreads;
    double base = tune_run(&m, &us, "off", N, secs, &st);                /* the processor alone: a card must beat this */
    if (tune_gave_up(base, t)) return false;
    for (int i = 0; i < ncard; i++) {                        /* cards join in order of speed, each only if the total gains 3% */
        snprintf(trial, sizeof trial, "%.130s%s%.60s", strcmp(set, "off") ? set : "", strcmp(set, "off") ? "," : "", card[i].spec);
        double r = tune_run(&m, &us, trial, N, secs, &st);
        if (tune_gave_up(r, t)) return false;
        if (r > base * 1.03) { base = r; strcpy(set, trial); }
        else printf("    -> %s\n", i ? "this card adds nothing to the others: left out" : "this card is not faster than the processor alone: left out");
    }
    int cand[4] = { N - 1, N - 2, (3 * N + 3) / 4, N / 2 }, nt = 0, tn[5];
    double tr[5];
    for (int k = 0; k < 4; k++) {
        bool dup = cand[k] < 1 || cand[k] >= N;
        for (int j = 0; j < k; j++) dup = dup || cand[j] == cand[k];
        if (dup) continue;
        double r = tune_run(&m, &us, set, cand[k], secs, &st);
        if (tune_gave_up(r, t)) return false;
        tn[nt] = cand[k]; tr[nt++] = r;
    }
    double again = N > 1 ? tune_run(&m, &us, set, N, secs, &st) : base;   /* the first setting once more: how much two equal runs differ */
    if (tune_gave_up(again, t)) return false;
    double noise = base > 0 ? (again > base ? again - base : base - again) / base : 0, best = again < base ? again : base;
    t->threads = N; t->rate = best;                         /* all the threads; the lower of its two runs: a long run is a warm machine */
    for (int k = 0; k < nt; k++) if (tr[k] > best) best = tr[k];
    /* The fewest threads that lose no more than `loss` against the fastest setting: a processor that works less runs cooler
     * and leaves the machine usable.  Only when two equal runs agree better than that: otherwise nothing can be told. */
    if (noise <= loss || loss <= 0)
        for (int k = 0; k < nt; k++)
            if (tr[k] >= best * (1 - loss) && tn[k] < t->threads) { t->threads = tn[k]; t->rate = tr[k]; }
    if (N > 1) printf("    two equal runs differ by %.1f%%; the fewest threads within %.1f%% of the fastest are taken\n%s", 100 * noise, 100 * loss,
                      noise > loss && loss > 0 ? "    (the runs differ more than that: nothing can be told, all the threads stay)\n" : "");
    if (noise > 0.10) printf("    the speed of this machine changes while it works (heat, power limits, other programs):\n    the lower figure is saved; `run` prints the real one\n");
    snprintf(t->gpu, sizeof t->gpu, "%s", set);
    if (t->rate < 1) { printf("the measurement saw no seed derived: nothing is saved (a longer --tune-secs may help)\n"); t->failed = true; return false; }
    t->ok = true;
    printf("tuned:  --gpu %s  --threads %d  --rate %.0f\n", t->gpu, t->threads, t->rate);
    return true;
}

/* The made-up search of a tuning is written in English words, and the list is one for the whole program: the list of the
 * model (Italian, Electrum 1.x, ...) is put aside for the time of the measurement, as the self-test does. */
static bool tune_measure(const char *paths, const char *tunefile, double secs, int maxthreads, size_t batch, double loss, tune_cfg *t)
{
    char list[32];
    snprintf(list, sizeof list, "%s", sh_wordlist_name());
    sh_set_wordlist("english");
    bool ok = tune_measure_english(paths, tunefile, secs, maxthreads, batch, loss, t);
    sh_set_wordlist(list);
    return ok;
}

/* the paths of the plan the schemes of a model give the most weight to: most of the work is done with those, the tuning measures with them */
static const char *model_paths(const sh_model *m, int *keys)
{
    double w[64] = {0};
    int best = 0;
    if (!m->nplan) { *keys = 0; return ""; }                /* brain wallets only: no path at all */
    for (int b = 0; b < m->nschemes; b++) {
        double sum = 0;
        for (int i = 0; i < m->schemes[b].n; i++) sum += m->schemes[b].s[i].w;
        for (int i = 0; i < m->schemes[b].n; i++)
            if (m->schemes[b].s[i].scheme >= 0 && m->schemes[b].s[i].scheme != SH_BRAIN && m->schemes[b].s[i].plan < 64 && sum > 0) w[m->schemes[b].s[i].plan] += m->schemes[b].s[i].w / sum;
    }
    for (int q = 1; q < m->nplan && q < 64; q++) if (w[q] > w[best]) best = q;
    *keys = m->plan[best].plan.nkeys;
    return m->plan[best].text;
}

static bool given(int argc, char **argv, const char *name) { return opt(argc, argv, name, NULL) != NULL; }

/* Finds the tuning to use for a model: the saved one when it was made on this machine, whatever model it was measured with
 * (the nearest number of keys a seed); a new one only when this machine has none, `measure` allows it and nothing on the
 * command line fixes the configuration.  False only when a measurement was interrupted. */
static bool tune_resolve(int argc, char **argv, const sh_model *m, bool measure)
{
    const char *path = opt(argc, argv, "--tune", tune_file());
    char sig[900];
    int keys;
    const char *paths = model_paths(m, &keys);
    g_tune.ok = false;
    if (!strcmp(path, "none")) return true;
    tune_cfg t;
    machine_signature(sig, sizeof sig);
    bool have = tune_read(path, keys, &t), mine = have && same_machine(t.machine, sig);
    bool fixed = given(argc, argv, "--gpu") || given(argc, argv, "--threads") || given(argc, argv, "--rate");
    if (measure && !fixed && !mine) {
        printf("%s: measuring this machine first (a few minutes, once)\n(--tune none, or any of --gpu, --threads, --rate, skips it)\n",
               !have ? "no tuning yet" : "the saved tuning is for another machine");
        if (!tune_measure(paths, path, atof(opt(argc, argv, "--tune-secs", "8")), ncpu(), 131072, atof(opt(argc, argv, "--tune-loss", "3")) / 100, &t)) {
            if (!t.failed) return false;                    /* interrupted */
            printf("carrying on with the defaults of every option\n\n");
            return true;
        }
        if (tune_write(path, &t, false)) printf("saved in %s\n\n", path); else fprintf(stderr, "cannot write %s: the tuning is used for this run only\n", path);
        mine = true;
    }
    if (!mine) {
        if (have) fprintf(g_notes, "note: the tuning in %s is for another machine: not used (`seedhunt tune MODEL` measures this one)\n", path);
        return true;
    }
    g_tune = t;
    if (!t.ec8) sh_core_ec8(false);
    if (!t.h16) sh_core_hash16(false);
    return true;
}

static int cmd_tune(int argc, char **argv)
{
    const char *model = positional(argc, argv), *path = opt(argc, argv, "--tune", tune_file());
    const char *paths = opt(argc, argv, "--plan", "m/44'/0'/0'/0/0-2 m/0'/0/0-2");
    static sh_model m;
    char err[400];
    int keys, threads = atoi(opt(argc, argv, "--threads", "0"));
    if (model) {
        if (!model_load(&m, find_model(model), err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
        if (!given(argc, argv, "--plan")) paths = model_paths(&m, &keys);
    }
    tune_cfg t;
    size_t batch = (size_t)atol(opt(argc, argv, "--gpu-batch", "131072"));
    if (batch < 2048) batch = 2048;
    if (!tune_measure(paths, strcmp(path, "none") ? path : tune_file(), atof(opt(argc, argv, "--tune-secs", "8")), threads > 0 ? threads : ncpu(), batch, atof(opt(argc, argv, "--tune-loss", "3")) / 100, &t)) return t.failed ? 1 : 2;
    if (!strcmp(path, "none")) return 0;
    if (!tune_write(path, &t, true)) { fprintf(stderr, "cannot write %s\n", path); return 1; }
    printf("saved in %s: run, plan and where use it from now on\n", path);
    return 0;
}

/* ---------- plan ---------- */
static void fmt_time(double s, char *out)
{
    if (s < 1) sprintf(out, "<1 s");
    else if (s < 120) sprintf(out, "%.0f s", s);
    else if (s < 7200) sprintf(out, "%.1f min", s / 60);
    else if (s < 172800) sprintf(out, "%.1f h", s / 3600);
    else if (s < 86400.0 * 730) sprintf(out, "%.1f d", s / 86400);
    else sprintf(out, "%.3g y", s / 86400 / 365);
}

/* the name of the model for the reports: its file name without folder and ending */
static const char *model_label(int argc, char **argv)
{
    static char name[64];
    const char *path = positional(argc, argv), *base = path ? path : "";
    for (const char *q = base; *q; q++) if (*q == '/' || *q == '\\') base = q + 1;
    snprintf(name, sizeof name, "%s", base);
    char *dot = strrchr(name, '.');
    if (dot && !strcmp(dot, ".model")) *dot = 0;
    return name;
}

static bool load(int argc, char **argv, sh_model *m, sh_units *us, sh_costs *c, int *threads, bool measure)
{
    char err[400];
    const char *path = positional(argc, argv);
    if (!path) { fprintf(stderr, "which model file?\n"); return false; }
    sh_model_targets_instead(opt(argc, argv, "--target", NULL));
    if (!model_load(m, find_model(path), err, sizeof err)) { fprintf(stderr, "%s\n", err); return false; }
    if (!tune_resolve(argc, argv, m, measure)) return false;
    sh_costs_default(c);
    *threads = atoi(opt(argc, argv, "--threads", "0"));
    if (*threads <= 0) *threads = g_tune.ok ? g_tune.threads : ncpu();
    c->threads = *threads;
    c->rate = given(argc, argv, "--rate") ? atof(opt(argc, argv, "--rate", "0")) : g_tune.ok ? g_tune.rate : 75000;
    if (g_tune.ok && g_tune.e1 >= 1e-4 && g_tune.e1 <= 10) c->t_electrum1 = g_tune.e1;     /* else the figure of an ordinary processor */
    if (g_tune.ok) {
        int keys;
        model_paths(m, &keys);
        char line[1700];
        snprintf(line, sizeof line, "tuning from %s: --gpu %s  --threads %d  --rate %.0f%s", opt(argc, argv, "--tune", tune_file()), g_tune.gpu, g_tune.threads, g_tune.rate,
                 keys != g_tune.keys ? "  (measured with other paths; `tune MODEL` measures these)" : "");
        sh_fit(line, SH_WIDTH);
        fprintf(g_notes, "%s\n", line);
    }
    c->horizon = opt(argc, argv, "--horizon", NULL) || !(m->horizon > 0) ? atof(opt(argc, argv, "--horizon", "0.5")) * 365.0 * 86400 : m->horizon;
    if (!sh_units_build(us, m, c, atof(opt(argc, argv, "--min-prob", "0")), (size_t)atof(opt(argc, argv, "--max-units", "30e6")), err, sizeof err)) { fprintf(stderr, "%s\n", err); return false; }
    return true;
}

static int cmd_plan(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    int top = atoi(opt(argc, argv, "--top", "40"));
    printf("targets: %d\n", m.targets.n);
    for (int i = 0; i < m.targets.n && i < 3; i++) printf("  %s\n", m.targets.addr[i]);
    if (m.targets.n > 3) printf("  ...\n");
    printf("\npaths (every address of a plan is compared with every target):\n");
    for (int i = 0; i < m.nplan; i++) {
        size_t room = SH_WIDTH - 18, l = strlen(m.plan[i].text);
        printf("  %-12.12s  %.*s%s\n", m.plan[i].name, (int)(l > room ? room - 4 : l), m.plan[i].text, l > room ? " ..." : "");
    }
    char pa[32], pb[32], pc[32];                             /* shares in percent: sh_percent never shows a small one as zero */
    printf("\nthe tree (share among siblings, absolute probability):\n");
    for (int i = 0; i < m.ntree; i++)
        printf("  %*s%-*s %6.3f  %s%%%s\n", 2 * m.tree[i].depth, "", 34 - 2 * m.tree[i].depth, m.tree[i].name, m.tree[i].share, sh_percent(pa, 100 * m.tree[i].prior, 9, 5),
               m.tree[i].kind == 'v' ? "  (not searchable)" : m.tree[i].kind == 'g' ? "" : "  rule");
    char t[32];
    fmt_time(us.secs_total, t);
    printf("\n%zu unit%s %s%% of the probability, %.1f%% of what the readings hold\n(the readings hold %s%% of everything: the rest cannot be searched at all)\n", us.n, us.n == 1 ? " holds" : "s hold",
           sh_percent(pa, 100 * us.prob_total, 0, 4), us.prob_searchable > 0 ? 100 * us.prob_total / us.prob_searchable : 0, sh_percent(pb, 100 * us.prob_searchable, 0, 4));
    printf("time for these units: %s at %.0f seeds/s on %d thread%s%s\n", t, c.rate, threads, S(threads),
           us.complete ? " (this is everything the model can search)" : us.capped && us.secs_total < c.horizon ? "; the plan stops here because of --max-units" : "; the rest is beyond the horizon (--horizon)");
    printf("\nprobability covered as time goes by (units in the order they run):\n");
    static const double marks[] = { 3600, 86400, 7 * 86400.0, 30 * 86400.0, 91 * 86400.0, 182 * 86400.0, 365 * 86400.0, 730 * 86400.0, 1095 * 86400.0 };
    static const char *mname[] = { "1 hour", "1 day", "1 week", "1 month", "3 months", "6 months", "1 year", "2 years", "3 years" };
    double tcum = 0, pcum = 0;
    size_t i = 0;
    for (int k = 0; k < 9; k++) {
        while (i < us.n && tcum + us.u[i].secs <= marks[k]) { tcum += us.u[i].secs; pcum += us.u[i].prob; i++; }
        double part = i < us.n ? us.u[i].prob * (marks[k] - tcum) / us.u[i].secs : 0;
        printf("  %-9s %s%%   (%zu unit%s finished)%s\n", mname[k], sh_percent(pa, 100 * (pcum + part), 9, 5), i, S(i), i >= us.n ? "   end of the plan" : "");
        if (i >= us.n) break;
    }
    if (m.unused[0]) {                                      /* most often a slip of the hand: a name written two ways */
        char line[1400];
        snprintf(line, sizeof line, "defined and never used: %s", m.unused);
        for (char *q = line; strlen(q) > SH_WIDTH; ) {      /* over several lines, cut at a comma */
            char *cut = q + SH_WIDTH;
            while (cut > q && *cut != ',') cut--;
            if (cut == q) break;
            printf("%.*s\n  ", (int)(cut - q + 1), q);
            q = cut + 2;
            if (strlen(q) <= SH_WIDTH) { memmove(line, q, strlen(q) + 1); break; }
            memmove(line, q, strlen(q) + 1); q = line;
        }
        puts(line);
    }
    {                                                       /* the two marks the reports of a run count down to */
        double acc = 0, sec = 0, at[2] = {0, 0};
        int k = 0;
        for (size_t j = 0; j < us.n && k < 2; j++) { acc += us.u[j].prob; sec += us.u[j].secs; while (k < 2 && acc >= (k ? 0.95 : 0.5) * us.prob_total) at[k++] = sec; }
        char h50[32], h95[32];
        fmt_time(at[0], h50); fmt_time(at[1], h95); fmt_time(us.secs_total, t);
        printf("half of what the plan holds is covered after %s, 95%% after %s, all of it after %s\n", h50, h95, t);
    }
    /* where the probability of the plan sits, by rule */
    double *byrule = sh_xcalloc((size_t)m.nrule, sizeof *byrule), *tbyrule = sh_xcalloc((size_t)m.nrule, sizeof *tbyrule);
    for (i = 0; i < us.n; i++) { byrule[us.shell[us.u[i].shell].rule] += us.u[i].prob; tbyrule[us.shell[us.u[i].shell].rule] += us.u[i].secs; }
    printf("\nby rule                 prior %%  searchable %%  in the plan %%  covered   time\n");
    for (int r = 0; r < m.nrule; r++) {
        fmt_time(tbyrule[r], t);
        printf("  %-22s %s     %s      %s   %5.1f%%   %s\n", m.rule[r].name, sh_percent(pa, 100 * m.rule[r].prior, 8, 4), sh_percent(pb, 100 * us.rule_searchable[r], 8, 4),
               sh_percent(pc, 100 * byrule[r], 8, 4), us.rule_searchable[r] > 0 ? 100 * byrule[r] / us.rule_searchable[r] : 0, t);
    }
    const char *donearg = opt(argc, argv, "--done", NULL);
    if (donearg) {                                          /* a search that has covered this share of the plan without a hit: what is behind it, what is left */
        double share = atof(donearg) / 100, acc = 0, secs = 0, *dr = sh_xcalloc((size_t)m.nrule, sizeof *dr);
        size_t nd = 0;
        for (i = 0; i < us.n && acc < share * us.prob_total; i++) { acc += us.u[i].prob; secs += us.u[i].secs; dr[us.shell[us.u[i].shell].rule] += us.u[i].prob; nd++; }
        fmt_time(secs, t);
        printf("\nafter the first %.0f%% of the plan (%zu unit%s, %s of work) without a hit:\n", 100 * share, nd, S(nd), t);
        printf("  the chance that the phrase is in what is left of the plan: %s%% (it was %s%% for the whole plan)\n",
               sh_percent(pa, 100 * (us.prob_total - acc) / (1 - acc), 0, 4), sh_percent(pb, 100 * us.prob_total, 0, 4));
        printf("  every hypothesis outside the plan is now %.4f times as likely as before\n", 1 / (1 - acc));
        printf("\nby rule                 in the plan %%   behind %%      left %%   done\n");
        for (int r = 0; r < m.nrule; r++)
            if (byrule[r] > 0) printf("  %-22s    %s   %s   %s   %5.1f%%\n", m.rule[r].name, sh_percent(pa, 100 * byrule[r], 8, 4), sh_percent(pb, 100 * dr[r], 8, 4),
                                      sh_percent(pc, 100 * (byrule[r] - dr[r]), 8, 4), 100 * dr[r] / byrule[r]);
        free(dr);
    }
    /* pins that can never act in a rule: a word that is not in a pick line that can be taken whole, or a position beyond the phrase */
    bool header = false, list = false;
    int ndead = 0;
    for (int a = 2; a < argc; a++) list = list || !strcmp(argv[a], "--pins");
    for (int r = 0; r < m.nrule; r++) {
        const sh_rule *ru = &m.rule[r];
        const sh_orders *os = &m.orders[ru->orders];
        for (int oi = 0; oi < os->n; oi++) {
            if (os->o[oi].kind != SH_ORD_FREE) continue;
            for (int sw = 0; sw < os->o[oi].nsw; sw++) {
                bool dead = false;
                for (int q = 0; q < os->o[oi].sw[sw].n && !dead; q++) {
                    bool can = false;
                    for (int cl = 0; cl < ru->nclass && !can; cl++)
                        if (!ru->cls[cl].any && ru->cls[cl].hi == ru->cls[cl].n)
                            for (int w = 0; w < ru->cls[cl].n; w++) can = can || ru->cls[cl].w[w] == os->o[oi].sw[sw].word[q];
                    dead = !can || os->o[oi].sw[sw].pos[q] >= ru->words;
                }
                if (!dead) continue;
                ndead++;
                if (!list) continue;
                if (!header) { printf("\npins that never act (their words cannot be in the rule for sure):\n"); header = true; }
                printf("  %-22s", ru->name);
                for (int q = 0; q < os->o[oi].sw[sw].n; q++) printf(" %s@%d", sh_word(os->o[oi].sw[sw].word[q]), os->o[oi].sw[sw].pos[q] + 1);
                printf("\n");
            }
        }
    }
    if (ndead && !list) printf("\n%d pins never act in some rule: their words cannot be in it for sure (`plan MODEL --pins` lists them)\n", ndead);
    printf("\n   #   prob %%      cum %%      time     cum time   seeds      unit\n");
    tcum = pcum = 0;
    for (i = 0; i < us.n && (int)i < top; i++) {
        char d[400], t1[32], t2[32];
        sh_unit u;
        sh_unit_get(&m, &us, i, &u);
        tcum += u.secs; pcum += u.prob;
        sh_unit_describe(&m, &u, d, sizeof d);
        fmt_time(u.secs, t1); fmt_time(tcum, t2);
        char line[600];
        snprintf(line, sizeof line, "%4zu  %s  %s  %9s  %9s  %9.3e  %s", i + 1, sh_percent(pa, 100 * u.prob, 8, 5), sh_percent(pb, 100 * pcum, 9, 5), t1, t2, u.valid, d);
        sh_fit(line, SH_WIDTH);
        puts(line);
    }
    if ((int)us.n > top) printf("  ... %zu more (use --top)\n", us.n - (size_t)top);
    return 0;
}

/* --units A-B: the units A to B of a plan of n units, as `plan` numbers them.  A alone is that unit, "A-" from A to the end;
 * a B beyond the plan is its end.  Anything else is refused: "5x" is not unit 5, and a run that starts beyond the plan would
 * end at once saying that all is done. */
static bool parse_units(int argc, char **argv, size_t n, size_t *first, size_t *last)
{
    const char *range = opt(argc, argv, "--units", NULL);
    *first = 0; *last = n;
    if (!range) return true;
    char *end = NULL;
    unsigned long long a = 0, b = 0;
    bool ok = isdigit((unsigned char)range[0]) != 0;        /* a digit first: no sign, no blank */
    if (ok) a = b = strtoull(range, &end, 10);
    if (ok && end[0] == '-' && !end[1]) b = ~0ULL;          /* A-: to the end of the plan */
    else if (ok && end[0] == '-') {
        const char *q = end + 1;
        ok = isdigit((unsigned char)*q) != 0;
        if (ok) { b = strtoull(q, &end, 10); ok = !*end; }
    } else if (ok) ok = !*end;
    if (!ok || a < 1 || b < a) {
        fprintf(stderr, "--units %.40s: A, A-B or A- is expected, the numbers of `plan`: A from 1, B not below A\n", range);
        return false;
    }
    if (a > n) { fprintf(stderr, "--units %.40s: the plan has %zu unit%s\n", range, n, S(n)); return false; }
    *first = (size_t)a - 1; *last = b < n ? (size_t)b : n;
    return true;
}

/* --shard I/N: this run takes part I of N of the plan (units are dealt out by their id, so every machine agrees) */
static bool parse_shard(int argc, char **argv, sh_run_opts *o)
{
    const char *sh = opt(argc, argv, "--shard", NULL);
    unsigned i = 0, n = 0;
    if (!sh) return true;
    if (sscanf(sh, "%u/%u", &i, &n) != 2 || !i || i > n) { fprintf(stderr, "--shard takes I/N with 1 <= I <= N, for example 2/3\n"); return false; }
    o->shard_i = i - 1; o->shard_n = n;
    return true;
}

/* the journal of the search: the one named with --journal, else the one of the puzzle (sh_journal_name) in journals/ under the
 * home folder; where that folder cannot be written, in the current one */
static const char *journal_of(int argc, char **argv, const sh_run_opts *o, char *buf, size_t n, bool writing)
{
    const char *s = opt(argc, argv, "--journal", "");
    if (*s) return s;
    char name[64], dir[1200];
    sh_journal_name(o->m, name, sizeof name);
    snprintf(dir, sizeof dir, "%sjournals", home_dir());
    make_dir(dir);
    snprintf(buf, n, "%s/%s", dir, name);
    if (writing) {
        FILE *f = fopen(buf, "ab");
        if (f) fclose(f);
        else {
            fprintf(stderr, "note: cannot write in %s: the journal is kept in the current folder\n", dir);
            snprintf(buf, n, "%s", name);
        }
    }
    return buf;
}

/* ---------- status: where the search stands, read from the journal ---------- */
static int cmd_status(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    sh_run_opts o = { .m = &m, .us = &us, .threads = threads };
    sh_status st;
    char t1[32], t2[32], t3[32], when[64] = "", jbuf[1400];
    if (!parse_shard(argc, argv, &o)) return 1;
    const char *state = o.state_path = journal_of(argc, argv, &o, jbuf, sizeof jbuf, false);
    { FILE *f = fopen(state, "rb"); if (!f) { fprintf(stderr, "no journal %s (name it with --journal)\n", state); return 1; } fclose(f); }
    printf("reading %zu unit%s of the plan against the journal ...\n", us.n, S(us.n));
    sh_run_status(&o, &st);
    fmt_time(st.secs, t1); fmt_time(st.secs_done, t2); fmt_time(st.secs - st.secs_done, t3);
    time_t end = time(NULL) + (time_t)fmin(st.secs - st.secs_done, 3e10);      /* a thousand years: further on, some systems know no date */
    const struct tm *tm = localtime(&end);
    if (tm) strftime(when, sizeof when, "%Y-%m-%d %H:%M", tm); else snprintf(when, sizeof when, "a day too far to name");
    printf("journal %.70s: %zu unit%s finished, %zu left half-way\n", state, st.journal_done, S(st.journal_done), st.journal_partial);
    if (o.shard_n) printf("part %u of %u of the plan\n", o.shard_i + 1, o.shard_n);
    char pa[32], pb[32];
    printf("plan      %zu unit%s, %s%% of the probability, %s at %.0f seeds/s\n", st.units, S(st.units), sh_percent(pa, 100 * st.prob, 0, 4), t1, c.rate);
    printf("done      %zu unit%s, %s%% of the probability (%.1f%% of the plan), %s of work\n", st.units_done, S(st.units_done), sh_percent(pa, 100 * st.prob_done, 0, 4),
           st.prob > 0 ? 100 * st.prob_done / st.prob : 0, t2);
    char n1[40], n2[40];
    sh_count(st.seeds_done, n1); sh_count(st.seeds, n2);
    printf("tried     about %s seed phrases of the %s the plan holds\n", n1, n2);
    if (st.totals) {                                        /* counted by the runs themselves, work done twice included */
        char n3[40], sp[32];
        sh_count(st.tried, n3); fmt_time(st.spent, sp);
        printf("spent     %s of search so far, %s seed phrases tried (counted by the runs of this journal)\n", sp, n3);
    }
    printf("left      %s at %.0f seeds/s: if the search ran without a break it would end on %s\n", t3, c.rate, when);
    char h50[32], h95[32];
    fmt_time(st.left50, h50); fmt_time(st.left95, h95);
    printf("          half of the plan %s%s; 95%% of the plan %s%s\n", st.left50 > 0 ? "in " : "", st.left50 > 0 ? h50 : "reached",
           st.left95 > 0 ? "in " : "", st.left95 > 0 ? h95 : "reached");
    printf("\nby rule                 in the plan %%      done %%   covered\n");
    for (int r = 0; r < m.nrule; r++)
        if (st.rule_prob[r] > 0) printf("  %-22s    %s  %s   %5.1f%%\n", m.rule[r].name, sh_percent(pa, 100 * st.rule_prob[r], 9, 5), sh_percent(pb, 100 * st.rule_done[r], 9, 5),
                                        100 * st.rule_done[r] / st.rule_prob[r]);
    return 0;
}

/* ---------- merge: one journal out of several (the parts of a search split with --shard) ---------- */
static int cmd_merge(int argc, char **argv)
{
    size_t done = 0, partial = 0;
    if (argc < 4) { fprintf(stderr, "usage: seedhunt merge OUT.journal IN.journal [IN.journal ...]\n"); return 1; }
    if (file_there(argv[2])) { fprintf(stderr, "%s is there already: a merge writes a new journal, never over one\n", argv[2]); return 1; }
    for (int i = 3; i < argc; i++) for (int j = 3; j < i; j++) if (!strcmp(argv[i], argv[j])) { fprintf(stderr, "%s is given twice\n", argv[i]); return 1; }
    if (!sh_journal_merge(argv[2], (const char *const *)&argv[3], argc - 3, &done, &partial)) { fprintf(stderr, "cannot read one of the journals or write %s\n", argv[2]); return 1; }
    printf("%s: %zu unit%s finished, %zu left half-way, from %d journals\n", argv[2], done, S(done), partial, argc - 3);
    return 0;
}

/* ---------- overlap: how much of the work of the plan is done twice ---------- */
typedef struct { sh_phrase p; bool have; } first_phrase;
static void take_first(void *arg, const sh_phrase *p) { first_phrase *f = arg; if (!f->have) { f->p = *p; f->have = true; } }

static int cmd_overlap(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    int want = atoi(opt(argc, argv, "--samples", "300")), got = 0, lost = 0;
    uint64_t rng = strtoull(opt(argc, argv, "--seed", "20261119"), NULL, 0) | 1;
    double *cum = sh_xmalloc((us.n + 1) * sizeof *cum), wasted = 0, wasted2 = 0, mult = 0, otherpaths = 0;
    double *pair = sh_xcalloc((size_t)m.nrule * (size_t)m.nrule, sizeof *pair), *own = sh_xcalloc((size_t)m.nrule, sizeof *own);
    sh_where_hit hits[256];
    sh_where_rule *rules = sh_xcalloc((size_t)m.nrule, sizeof *rules);
    cum[0] = 0;
    for (size_t i = 0; i < us.n; i++) cum[i + 1] = cum[i] + us.u[i].secs;       /* a unit is drawn in proportion to its work */
    printf("drawing %d phrases from the work of the plan and counting the units that hold each ...\n", want);
    for (int tries = 0; got < want && tries < 50 * want; tries++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        double x = (double)(rng >> 11) / 9007199254740992.0 * cum[us.n];
        size_t lo = 0, hi = us.n;
        while (hi - lo > 1) { size_t mid = (lo + hi) / 2; if (cum[mid] <= x) lo = mid; else hi = mid; }
        sh_unit u;
        sh_ectx e;
        sh_unit_get(&m, &us, lo, &u);
        const sh_rule *r = &m.rule[u.rule];
        if (sh_is_el2(m.schemes[r->schemes].s[u.sch].scheme) || (r->npat && r->pat[u.k[0] | u.k[1] << 8 | u.k[2] << 16].src == SH_SRC_GENERATOR)) continue;
        sh_ectx_init(&e, &m, &u);
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        sh_u128 start = (sh_u128)((long double)(rng >> 11) / 9007199254740992.0L * (long double)e.total);   /* the phrases (not the passphrase forms) */
        first_phrase f = { .have = false };
        sh_enum_range(&e, start, 4096, take_first, &f);
        if (!f.have) continue;
        const sh_pass *ps = &m.passes[r->passes].p[u.pass];
        uint8_t pform[160];
        size_t pl = sh_pass_form(ps, ps->gen ? rng % ps->gen->count : 0, pform);
        size_t n = sh_where(&m, &us, &f.p, pform, pl, hits, 256, rules);
        if (!n) { lost++; continue; }                       /* cannot happen: the phrase comes from a unit of the plan */
        got++;
        /* a double is another unit that derives the same seed AND checks the same paths; a unit with other paths of the same
         * phrase derives the seed again, but checks addresses nobody else does: that is the price of splitting the paths */
        int scheme = m.schemes[r->schemes].s[u.sch].scheme, plan = m.schemes[r->schemes].s[u.sch].plan;
        double same = 0;
        for (size_t h = 0; h < n; h++) {
            const sh_cunit *cu = &us.u[hits[h].unit];
            const sh_rule *r2 = &m.rule[us.shell[cu->shell].rule];
            bool twin = m.schemes[r2->schemes].s[cu->sch].scheme == scheme && m.schemes[r2->schemes].s[cu->sch].plan == plan;
            same += twin;
            if (!twin) otherpaths += 1;
            else if (hits[h].unit != lo) pair[(size_t)u.rule * (size_t)m.nrule + us.shell[cu->shell].rule] += 1;
        }
        if (same < 1) same = 1;
        mult += same; wasted += (same - 1) / same; wasted2 += ((same - 1) / same) * ((same - 1) / same);
        own[u.rule] += 1;
    }
    if (!got) { fprintf(stderr, "no phrase could be drawn\n"); return 1; }
    double w = wasted / got, se = sqrt((wasted2 / got - w * w) / got);
    printf("%d phrases; each is held by %.2f units with the same scheme and paths, on average\n", got, mult / got);
    printf("work spent on phrases that another unit also holds: %.1f%% of the plan (give or take %.1f)\n", 100 * w, 200 * se);
    if (otherpaths > 0) printf("(and by %.2f units with other paths: the seed is derived again there, for addresses no other unit checks)\n", otherpaths / got);
    if (lost) printf("(%d drawn phrases were found in no unit: this should not happen, report it)\n", lost);
    for (int shown = 0; shown < 12; shown++) {
        int ba = -1, bb = -1;
        double best = 0;
        for (int a = 0; a < m.nrule; a++) for (int b = 0; b < m.nrule; b++) if (pair[(size_t)a * (size_t)m.nrule + b] > best) { best = pair[(size_t)a * (size_t)m.nrule + b]; ba = a; bb = b; }
        if (ba < 0) break;
        if (!shown) printf("\nwhere the doubles are (a phrase of the first rule is also in the second; share of the phrases drawn from it):\n");
        printf("  %-22s %-22s %5.1f%%   (%.0f of %.0f)\n", m.rule[ba].name, m.rule[bb].name, 100 * best / own[ba], best, own[ba]);
        pair[(size_t)ba * (size_t)m.nrule + bb] = 0;
    }
    return 0;
}

/* ---------- run ---------- */
static int cmd_run(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, true)) return 1;
    sh_run_opts o = { .m = &m, .us = &us, .threads = threads };
    if (!parse_units(argc, argv, us.n, &o.first_unit, &o.last_unit)) return 1;    /* before the self-check: a slip is told at once */
    size_t batch = (size_t)atol(opt(argc, argv, "--gpu-batch", "131072"));
    if (batch < 2048) batch = 2048;
    o.ngpu = open_gpus(opt(argc, argv, "--gpu", g_tune.ok ? g_tune.gpu : "auto"), batch, true, o.gpu);
    sh_core_bulk();
    printf("self-check of the fast paths ...\n");
    bool sane = selftest(o.ngpu ? o.gpu[0] : NULL, true);
    for (int i = 1; i < o.ngpu && sane; i++) sane = selftest(o.gpu[i], true);
    if (!sane) { fprintf(stderr, "the self-check FAILED: not searching with a fast path that disagrees with the reference.\n"); return 1; }
    char jbuf[1400];
    static char fbuf[1200];
    const char *state = strcmp(opt(argc, argv, "--journal", ""), "none") ? journal_of(argc, argv, &o, jbuf, sizeof jbuf, true) : "none";
    o.state_path = strcmp(state, "none") ? state : NULL;
    snprintf(fbuf, sizeof fbuf, "%sFOUND.txt", home_dir());       /* a hit is written in the home folder, like the journals ... */
    if (!sh_appendable(fbuf)) snprintf(fbuf, sizeof fbuf, "FOUND.txt");     /* ... or here, where that folder cannot be written */
    o.found_path = opt(argc, argv, "--found", fbuf);
    o.checkpoint_secs = atof(opt(argc, argv, "--checkpoint", "300"));
    o.report_secs = atof(opt(argc, argv, "--report", "10"));
    o.max_secs = atof(opt(argc, argv, "--max-time", "0"));
    o.low_priority = strcmp(opt(argc, argv, "--priority", "low"), "normal") != 0;
    o.no_canary = !strcmp(opt(argc, argv, "--canary", "on"), "off");
    if (!parse_shard(argc, argv, &o)) return 1;
    char share[32];
    printf("%zu unit%s in the plan, %s%% of the probability; %d thread%s, %d GPU%s\n", us.n, S(us.n), sh_percent(share, 100 * us.prob_total, 0, 4), threads, S(threads), o.ngpu, S(o.ngpu));
    const char *uim = opt(argc, argv, "--ui", "auto");
    o.ui = !strcmp(uim, "lines") ? 0 : !strcmp(uim, "plain") ? 2 : 1;
    if (o.ui && !sh_ui_possible()) o.ui = 0;                /* a file, a pipe, a console without the sequences: report lines */
    o.label = model_label(argc, argv);
    if (!o.ui)
        printf("every report: speed | seed phrases tried so far, earlier runs included | probability covered,\n"
               "              of what the plan holds | time left; then the phrases of this run and the unit being searched\n");
    for (int i = 0; i < o.ngpu; i++) printf("  GPU %.100s\n", sh_gpu_name(o.gpu[i]));
    int rc = sh_run(&o);
    for (int i = 0; i < o.ngpu; i++) sh_gpu_close(o.gpu[i]);
    return rc;
}

/* ---------- check ---------- */
/* The line of `check` and `where` that tells how the phrase was read: head, the passphrase as a model would write it, tail.
 * A passphrase that does not fit beside the rest goes on a line of its own, shortened by whole characters (never in the
 * middle of one: it may be in any script), and what follows it is kept: no line is longer than the width. */
static size_t chars_of(const char *s) { size_t n = 0; for (; *s; s++) n += ((unsigned char)*s & 0xC0) != 0x80; return n; }

static void print_reading(const char *head, char *shown, const char *tail)
{
    size_t fixed = chars_of(tail) + 13;                     /* 13: passphrase "" */
    if (chars_of(head) + 2 + fixed + chars_of(shown) <= SH_WIDTH) { printf("%s; passphrase \"%s\"%s\n", head, shown, tail); return; }
    sh_fit(shown, SH_WIDTH > fixed + 8 ? SH_WIDTH - fixed : 8);
    printf("%s\npassphrase \"%s\"%s\n", head, shown, tail);
}

static int cmd_check(int argc, char **argv)
{
    const char *phrase = positional(argc, argv), *plan = opt(argc, argv, "--plan", NULL), *v;
    sh_targets tg = {0};
    sh_plan pl;
    char err[400], pass[SH_PASS_TYPED + 1] = "";
    size_t passlen = 0;
    static char modelplan[4096];
    int scheme = SH_BIP39, rounds = atoi(opt(argc, argv, "--rounds", "1"));
    static sh_model m;
    if ((v = opt(argc, argv, "--scheme", NULL))) {
        scheme = -1;
        for (int q = 0; q < SH_NSCHEMES; q++) if (!strcmp(v, sh_scheme_name[q])) scheme = q;
        if (scheme < 0 || scheme == SH_RAW) { fprintf(stderr, "--scheme: bip39, electrum2, electrum2-segwit, electrum1 or brain\n"); return 1; }
    }
    if (rounds < 1) { fprintf(stderr, "--rounds: 1 or more\n"); return 1; }
    if ((v = opt(argc, argv, "--wordlist", NULL)) && !sh_set_wordlist(v)) { fprintf(stderr, "unknown word list %s\n", v); return 1; }
    if ((v = opt(argc, argv, "--model", NULL))) {           /* the targets, the word list and every path of every plan of a model */
        sh_model_targets_instead(opt(argc, argv, "--target", NULL));
        if (!model_load(&m, find_model(v), err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
        tg = m.targets;
        size_t l = 0;
        for (int q = 0; q < m.nplan; q++) l += (size_t)snprintf(modelplan + l, l < sizeof modelplan ? sizeof modelplan - l : 0, "%s%s", q ? " " : "", m.plan[q].text);
    } else if ((v = opt(argc, argv, "--target", NULL)) && !sh_targets_add_list(&tg, v, err, sizeof err)) { fprintf(stderr, "--target: %s\n", err); return 1; }
    if (!phrase) { fprintf(stderr, "which phrase?\n"); return 1; }
    sh_phrase p;
    if (!sh_phrase_parse_why(&p, phrase, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    if (scheme == SH_ELECTRUM1 && (sh_wordlist_id() >= 0 || p.n != 12)) { fprintf(stderr, "electrum1: 12 words, with --wordlist electrum1\n"); return 1; }
    if (!plan) plan = modelplan[0] ? modelplan : scheme == SH_ELECTRUM1 ? "m/0/0-4 m/1/0-1" : "m/44'/0'/0'/0/0-2 m/0/0-3 m/0'/0/0 m/0'/0'/0' m/49'/0'/0'/0/0 m/84'/0'/0'/0/0 m";
    if (!sh_plan_parse(&pl, plan, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    if (!sh_targets_multisig_plan(&tg, &pl, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    char text[SH_MAXTEXT + 1];
    size_t len = sh_phrase_text(&p, text);
    text[len] = 0;
    char shown[700];
    if (!read_pass(argc, argv, pass, sizeof pass, &passlen)) return 1;
    sh_show(shown, sizeof shown, (const uint8_t *)pass, passlen);
    static const char *const elname[4] = { "none", "standard", "segwit", "two-factor" };
    char head[200], tail[80];
    snprintf(head, sizeof head, "%d words; BIP39 checksum %s; Electrum v2 version %s; scheme used: %s", p.n,
             sh_wordlist_id() >= 0 && sh_bip39_valid(&p) ? "valid" : "INVALID", sh_wordlist_id() == 0 ? elname[sh_electrum2_version(text, len)] : "none", sh_scheme_name[scheme]);
    snprintf(tail, sizeof tail, " (%zu bytes)", passlen);
    print_reading(head, shown, tail);
    printf("%-22s %-43s %s\n%-22s %-43s %s\n%-22s %s\n", "path", "1... (legacy)", "1... (uncompressed key)", "", "bc1q... (segwit)", "3... (segwit in P2SH)",
           "", "bc1p... (Taproot, BIP 86)");
    bool hit = sh_check_phrase(stdout, scheme, text, pass, passlen, &pl, &tg, rounds);
    if (tg.n) printf("%s\n", hit ? "MATCH with a target" : "no target among these addresses");
    sh_targets_free(&tg);
    return hit ? SH_RUN_FOUND : 0;
}

/* ---------- where ---------- */
static int cmd_where(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    const char *phrase = positional_n(argc, argv, 1);
    sh_phrase p;
    char why[200];
    if (!phrase) { fprintf(stderr, "usage: seedhunt where MODEL [--pass TEXT | --pass-file FILE] \"phrase\" (words of the list of the model)\n"); return 1; }
    if (!sh_phrase_parse_why(&p, phrase, why, sizeof why)) { fprintf(stderr, "%s\n", why); return 1; }
    char pass[SH_PASS_TYPED + 1] = "", text[SH_MAXTEXT + 1];
    size_t passlen = 0;
    if (!read_pass(argc, argv, pass, sizeof pass, &passlen)) return 1;
    size_t tl = sh_phrase_text(&p, text);
    text[tl] = 0;
    char shown[700];
    sh_show(shown, sizeof shown, (const uint8_t *)pass, passlen);
    char head[200], tail[80];
    snprintf(head, sizeof head, "%d words; BIP39 checksum %s; Electrum v2 %s; plan at %.0f seeds/s", p.n, sh_bip39_valid(&p) ? "valid" : "not valid",
             sh_wordlist_id() ? "no" : sh_electrum2_version(text, tl) == 1 ? "yes" : sh_electrum2_version(text, tl) == 2 ? "segwit" : "no", c.rate);
    snprintf(tail, sizeof tail, " (%zu bytes)", passlen);
    print_reading(head, shown, tail);
    enum { CAP = 64 };
    sh_where_hit hits[CAP];
    sh_where_rule *rules = sh_xcalloc((size_t)m.nrule, sizeof *rules);
    size_t n = sh_where(&m, &us, &p, (const uint8_t *)pass, passlen, hits, CAP, rules);
    if (n) {
        char t1[32], t2[32];
        fmt_time(hits[0].secs_before, t1);
        printf("IN THE PLAN: %zu unit%s; the first is reached after %s\n", n, S(n), t1);
        for (size_t i = 0; i < n; i++) {
            char d[400], line[512];
            sh_unit u;
            sh_unit_get(&m, &us, hits[i].unit, &u);
            sh_unit_describe(&m, &u, d, sizeof d);
            fmt_time(hits[i].secs_before, t1); fmt_time(u.secs, t2);
            snprintf(line, sizeof line, "  unit %zu | after %s | takes %s | P %.3g%% | %s", hits[i].unit + 1, t1, t2, 100 * u.prob, d);
            sh_fit(line, SH_WIDTH);
            puts(line);
        }
    } else printf("NOT IN THE PLAN\n");
    for (int r = 0; r < m.nrule; r++) {
        char line[512];
        bool hit = false;
        for (size_t i = 0; i < n && !hit; i++) hit = us.shell[us.u[hits[i].unit].shell].rule == (uint32_t)r;
        if (hit) continue;
        if (rules[r].in_model) snprintf(line, sizeof line, "  %-18s holds it, but later than the horizon of the plan (--horizon)", m.rule[r].name);
        else if (n) continue;                               /* found elsewhere: the rules that do not hold it are not news */
        else snprintf(line, sizeof line, "  %-18s no: %s", m.rule[r].name, rules[r].why);
        sh_fit(line, SH_WIDTH);
        puts(line);
    }
    free(rules);
    return n ? 0 : 3;
}

/* ---------- dump ---------- */
static void dump_emit(void *arg, const sh_phrase *p)
{
    char text[SH_MAXTEXT + 1];
    size_t len = sh_phrase_text(p, text);
    text[len] = 0;
    long *left = arg;
    if (sh_is_el2((int)left[1]) && sh_electrum2_version(text, len) != (left[1] == SH_ELECTRUM2 ? 1 : 2)) return;
    if (left[0] == 0) return;
    if (left[0] > 0) left[0]--;
    puts(text);
}

static int cmd_dump(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    long ui = atol(opt(argc, argv, "--unit", "1")) - 1;
    if (ui < 0 || (size_t)ui >= us.n) { fprintf(stderr, "no such unit\n"); return 1; }
    sh_ectx e;
    sh_unit u;
    sh_unit_get(&m, &us, (size_t)ui, &u);
    sh_ectx_init(&e, &m, &u);
    long st[2] = { atol(opt(argc, argv, "--limit", "-1")), e.scheme };
    uint64_t block = (uint64_t)atoll(opt(argc, argv, "--block", "1000003"));   /* an odd block size on purpose: the blocks must join without gaps */
    for (sh_u128 pos = 0; pos < e.total && st[0] != 0; pos += block) sh_enum_range(&e, pos, block, dump_emit, st);
    return 0;
}

/* ---------- ids: what the journal knows a unit by ---------- */
static int cmd_ids(int argc, char **argv)
{
    sh_model m; sh_units us; sh_costs c; int threads;
    if (!load(argc, argv, &m, &us, &c, &threads, false)) return 1;
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < us.n; i++) {
        sh_unit u;
        char d[900], line[80];                              /* a plan has millions of units: one write a line, no printf per byte */
        size_t l = 0;
        sh_unit_get(&m, &us, i, &u);
        sh_unit_describe(&m, &u, d, sizeof d);
        for (int j = 0; j < 16; j++) { line[l++] = hexd[u.id[j] >> 4]; line[l++] = hexd[u.id[j] & 15]; }
        if (u.has_id2) { line[l++] = ' '; for (int j = 0; j < 16; j++) { line[l++] = hexd[u.id2[j] >> 4]; line[l++] = hexd[u.id2[j] & 15]; } }
        line[l++] = ' ';
        fwrite(line, 1, l, stdout);
        fputs(d, stdout);
        putc('\n', stdout);
    }
    return 0;
}

#ifdef _WIN32
/* the arguments in UTF-8, from the wide command line: the ones the C library hands to main are in the code page of the
 * system, where a phrase in Spanish or Korean, or a passphrase in Cyrillic, is no longer what was typed */
static char **utf8_args(int *argc)
{
    int n = 0;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &n);
    if (!w || n < 1) return NULL;
    char **a = calloc((size_t)n + 1, sizeof *a);
    for (int i = 0; i < n; i++) {
        int l = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
        a[i] = malloc((size_t)(l > 0 ? l : 1));
        if (l <= 0 || WideCharToMultiByte(CP_UTF8, 0, w[i], -1, a[i], l, NULL, NULL) <= 0) a[i][0] = 0;
    }
    LocalFree(w);
    *argc = n;
    return a;
}
#endif

#ifdef _WIN32
/* Started by a double click in File Explorer: the console is this program's alone, and it closes with it before anything
 * can be read.  The program then says how it is used and waits for Enter before it ends.  From a terminal, or with its
 * output taken by another program, it never waits. */
static bool own_console(void)
{
    DWORD pids[2], mode;
    return GetConsoleProcessList(pids, 2) == 1 && GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode)
           && GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode);
}

static void wait_enter(void)
{
    fputs("\nPress Enter to close this window.", stdout);
    fflush(stdout);
    for (int c = getchar(); c != EOF && c != '\n'; c = getchar()) {}
}

static const char FROM_A_TERMINAL[] =
    "\nseedhunt is used from a terminal, where its commands are typed.  To open one in this folder: in File Explorer,\n"
    "click the address bar, type  cmd  and press Enter.  Then try\n"
    "\n"
    "    seedhunt run one-word-missing --journal none\n"
    "\n"
    "and read README.md for the rest.  In PowerShell, which Windows may open in place of cmd, the program is\n"
    "typed  .\\seedhunt  (on Linux  ./seedhunt).\n";
#endif

/* The whole program is built for BMI2 and ADX (the arithmetic of the curve uses mulx, adcx and adox): without them it
 * would stop at the first such instruction with no word of why. */
static bool cpu_ok(void)
{
    unsigned a, b, c, d;
    return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b >> 8 & 1) && (b >> 19 & 1);        /* BMI2, ADX */
}

/* ---------- selftest, generators, version ---------- */
static int cmd_selftest(int argc, char **argv)
{
    sh_gpu *g[8] = {0};
    int alt, n = open_gpus(opt(argc, argv, "--gpu", "auto"), 4096, true, g);
    n = add_cuda_twin(opt(argc, argv, "--gpu", "auto"), 4096, g, n, &alt);
    bool ok = selftest(n ? g[0] : NULL, true);
    for (int i = 1; i < n; i++) {                           /* the other devices: their PBKDF2 against the lanes */
        bool good = device_check(g[i]);
        printf("  GPU %.90s: %s\n", sh_gpu_name(g[i]), good ? "ok" : "FAILED");
        ok = ok && good;
    }
    for (int i = 0; i < n; i++) sh_gpu_close(g[i]);
    printf("%s\n", ok ? "selftest passed" : "SELFTEST FAILED");
    return ok ? 0 : 1;
}

static int cmd_gpus(int argc, char **argv) { (void)argc; (void)argv; sh_gpu_list(stdout); return 0; }

static int cmd_generators(int argc, char **argv)            /* the names a `generator` line of a model can use */
{
    (void)argc; (void)argv;
    for (int g = 0; g < sh_gen_count(); g++) {
        char line[400];
        snprintf(line, sizeof line, "%-22s %s", sh_gen_name(g), sh_gen_about(g));
        if (strlen(line) > SH_WIDTH) {                      /* a long description goes on a second line */
            size_t cut = SH_WIDTH;
            while (cut > 30 && line[cut] != ' ') cut--;
            printf("%.*s\n%-22s%s\n", (int)cut, line, "", line + cut);
        } else puts(line);
    }
    return 0;
}

/* The legal notice: a version derived from this program has to keep it (NOTICE, additional terms under section 7 of the AGPL). */
static int cmd_version(int argc, char **argv)
{
    (void)argc; (void)argv;
    puts("seedhunt " VERSION "\n"
         "Copyright (C) 2026 Leonardo Boulay\n"
         "License: GNU AGPL version 3 or later, with the additional terms of the NOTICE file (section 7 of the AGPL).\n"
         "This is free software: you may use, study, change and share it under those terms. There is NO WARRANTY.\n"
         "Source code and NOTICE: https://github.com/boulayo/seedhunt");
    return 0;
}

static const struct { const char *name; int (*run)(int argc, char **argv); } COMMANDS[] = {
    { "version", cmd_version }, { "--version", cmd_version }, { "-V", cmd_version },
    { "selftest", cmd_selftest }, { "gpus", cmd_gpus }, { "tune", cmd_tune }, { "plan", cmd_plan }, { "run", cmd_run },
    { "status", cmd_status }, { "where", cmd_where }, { "check", cmd_check }, { "bench", cmd_bench }, { "overlap", cmd_overlap },
    { "merge", cmd_merge }, { "generators", cmd_generators }, { "dump", cmd_dump }, { "ids", cmd_ids } };

int main(int argc, char **argv)
{
#ifdef _WIN32
    const bool alone = own_console();
    if (alone) atexit(wait_enter);
#endif
    if (!cpu_ok()) {                                        /* first of all: the rest of the program may use them anywhere */
        fputs("seedhunt needs a 64-bit x86 processor with the BMI2 and ADX instructions: Intel from the fifth generation of\n"
              "Core (Broadwell, 2014), AMD from Ryzen (2017).  This processor does not have them.\n", stderr);
        return 1;
    }
#ifdef _WIN32
    { char **a = utf8_args(&argc); if (a) argv = a; }
    SetConsoleOutputCP(CP_UTF8);                            /* passphrases are bytes, normally UTF-8: let the console show them as such */
    if (alone && argc < 2) { fputs(USAGE, stdout); fputs(FROM_A_TERMINAL, stdout); return 0; }
#endif
    bool help = argc < 2 || !strcmp(argv[1], "help") || !strcmp(argv[1], "--help") || !strcmp(argv[1], "-h");
    for (int i = 2; i < argc && !help; i++) {               /* only where a name is expected: `--pass -h` is a passphrase */
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) help = true;
        else if (!strncmp(argv[i], "--", 2) && strcmp(argv[i], "--pins")) i++;
    }
    if (help) { fputs(USAGE, stdout); return argc < 2; }
    int (*command)(int, char **) = NULL;
    for (size_t i = 0; i < sizeof COMMANDS / sizeof *COMMANDS; i++) if (!strcmp(argv[1], COMMANDS[i].name)) command = COMMANDS[i].run;
    if (!command) { fprintf(stderr, "unknown command %.60s (`seedhunt help` lists the commands)\n", argv[1]); return 1; }
    g_notes = !strcmp(argv[1], "ids") || !strcmp(argv[1], "dump") ? stderr : stdout;     /* their answer is a list for other programs */
#ifndef _WIN32
    setvbuf(stdout, NULL, _IOLBF, 0);
#else
    if (g_notes == stdout) setvbuf(stdout, NULL, _IONBF, 0);    /* Windows has no line buffering; the two long lists keep their buffer */
#endif
    if (!check_options(argc, argv)) return 1;
    sh_core_init();
    g_argv0 = argv[0];
    g_both_routes = !strcmp(opt(argc, argv, "--routes", "opencl"), "both");
    sh_gpu_set_local((size_t)atol(opt(argc, argv, "--gpu-local", "256")));
    sh_width = atoi(opt(argc, argv, "--width", "110"));
    return command(argc, argv);
}
