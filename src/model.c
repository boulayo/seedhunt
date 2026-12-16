/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* model.c - parser of the model file and generator of the units; see model.h and the README for the language. */
#include "model.h"
#include "ecmul8.h"
#include "weakgen.h"
#include <pzcore/hash.h>
#include <math.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------- small helpers ---------- */
long double sh_binom(int n, int k)
{
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    long double r = 1;
    for (int i = 1; i <= k; i++) r = r * (n - k + i) / i;
    return r;
}

static sh_u128 binom_u(int n, int k)
{
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    sh_u128 r = 1;
    for (int i = 1; i <= k; i++) r = r * (sh_u128)(n - k + i) / (sh_u128)i;      /* exact: r is C(n-k+i, i) at every step */
    return r;
}

static sh_u128 fact_u(int n) { sh_u128 r = 1; for (int i = 2; i <= n; i++) r *= (sh_u128)i; return r; }
static long double fact_l(int n) { long double r = 1; for (int i = 2; i <= n; i++) r *= i; return r; }

void sh_u128_str(sh_u128 v, char *out)
{
    char b[48]; int n = 0;
    if (!v) b[n++] = '0';
    while (v) { b[n++] = (char)('0' + (int)(v % 10)); v /= 10; }
    for (int i = 0; i < n; i++) out[i] = b[n - 1 - i];
    out[n] = 0;
}

void sh_costs_default(sh_costs *c)
{
    /* per seed on one thread: preparing it, and one BIP32 key with its address (8-lane k*G where the CPU has IFMA) */
    c->rate = 75000; c->t_enum = 6e-8; c->t_enum_electrum = 1.2e-7; c->t_seed = 3e-6; c->t_key = sh_core_ec8_ready() ? 1.1e-6 : 1.1e-5; c->threads = 12;
    c->horizon = 20 * 365.0 * 86400;
}

/* ---------- parser ---------- */
typedef struct {
    sh_model *m;
    FILE *f;
    const char *path;
    int line;
    char *err; size_t errcap;
    char buf[65536];
    char *tok[8192]; int ntok; bool quoted[8192];
    bool fatal;
    char dir[512];                                         /* folder of the model: files it names are looked up there */
    struct { FILE *f; char path[600]; int line; } up[8]; int nup;       /* the files that included the one being read */
    char inc[600];                                         /* name of the included file being read (path points here) */
    struct { char name[SH_NAME]; char *text; bool used; } *def; int ndef;     /* `define`: lines kept under a name */
    const char *play[8]; int nplay;                        /* `insert`: the definitions being read back, innermost last */
    struct { char name[SH_NAME]; char val[48]; bool used; } *var; int nvar;   /* `let`: named numbers, written $name */
    char sub[65536]; size_t nsub;                          /* the words of the line in which a $name was replaced */
} parser;

/* a SHA-256 fed in pieces, for the digest of the files a model reads */
typedef struct { uint32_t st[8]; uint8_t buf[64]; size_t n; uint64_t len; } sha_stream;
static void ss_init(sha_stream *h)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(h->st, iv, sizeof iv); h->n = 0; h->len = 0;
}
static void ss_block(sha_stream *h)
{
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)h->buf[4 * i] << 24 | (uint32_t)h->buf[4 * i + 1] << 16 | (uint32_t)h->buf[4 * i + 2] << 8 | h->buf[4 * i + 3];
    pz_sha256_compress(h->st, w);
    h->n = 0;
}
static void ss_add(sha_stream *h, const uint8_t *d, size_t n)
{
    h->len += n;
    while (n) { size_t t = 64 - h->n < n ? 64 - h->n : n; memcpy(h->buf + h->n, d, t); h->n += t; d += t; n -= t; if (h->n == 64) ss_block(h); }
}
static void ss_end(sha_stream *h, uint8_t out[32])
{
    uint64_t bits = h->len * 8;
    uint8_t pad = 0x80, z = 0;
    ss_add(h, &pad, 1);
    while (h->n != 56) ss_add(h, &z, 1);
    for (int i = 7; i >= 0; i--) { uint8_t b = (uint8_t)(bits >> (8 * i)); ss_add(h, &b, 1); }
    for (int i = 0; i < 8; i++) { out[4 * i] = (uint8_t)(h->st[i] >> 24); out[4 * i + 1] = (uint8_t)(h->st[i] >> 16); out[4 * i + 2] = (uint8_t)(h->st[i] >> 8); out[4 * i + 3] = (uint8_t)h->st[i]; }
}

/* opens a file the model reads, and adds its content to the digest of the model's sources (source = SHA-256(source || SHA-256(file))) */
static FILE *mopen(sh_model *m, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    sha_stream h;
    ss_init(&h);
    static _Thread_local uint8_t buf[65536];
    uint8_t d[64];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) ss_add(&h, buf, n);
    memcpy(d, m->source, 32);
    ss_end(&h, d + 32);
    pz_sha256(d, 64, m->source);
    rewind(f);
    if (fread(buf, 1, 3, f) != 3 || memcmp(buf, "\xEF\xBB\xBF", 3)) rewind(f);     /* a byte-order mark (Notepad, PowerShell) is not text */
    return f;
}

static bool fail(parser *p, const char *fmt, ...)
{
    va_list ap;
    if (p->fatal) return false;                             /* keep the first, more precise message */
    int n = snprintf(p->err, p->errcap, "%s:%d: ", p->path, p->line);
    va_start(ap, fmt);
    vsnprintf(p->err + n, p->errcap - (size_t)n, fmt, ap);
    va_end(ap);
    return false;
}

/* next non-empty line split into tokens; "quoted strings" keep their spaces and understand \" \\ \xHH */
static void setname(char *dst, const char *src) { snprintf(dst, SH_NAME, "%s", src); }

/* the value of a sum or product of numbers: tokens [a, ntok) as  number [op number ...], op one of + - * /, left to right */
static bool evaluate(parser *p, int a, double *out)
{
    double v = 0;
    for (int i = a; i < p->ntok; i += 2) {
        char *e, op = i == a ? '+' : p->tok[i - 1][0];
        double x = strtod(p->tok[i], &e);
        if (e == p->tok[i] || *e) return fail(p, "\"%s\" is not a number", p->tok[i]);
        if (i > a && (strlen(p->tok[i - 1]) != 1 || !strchr("+-*/", op))) return fail(p, "\"%s\" is not one of + - * /", p->tok[i - 1]);
        v = op == '+' ? v + x : op == '-' ? v - x : op == '*' ? v * x : v / x;
    }
    if ((p->ntok - a) % 2 == 0 || !isfinite(v)) return fail(p, "usage: let <name> <number> [+|-|*|/ <number> ...]");
    *out = v;
    return true;
}

/* replaces every $name in the unquoted words of the line (not in the name a `let` defines) */
static bool substitute(parser *p)
{
    p->nsub = 0;
    for (int i = 0; i < p->ntok; i++) {
        if (p->quoted[i] || !strchr(p->tok[i], '$') || (i == 1 && !strcmp(p->tok[0], "let"))) continue;
        char *out = p->sub + p->nsub;
        size_t n = 0, room = sizeof p->sub - p->nsub;
        for (const char *t = p->tok[i]; *t; ) {
            if (*t != '$') { if (n + 2 > room) return fail(p, "line too long after the $names are replaced"); out[n++] = *t++; continue; }
            size_t l = 0;
            while (isalnum((unsigned char)t[1 + l]) || t[1 + l] == '_') l++;
            int v = 0;
            while (v < p->nvar && (strlen(p->var[v].name) != l || strncmp(p->var[v].name, t + 1, l))) v++;
            if (!l || v == p->nvar) { fail(p, "%.*s is not defined (let %.*s <number>)", (int)l + 1, t, (int)l, t + 1); p->fatal = true; return false; }
            size_t vl = strlen(p->var[v].val);
            if (n + vl + 2 > room) return fail(p, "line too long after the $names are replaced");
            memcpy(out + n, p->var[v].val, vl); n += vl; t += 1 + l;
            p->var[v].used = true;
        }
        out[n] = 0;
        p->tok[i] = out; p->nsub += n + 1;
    }
    return true;
}

static bool next_line(parser *p)
{
    for (;;) {
        if (p->nplay) {                                     /* a definition being read back */
            const char *s = p->play[p->nplay - 1];
            if (!*s) { p->nplay--; continue; }
            const char *e = strchr(s, '\n');
            size_t l = e ? (size_t)(e - s) + 1 : strlen(s);
            memcpy(p->buf, s, l); p->buf[l] = 0;
            p->play[p->nplay - 1] = s + l;
        } else if (!fgets(p->buf, sizeof p->buf, p->f)) {
            if (!p->nup) break;
            fclose(p->f);                                   /* the end of an included file: back to the one that named it */
            p->nup--;
            p->f = p->up[p->nup].f; p->line = p->up[p->nup].line;
            snprintf(p->inc, sizeof p->inc, "%s", p->up[p->nup].path);
            continue;
        } else p->line++;
        p->ntok = 0;
        char *s = p->buf;
        size_t ll = strlen(p->buf);
        if (ll == sizeof p->buf - 1 && p->buf[ll - 1] != '\n') { fail(p, "line too long (max %zu characters): split it", sizeof p->buf - 2); p->fatal = true; return false; }
        for (;;) {
            while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
            if (!*s || *s == '#') break;
            if (p->ntok >= 8192) { fail(p, "too many words on one line (max 8192): split it"); p->fatal = true; return false; }
            if (*s == '"') {
                char *d = ++s, *start = d;
                while (*s && *s != '"') {
                    if (*s == '\\' && s[1] == 'x' && s[2] && s[3]) { char h[3] = { s[2], s[3], 0 }; *d++ = (char)strtol(h, NULL, 16); s += 4; }
                    else if (*s == '\\' && s[1]) { *d++ = s[1]; s += 2; }
                    else *d++ = *s++;
                }
                if (*s == '"') s++;
                *d = 0;
                p->quoted[p->ntok] = true; p->tok[p->ntok++] = start;
            } else {
                char *start = s;
                while (*s && *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') s++;
                if (*s) *s++ = 0;
                p->quoted[p->ntok] = false; p->tok[p->ntok++] = start;
            }
        }
        static const char *const naming[] = { "define", "let", "list", "plan", "orders", "passes", "schemes", "group", "rule", "void" };
        for (size_t i = 0; p->ntok > 1 && !p->quoted[0] && i < sizeof naming / sizeof *naming; i++)      /* cut short, two names could become one */
            if (!strcmp(p->tok[0], naming[i]) && strlen(p->tok[1]) >= SH_NAME) { fail(p, "the name of a %s is at most %d characters", naming[i], SH_NAME - 1); p->fatal = true; return false; }
        if (p->ntok && !p->quoted[0] && !strcmp(p->tok[0], "define")) {           /* define NAME ... end define: lines kept for `insert` */
            if (p->ntok != 2 || p->nplay) { fail(p, p->nplay ? "a definition cannot hold another" : "usage: define <name>  ...lines...  end define"); p->fatal = true; return false; }
            for (int i = 0; i < p->ndef; i++) if (!strcmp(p->def[i].name, p->tok[1])) { fail(p, "%s is defined twice", p->tok[1]); p->fatal = true; return false; }
            p->def = realloc(p->def, (size_t)(p->ndef + 1) * sizeof *p->def);
            setname(p->def[p->ndef].name, p->tok[1]); p->def[p->ndef].used = false;
            size_t len = 0, cap = 4096;
            char *text = malloc(cap);
            int first = p->line;
            bool closed = false;
            while (fgets(p->buf, sizeof p->buf, p->f)) {
                p->line++;
                char a[16] = "", b[16] = "", c[2] = "";
                if (sscanf(p->buf, " %15s %15s %1s", a, b, c) == 2 && !strcmp(a, "end") && !strcmp(b, "define")) { closed = true; break; }
                size_t l = strlen(p->buf);
                if (l == sizeof p->buf - 1 && p->buf[l - 1] != '\n') { free(text); fail(p, "line too long (max %zu characters): split it", sizeof p->buf - 2); p->fatal = true; return false; }
                if (len + l + 2 > cap) text = realloc(text, cap = 2 * (len + l + 2));
                memcpy(text + len, p->buf, l); len += l;
                if (!l || p->buf[l - 1] != '\n') text[len++] = '\n';
            }
            text[len] = 0;
            p->def[p->ndef++].text = text;
            if (!closed) { p->line = first; fail(p, "define %s has no `end define`", p->def[p->ndef - 1].name); p->fatal = true; return false; }
            continue;
        }
        if (p->ntok && !p->quoted[0] && !strcmp(p->tok[0], "insert")) {           /* insert NAME: the lines of a definition, as if written here */
            int d = 0;
            while (p->ntok == 2 && d < p->ndef && strcmp(p->def[d].name, p->tok[1])) d++;
            if (p->ntok != 2 || d == p->ndef) { fail(p, p->ntok == 2 ? "insert: there is no `define %s` before this line" : "usage: insert <name>", p->ntok == 2 ? p->tok[1] : ""); p->fatal = true; return false; }
            if (p->nplay >= 8) { fail(p, "insert: more than 8 definitions inside one another (does %s insert itself?)", p->tok[1]); p->fatal = true; return false; }
            p->def[d].used = true;
            p->play[p->nplay++] = p->def[d].text;
            continue;
        }
        if (p->ntok && !substitute(p)) { p->fatal = true; return false; }
        if (p->ntok && !p->quoted[0] && !strcmp(p->tok[0], "let")) {              /* let NAME number [op number ...]: a number to write as $NAME */
            double v = 0;
            if (p->ntok < 3 || !evaluate(p, 2, &v)) { if (p->ntok < 3) fail(p, "usage: let <name> <number> [+|-|*|/ <number> ...]"); p->fatal = true; return false; }
            int i = 0;
            while (i < p->nvar && strcmp(p->var[i].name, p->tok[1])) i++;
            if (i == p->nvar) { p->var = realloc(p->var, (size_t)(p->nvar + 1) * sizeof *p->var); setname(p->var[p->nvar].name, p->tok[1]); p->var[p->nvar++].used = false; }
            snprintf(p->var[i].val, sizeof p->var[i].val, "%.12g", v);
            continue;
        }
        if (p->ntok == 2 && !p->quoted[0] && !strcmp(p->tok[0], "include")) {      /* include "file": its lines are read as if they were here */
            if (p->nplay) { fail(p, "include cannot stand inside a definition"); p->fatal = true; return false; }
            char path[600];
            bool abs = p->tok[1][0] == '/' || p->tok[1][0] == '\\' || (p->tok[1][0] && p->tok[1][1] == ':');
            snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[1]);
            if (p->nup >= 8) { fail(p, "include: more than 8 files inside one another"); p->fatal = true; return false; }
            FILE *f = mopen(p->m, path);
            if (!f) { fail(p, "cannot open the included file %s", path); p->fatal = true; return false; }
            p->up[p->nup].f = p->f; p->up[p->nup].line = p->line; snprintf(p->up[p->nup].path, sizeof p->up[p->nup].path, "%s", p->path);
            p->nup++;
            p->f = f; p->line = 0;
            snprintf(p->inc, sizeof p->inc, "%s", path);
            p->path = p->inc;
            continue;
        }
        if (p->ntok) return true;
    }
    return false;
}

static void *grow(void *ptr, int n, size_t size) { return realloc(ptr, (size_t)(n + 1) * size); }

static int find_list(const sh_model *m, const char *name) { for (int i = 0; i < m->nlist; i++) if (!strcmp(m->list[i].name, name)) return i; return -1; }
static int find_plan(const sh_model *m, const char *name) { for (int i = 0; i < m->nplan; i++) if (!strcmp(m->plan[i].name, name)) return i; return -1; }
static int find_orders(const sh_model *m, const char *name) { for (int i = 0; i < m->norders; i++) if (!strcmp(m->orders[i].name, name)) return i; return -1; }
static int find_passes(const sh_model *m, const char *name) { for (int i = 0; i < m->npasses; i++) if (!strcmp(m->passes[i].name, name)) return i; return -1; }
static int find_schemes(const sh_model *m, const char *name) { for (int i = 0; i < m->nschemes; i++) if (!strcmp(m->schemes[i].name, name)) return i; return -1; }

/* ---- words chosen by their form ----
 * Where words are listed, a token may stand for many of them:
 *   s*  *ing  b?t*  ?????     the words that fit: * any letters (none too), ? one letter; a bare * is every word
 *   ~word  ~~word             the words one (two) typing mistakes away from `word`: a letter changed, missing or added;
 *                             `word` itself too when it is of the list, and it need not be
 *   -word  -@list  -s*        takes away from what the line has gathered so far (`* -@known`: every word but those)
 * A phrase whose initials spell something, words of four letters, a word copied wrong: no list has to be typed. */
static bool glob_ok(const char *g, const char *w)
{
    if (!*g) return !*w;
    if (*g == '*') { for (;; w++) { if (glob_ok(g + 1, w)) return true; if (!*w) return false; } }
    if (!*w) return false;
    char c = *g >= 'A' && *g <= 'Z' ? (char)(*g + 32) : *g;
    return (c == '?' || c == *w) && glob_ok(g + 1, w + 1);
}

static int edit_dist(const char *a, const char *b)
{
    int la = (int)strlen(a), lb = (int)strlen(b), row[48], prev, t;
    if (la > 40 || lb > 40) return 99;
    for (int j = 0; j <= lb; j++) row[j] = j;
    for (int i = 1; i <= la; i++) {
        prev = row[0]; row[0] = i;
        for (int j = 1; j <= lb; j++) {
            t = row[j];
            int c = prev + (a[i - 1] != b[j - 1]);
            if (row[j] + 1 < c) c = row[j] + 1;
            if (row[j - 1] + 1 < c) c = row[j - 1] + 1;
            row[j] = c; prev = t;
        }
    }
    return row[lb];
}

static bool is_selector(const char *t) { return t[0] == '~' || strchr(t, '*') || strchr(t, '?'); }

/* hit[i] = 1 for the words the selector stands for; returns how many */
static int selector_words(const char *t, uint8_t *hit)
{
    int nw = sh_nwords(), n = 0, d = 0;
    memset(hit, 0, (size_t)nw);
    if (t[0] == '~') {
        while (*t == '~') { t++; d++; }
        char lo[48];
        size_t l = strlen(t);
        if (!l || l > 40 || d > 2) return 0;
        for (size_t i = 0; i <= l; i++) lo[i] = t[i] >= 'A' && t[i] <= 'Z' ? (char)(t[i] + 32) : t[i];
        for (int i = 0; i < nw; i++) if (edit_dist(lo, sh_word(i)) <= d) { hit[i] = 1; n++; }
        return n;
    }
    for (int i = 0; i < nw; i++) if (glob_ok(t, sh_word(i))) { hit[i] = 1; n++; }
    return n;
}

/* tokens [a, ntok) -> words; "@name" expands a list, a selector the words of its form, "-x" takes away.  Returns the count or -1. */
static int words_of(parser *p, int a, uint16_t **out)
{
    int n = 0, cap = 64, nw = sh_nwords();
    uint16_t *w = malloc((size_t)cap * sizeof *w);
    uint8_t *hit = malloc((size_t)nw);
    for (int i = a; i < p->ntok; i++) {
        const char *t = p->tok[i];
        bool minus = t[0] == '-' && t[1];
        if (minus) t++;
        if (minus || is_selector(t)) {                      /* many words at once: those already there are not an error */
            if (t[0] == '@') {
                int l = find_list(p->m, t + 1);
                if (l < 0) { free(w); free(hit); fail(p, "unknown list %s", t); return -1; }
                p->m->list[l].used = true;
                memset(hit, 0, (size_t)nw);
                for (int j = 0; j < p->m->list[l].n; j++) hit[p->m->list[l].w[j]] = 1;
            } else if (is_selector(t)) {
                if (!selector_words(t, hit) && !minus) { free(w); free(hit); fail(p, "no word of the list fits %s", t); return -1; }
            } else {
                int x = sh_word_index(t);
                if (x < 0) { free(w); free(hit); fail(p, "\"%s\" is not a BIP39 word", t); return -1; }
                memset(hit, 0, (size_t)nw); hit[x] = 1;
            }
            if (minus) { int k = 0; for (int j = 0; j < n; j++) if (!hit[w[j]]) w[k++] = w[j]; n = k; continue; }
            for (int j = 0; j < n; j++) hit[w[j]] = 0;
            for (int x = 0; x < nw; x++) if (hit[x]) { if (n == cap) w = realloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = (uint16_t)x; }
            continue;
        }
        if (t[0] == '@') {
            int l = find_list(p->m, t + 1);
            if (l < 0) { free(w); free(hit); fail(p, "unknown list %s", t); return -1; }
            p->m->list[l].used = true;
            for (int j = 0; j < p->m->list[l].n; j++) { if (n == cap) w = realloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = p->m->list[l].w[j]; }
        } else {
            int x = sh_word_index(t);
            if (x < 0) { free(w); free(hit); fail(p, "\"%s\" is not a BIP39 word", t); return -1; }
            if (n == cap) w = realloc(w, (size_t)(cap *= 2) * sizeof *w);
            w[n++] = (uint16_t)x;
        }
    }
    free(hit);
    for (int i = 0; i < n; i++)
        for (int j = 0; j < i; j++)
            if (w[i] == w[j]) { fail(p, "word \"%s\" appears twice", sh_word(w[i])); free(w); return -1; }
    *out = w;
    return n;
}

static bool number(parser *p, const char *t, double *v)
{
    char *e;
    *v = strtod(t, &e);
    if (e == t || *e || !(*v >= 0) || !isfinite(*v)) return fail(p, "\"%s\" is not a non-negative number", t);
    return true;
}

static bool parse_orders(parser *p)
{
    sh_model *m = p->m;
    if (p->ntok != 2 && !(p->ntok == 4 && !strcmp(p->tok[2], "like"))) return fail(p, "usage: orders <name> [like <other orders>]");
    if (find_orders(m, p->tok[1]) >= 0) return fail(p, "orders %s is defined twice", p->tok[1]);
    int like = p->ntok == 4 ? find_orders(m, p->tok[3]) : -1;
    if (p->ntok == 4 && like < 0) return fail(p, "orders %s: there is no orders block \"%s\" before this line", p->tok[1], p->tok[3]);
    m->orders = grow(m->orders, m->norders, sizeof *m->orders);
    sh_orders *os = &m->orders[m->norders];
    memset(os, 0, sizeof *os);
    if (like >= 0) { *os = m->orders[like]; m->orders[like].used = true; os->used = false; }   /* a copy: the lines that follow change it or add to it */
    setname(os->name, p->tok[1]);
    sh_order *cur = os->n ? &os->o[os->n - 1] : NULL;       /* `minpins` right after `like` is for the last option copied */
    bool explicit_case = false;
    while (next_line(p)) {
        const char *k = p->tok[0];
        if (!strcmp(k, "end")) {
            for (int i = 0; i < os->n; i++) {
                double cw = 0;
                for (int c = 0; c < os->o[i].ncase; c++) cw += os->o[i].casew[c];
                if (os->o[i].kind == SH_ORD_FREE && os->o[i].ncase && !(cw > 0)) return fail(p, "the cases of a `free` option have no weight");
            }
            m->norders++;
            return os->n ? true : fail(p, "empty orders block");
        }
        if (!strcmp(k, "case")) {                           /* a hidden alternative: the pins that follow hold with these probabilities in it */
            if (!cur || cur->kind != SH_ORD_FREE) return fail(p, "case must follow a `free` line");
            if (cur->ncase >= SH_MAXCASE) return fail(p, "too many cases (max %d)", SH_MAXCASE);
            if (!explicit_case && cur->nsw) return fail(p, "put the first `case` line before the pins");
            if (!explicit_case) cur->ncase = 0;
            explicit_case = true;
            if (p->ntok != 2 || !number(p, p->tok[1], &cur->casew[cur->ncase])) return fail(p, "usage: case <weight>");
            cur->ncase++;
            continue;
        }
        if (!strcmp(k, "cases")) {                          /* other weights for the cases of the `free` options copied with `like` */
            if (like < 0) return fail(p, "cases is for a block made with `like`: it gives the cases of the copied options other weights");
            if (p->ntok < 2 || p->ntok - 1 > SH_MAXCASE) return fail(p, "usage: cases <weight> [<weight> ...]");
            double cw[SH_MAXCASE];
            int hit = 0;
            for (int i = 1; i < p->ntok; i++) if (!number(p, p->tok[i], &cw[i - 1])) return false;
            for (int i = 0; i < os->n; i++)
                if (os->o[i].kind == SH_ORD_FREE && os->o[i].ncase == p->ntok - 1 && os->o[i].ncase > 1) { memcpy(os->o[i].casew, cw, sizeof(double) * (size_t)(p->ntok - 1)); hit++; }
            if (!hit) return fail(p, "cases: no `free` option of the block has %d cases", p->ntok - 1);
            continue;
        }
        if (!strcmp(k, "minpins")) {                        /* the reading holds only with at least this many pinned positions */
            if (!cur || cur->kind != SH_ORD_FREE) return fail(p, "minpins must follow a `free` line");
            if (p->ntok != 2 || (cur->minpins = atoi(p->tok[1])) < 0 || cur->minpins > SH_MAXW) return fail(p, "usage: minpins <number>");
            continue;
        }
        if (!strcmp(k, "pin")) {
            if (!cur || cur->kind != SH_ORD_FREE) return fail(p, "pin must follow a `free` line");
            if (p->ntok < 3 || p->ntok > 2 + SH_MAXPINW) return fail(p, "usage: pin <probability> word@position [word@position ...]");
            if (cur->ncase == 0) { cur->ncase = 1; cur->casew[0] = 1; }
            sh_switch t;
            memset(&t, 0, sizeof t);
            double prob;
            if (!number(p, p->tok[1], &prob)) return false;
            if (prob >= 1) return fail(p, "a pin probability must be below 1");
            for (int i = 2; i < p->ntok; i++) {
                char *at = strchr(p->tok[i], '@');
                if (!at) return fail(p, "expected word@position, got %s", p->tok[i]);
                *at = 0;
                int w = sh_word_index(p->tok[i]), pos = atoi(at + 1);
                if (w < 0) return fail(p, "\"%s\" is not a BIP39 word", p->tok[i]);
                if (pos < 1 || pos > SH_MAXW) return fail(p, "bad position %s", at + 1);
                t.word[t.n] = (uint16_t)w; t.pos[t.n++] = (uint8_t)(pos - 1);
            }
            int si = 0;                                      /* the same pins in another case are the same switch */
            while (si < cur->nsw && (cur->sw[si].n != t.n || memcmp(cur->sw[si].word, t.word, sizeof t.word) || memcmp(cur->sw[si].pos, t.pos, sizeof t.pos))) si++;
            if (si == cur->nsw) {
                if (cur->nsw >= SH_MAXPIN) return fail(p, "too many pins (max %d)", SH_MAXPIN);
                cur->sw[cur->nsw++] = t;
            }
            cur->sw[si].p[cur->ncase - 1] = prob;
            continue;
        }
        if (os->n >= SH_MAXORD) return fail(p, "too many order options");
        cur = &os->o[os->n];
        memset(cur, 0, sizeof *cur);
        explicit_case = false;
        if (p->ntok < 2 || !number(p, p->tok[1], &cur->w)) return fail(p, "usage: free|seq|chain|follow|together|template|skip <weight> ...");
        if (!strcmp(k, "free")) cur->kind = SH_ORD_FREE;
        else if (!strcmp(k, "seq")) {
            cur->kind = SH_ORD_SEQ;
            if (p->ntok < 3 || p->tok[2][0] != '@' || (cur->list = find_list(m, p->tok[2] + 1)) < 0) return fail(p, "usage: seq <weight> @list [rot] [rev]");
            m->list[cur->list].used = true;
            for (int i = 3; i < p->ntok; i++) {
                if (!strcmp(p->tok[i], "rot")) cur->rot = true;
                else if (!strcmp(p->tok[i], "rev")) cur->rev = true;
                else return fail(p, "unknown seq option %s", p->tok[i]);
            }
        } else if (!strcmp(k, "template")) {                /* the phrase with its known words in place and ? where a word is open */
            cur->kind = SH_ORD_TEMPLATE;
            if (p->ntok < 3 || p->ntok - 2 > SH_MAXW) return fail(p, "usage: template <weight> word ? word ... (one entry per position)");
            for (int i = 2; i < p->ntok; i++) {
                int w = strcmp(p->tok[i], "?") ? sh_word_index(p->tok[i]) : -1;
                if (w < 0 && strcmp(p->tok[i], "?")) return fail(p, "\"%s\" is not a BIP39 word", p->tok[i]);
                for (int j = 0; j < cur->ntpl; j++) if (w >= 0 && cur->tpl[j] == w) return fail(p, "template: \"%s\" twice", p->tok[i]);
                cur->tpl[cur->ntpl++] = (int16_t)w;
            }
        } else if (!strcmp(k, "skip")) {                    /* order hypotheses left out of the reading: they take their share, nothing is searched */
            cur->kind = SH_ORD_SKIP;
            if (p->ntok != 2) return fail(p, "usage: skip <weight>");
        } else if (!strcmp(k, "follow") || !strcmp(k, "together")) {   /* the picked words that are in one of these lists keep its order */
            cur->kind = k[0] == 'f' ? SH_ORD_FOLLOW : SH_ORD_TOGETHER;         /* together: and they stand next to each other */
            if (p->ntok < 3 || p->ntok > 2 + SH_MAXCHAIN) return fail(p, "usage: %s <weight> @list [@list ...]", k);
            uint8_t in[2048] = {0};
            for (int i = 2; i < p->ntok; i++) {
                int l = p->tok[i][0] == '@' ? find_list(m, p->tok[i] + 1) : -1;
                if (l < 0) return fail(p, "unknown list %s", p->tok[i]);
                m->list[l].used = true;
                for (int j = 0; j < m->list[l].n; j++) {
                    if (in[m->list[l].w[j]]) return fail(p, "%s: word \"%s\" is in two of the lists", k, sh_word(m->list[l].w[j]));
                    in[m->list[l].w[j]] = 1;
                }
                cur->fl[cur->nfl++] = l;
            }
        } else if (!strcmp(k, "chain")) {
            cur->kind = SH_ORD_CHAIN;
            if (p->ntok < 3 || p->ntok > 2 + SH_MAXCHAIN) return fail(p, "usage: chain <weight> a>b>c [d>e ...]");
            for (int i = 2; i < p->ntok; i++) {
                int c = cur->nchain++;
                cur->chain[c].n = 0;
                for (char *t = strtok(p->tok[i], ">"); t; t = strtok(NULL, ">")) {
                    int w = sh_word_index(t);
                    if (w < 0) return fail(p, "\"%s\" is not a BIP39 word", t);
                    if (cur->chain[c].n >= SH_MAXW) return fail(p, "chain too long");
                    cur->chain[c].w[cur->chain[c].n++] = (uint16_t)w;
                }
                if (cur->chain[c].n < 2) return fail(p, "a chain needs at least two words");
            }
        } else return fail(p, "unknown order option %s", k);
        os->n++;
    }
    return fail(p, "orders block without end");
}

static sh_pass *pass_new(sh_passes *ps)
{
    if (ps->n == ps->cap) ps->p = realloc(ps->p, (size_t)(ps->cap = ps->cap ? 2 * ps->cap : 32) * sizeof *ps->p);
    memset(&ps->p[ps->n], 0, sizeof *ps->p);
    return &ps->p[ps->n++];
}

/* ---------- generated passphrases: masks and combinations of lists ---------- */
size_t sh_pass_form(const sh_pass *p, uint64_t v, uint8_t *out)
{
    const sh_passgen *g = p->gen;
    if (!g) { memcpy(out, p->text, (size_t)(p->len > 0 ? p->len : 0)); return (size_t)(p->len > 0 ? p->len : 0); }
    size_t n = 0;
    if (g->kind == SH_PG_MASK) {
        for (int i = g->npos - 1; i >= 0; i--) { out[i] = (uint8_t)g->set[i][v % (uint64_t)g->setlen[i]]; v /= (uint64_t)g->setlen[i]; }
        return (size_t)g->npos;
    }
    uint64_t idx[SH_PG_MAXLIST];
    for (int i = g->nlist - 1; i >= 0; i--) { idx[i] = v % (uint64_t)g->nline[i]; v /= (uint64_t)g->nline[i]; }
    for (int i = 0; i < g->nlist; i++) {
        if (i) { memcpy(out + n, g->sep, (size_t)g->seplen); n += (size_t)g->seplen; }
        memcpy(out + n, g->line[i][idx[i]], g->llen[i][idx[i]]); n += g->llen[i][idx[i]];
    }
    return n;
}

/* combine: list i onwards against s; every split is tried (a line may be the start of another) */
static bool comb_find(const sh_passgen *g, int i, const uint8_t *s, size_t len, uint64_t *v)
{
    if (i == g->nlist) { *v = 0; return len == 0; }
    if (i > 0) {
        if (len < (size_t)g->seplen || memcmp(s, g->sep, (size_t)g->seplen)) return false;
        s += g->seplen; len -= (size_t)g->seplen;
    }
    uint64_t mul = 1, vr;
    for (int q = i + 1; q < g->nlist; q++) mul *= (uint64_t)g->nline[q];
    for (int j = 0; j < g->nline[i]; j++) {
        size_t l = g->llen[i][j];
        if (l <= len && !memcmp(s, g->line[i][j], l) && comb_find(g, i + 1, s + l, len - l, &vr)) { *v = (uint64_t)j * mul + vr; return true; }
    }
    return false;
}

bool sh_pass_find(const sh_pass *p, const uint8_t *pass, size_t len, uint64_t *v)
{
    const sh_passgen *g = p->gen;
    *v = 0;
    if (!g) return p->len >= 0 && (size_t)p->len == len && !memcmp(p->text, pass, len);
    if (g->kind == SH_PG_MASK) {
        if (len != (size_t)g->npos) return false;
        uint64_t x = 0;
        for (int i = 0; i < g->npos; i++) {
            const char *c = memchr(g->set[i], pass[i], (size_t)g->setlen[i]);
            if (!c) return false;
            x = x * (uint64_t)g->setlen[i] + (uint64_t)(c - g->set[i]);
        }
        *v = x;
        return true;
    }
    return comb_find(g, 0, pass, len, v);
}

/* the bytes of one position of a mask: ?l ?u ?d ?s ?a ?h ?H, ?? for a question mark, [..] a set (with ranges a-z), else the byte */
static int mask_pos(const char *s, int *used, char *set)
{
    static const char sp[] = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    int n = 0;
    if (s[0] == '?') {
        *used = 2;
        switch (s[1]) {
        case 'l': for (char c = 'a'; c <= 'z'; c++) set[n++] = c; return n;
        case 'u': for (char c = 'A'; c <= 'Z'; c++) set[n++] = c; return n;
        case 'd': for (char c = '0'; c <= '9'; c++) set[n++] = c; return n;
        case 'h': for (char c = '0'; c <= '9'; c++) set[n++] = c; for (char c = 'a'; c <= 'f'; c++) set[n++] = c; return n;
        case 'H': for (char c = '0'; c <= '9'; c++) set[n++] = c; for (char c = 'A'; c <= 'F'; c++) set[n++] = c; return n;
        case 's': memcpy(set, sp, sizeof sp - 1); return (int)sizeof sp - 1;
        case 'a':
            for (char c = 'a'; c <= 'z'; c++) set[n++] = c;
            for (char c = 'A'; c <= 'Z'; c++) set[n++] = c;
            for (char c = '0'; c <= '9'; c++) set[n++] = c;
            memcpy(set + n, sp, sizeof sp - 1);
            return n + (int)sizeof sp - 1;
        case '?': set[0] = '?'; return 1;
        }
        return -1;
    }
    if (s[0] == '[') {
        int i = 1;
        bool seen[256] = {0};
        while (s[i] && s[i] != ']') {
            unsigned char a = (unsigned char)s[i], b = a;
            if (s[i] == '\\' && s[i + 1]) { a = b = (unsigned char)s[i + 1]; i += 2; }
            else if (s[i + 1] == '-' && s[i + 2] && s[i + 2] != ']') { b = (unsigned char)s[i + 2]; i += 3; }
            else i++;
            if (b < a) return -1;
            for (unsigned c = a; c <= b; c++) if (!seen[c]) { seen[c] = true; set[n++] = (char)c; }
        }
        if (s[i] != ']' || !n) return -1;
        *used = i + 1;
        return n;
    }
    *used = 1; set[0] = s[0];
    return 1;
}

static bool parse_mask(parser *p, const char *spec, sh_passgen *g)
{
    g->kind = SH_PG_MASK; g->count = 1;
    for (const char *s = spec; *s;) {
        char set[256];
        int used, n = mask_pos(s, &used, set);
        if (n <= 0) return fail(p, "mask: cannot read \"%.20s\" (?l ?u ?d ?s ?a ?h ?H ??, [set], or a plain byte)", s);
        if (g->npos >= SH_PG_MAXPOS) return fail(p, "mask: more than %d positions", SH_PG_MAXPOS);
        g->set[g->npos] = malloc((size_t)n); memcpy(g->set[g->npos], set, (size_t)n); g->setlen[g->npos] = n;
        if (g->count > (UINT64_C(1) << 62) / (uint64_t)n) return fail(p, "mask: more than 2^62 passphrases");
        g->count *= (uint64_t)n; g->npos++;
        s += used;
    }
    if (!g->npos) return fail(p, "mask: empty");
    pz_sha256((const uint8_t *)spec, strlen(spec), g->digest);
    return true;
}

static bool parse_passes(parser *p)
{
    sh_model *m = p->m;
    if (p->ntok != 2) return fail(p, "usage: passes <name>");
    if (find_passes(m, p->tok[1]) >= 0) return fail(p, "passes %s is defined twice", p->tok[1]);
    m->passes = grow(m->passes, m->npasses, sizeof *m->passes);
    sh_passes *ps = &m->passes[m->npasses];
    memset(ps, 0, sizeof *ps);
    setname(ps->name, p->tok[1]);
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end") && !p->quoted[0]) { m->npasses++; return ps->n ? true : fail(p, "empty passes block"); }
        bool pins = p->ntok >= 4 && !p->quoted[p->ntok - 2] && !strcmp(p->tok[p->ntok - 2], "pins");
        int minpins = pins ? atoi(p->tok[p->ntok - 1]) : 0, nt = pins ? p->ntok - 2 : p->ntok;
        double w;
        if (!p->quoted[0] && !strcmp(p->tok[0], "file")) {             /* file "name" <weight>: one passphrase per line, the weight shared among them */
            if (nt != 3 || !number(p, p->tok[2], &w)) return fail(p, "usage: file \"name\" <weight> [pins N]");
            char path[1024], line[160];
            bool abs = p->tok[1][0] == '/' || p->tok[1][0] == '\\' || (p->tok[1][0] && p->tok[1][1] == ':');
            snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[1]);
            FILE *f = mopen(p->m, path);
            if (!f) return fail(p, "cannot open the passphrase file %s", path);
            int first = ps->n;
            while (fgets(line, sizeof line, f)) {
                size_t l = strlen(line);
                while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) l--;
                if (!l) continue;
                if (l >= sizeof ps->p[0].text) { fclose(f); return fail(p, "%s: a passphrase is longer than %zu bytes", path, sizeof ps->p[0].text - 1); }
                if (ps->n >= SH_MAXPASS) { fclose(f); return fail(p, "more than %d passphrases", SH_MAXPASS); }
                sh_pass *e = pass_new(ps);
                memcpy(e->text, line, l); e->len = (int)l; e->minpins = minpins;
            }
            fclose(f);
            if (ps->n == first) return fail(p, "%s holds no passphrase", path);
            for (int i = first; i < ps->n; i++) ps->p[i].w = w / (ps->n - first);
            continue;
        }
        if (!p->quoted[0] && (!strcmp(p->tok[0], "mask") || !strcmp(p->tok[0], "combine"))) {
            /* mask "<positions>" <weight>; combine <weight> "file" "file" [...] [sep "text"]: one entry, many passphrases */
            bool mask = !strcmp(p->tok[0], "mask");
            sh_passgen *g = calloc(1, sizeof *g);
            char shown[128];
            if (mask) {
                if (nt != 3 || !p->quoted[1] || !number(p, p->tok[2], &w)) return fail(p, "usage: mask \"?u?l?l?d?d\" <weight> [pins N]");
                if (!parse_mask(p, p->tok[1], g)) return false;
                snprintf(shown, sizeof shown, "mask %.115s", p->tok[1]);
            } else {
                int end = nt;
                if (nt >= 2 && !strcmp(p->tok[nt - 2], "sep") && p->quoted[nt - 1]) {
                    g->seplen = (int)strlen(p->tok[nt - 1]);
                    if (g->seplen >= (int)sizeof g->sep) return fail(p, "combine: the separator is too long");
                    memcpy(g->sep, p->tok[nt - 1], (size_t)g->seplen);
                    end = nt - 2;
                }
                if (end < 4 || end > 2 + SH_PG_MAXLIST || !number(p, p->tok[1], &w)) return fail(p, "usage: combine <weight> \"file\" \"file\" [\"file\" \"file\"] [sep \"text\"] [pins N]");
                g->kind = SH_PG_COMBINE; g->count = 1;
                sha_stream h;
                ss_init(&h);
                ss_add(&h, (const uint8_t *)g->sep, (size_t)g->seplen);
                int maxlen = 0;
                for (int i = 2; i < end; i++) {
                    char path[1024], line[160];
                    bool abs = p->tok[i][0] == '/' || p->tok[i][0] == '\\' || (p->tok[i][0] && p->tok[i][1] == ':');
                    snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[i]);
                    FILE *f = mopen(p->m, path);
                    if (!f) return fail(p, "cannot open the list of the combination %s", path);
                    int L = g->nlist++, longest = 0;
                    while (fgets(line, sizeof line, f)) {
                        size_t l = strlen(line);
                        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r')) l--;
                        if (!l) continue;
                        if (l > 64) { fclose(f); return fail(p, "%s: a line is longer than 64 bytes", path); }
                        g->line[L] = realloc(g->line[L], (size_t)(g->nline[L] + 1) * sizeof *g->line[L]);
                        g->llen[L] = realloc(g->llen[L], (size_t)(g->nline[L] + 1));
                        g->line[L][g->nline[L]] = malloc(l); memcpy(g->line[L][g->nline[L]], line, l); g->llen[L][g->nline[L]] = (uint8_t)l;
                        g->nline[L]++;
                        if ((int)l > longest) longest = (int)l;
                        uint8_t ll = (uint8_t)l; ss_add(&h, &ll, 1); ss_add(&h, (const uint8_t *)line, l);
                    }
                    fclose(f);
                    if (!g->nline[L]) return fail(p, "%s holds no line", path);
                    uint8_t mark = 0xFF; ss_add(&h, &mark, 1);
                    if (g->count > (UINT64_C(1) << 62) / (uint64_t)g->nline[L]) return fail(p, "combine: more than 2^62 passphrases");
                    g->count *= (uint64_t)g->nline[L];
                    maxlen += longest + (L ? g->seplen : 0);
                }
                if (maxlen > 127) return fail(p, "combine: a passphrase could be longer than 127 bytes");
                ss_end(&h, g->digest);
                snprintf(shown, sizeof shown, "combine of %d lists (%llu)", g->nlist, (unsigned long long)g->count);
            }
            if (ps->n >= SH_MAXPASS) return fail(p, "more than %d passphrases", SH_MAXPASS);
            sh_pass *e = pass_new(ps);
            snprintf(e->text, sizeof e->text, "%s", shown);
            e->len = (int)strlen(e->text); e->w = w; e->minpins = minpins; e->gen = g;
            continue;
        }
        if (!p->quoted[0] && !strcmp(p->tok[0], "variants")) {
            /* variants "text" <weight> [case] [append A-B] [prepend A-B]: the text as written, with `case` also in lower case, in
             * capitals and with a capital first letter, and each of these also with every number A..B after (or before) it.
             * The weight is shared among all the forms. */
            bool cas = false, leet = false;
            long a1 = 0, a2 = -1, b1 = 0, b2 = -1;
            if (nt < 3 || !p->quoted[1] || !number(p, p->tok[2], &w)) return fail(p, "usage: variants \"text\" <weight> [case] [leet] [append A-B] [prepend A-B] [pins N]");
            for (int i = 3; i < nt; i++) {
                if (!strcmp(p->tok[i], "case")) cas = true;
                else if (!strcmp(p->tok[i], "leet")) leet = true;
                else if ((!strcmp(p->tok[i], "append") || !strcmp(p->tok[i], "prepend")) && i + 1 < nt) {
                    long x, y;
                    if (sscanf(p->tok[i + 1], "%ld-%ld", &x, &y) != 2 || x < 0 || y < x) return fail(p, "variants: %s takes a range of numbers A-B", p->tok[i]);
                    if (p->tok[i][0] == 'a') { a1 = x; a2 = y; } else { b1 = x; b2 = y; }
                    i++;
                } else return fail(p, "variants: unknown word %s", p->tok[i]);
            }
            static char base[4096][128];
            int nb = 0, first = ps->n;
            size_t bl = strlen(p->tok[1]);
            if (!bl || bl >= sizeof base[0] - 24) return fail(p, "variants: the text is empty or too long");
            snprintf(base[nb++], sizeof base[0], "%s", p->tok[1]);
            for (int f = 0; cas && f < 3; f++) {                /* ASCII letters only: other bytes stay as they are */
                char t[128];
                for (size_t i = 0; i <= bl; i++) {
                    char c = p->tok[1][i];
                    bool up = f == 1 || (f == 2 && i == 0);
                    t[i] = (char)(up && c >= 'a' && c <= 'z' ? c - 32 : !up && c >= 'A' && c <= 'Z' ? c + 32 : c);
                }
                bool dup = false;
                for (int q = 0; q < nb; q++) dup = dup || !strcmp(base[q], t);
                if (!dup) snprintf(base[nb++], sizeof base[0], "%s", t);
            }
            /* leet: a 4, e 3, i 1, o 0, s 5, t 7 (either case), each letter as it is or replaced, in every combination */
            for (int q = 0, nq = nb; leet && q < nq; q++) {
                static const char from[] = "aeiostAEIOST", to[] = "431057431057";
                int pos[12], np = 0;
                for (int i = 0; base[q][i] && np < 12; i++) if (strchr(from, base[q][i])) pos[np++] = i;
                for (int mask = 1; mask < 1 << np; mask++) {
                    char t[128];
                    snprintf(t, sizeof t, "%.127s", base[q]);
                    for (int b = 0; b < np; b++) if (mask >> b & 1) t[pos[b]] = to[strchr(from, t[pos[b]]) - from];
                    bool dup = false;
                    for (int z = 0; z < nb && !dup; z++) dup = !strcmp(base[z], t);
                    if (dup) continue;
                    if (nb >= 4096) return fail(p, "variants: more than 4096 forms; write a mask instead");
                    snprintf(base[nb++], sizeof base[0], "%s", t);
                }
            }
            for (int q = 0; q < nb; q++)
                for (int form = 0; form < 3; form++) {          /* plain, with a number after, with a number before */
                    long lo = form == 0 ? 0 : form == 1 ? a1 : b1, hi = form == 0 ? 0 : form == 1 ? a2 : b2;
                    for (long v = lo; v <= hi; v++) {
                        char t[160];
                        if (form == 0) snprintf(t, sizeof t, "%.127s", base[q]);
                        else if (form == 1) snprintf(t, sizeof t, "%.127s%ld", base[q], v);
                        else snprintf(t, sizeof t, "%ld%.127s", v, base[q]);
                        bool dup = false;
                        for (int e = 0; e < ps->n && !dup; e++) dup = ps->p[e].len == (int)strlen(t) && !memcmp(ps->p[e].text, t, strlen(t));
                        if (dup) continue;                      /* already in the block: not counted twice */
                        if (ps->n >= SH_MAXPASS) return fail(p, "more than %d passphrases", SH_MAXPASS);
                        sh_pass *e = pass_new(ps);
                        memcpy(e->text, t, strlen(t)); e->len = (int)strlen(t); e->minpins = minpins;
                    }
                }
            if (ps->n == first) return fail(p, "variants: every form is already in the block");
            for (int i = first; i < ps->n; i++) ps->p[i].w = w / (ps->n - first);
            continue;
        }
        if (nt != 2) return fail(p, "usage: none <weight> | \"passphrase\" <weight> [pins N] | file \"name\" <weight> [pins N] | variants ... | unknown <weight>");
        bool unknown = !p->quoted[0] && !strcmp(p->tok[0], "unknown");       /* a passphrase nobody can list: weight only */
        if (!p->quoted[0] && !unknown && strcmp(p->tok[0], "none")) return fail(p, "a passphrase must be in double quotes (or the words none, unknown, file)");
        size_t l = p->quoted[0] ? strlen(p->tok[0]) : 0;
        if (ps->n >= SH_MAXPASS) return fail(p, "more than %d passphrases", SH_MAXPASS);
        if (l >= sizeof ps->p[0].text) return fail(p, "a passphrase is longer than %zu bytes", sizeof ps->p[0].text - 1);
        if (!number(p, p->tok[1], &w)) return false;
        for (int i = 0; i < ps->n && !unknown; i++)             /* the same text twice would be the same units twice */
            if (!ps->p[i].gen && ps->p[i].len == (int)l && !memcmp(ps->p[i].text, p->tok[0], l)) return fail(p, "passes %s: %s%s is there twice", ps->name, l ? "the passphrase " : "no passphrase", l ? p->tok[0] : "");
        sh_pass *e = pass_new(ps);
        memcpy(e->text, p->tok[0], l);
        e->len = unknown ? -1 : (int)l; e->w = w; e->minpins = minpins;
    }
    return fail(p, "passes block without end");
}

static bool default_plan(parser *p);

static bool parse_schemes(parser *p)
{
    sh_model *m = p->m;
    if (p->ntok != 2) return fail(p, "usage: schemes <name>");
    if (find_schemes(m, p->tok[1]) >= 0) return fail(p, "schemes %s is defined twice", p->tok[1]);
    m->schemes = grow(m->schemes, m->nschemes, sizeof *m->schemes);
    sh_schemes *ss = &m->schemes[m->nschemes];
    memset(ss, 0, sizeof *ss);
    setname(ss->name, p->tok[1]);
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end")) { m->nschemes++; return ss->n ? true : fail(p, "empty schemes block"); }
        if (ss->n >= SH_MAXSCH) return fail(p, "too many schemes");
        if (p->ntok == 2 && !strcmp(p->tok[0], "other")) {                    /* a scheme or path outside the plans: weight only */
            ss->s[ss->n].scheme = -1; ss->s[ss->n].plan = 0;
            if (!number(p, p->tok[1], &ss->s[ss->n].w)) return false;
            ss->n++;
            continue;
        }
        if ((p->ntok == 2 || (p->ntok == 4 && !strcmp(p->tok[2], "rounds"))) && !strcmp(p->tok[0], sh_scheme_name[SH_BRAIN])) {    /* no paths: no plan to name */
            ss->s[ss->n].scheme = SH_BRAIN; ss->s[ss->n].plan = 0; ss->s[ss->n].rounds = 1;
            if (!number(p, p->tok[1], &ss->s[ss->n].w)) return false;
            if (p->ntok == 4 && ((ss->s[ss->n].rounds = atoi(p->tok[3])) < 1 || ss->s[ss->n].rounds > 1000000)) return fail(p, "brain ... rounds N: 1..1000000");
            ss->n++;
            continue;
        }
        if (p->ntok != 3 || !strcmp(p->tok[0], sh_scheme_name[SH_BRAIN]))
            return fail(p, "usage: bip39|raw|electrum2|electrum2-segwit|electrum1 <plan> <weight> | brain <weight> [rounds N] | other <weight>");
        int sc = -1;
        for (int i = 0; i < SH_NSCHEMES; i++) if (!strcmp(p->tok[0], sh_scheme_name[i])) sc = i;
        if (sc < 0) return fail(p, "unknown scheme %s", p->tok[0]);
        if (!strcmp(p->tok[1], "default") && !default_plan(p)) return false;    /* the usual paths of the targets given so far */
        int pl = find_plan(m, p->tok[1]);
        if (pl < 0) return fail(p, "unknown plan %s", p->tok[1]);
        ss->s[ss->n].scheme = sc; ss->s[ss->n].plan = pl; ss->s[ss->n].rounds = 1;
        if (!number(p, p->tok[2], &ss->s[ss->n].w)) return false;
        for (int i = 0; i < ss->n; i++) if (ss->s[i].scheme == sc && ss->s[i].plan == pl) return fail(p, "schemes %s: %s %s is there twice", ss->name, p->tok[0], p->tok[1]);
        ss->n++;
    }
    return fail(p, "schemes block without end");
}

typedef struct { int orders, passes, schemes; } defaults;

static bool parse_use(parser *p, defaults *d)
{
    if (p->ntok != 3) return fail(p, "usage: use orders|passes|schemes <name>");
    int i;
    if (!strcmp(p->tok[1], "orders")) { if ((i = find_orders(p->m, p->tok[2])) < 0) return fail(p, "unknown orders %s", p->tok[2]); d->orders = i; }
    else if (!strcmp(p->tok[1], "passes")) { if ((i = find_passes(p->m, p->tok[2])) < 0) return fail(p, "unknown passes %s", p->tok[2]); d->passes = i; }
    else if (!strcmp(p->tok[1], "schemes")) { if ((i = find_schemes(p->m, p->tok[2])) < 0) return fail(p, "unknown schemes %s", p->tok[2]); d->schemes = i; }
    else return fail(p, "usage: use orders|passes|schemes <name>");
    return true;
}

static int add_tnode(sh_model *m, const char *name, int depth, double share, char kind)
{
    m->tree = grow(m->tree, m->ntree, sizeof *m->tree);
    sh_tnode *t = &m->tree[m->ntree];
    setname(t->name, name); t->depth = depth; t->share = share; t->prior = 0; t->kind = kind;
    return m->ntree++;
}

/* ---------- patterns ---------- */
static int pat_index(const uint8_t *k) { return k[0] | k[1] << 8 | k[2] << 16; }

/* the phrase BIP39 makes of an entropy of nbytes bytes (16, 20, 24, 28 or 32) */
static void entropy_phrase(const uint8_t *ent, int nbytes, sh_phrase *p)
{
    uint8_t b[36] = {0}, h[32];
    if (nbytes < 16 || nbytes > 32) { p->n = 0; return; }
    memcpy(b, ent, (size_t)nbytes);
    pz_sha256(ent, (size_t)nbytes, h);
    b[nbytes] = h[0];
    int n = nbytes * 3 / 4;
    p->n = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        int bit = 11 * i;
        uint32_t v = (uint32_t)b[bit / 8] << 16 | (uint32_t)b[bit / 8 + 1] << 8 | (uint32_t)b[bit / 8 + 2];
        p->w[i] = (uint16_t)(v >> (13 - bit % 8) & 2047);
    }
}

static bool sq_holds(const sh_pattern *pt, const sh_phrase *p);
static bool ly_holds(const sh_pattern *pt, const sh_phrase *p);
static void comb_unrank(int n, int k, sh_u128 rank, int *idx);

/* is the phrase one of the pattern's?  Generators are not looked into: they cannot be run backwards. */
static bool pattern_holds(const sh_pattern *pt, const sh_phrase *p)
{
    if (pt->src == SH_SRC_GENERATOR) return false;
    if (pt->src == SH_SRC_LAYERS) return ly_holds(pt, p);
    if (pt->src == SH_SRC_SUBSEQ) {                          /* the words of the phrase, in order, among those of the text */
        if (pt->sq_rule) return sq_holds(pt, p);
        int j = 0;
        for (int i = 0; i < pt->nseq && j < p->n; i++) if (pt->lw[i] == p->w[j]) j++;
        return j == p->n;
    }
    if (pt->src == SH_SRC_LIST && !pt->entropy) {
        for (sh_u128 i = 0; i < pt->ncand; i++) if (!memcmp(pt->lw + (size_t)i * p->n, p->w, (size_t)p->n * sizeof p->w[0])) return true;
        return false;
    }
    if (pt->src == SH_SRC_LIST) {
        uint8_t ent[32] = {0};
        int nb = pt->nhex / 2;
        if (p->n * 4 / 3 != nb || !sh_bip39_valid(p)) return false;
        for (int bit = 0; bit < nb * 8; bit++) ent[bit / 8] |= (uint8_t)((p->w[bit / 11] >> (10 - bit % 11) & 1) << (7 - bit % 8));
        for (sh_u128 i = 0; i < pt->ncand; i++) if (!memcmp(pt->le + (size_t)i * (size_t)nb, ent, (size_t)nb)) return true;
        return false;
    }
    if (pt->entropy) {
        if (p->n * 8 / 3 != pt->nhex || !sh_bip39_valid(p)) return false;
        int8_t val[64];
        memset(val, -1, sizeof val);
        for (int i = 0; i < pt->nhex; i++) {
            int d = 0;
            for (int b = 0; b < 4; b++) { int bit = 4 * i + b; d = d << 1 | (p->w[bit / 11] >> (10 - bit % 11) & 1); }
            if (pt->hex[i] >= 0) { if (pt->hex[i] != d) return false; }
            else { int v = -1 - pt->hex[i]; if (val[v] < 0) val[v] = (int8_t)d; else if (val[v] != d) return false; }
        }
        return true;
    }
    for (int q = 0; q < p->n; q++) {
        const sh_slot *sl = &pt->slot[q];
        if (sl->kind == SH_SLOT_SAME) { if (p->w[q] != p->w[sl->ref]) return false; }
        else if (sl->kind == SH_SLOT_STEP) { int nw = sh_nwords(); if (p->w[q] != (p->w[q - 1] + nw + sl->ref % nw) % nw) return false; }
        else if (sl->w) { bool in = false; for (int i = 0; i < sl->n && !in; i++) in = sl->w[i] == p->w[q]; if (!in) return false; }
    }
    return true;
}

/* phrase <weight> <slot> ... : one slot per word.  word | @list | * (any word) | =N (the word of slot N) | +K, -K (K places
 * further in the BIP39 list than the slot before).
 * entropy <weight> <hex> : digits 0-9 a-f; ? = any digit; a capital letter G-Z = any digit, the same wherever the letter is. */
/* phrases <weight> "file" | entropies <weight> "file": one phrase, or the hex digits of one entropy, per line; lines that
 * are empty or start with # are skipped.  The file is looked up next to the model. */
static bool parse_pattern_file(parser *p, sh_rule *r, sh_pattern *pt)
{
    int N = r->words, nb = N * 4 / 3;
    char path[1024], line[1024];
    if (p->ntok != 3 || !number(p, p->tok[1], &pt->w)) return fail(p, "usage: %s <weight> \"file\"", p->tok[0]);
    if (pt->entropy && (N % 3 || N < 12)) return fail(p, "entropies: for a phrase of 12, 15, 18, 21 or 24 words");
    bool abs = p->tok[2][0] == '/' || p->tok[2][0] == '\\' || (p->tok[2][0] && p->tok[2][1] == ':');
    snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[2]);
    FILE *f = mopen(p->m, path);
    if (!f) return fail(p, "cannot open the list %s", path);
    size_t n = 0, cap = 0, valid = 0, lineno = 0, item = pt->entropy ? (size_t)nb : (size_t)N * sizeof(uint16_t);
    uint8_t *buf = NULL;
    bool ok = true;
    while (ok && fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        lineno++;
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r' || line[l - 1] == ' ' || line[l - 1] == '\t')) line[--l] = 0;
        if (!l || line[0] == '#') continue;
        if (n == cap) buf = realloc(buf, (cap = cap ? 2 * cap : 1024) * item);
        if (pt->entropy) {
            uint8_t *e = buf + n * item;
            ok = l == (size_t)nb * 2 && strspn(line, "0123456789abcdefABCDEF") == l;
            for (int i = 0; ok && i < nb; i++) { char h[3] = { line[2 * i], line[2 * i + 1], 0 }; e[i] = (uint8_t)strtol(h, NULL, 16); }
            if (!ok) fail(p, "%s line %zu: not an entropy of %d hex digits", path, lineno, nb * 2);
        } else {
            sh_phrase ph;
            ok = sh_phrase_parse(&ph, line) && ph.n == N;
            if (!ok) fail(p, "%s line %zu: not a phrase of %d BIP39 words", path, lineno, N);
            else { memcpy(buf + n * item, ph.w, item); valid += sh_bip39_valid(&ph); }
        }
        n += ok;
    }
    fclose(f);
    if (ok && !n) ok = fail(p, "%s holds nothing", path);
    if (!ok) { free(buf); return false; }
    pz_sha256(buf, n * item, pt->digest);
    pt->src = SH_SRC_LIST; pt->ncand = n; pt->nhex = pt->entropy ? nb * 2 : 0;
    if (pt->entropy) pt->le = buf; else { pt->lw = (uint16_t *)(void *)buf; pt->vfrac = (double)valid / (double)n; }
    snprintf(pt->text, sizeof pt->text, "%s %.80s", pt->entropy ? "list" : "phrases", p->tok[2]);
    return true;
}

/* ---- subsequence: the phrases whose words stand, in the order of the phrase, among the words of a text ----
 * The text is cut at white space.  A word is what is left of a piece without the punctuation at its ends; `_` stands for a
 * word that is not of the list and `_7` for seven of them, so that a text can be given by its words of the list alone.  A
 * piece that ends with . ! or ? ends a sentence.  Every word counts for the places, only the words of the list can be taken.
 * With no rule every choice of N places is a candidate: C(n, N).  A rule keeps some of them:
 *   step B      the i-th word lies in the i-th run of B words, the runs starting anywhere ("every digit read increases by ten")
 *   gap G       two words that follow each other in the phrase are at most G words apart in the text
 *   digits D    the places, written one after the other, make D digits, and are read back by taking each time the fewest
 *               digits that give a number above the one before (the two phone numbers of 12 digits: D = 24)
 *   sentences K one word from a sentence, the next from one of the K + 1 sentences after it
 *   with K of p p ...   at least K of the listed places are taken (a key that is almost right)
 *   from P      the places are counted from the P-th word of the text, and the words before it are left out
 * The candidates of a rule are counted, and found by their number, with a table: [word of the phrase][word of the
 * text][state of the rule] -> the ways to go on.  They come in the order of their places, like the combinations. */
static inline uint64_t sat_add(uint64_t a, uint64_t b) { return a + b < a ? UINT64_MAX : a + b; }

static int sq_digits(int v) { int d = 1; while (v >= 10) { v /= 10; d++; } return d; }

/* the state after the first word is taken at j; -1: not there; -2: nor at any later place */
static int sq_start(const sh_pattern *pt, int j)
{
    switch (pt->sq_rule) {
    case SH_SQ_DIGITS: return pt->sq_pos[j] <= 9 ? 1 : -2;
    case SH_SQ_WITH:   return pt->sq_key[j] && pt->sq_par > 0 ? 1 : 0;
    default:           return 0;
    }
}

/* the state after word k of the phrase is taken at j2, word k - 1 being at j in state s; -1: not there; -2: nor later */
static int sq_trans(const sh_pattern *pt, int k, int j, int s, int j2)
{
    int p = pt->sq_pos[j], p2 = pt->sq_pos[j2];
    switch (pt->sq_rule) {
    case SH_SQ_GAP:  return p2 - p <= pt->sq_par ? 0 : -2;
    case SH_SQ_SENT: { int d = pt->sq_sen[j2] - pt->sq_sen[j]; return d < 1 ? -1 : d <= pt->sq_par + 1 ? 0 : -2; }
    case SH_SQ_STEP: {                                      /* q = place - B * (number of the word): all the q within B - 1 of each other */
        int B = pt->sq_par, a = s / B, b = s % B;           /* a: q above the lowest so far; b: the highest so far above q */
        if (p2 - p > 2 * B - 1) return -2;
        int q = p - B * (k - 1), q2 = p2 - B * k;
        if (q2 < 0) return -1;                              /* the count would start before the text */
        int lo = q - a < q2 ? q - a : q2, hi = q + b > q2 ? q + b : q2;
        return hi - lo <= B - 1 ? (q2 - lo) * B + (hi - q2) : -1;
    }
    case SH_SQ_DIGITS: {
        if ((long long)p2 > 10LL * p + 9) return -2;        /* fewer digits would already be above the place before */
        int d = s + sq_digits(p2);
        return d <= pt->sq_par ? d : -2;
    }
    case SH_SQ_WITH: return s + (pt->sq_key[j2] && s < pt->sq_par);
    default: return 0;
    }
}

static inline bool sq_final(const sh_pattern *pt, int s) { return pt->sq_rule == SH_SQ_DIGITS || pt->sq_rule == SH_SQ_WITH ? s == pt->sq_par : true; }

#define SQ_AT(pt, k, j, s) ((pt)->sq_cnt[((size_t)(k) * (size_t)(pt)->nseq + (size_t)(j)) * (size_t)(pt)->sq_nst + (size_t)(s)])

/* fills the table and returns the number of candidates (UINT64_MAX: too many to count) */
static uint64_t sq_build(sh_pattern *pt, int N)
{
    int n = pt->nseq, S = pt->sq_nst;
    pt->sq_cnt = calloc((size_t)N * (size_t)n * (size_t)S, sizeof *pt->sq_cnt);
    for (int j = 0; j < n; j++) for (int s = 0; s < S; s++) SQ_AT(pt, N - 1, j, s) = sq_final(pt, s);
    for (int k = N - 2; k >= 0; k--)
        for (int j = 0; j < n; j++)
            for (int s = 0; s < S; s++) {
                uint64_t c = 0;
                for (int j2 = j + 1; j2 < n; j2++) {
                    int s2 = sq_trans(pt, k + 1, j, s, j2);
                    if (s2 == -2) break;
                    if (s2 >= 0) c = sat_add(c, SQ_AT(pt, k + 1, j2, s2));
                }
                SQ_AT(pt, k, j, s) = c;
            }
    uint64_t total = 0;
    for (int j = 0; j < n; j++) {
        int s = sq_start(pt, j);
        if (s == -2) break;
        if (s >= 0) total = sat_add(total, SQ_AT(pt, 0, j, s));
    }
    return total;
}

/* the candidate number `rank`, in the order of the places: idx its places, st the states along it */
static void sq_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx, int *st)
{
    for (int k = 0; k < N; k++)
        for (int j = k ? idx[k - 1] + 1 : 0; j < pt->nseq; j++) {
            int s = k ? sq_trans(pt, k, idx[k - 1], st[k - 1], j) : sq_start(pt, j);
            if (s == -2) break;
            if (s < 0) continue;
            uint64_t c = SQ_AT(pt, k, j, s);
            if (rank < c) { idx[k] = j; st[k] = s; break; }
            rank -= c;
        }
}

/* the first way to take word k and the ones after it, from place `from` on, the words before being set; false: none */
static bool sq_fill(const sh_pattern *pt, int N, int k, int from, int *idx, int *st)
{
    for (; k < N; k++, from = idx[k - 1] + 1) {
        int j = from;
        for (; j < pt->nseq; j++) {
            int s = k ? sq_trans(pt, k, idx[k - 1], st[k - 1], j) : sq_start(pt, j);
            if (s == -2) return false;
            if (s >= 0 && SQ_AT(pt, k, j, s)) { idx[k] = j; st[k] = s; break; }
        }
        if (j == pt->nseq) return false;
    }
    return true;
}

static bool sq_next(const sh_pattern *pt, int N, int *idx, int *st)
{
    for (int k = N - 1; k >= 0; k--) if (sq_fill(pt, N, k, idx[k] + 1, idx, st)) return true;
    return false;
}

/* is the phrase a candidate of the rule?  The states that can be reached, word after word. */
static bool sqa_holds(const sh_pattern *pt, const sh_phrase *p);

static bool sq_holds(const sh_pattern *pt, const sh_phrase *p)
{
    if (pt->sq_any) return sqa_holds(pt, p);
    int n = pt->nseq, S = pt->sq_nst;
    uint8_t *cur = calloc((size_t)n * (size_t)S, 1), *nxt = calloc((size_t)n * (size_t)S, 1);
    bool ok = false;
    for (int j = 0; j < n; j++) {
        if (pt->lw[j] != p->w[0]) continue;
        int s = sq_start(pt, j);
        if (s == -2) break;
        if (s >= 0) cur[(size_t)j * (size_t)S + (size_t)s] = 1;
    }
    for (int k = 1; k < p->n; k++) {
        memset(nxt, 0, (size_t)n * (size_t)S);
        for (int j = 0; j < n; j++) for (int s = 0; s < S; s++) {
            if (!cur[(size_t)j * (size_t)S + (size_t)s]) continue;
            for (int j2 = j + 1; j2 < n; j2++) {
                int s2 = sq_trans(pt, k, j, s, j2);
                if (s2 == -2) break;
                if (s2 >= 0 && pt->lw[j2] == p->w[k]) nxt[(size_t)j2 * (size_t)S + (size_t)s2] = 1;
            }
        }
        uint8_t *t = cur; cur = nxt; nxt = t;
    }
    for (int j = 0; j < n && !ok; j++) for (int s = 0; s < S; s++) if (cur[(size_t)j * (size_t)S + (size_t)s] && sq_final(pt, s)) { ok = true; break; }
    free(cur); free(nxt);
    return ok;
}

/* ---- `any 1`: one word of the phrase is ANY word of the list ----
 * The key points at a place whose word is not the right one - the "a" of the article's first example - or the author
 * changed a word after counting.  The other words follow the rule; the free one is skipped in the text (the words before
 * and after it keep the rule between them, over the gap) and takes every word of the list, at every place of the phrase.
 * Table: [word of the phrase][word of the text][state][free word used]; a candidate is (a way for the others, a word). */
static int sq_start2(const sh_pattern *pt, int j, int k0)
{
    if (pt->sq_rule == SH_SQ_STEP) return pt->sq_pos[j] - pt->sq_par * k0 >= 0 ? 0 : -1;
    if (pt->sq_rule == SH_SQ_WITH) return pt->sq_key[j] && pt->sq_par > 0 ? 1 : 0;
    return 0;
}

/* word k of the phrase is taken at j2; the last word taken from the text was word kp, at j in state s */
static int sq_trans2(const sh_pattern *pt, int k, int kp, int j, int s, int j2)
{
    int p = pt->sq_pos[j], p2 = pt->sq_pos[j2], d = k - kp;
    switch (pt->sq_rule) {
    case SH_SQ_GAP:  return p2 - p <= d * pt->sq_par ? 0 : -2;
    case SH_SQ_SENT: { int ds = pt->sq_sen[j2] - pt->sq_sen[j]; return ds < d ? -1 : ds <= d * (pt->sq_par + 1) ? 0 : -2; }
    case SH_SQ_STEP: {
        int B = pt->sq_par, a = s / B, b = s % B;
        if (p2 - p > (d + 1) * B - 1) return -2;
        int q = p - B * kp, q2 = p2 - B * k;
        if (q2 < 0) return -1;
        int lo = q - a < q2 ? q - a : q2, hi = q + b > q2 ? q + b : q2;
        return hi - lo <= B - 1 ? (q2 - lo) * B + (hi - q2) : -1;
    }
    case SH_SQ_WITH: return s + (pt->sq_key[j2] && s < pt->sq_par);
    default: return 0;
    }
}

#define SQA_AT(pt, k, j, s, u) ((pt)->sq_cnt[((((size_t)(k) * (size_t)(pt)->nseq + (size_t)(j)) * (size_t)(pt)->sq_nst + (size_t)(s)) << 1) | (size_t)(u)])

static uint64_t sqa_build(sh_pattern *pt, int N)
{
    int n = pt->nseq, S = pt->sq_nst;
    pt->sq_cnt = calloc((size_t)N * (size_t)n * (size_t)S * 2, sizeof *pt->sq_cnt);
    for (int k = N - 1; k >= 0; k--)
        for (int j = 0; j < n; j++)
            for (int s = 0; s < S; s++)
                for (int u = 0; u < 2; u++) {
                    uint64_t c = 0;
                    if (k == N - 1) c = u == 1 && sq_final(pt, s);
                    else {
                        for (int j2 = j + 1; j2 < n; j2++) {
                            int s2 = sq_trans2(pt, k + 1, k, j, s, j2);
                            if (s2 == -2) break;
                            if (s2 >= 0) c = sat_add(c, SQA_AT(pt, k + 1, j2, s2, u));
                        }
                        if (u == 0) {                       /* the free word comes next */
                            if (k + 1 == N - 1) c = sat_add(c, sq_final(pt, s));
                            else for (int j2 = j + 1; j2 < n; j2++) {
                                int s2 = sq_trans2(pt, k + 2, k, j, s, j2);
                                if (s2 == -2) break;
                                if (s2 >= 0) c = sat_add(c, SQA_AT(pt, k + 2, j2, s2, 1));
                            }
                        }
                    }
                    SQA_AT(pt, k, j, s, u) = c;
                }
    uint64_t total = 0;
    for (int k0 = 0; k0 < 2 && k0 < N; k0++)                /* the first word from the text is word 0, or word 1 after the free one */
        for (int j = 0; j < n; j++) {
            int s = sq_start2(pt, j, k0);
            if (s >= 0) total = sat_add(total, SQA_AT(pt, k0, j, s, k0));
        }
    return total;
}

/* way number `rank` of the words taken from the text: idx[k] = the word of the text at place k of the phrase, -1 = free */
static void sqa_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx)
{
    int n = pt->nseq, k = -1, j = -1, s = 0, u = 0;
    for (int k0 = 0; k0 < 2 && k < 0; k0++) {
        if (k0) idx[0] = -1;
        for (int jj = 0; jj < n; jj++) {
            int s0 = sq_start2(pt, jj, k0);
            if (s0 < 0) continue;
            uint64_t c = SQA_AT(pt, k0, jj, s0, k0);
            if (rank < c) { idx[k0] = jj; k = k0; j = jj; s = s0; u = k0; break; }
            rank -= c;
        }
    }
    while (k >= 0 && k < N - 1) {
        bool got = false;
        for (int j2 = j + 1; j2 < n; j2++) {
            int s2 = sq_trans2(pt, k + 1, k, j, s, j2);
            if (s2 == -2) break;
            if (s2 < 0) continue;
            uint64_t c = SQA_AT(pt, k + 1, j2, s2, u);
            if (rank < c) { idx[k + 1] = j2; k++; j = j2; s = s2; got = true; break; }
            rank -= c;
        }
        if (got) continue;
        idx[k + 1] = -1;                                    /* the free word */
        if (k + 1 == N - 1) break;
        got = false;
        for (int j2 = j + 1; j2 < n; j2++) {
            int s2 = sq_trans2(pt, k + 2, k, j, s, j2);
            if (s2 == -2) break;
            if (s2 < 0) continue;
            uint64_t c = SQA_AT(pt, k + 2, j2, s2, 1);
            if (rank < c) { idx[k + 2] = j2; k += 2; j = j2; s = s2; u = 1; got = true; break; }
            rank -= c;
        }
        if (!got) break;                                    /* a number beyond the last way: not asked for */
    }
}

static bool sqa_holds(const sh_pattern *pt, const sh_phrase *p)
{
    int n = pt->nseq, S = pt->sq_nst, N = p->n;
    size_t lay = (size_t)n * (size_t)S * 2;
    uint8_t *R = calloc((size_t)N * lay, 1);
    bool ok = false;
#define SQA_R(k, j, s, u) R[(size_t)(k) * lay + ((((size_t)(j) * (size_t)S) + (size_t)(s)) << 1) + (size_t)(u)]
    for (int k0 = 0; k0 < 2 && k0 < N; k0++)
        for (int j = 0; j < n; j++) {
            if (pt->lw[j] != p->w[k0]) continue;
            int s = sq_start2(pt, j, k0);
            if (s >= 0) SQA_R(k0, j, s, k0) = 1;
        }
    for (int k = 0; k < N - 1; k++)
        for (int j = 0; j < n; j++) for (int s = 0; s < S; s++) for (int u = 0; u < 2; u++) {
            if (!SQA_R(k, j, s, u)) continue;
            for (int d = 1; d <= 2 - u && k + d < N; d++)   /* the next word of the text is the next of the phrase, or the one after the free word */
                for (int j2 = j + 1; j2 < n; j2++) {
                    int s2 = sq_trans2(pt, k + d, k, j, s, j2);
                    if (s2 == -2) break;
                    if (s2 >= 0 && pt->lw[j2] == p->w[k + d]) SQA_R(k + d, j2, s2, u + d - 1) = 1;
                }
        }
    for (int j = 0; j < n && !ok; j++) for (int s = 0; s < S; s++) {
        if (!sq_final(pt, s)) continue;
        if (SQA_R(N - 1, j, s, 1) || (N >= 2 && SQA_R(N - 2, j, s, 0))) { ok = true; break; }
    }
    free(R);
    return ok;
}

typedef struct { uint16_t *w; int *pos, *sen; int n, cap, place, sentence; bool open; } sq_text;   /* open: the sentence has a word */

static void sq_word(sq_text *t, int x)
{
    t->place++; t->open = true;
    if (x < 0) return;
    if (t->n == t->cap) {
        t->cap = t->cap ? 2 * t->cap : 256;
        t->w = realloc(t->w, (size_t)t->cap * sizeof *t->w); t->pos = realloc(t->pos, (size_t)t->cap * sizeof *t->pos); t->sen = realloc(t->sen, (size_t)t->cap * sizeof *t->sen);
    }
    t->w[t->n] = (uint16_t)x; t->pos[t->n] = t->place; t->sen[t->n] = t->sentence; t->n++;
}

/* one piece of the text (what stands between two white spaces); false: a word that is not of the list, where one must be */
static bool sq_piece(sq_text *t, const char *tok, bool strict)
{
    size_t l = strlen(tok), a = 0;
    if (tok[0] == '_') {                                    /* _ or _N: words that are not of the list */
        char *e;
        long k = tok[1] ? strtol(tok + 1, &e, 10) : 1;
        if (tok[1] && (*e || k < 1 || k > 1000000)) return false;
        t->place += (int)k; t->open = true;
        return true;
    }
    bool end = false;
#define SQ_UPUNCT(q) ((unsigned char)(q)[0] == 0xE2 && (unsigned char)(q)[1] == 0x80)      /* U+2000..U+203F: quotes, dashes, ellipsis */
#define SQ_LSYM(q) ((unsigned char)(q)[0] == 0xC2)                                           /* U+0080..U+00BF: the signs of Latin-1 */
#define SQ_WCHAR(c) (((c) >= 'a' && (c) <= 'z') || ((c) >= 'A' && (c) <= 'Z') || ((c) >= '0' && (c) <= '9') || (unsigned char)(c) >= 0x80)
    for (;;) {                                              /* the punctuation at the end; . ! ? there ends the sentence */
        if (l >= 3 && SQ_UPUNCT(tok + l - 3)) { l -= 3; continue; }
        if (l >= 2 && SQ_LSYM(tok + l - 2)) { l -= 2; continue; }
        if (l && !SQ_WCHAR(tok[l - 1])) { if (tok[l - 1] == '.' || tok[l - 1] == '!' || tok[l - 1] == '?') end = true; l--; continue; }
        break;
    }
    for (;;) {
        if (l - a >= 3 && SQ_UPUNCT(tok + a)) { a += 3; continue; }
        if (l - a >= 2 && SQ_LSYM(tok + a)) { a += 2; continue; }
        if (a < l && !SQ_WCHAR(tok[a])) { a++; continue; }
        break;
    }
    if (a < l) {
        char w[64];
        int x = -1;
        if (l - a < sizeof w) {
            for (size_t i = a; i < l; i++) w[i - a] = (char)(tok[i] >= 'A' && tok[i] <= 'Z' ? tok[i] + 32 : tok[i]);
            w[l - a] = 0;
            x = sh_word_index(w);
            size_t wl = l - a;                              /* friend's: the word friend */
            if (x < 0 && wl > 2 && w[wl - 1] == 's' && w[wl - 2] == '\'') { w[wl - 2] = 0; x = sh_word_index(w); }
            else if (x < 0 && wl > 4 && w[wl - 1] == 's' && SQ_UPUNCT(w + wl - 4)) { w[wl - 4] = 0; x = sh_word_index(w); }
        }
        if (x < 0 && strict) return false;
        sq_word(t, x);
    }
    if (end && t->open) { t->sentence++; t->open = false; }  /* a full stop standing alone after one does not end a second sentence */
    return true;
}

static bool parse_subsequence(parser *p, sh_rule *r, sh_pattern *pt)
{
    static const char *usage = "usage: subsequence <weight> [backwards] [any 1] [step B | gap G | digits D | sentences K | with K of <places>] [from P] \"file\" | <the text>";
    int N = r->words, i = 2, from = 1, nkey = 0, keycap = 0, *key = NULL;
    bool back = false;
    sq_text t;
    char what[60] = "";
    memset(&t, 0, sizeof t);
    if (p->ntok < 3 || !number(p, p->tok[1], &pt->w)) return fail(p, "%s", usage);
    for (; i < p->ntok && !p->quoted[i]; i++) {             /* the rule, before the text */
        const char *o = p->tok[i];
        int rule = !strcmp(o, "step") ? SH_SQ_STEP : !strcmp(o, "gap") ? SH_SQ_GAP : !strcmp(o, "digits") ? SH_SQ_DIGITS : !strcmp(o, "sentences") ? SH_SQ_SENT : !strcmp(o, "with") ? SH_SQ_WITH : 0;
        bool isfrom = !strcmp(o, "from"), isany = !strcmp(o, "any");
        if (!strcmp(o, "backwards")) { back = true; continue; }   /* the text read from its last word to its first */
        if (!rule && !isfrom && !isany) break;
        char *e = NULL;
        long v = i + 1 < p->ntok && !p->quoted[i + 1] ? strtol(p->tok[i + 1], &e, 10) : -1;
        if (v < 0 || !e || e == p->tok[i + 1] || *e) break;   /* not a number: `step`, `gap`, `with`, `from` as words of the text */
        i++;
        if (isfrom) { if (v < 1 || v > 100000000) { free(key); return fail(p, "subsequence: from 1 on"); } from = (int)v; continue; }
        if (isany) { if (v != 1) { free(key); return fail(p, "subsequence: any 1 (one free word; more would be 2048 times as many again)"); } pt->sq_any = 1; continue; }
        if (pt->sq_rule) { free(key); return fail(p, "subsequence: one rule at a time (step, gap, digits, sentences, with)"); }
        pt->sq_rule = (uint8_t)rule; pt->sq_par = (int)v;
        if ((rule == SH_SQ_STEP && (v < 2 || v > 32)) || (rule == SH_SQ_GAP && (v < 1 || v > 1000000)) || (rule == SH_SQ_DIGITS && (v < N || v > 9 * N)) || (rule == SH_SQ_SENT && v > 1000) || (rule == SH_SQ_WITH && (v < 1 || v > N))) {
            free(key);
            return fail(p, "subsequence: %s %ld is out of range (step 2-32; gap 1-1000000; digits from one a word to nine a word; with 1 to the words of the phrase)", o, v);
        }
        snprintf(what, sizeof what, "%s %ld ", o, v);
        if (rule == SH_SQ_WITH) {                           /* with K of p p p ... */
            if (i + 1 >= p->ntok || strcmp(p->tok[i + 1], "of")) { free(key); return fail(p, "subsequence: with <how many> of <places>"); }
            for (i += 2; i < p->ntok && !p->quoted[i]; i++) {
                v = strtol(p->tok[i], &e, 10);
                if (e == p->tok[i] || *e) break;
                if (v < 1) { free(key); return fail(p, "subsequence: the places are counted from 1"); }
                if (nkey == keycap) key = realloc(key, (size_t)(keycap = keycap ? 2 * keycap : 32) * sizeof *key);
                key[nkey++] = (int)v;
            }
            i--;
            if (nkey < pt->sq_par) { free(key); return fail(p, "subsequence: with %d of %d places", pt->sq_par, nkey); }
        }
    }
    if (i >= p->ntok) { free(key); return fail(p, "%s", usage); }
    if (p->quoted[i]) {
        char path[1024], tok[256];
        if (p->ntok != i + 1) { free(key); return fail(p, "subsequence: one file"); }
        bool abs = p->tok[i][0] == '/' || p->tok[i][0] == '\\' || (p->tok[i][0] && p->tok[i][1] == ':');
        snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[i]);
        FILE *f = mopen(p->m, path);
        if (!f) { free(key); return fail(p, "cannot open the text %s", path); }
        size_t l = 0;
        for (;;) {
            int c = fgetc(f);
            if (c != EOF && c != ' ' && c != '\t' && c != '\n' && c != '\r') { if (l < sizeof tok - 1) tok[l] = (char)c; l++; continue; }
            if (l) {
                if (l < sizeof tok) { tok[l] = 0; if (!sq_piece(&t, tok, false)) { t.place++; t.open = true; } }
                else { t.place++; t.open = true; }         /* a piece too long to be a word */
            }
            l = 0;
            if (c == EOF) break;
        }
        fclose(f);
        snprintf(pt->text, sizeof pt->text, "subsequence %s%s%sof %.50s", back ? "backwards " : "", pt->sq_any ? "any 1 " : "", what, p->tok[i]);
    } else {
        for (int q = i; q < p->ntok; q++)
            if (!sq_piece(&t, p->tok[q], true)) {
                free(key); free(t.w); free(t.pos); free(t.sen);
                return fail(p, "subsequence: \"%s\" is not a word of the list (write _ for a word that is not, _7 for seven)", p->tok[q]);
            }
        snprintf(pt->text, sizeof pt->text, "subsequence %s%s%sof %.20s %.20s ... (%d words)", back ? "backwards " : "", pt->sq_any ? "any 1 " : "", what, p->tok[i], p->ntok > i + 1 ? p->tok[i + 1] : "", t.n);
    }
    if (back) {                                             /* the last word is number 1, the last sentence the first: every count runs from the end */
        int last = t.sentence - (t.open ? 0 : 1);           /* the number of the last sentence that holds a word */
        for (int j = 0, k = t.n - 1; j < k; j++, k--) {
            uint16_t w = t.w[j]; t.w[j] = t.w[k]; t.w[k] = w;
            int q = t.pos[j]; t.pos[j] = t.pos[k]; t.pos[k] = q;
            q = t.sen[j]; t.sen[j] = t.sen[k]; t.sen[k] = q;
        }
        for (int j = 0; j < t.n; j++) { t.pos[j] = t.place + 1 - t.pos[j]; t.sen[j] = last - t.sen[j]; }
    }
    if (from > 1) {                                         /* the words before the P-th are left out, and the P-th is number 1 */
        int k = 0;
        for (int j = 0; j < t.n; j++) if (t.pos[j] >= from) { t.w[k] = t.w[j]; t.pos[k] = t.pos[j] - from + 1; t.sen[k] = t.sen[j]; k++; }
        t.n = k;
    }
    int n = t.n;
#define SQ_FREE() do { free(key); free(t.w); free(t.pos); free(t.sen); } while (0)
    if (n < N) { SQ_FREE(); return fail(p, "subsequence: the text holds %d words of the list, the rule has %d", n, N); }
    if (n > 4096 || (!pt->sq_rule && sh_binom(n, N) > 1e36L)) { SQ_FREE(); return fail(p, "subsequence: too many candidates (%d words of the list in the text)", n); }
    pt->src = SH_SRC_SUBSEQ; pt->lw = t.w; pt->nseq = n;
    if (pt->sq_any) {
        if (pt->sq_rule == SH_SQ_DIGITS) { SQ_FREE(); return fail(p, "subsequence: `any` does not go with `digits` (the free word has no place to write)"); }
        if (N < 2) { SQ_FREE(); return fail(p, "subsequence: `any` needs a phrase of two words at least"); }
        if (!pt->sq_rule) pt->sq_rule = SH_SQ_FREE;
    }
    if (!pt->sq_rule) {                                     /* any places: the combinations */
        pz_sha256((const uint8_t *)t.w, (size_t)n * sizeof *t.w, pt->digest);
        pt->ncand = binom_u(n, N);
        free(key); free(t.pos); free(t.sen);
        return true;
    }
    pt->sq_pos = t.pos; pt->sq_sen = t.sen;
    pt->sq_nst = pt->sq_rule == SH_SQ_STEP ? pt->sq_par * pt->sq_par : pt->sq_rule == SH_SQ_DIGITS || pt->sq_rule == SH_SQ_WITH ? pt->sq_par + 1 : 1;
    if (pt->sq_rule == SH_SQ_WITH) {
        pt->sq_key = calloc((size_t)n, 1);
        for (int j = 0; j < n; j++) for (int q = 0; q < nkey; q++) if (key[q] == t.pos[j]) pt->sq_key[j] = 1;
    }
    free(key);
    bool window = pt->sq_rule == SH_SQ_STEP || pt->sq_rule == SH_SQ_GAP;
    if ((double)N * n * pt->sq_nst * (pt->sq_any ? 2 : 1) > 8e6 || (!window && (double)N * n * n * pt->sq_nst > 4e9))
        return fail(p, "subsequence: the text is too long for this rule (%d words of the list)", n);
    uint64_t total = pt->sq_any ? sqa_build(pt, N) : sq_build(pt, N);
    if (total >= ((uint64_t)1 << 62) / (pt->sq_any ? (uint64_t)sh_nwords() : 1)) return fail(p, "subsequence: too many candidates under this rule");
    if (!total) return fail(p, "subsequence: no phrase of %d words follows this rule in the text", N);
    pt->sq_total = total;
    pt->ncand = pt->sq_any ? (sh_u128)total * (sh_u128)sh_nwords() : (sh_u128)total;
    {                                                       /* the name of the unit: the rule, the words, their places and sentences */
        sha_stream ss;
        uint32_t head[3] = { 0x5B5E01u + pt->sq_rule + (pt->sq_any ? 0x100u : 0), (uint32_t)pt->sq_par, (uint32_t)n };
        ss_init(&ss);
        ss_add(&ss, (const uint8_t *)head, sizeof head);
        ss_add(&ss, (const uint8_t *)t.w, (size_t)n * sizeof *t.w);
        ss_add(&ss, (const uint8_t *)t.pos, (size_t)n * sizeof *t.pos);
        if (pt->sq_rule == SH_SQ_SENT) ss_add(&ss, (const uint8_t *)t.sen, (size_t)n * sizeof *t.sen);
        if (pt->sq_key) ss_add(&ss, pt->sq_key, (size_t)n);
        ss_end(&ss, pt->digest);
    }
    return true;
}

/* ---- layers: the phrase takes its words from groups that follow each other ----
 * layers <weight> [must @list] <words and @lists> / <words and @lists> / ...
 * Every word the phrase takes from the first layer comes before every word of the second, and so on; the words of
 * one layer stand in any order.  A chronology whose events are known only by their period, a picture read region by
 * region.  A phrase may leave a layer out.  `must @list`: the words of that list are in every phrase.
 * Counted exactly: T[i][r] = the ways to place r words from layer i on = sum over k of C(free, k - must) k! T[i+1][r-k]. */
static sh_u128 ly_ways(const sh_pattern *pt, int i, int k)
{
    int len = pt->ly_off[i + 1] - pt->ly_off[i], f = pt->ly_must[i];
    if (k < f || k > len) return 0;
    return binom_u(len - f, k - f) * fact_u(k);
}

static bool ly_build(sh_pattern *pt, int N)
{
    int m = pt->ly_n;
    long double est = 1;
    pt->ly_T = calloc((size_t)(m + 1) * (size_t)(N + 1), sizeof *pt->ly_T);
    pt->ly_T[(size_t)m * (size_t)(N + 1)] = 1;
    for (int i = m - 1; i >= 0; i--)
        for (int r = 0; r <= N; r++) {
            sh_u128 t = 0;
            long double te = 0;
            for (int k = 0; k <= r; k++) {
                sh_u128 w = ly_ways(pt, i, k), nx = pt->ly_T[(size_t)(i + 1) * (size_t)(N + 1) + (size_t)(r - k)];
                if (!w || !nx) continue;
                te += (long double)w * (long double)nx;
                t += w * nx;
            }
            if (te > est) est = te;
            pt->ly_T[(size_t)i * (size_t)(N + 1) + (size_t)r] = t;
        }
    return est < 1e36L;
}

/* candidate number `rank`: list after list, how many words, which ones (a combination), in which order (a permutation) */
static void ly_get(const sh_pattern *pt, int N, sh_u128 rank, uint16_t *out)
{
    int r = N, at = 0;
    for (int i = 0; i < pt->ly_n && r > 0; i++) {
        int len = pt->ly_off[i + 1] - pt->ly_off[i], f = pt->ly_must[i];
        const uint16_t *w = pt->lw + pt->ly_off[i];
        for (int k = 0; k <= r; k++) {
            sh_u128 ways = ly_ways(pt, i, k), nx = pt->ly_T[(size_t)(i + 1) * (size_t)(N + 1) + (size_t)(r - k)], block = ways * nx;
            if (!block) continue;
            if (rank >= block) { rank -= block; continue; }
            sh_u128 q = rank / nx;                          /* which arrangement of this list */
            rank %= nx;
            sh_u128 pf = fact_u(k), ci = q / pf, pi = q % pf;
            uint16_t pick[SH_MAXW];
            int idx[SH_MAXW];
            for (int j = 0; j < f; j++) pick[j] = w[j];
            if (k > f) { comb_unrank(len - f, k - f, ci, idx); for (int j = 0; j < k - f; j++) pick[f + j] = w[f + idx[j]]; }
            for (int j = 0; j < k; j++) {                   /* permutation number pi of the k words, in factorial base */
                pf /= (sh_u128)(k - j);
                int c = (int)(pi / pf);
                pi %= pf;
                uint16_t v = pick[j + c];
                memmove(pick + j + 1, pick + j, (size_t)c * sizeof *pick);
                pick[j] = v;
            }
            memcpy(out + at, pick, (size_t)k * sizeof *out);
            at += k; r -= k;
            break;
        }
    }
}

static bool ly_holds(const sh_pattern *pt, const sh_phrase *p)
{
    int last = 0, need = 0, got = 0;
    for (int i = 0; i < pt->ly_n; i++) need += pt->ly_must[i];
    for (int q = 0; q < p->n; q++) {
        int li = -1, at = -1;
        for (int i = 0; i < pt->ly_n && li < 0; i++)
            for (int j = pt->ly_off[i]; j < pt->ly_off[i + 1]; j++) if (pt->lw[j] == p->w[q]) { li = i; at = j - pt->ly_off[i]; break; }
        if (li < last) return false;                        /* not in a list, or back to an earlier one */
        for (int z = 0; z < q; z++) if (p->w[z] == p->w[q]) return false;
        if (at < pt->ly_must[li]) got++;
        last = li;
    }
    return got == need;
}

static int cmp_u16(const void *a, const void *b) { return (int)*(const uint16_t *)a - (int)*(const uint16_t *)b; }

static bool parse_layers(parser *p, sh_rule *r, sh_pattern *pt)
{
    static const char *usage = "usage: layers <weight> [must @list] <words and @lists> / <words and @lists> / ...";
    int N = r->words, i = 2, must = -1, cap = 64, n = 0, nl = 0;
    if (p->ntok < 3 || !number(p, p->tok[1], &pt->w)) return fail(p, "%s", usage);
    if (!strcmp(p->tok[i], "must")) {
        if (i + 1 >= p->ntok || p->tok[i + 1][0] != '@' || (must = find_list(p->m, p->tok[i + 1] + 1)) < 0) return fail(p, "layers: must @list (a list defined above)");
        p->m->list[must].used = true;
        i += 2;
    }
    uint16_t *w = malloc((size_t)cap * sizeof *w);
    int *off = calloc((size_t)p->ntok + 2, sizeof *off), *nm = calloc((size_t)p->ntok + 2, sizeof *nm);
    bool open = false;                                      /* the current layer holds words: a `/` closes it */
#define LY_FAIL(...) do { free(w); free(off); free(nm); return fail(p, __VA_ARGS__); } while (0)
#define LY_ADD(x) do { if (n == cap) w = realloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = (uint16_t)(x); } while (0)
    for (; i < p->ntok; i++) {
        const char *t = p->tok[i];
        if (!strcmp(t, "/")) { if (open) { off[++nl] = n; open = false; } continue; }
        if (t[0] == '@') {
            int l = find_list(p->m, t + 1);
            if (l < 0) LY_FAIL("layers: no list %s", t + 1);
            p->m->list[l].used = true;
            for (int j = 0; j < p->m->list[l].n; j++) LY_ADD(p->m->list[l].w[j]);
            if (p->m->list[l].n) open = true;
            continue;
        }
        int x = sh_word_index(t);
        if (x < 0) LY_FAIL("layers: \"%s\" is not a word of the list", t);
        LY_ADD(x);
        open = true;
    }
    if (open) off[++nl] = n;
    if (nl < 1) LY_FAIL("%s", usage);
    for (int a = 0; a < n; a++) for (int b = a + 1; b < n; b++) if (w[a] == w[b]) { const char *twice = sh_word(w[a]); LY_FAIL("layers: the word %s is there twice", twice); }
    int nmust = 0;
    for (int l = 0; l < nl; l++) {                          /* in each layer: the words that must be taken first, each part sorted */
        uint16_t *a = w + off[l];
        int len = off[l + 1] - off[l], f = 0;
        for (int j = 0; j < len; j++) {
            bool is = false;
            if (must >= 0) for (int q = 0; q < p->m->list[must].n; q++) if (p->m->list[must].w[q] == a[j]) is = true;
            if (is) { uint16_t v = a[j]; a[j] = a[f]; a[f++] = v; }
        }
        qsort(a, (size_t)f, sizeof *a, cmp_u16);
        qsort(a + f, (size_t)(len - f), sizeof *a, cmp_u16);
        nm[l] = f; nmust += f;
    }
    if (must >= 0 && nmust != p->m->list[must].n) LY_FAIL("layers: a word of the `must` list is in no layer");
    if (n < N || nmust > N) LY_FAIL("layers: %d words in the layers, %d that must be taken, the rule has %d", n, nmust, N);
    pt->src = SH_SRC_LAYERS; pt->lw = w; pt->nseq = n; pt->ly_n = nl; pt->ly_off = off; pt->ly_must = nm;
    if (!ly_build(pt, N)) return fail(p, "layers: too many candidates");
    pt->ncand = pt->ly_T[(size_t)N];
    if (!pt->ncand) return fail(p, "layers: no phrase of %d words can be made", N);
    {
        sha_stream ss;
        uint32_t head[2] = { 0x1A7E2500u, (uint32_t)nl };
        ss_init(&ss);
        ss_add(&ss, (const uint8_t *)head, sizeof head);
        for (int l = 0; l <= nl; l++) { uint32_t v[2] = { (uint32_t)off[l], l < nl ? (uint32_t)nm[l] : 0 }; ss_add(&ss, (const uint8_t *)v, sizeof v); }
        ss_add(&ss, (const uint8_t *)w, (size_t)n * sizeof *w);
        ss_end(&ss, pt->digest);
    }
    snprintf(pt->text, sizeof pt->text, "%d layers of %d words%s", nl, n, nmust ? ", some of them in every phrase" : "");
    return true;
}

/* The candidates of a pattern multiply exactly up to a bound no search will meet (2^110, about 1.3e33); beyond it: the bound. */
#define NC_MAX ((sh_u128)1 << 110)
static sh_u128 nc_mul(sh_u128 a, unsigned b) { return b && a > NC_MAX / b ? NC_MAX + 1 : a * b; }

/* generator <weight> <name> <first>-<last>: the entropies a weak generator makes of the numbers first..last */
static bool parse_generator(parser *p, sh_rule *r, sh_pattern *pt)
{
    int N = r->words, nb = N * 4 / 3;
    char *e;
    if (p->ntok != 4 || !number(p, p->tok[1], &pt->w)) return fail(p, "usage: generator <weight> <name> <first>-<last>");
    if (N % 3 || N < 12) return fail(p, "generator: for a phrase of 12, 15, 18, 21 or 24 words");
    pt->gen = sh_gen_find(p->tok[2]);
    if (pt->gen < 0) {
        char names[600] = "";
        size_t l = 0;
        for (int g = 0; g < sh_gen_count() && l < sizeof names; g++) l += (size_t)snprintf(names + l, sizeof names - l, "%s%s", g ? ", " : "", sh_gen_name(g));
        return fail(p, "unknown generator %s (there are: %s)", p->tok[2], names);
    }
    if (!sh_gen_takes(pt->gen, nb)) return fail(p, "generator %s cannot make an entropy for %d words", p->tok[2], N);
    unsigned long long a = strtoull(p->tok[3], &e, 0), b = a;
    if (e == p->tok[3] || (*e && *e != '-')) return fail(p, "generator: the range is <first>-<last>, two whole numbers");
    if (*e == '-') { const char *q = e + 1; b = strtoull(q, &e, 0); if (e == q || *e) return fail(p, "generator: the range is <first>-<last>, two whole numbers"); }
    if (b < a || b > sh_gen_last(pt->gen) || b - a == UINT64_MAX) return fail(p, "generator %s takes numbers up to %llu", p->tok[2], (unsigned long long)sh_gen_last(pt->gen));
    pt->src = SH_SRC_GENERATOR; pt->entropy = true; pt->first = a; pt->ncand = (sh_u128)(b - a) + 1; pt->nhex = nb * 2;
    snprintf(pt->text, sizeof pt->text, "%s %llu-%llu", p->tok[2], a, b);
    return true;
}

static bool parse_pattern(parser *p, sh_rule *r)
{
    bool ent = !strcmp(p->tok[0], "entropy");
    if (r->nclass) return fail(p, "a rule has either pick lines or phrase / entropy lines, not both");
    if ((r->npat & (r->npat - 1)) == 0) r->pat = realloc(r->pat, (size_t)(r->npat ? 2 * r->npat : 1) * sizeof *r->pat);
    if (r->npat >= 1 << 24) return fail(p, "too many patterns in a rule");
    sh_pattern *pt = &r->pat[r->npat];
    memset(pt, 0, sizeof *pt);
    pt->entropy = ent;
    if (!strcmp(p->tok[0], "subsequence")) {
        if (!parse_subsequence(p, r, pt)) return false;
        r->npat++;
        return true;
    }
    if (!strcmp(p->tok[0], "layers")) {
        if (!parse_layers(p, r, pt)) return false;
        r->npat++;
        return true;
    }
    if (!strcmp(p->tok[0], "phrases") || !strcmp(p->tok[0], "entropies") || !strcmp(p->tok[0], "generator")) {
        pt->entropy = strcmp(p->tok[0], "phrases") != 0;
        if (!(strcmp(p->tok[0], "generator") ? parse_pattern_file(p, r, pt) : parse_generator(p, r, pt))) return false;
        r->npat++;
        return true;
    }
    if (p->ntok < 3 || !number(p, p->tok[1], &pt->w)) return fail(p, ent ? "usage: entropy <weight> <hex digits, ? and letters G-Z>" : "usage: phrase <weight> <slot> ...");
    size_t tl = 0;
    for (int i = 2; i < p->ntok && tl + 1 < sizeof pt->text; i++) tl += (size_t)snprintf(pt->text + tl, sizeof pt->text - tl, "%s%s", i > 2 ? " " : "", p->tok[i]);
    if (tl >= sizeof pt->text) memcpy(pt->text + sizeof pt->text - 4, "...", 4);
    sh_u128 nc = 1;
    if (ent) {
        const char *h = p->tok[2];
        int N = r->words, letter[26];
        if (p->ntok != 3 || N % 3 || N < 12) return fail(p, "entropy: one string of hex digits, for a phrase of 12, 15, 18, 21 or 24 words");
        if ((int)strlen(h) != N * 8 / 3) return fail(p, "entropy: %d words take %d hex digits, this has %d", N, N * 8 / 3, (int)strlen(h));
        memset(letter, -1, sizeof letter);
        pt->nhex = N * 8 / 3;
        for (int i = 0; i < pt->nhex; i++) {
            char c = h[i];
            if (c >= '0' && c <= '9') pt->hex[i] = (int8_t)(c - '0');
            else if ((c | 32) >= 'a' && (c | 32) <= 'f') pt->hex[i] = (int8_t)((c | 32) - 'a' + 10);
            else if (c == '?') pt->hex[i] = (int8_t)(-1 - pt->nvar++);
            else if (c >= 'G' && c <= 'Z') { if (letter[c - 'A'] < 0) letter[c - 'A'] = pt->nvar++; pt->hex[i] = (int8_t)(-1 - letter[c - 'A']); }
            else return fail(p, "entropy: `%c` is not a hex digit, ? or a letter G-Z", c);
        }
        if (pt->nvar > 28) return fail(p, "entropy: more than 28 free digits");
        for (int i = 0; i < pt->nvar; i++) nc = nc_mul(nc, 16);
    } else {
        if (p->ntok - 2 != r->words) return fail(p, "phrase: %d slots, the rule has %d words (put `words N` before the patterns)", p->ntok - 2, r->words);
        for (int q = 0; q < r->words; q++) {
            const char *t = p->tok[q + 2];
            sh_slot *sl = &pt->slot[q];
            char *e;
            if (!strcmp(t, "*") || !strcmp(t, "?")) { sl->kind = SH_SLOT_SET; sl->n = sh_nwords(); sl->w = NULL; }   /* any word */
            else if (t[0] == '=') {
                long v = strtol(t + 1, &e, 10);
                if (e == t + 1 || *e || v < 1 || v > q) return fail(p, "phrase: `%s` in slot %d must name an earlier slot", t, q + 1);
                sl->kind = SH_SLOT_SAME; sl->ref = (int16_t)(v - 1);
            } else if ((t[0] == '+' || t[0] == '-') && t[1]) {
                long v = strtol(t, &e, 10);
                if (*e || !q || v < -2047 || v > 2047) return fail(p, "phrase: `%s` in slot %d: a step of -2047..2047 from the slot before", t, q + 1);
                sl->kind = SH_SLOT_STEP; sl->ref = (int16_t)v;
            } else if (t[0] == '@') {
                int l = find_list(p->m, t + 1);
                if (l < 0 || !p->m->list[l].n) return fail(p, "unknown or empty list %s", t);
                p->m->list[l].used = true;
                sl->kind = SH_SLOT_SET; sl->n = p->m->list[l].n; sl->w = p->m->list[l].w;
            } else if (is_selector(t)) {                    /* b*  ?????  ~word: the words of that form */
                uint8_t *hit = malloc((size_t)sh_nwords());
                int cnt = selector_words(t, hit), k = 0;
                if (!cnt) { free(hit); return fail(p, "phrase: no word of the list fits %s (slot %d)", t, q + 1); }
                uint16_t *many = malloc((size_t)cnt * sizeof *many);
                for (int x = 0; x < sh_nwords(); x++) if (hit[x]) many[k++] = (uint16_t)x;
                free(hit);
                sl->kind = SH_SLOT_SET; sl->n = cnt; sl->w = many;
            } else {
                int x = sh_word_index(t);
                if (x < 0) return fail(p, "\"%s\" is not a BIP39 word, a list, a form (s*, ?????, ~word), *, =N or a step", t);
                uint16_t *one = malloc(sizeof *one);
                *one = (uint16_t)x;
                sl->kind = SH_SLOT_SET; sl->n = 1; sl->w = one;
            }
            if (sl->kind == SH_SLOT_SET) { nc = nc_mul(nc, (unsigned)sl->n); if (sl->n > 1) pt->freeslot[pt->nfree++] = (uint8_t)q; }
        }
    }
    if (nc > NC_MAX) return fail(p, "this pattern has more than 1e33 candidates");
    pt->ncand = nc;
    r->npat++;
    return true;
}

/* ---------- require: expressions on the numbers of the words ---------- */
typedef struct { const char *s; int pos; sh_rqop *op; int n, cap; bool set; int maxpos; char err[120]; } rqc;

static void rq_emit(rqc *c, uint8_t op, int64_t v)
{
    if (c->n == c->cap) c->op = realloc(c->op, (size_t)(c->cap = c->cap ? 2 * c->cap : 32) * sizeof *c->op);
    c->op[c->n].op = op; c->op[c->n].v = v; c->n++;
}
static void rq_space(rqc *c) { while (c->s[c->pos] == ' ' || c->s[c->pos] == '\t') c->pos++; }
static bool rq_word(rqc *c, const char *w)                  /* a keyword, not the start of a longer name */
{
    rq_space(c);
    size_t l = strlen(w);
    if (strncmp(c->s + c->pos, w, l)) return false;
    char nx = c->s[c->pos + (int)l];
    if ((nx >= 'a' && nx <= 'z') || (nx >= '0' && nx <= '9') || nx == '_') return false;
    c->pos += (int)l;
    return true;
}
static bool rq_sym(rqc *c, const char *w) { rq_space(c); size_t l = strlen(w); if (strncmp(c->s + c->pos, w, l)) return false; c->pos += (int)l; return true; }
static bool rq_or(rqc *c);
static bool rq_fail(rqc *c, const char *what) { if (!c->err[0]) snprintf(c->err, sizeof c->err, "%s at \"%.20s\"", what, c->s + c->pos); return false; }
static bool rq_primary(rqc *c)
{
    rq_space(c);
    const char *t = c->s + c->pos;
    if (*t >= '0' && *t <= '9') {
        char *e;
        long long v = strtoll(t, &e, 10);
        c->pos += (int)(e - t);
        rq_emit(c, SH_RQ_NUM, v);
        return true;
    }
    if (rq_sym(c, "(")) { if (!rq_or(c)) return false; if (!rq_sym(c, ")")) return rq_fail(c, "expected )"); return true; }
    if (rq_word(c, "abs")) { if (!rq_sym(c, "(")) return rq_fail(c, "expected ( after abs"); if (!rq_or(c)) return false; if (!rq_sym(c, ")")) return rq_fail(c, "expected )"); rq_emit(c, SH_RQ_ABS, 0); return true; }
    if (rq_word(c, "sumi")) { rq_emit(c, SH_RQ_SUMI, 0); return true; }
    if (rq_word(c, "sum")) { rq_emit(c, SH_RQ_SUM, 0); return true; }
    if (rq_word(c, "increasing")) { rq_emit(c, SH_RQ_INC, 0); c->set = false; return true; }
    if (rq_word(c, "decreasing")) { rq_emit(c, SH_RQ_DEC, 0); c->set = false; return true; }
    if ((*t == 'n' || *t == 'i') && t[1] >= '1' && t[1] <= '9') {
        char *e;
        long k = strtol(t + 1, &e, 10);
        if ((*e >= 'a' && *e <= 'z') || *e == '_') return rq_fail(c, "unknown name");
        if (k < 1 || k > SH_MAXW) return rq_fail(c, "no such position");
        c->pos += (int)(e - t);
        rq_emit(c, *t == 'n' ? SH_RQ_N : SH_RQ_I, k - 1);
        if (k > c->maxpos) c->maxpos = (int)k;
        c->set = false;
        return true;
    }
    return rq_fail(c, "expected a number, n1..n24, i1..i24, sum, sumi, increasing, decreasing, abs( or (");
}
static bool rq_unary(rqc *c)
{
    if (rq_sym(c, "-")) { if (!rq_unary(c)) return false; rq_emit(c, SH_RQ_NEG, 0); return true; }
    return rq_primary(c);
}
static bool rq_mul(rqc *c)
{
    if (!rq_unary(c)) return false;
    for (;;) {
        uint8_t op = rq_sym(c, "*") ? SH_RQ_MUL : rq_sym(c, "/") ? SH_RQ_DIV : rq_sym(c, "%") ? SH_RQ_MOD : 255;
        if (op == 255) return true;
        if (!rq_unary(c)) return false;
        rq_emit(c, op, 0);
    }
}
static bool rq_add(rqc *c)
{
    if (!rq_mul(c)) return false;
    for (;;) {
        uint8_t op = rq_sym(c, "+") ? SH_RQ_ADD : rq_sym(c, "-") ? SH_RQ_SUB : 255;
        if (op == 255) return true;
        if (!rq_mul(c)) return false;
        rq_emit(c, op, 0);
    }
}
static bool rq_cmp(rqc *c)
{
    if (!rq_add(c)) return false;
    uint8_t op = rq_sym(c, "==") ? SH_RQ_EQ : rq_sym(c, "!=") ? SH_RQ_NE : rq_sym(c, "<=") ? SH_RQ_LE : rq_sym(c, ">=") ? SH_RQ_GE
               : rq_sym(c, "<") ? SH_RQ_LT : rq_sym(c, ">") ? SH_RQ_GT : 255;
    if (op == 255) return true;
    if (!rq_add(c)) return false;
    rq_emit(c, op, 0);
    rq_space(c);
    if (strchr("=!<>", c->s[c->pos]) && c->s[c->pos]) return rq_fail(c, "comparisons do not chain: use and");
    return true;
}
static bool rq_not(rqc *c)
{
    if (rq_word(c, "not")) { if (!rq_not(c)) return false; rq_emit(c, SH_RQ_NOT, 0); return true; }
    return rq_cmp(c);
}
static bool rq_and(rqc *c)
{
    if (!rq_not(c)) return false;
    while (rq_word(c, "and")) { if (!rq_not(c)) return false; rq_emit(c, SH_RQ_AND, 0); }
    return true;
}
static bool rq_or(rqc *c)
{
    if (!rq_and(c)) return false;
    while (rq_word(c, "or")) { if (!rq_and(c)) return false; rq_emit(c, SH_RQ_OR, 0); }
    return true;
}

bool sh_require_holds(const sh_require *q, const uint16_t *w, int n)
{
    int64_t st[64];
    int sp = 0;
    for (int i = 0; i < q->n; i++) {
        const sh_rqop *o = &q->op[i];
        int64_t a, b;
        switch (o->op) {
        case SH_RQ_NUM: st[sp++] = o->v; break;
        case SH_RQ_N: st[sp++] = o->v < n ? (int64_t)w[o->v] + 1 : 0; break;
        case SH_RQ_I: st[sp++] = o->v < n ? (int64_t)w[o->v] : 0; break;
        case SH_RQ_SUM: a = 0; for (int j = 0; j < n; j++) a += w[j] + 1; st[sp++] = a; break;
        case SH_RQ_SUMI: a = 0; for (int j = 0; j < n; j++) a += w[j]; st[sp++] = a; break;
        case SH_RQ_INC: a = 1; for (int j = 1; j < n; j++) a = a && w[j] > w[j - 1]; st[sp++] = a; break;
        case SH_RQ_DEC: a = 1; for (int j = 1; j < n; j++) a = a && w[j] < w[j - 1]; st[sp++] = a; break;
        case SH_RQ_NEG: st[sp - 1] = (int64_t)(0 - (uint64_t)st[sp - 1]); break;          /* wrapping, never undefined */
        case SH_RQ_ABS: if (st[sp - 1] < 0) st[sp - 1] = (int64_t)(0 - (uint64_t)st[sp - 1]); break;
        case SH_RQ_NOT: st[sp - 1] = !st[sp - 1]; break;
        default:
            b = st[--sp]; a = st[sp - 1];
            switch (o->op) {
            case SH_RQ_ADD: a = (int64_t)((uint64_t)a + (uint64_t)b); break;
            case SH_RQ_SUB: a = (int64_t)((uint64_t)a - (uint64_t)b); break;
            case SH_RQ_MUL: a = (int64_t)((uint64_t)a * (uint64_t)b); break;
            case SH_RQ_DIV: if (!b) return false; a = b == -1 ? (int64_t)(0 - (uint64_t)a) : a / b; break;
            case SH_RQ_MOD: if (!b) return false; a = b == -1 ? 0 : a % b; break;
            case SH_RQ_EQ: a = a == b; break;
            case SH_RQ_NE: a = a != b; break;
            case SH_RQ_LT: a = a < b; break;
            case SH_RQ_LE: a = a <= b; break;
            case SH_RQ_GT: a = a > b; break;
            case SH_RQ_GE: a = a >= b; break;
            case SH_RQ_AND: a = a && b; break;
            case SH_RQ_OR: a = a || b; break;
            }
            st[sp - 1] = a;
        }
    }
    return sp > 0 && st[sp - 1] != 0;
}

/* require <expression>: the tokens of the line, joined by single spaces, are the text of the condition (and its identity) */
static bool parse_require(parser *p, sh_rule *r)
{
    char text[160] = "";
    size_t l = 0;
    for (int i = 1; i < p->ntok; i++) l += (size_t)snprintf(text + l, l < sizeof text ? sizeof text - l : 0, "%s%s", i > 1 ? " " : "", p->tok[i]);
    if (p->ntok < 2) return fail(p, "usage: require <expression>, for example: require sum == 60 and n1 < n2");
    if (l >= sizeof text) return fail(p, "the expression of `require` is too long (at most %d characters)", (int)sizeof text - 1);
    rqc c = { .s = text, .set = true };
    if (!rq_or(&c) || (rq_space(&c), c.s[c.pos])) { free(c.op); return fail(p, "require: %s", c.err[0] ? c.err : "unexpected text at the end"); }
    int depth = 0, maxd = 0;                                 /* the stack the program needs */
    for (int i = 0; i < c.n; i++) {
        uint8_t o = c.op[i].op;
        if (o <= SH_RQ_DEC) depth++;
        else if (o >= SH_RQ_ADD && o != SH_RQ_NEG && o != SH_RQ_ABS && o != SH_RQ_NOT) depth--;
        if (depth > maxd) maxd = depth;
    }
    if (maxd > 60) { free(c.op); return fail(p, "require: the expression is nested too deeply"); }
    r->req = realloc(r->req, (size_t)(r->nreq + 1) * sizeof *r->req);
    sh_require *q = &r->req[r->nreq++];
    q->n = c.n; q->op = c.op; q->set = c.set; q->maxpos = c.maxpos;
    snprintf(q->text, sizeof q->text, "%s", text);
    if (q->set) r->req_set = true; else r->req_phrase = true;
    return true;
}

/* ---- table: a belief for every place of the phrase ----
 *   table [top K]
 *     place 1 moon 0.45 / subject this 0.30 / rest 0.25
 *     place 3 tower 0.90
 *   end
 * A place has tiers: words that share a belief equally.  `rest` is every word of the list the place does not name; it
 * takes the weight written after it, or what the others leave to 1.  A place without a line is `rest 1`.  The places
 * are independent, so a word may stand twice.  The probability of a phrase is the product of the beliefs of its words,
 * and the phrases are tried from the most probable down: a choice of one tier in each place is one line of the rule (a
 * `phrase` with those sets), and the plan runs the lines by probability per phrase.  The K most probable lines are
 * made (20000 unless `top` says otherwise); the weight of the others is counted and not searched. */
#define TB_MAXTIER 8
typedef struct { uint16_t *w; int n; double wt; } tb_tier;
typedef struct { double key; int from; uint8_t idx[SH_MAXW]; } tb_node;

static void tb_push(tb_node *h, int *n, const tb_node *x)
{
    int i = (*n)++;
    h[i] = *x;
    while (i > 0 && h[(i - 1) / 2].key < h[i].key) { tb_node t = h[i]; h[i] = h[(i - 1) / 2]; h[(i - 1) / 2] = t; i = (i - 1) / 2; }
}

static void tb_pop(tb_node *h, int *n, tb_node *out)
{
    *out = h[0];
    h[0] = h[--*n];
    for (int i = 0;;) {
        int l = 2 * i + 1, r = l + 1, m = i;
        if (l < *n && h[l].key > h[m].key) m = l;
        if (r < *n && h[r].key > h[m].key) m = r;
        if (m == i) break;
        tb_node t = h[i]; h[i] = h[m]; h[m] = t; i = m;
    }
}

static bool parse_table(parser *p, sh_rule *r)
{
    int N = r->words, K = 20000, nt[SH_MAXW] = {0}, nw = sh_nwords();
    static tb_tier tier[SH_MAXW][TB_MAXTIER];
    bool rest_at[SH_MAXW] = {0};
    if (r->npat || r->nclass) return fail(p, "table: a rule is a table alone (no pick lines, no other patterns)");
    if (p->ntok == 3 && !strcmp(p->tok[1], "top")) { K = atoi(p->tok[2]); if (K < 1 || K > 1000000) return fail(p, "table: top 1..1000000"); }
    else if (p->ntok != 1) return fail(p, "usage: table [top K], then lines `place N words belief / words belief / rest [belief]`, then end");
    memset(tier, 0, sizeof tier);
    uint8_t *named = malloc((size_t)nw);
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end")) break;
        int q = p->ntok >= 3 && !strcmp(p->tok[0], "place") ? atoi(p->tok[1]) - 1 : -1;
        if (q < 0 || q >= N || nt[q]) { free(named); return fail(p, "table: `place N ...` with N from 1 to %d, each place once", N); }
        int a = 2, total = p->ntok;
        while (a < total) {
            int b = a;
            while (b < total && strcmp(p->tok[b], "/")) b++;
            tb_tier *t = &tier[q][nt[q]];
            double w = -1;
            if (nt[q] >= TB_MAXTIER - 1) { free(named); return fail(p, "table: at most %d tiers in a place", TB_MAXTIER - 1); }
            if (!strcmp(p->tok[a], "rest")) {
                if (rest_at[q] || b - a > 2 || (b - a == 2 && (!number(p, p->tok[a + 1], &w) || w < 0))) { free(named); return fail(p, "table: `rest` or `rest <belief>`, once in a place"); }
                rest_at[q] = true; t->n = -1; t->wt = w;    /* its words and, when not written, its belief: at the end of the place */
            } else {
                if (b - a < 2 || !number(p, p->tok[b - 1], &w) || w <= 0) { free(named); return fail(p, "table: a tier is words and then their belief, e.g. `moon tower 0.6`"); }
                p->ntok = b - 1;
                t->n = words_of(p, a, &t->w);
                p->ntok = total;
                if (t->n <= 0) { free(named); return t->n < 0 ? false : fail(p, "table: place %d: a tier with no word", q + 1); }
                t->wt = w;
            }
            nt[q]++;
            a = b + 1;
        }
    }
    long double mass = 0;
    for (int q = 0; q < N; q++) {                           /* `rest`: the words the place does not name, with what is left of 1 */
        double sum = 0;
        int ri = -1;
        memset(named, 0, (size_t)nw);
        for (int i = 0; i < nt[q]; i++) {
            if (tier[q][i].n < 0) { ri = i; continue; }
            sum += tier[q][i].wt;
            int kept = 0;
            for (int j = 0; j < tier[q][i].n; j++) {            /* a word belongs to the first tier that names it: `gate 0.6 / g* 0.3` */
                uint16_t x = tier[q][i].w[j];
                if (!named[x]) { named[x] = 1; tier[q][i].w[kept++] = x; }
            }
            if (!kept) { free(named); return fail(p, "table: place %d: every word of a tier is already in a tier before it", q + 1); }
            tier[q][i].n = kept;
        }
        if (ri < 0 && sum < 1 - 1e-9) ri = nt[q]++;         /* not written: it is there all the same, with the remainder */
        if (ri >= 0) {
            tb_tier *t = &tier[q][ri];
            if (t->wt < 0 || t->n == 0) t->wt = 1 - sum;
            t->w = malloc((size_t)nw * sizeof *t->w); t->n = 0;
            for (int x = 0; x < nw; x++) if (!named[x]) t->w[t->n++] = (uint16_t)x;
            if (t->wt <= 1e-12 || !t->n) { free(t->w); tier[q][ri] = tier[q][nt[q] - 1]; nt[q]--; }
            else sum += t->wt;
        }
        if (!nt[q] || sum > 1 + 1e-6) { free(named); return fail(p, "table: the beliefs of place %d sum to %.6g (at most 1)", q + 1, sum); }
        for (int i = 0; i < nt[q]; i++) tier[q][i].wt /= sum;
        for (int i = 1; i < nt[q]; i++)                      /* the tiers of a place by belief per word, the best first */
            for (int j = i; j > 0 && tier[q][j].wt / tier[q][j].n > tier[q][j - 1].wt / tier[q][j - 1].n; j--) { tb_tier t = tier[q][j]; tier[q][j] = tier[q][j - 1]; tier[q][j - 1] = t; }
    }
    free(named);
    tb_node *heap = malloc(((size_t)K * (size_t)N + 2) * sizeof *heap), cur;
    int hn = 0;
    memset(&cur, 0, sizeof cur);
    for (int q = 0; q < N; q++) cur.key += log(tier[q][0].wt / tier[q][0].n);
    tb_push(heap, &hn, &cur);
    for (int made = 0; made < K && hn > 0; made++) {
        tb_pop(heap, &hn, &cur);
        if ((r->npat & (r->npat - 1)) == 0) r->pat = realloc(r->pat, (size_t)(r->npat ? 2 * r->npat : 1) * sizeof *r->pat);
        sh_pattern *pt = &r->pat[r->npat++];
        memset(pt, 0, sizeof *pt);
        sh_u128 nc = 1;
        long double w = 1;
        size_t l = (size_t)snprintf(pt->text, sizeof pt->text, "table");
        for (int q = 0; q < N; q++) {
            const tb_tier *t = &tier[q][cur.idx[q]];
            pt->slot[q].kind = SH_SLOT_SET; pt->slot[q].n = t->n; pt->slot[q].w = t->w;
            if (t->n > 1) pt->freeslot[pt->nfree++] = (uint8_t)q;
            nc = nc_mul(nc, (unsigned)t->n); w *= t->wt;
            if (l < sizeof pt->text - 12) l += (size_t)(t->n == 1 ? snprintf(pt->text + l, sizeof pt->text - l, " %.8s", sh_word(t->w[0])) : t->n > nw / 2 ? snprintf(pt->text + l, sizeof pt->text - l, " *") : snprintf(pt->text + l, sizeof pt->text - l, " {%d}", t->n));
        }
        if (nc > NC_MAX) { r->npat--; break; }
        pt->ncand = nc; pt->w = (double)w;
        mass += w;
        for (int q = cur.from; q < N; q++)                   /* the next lines: one tier lower in one place, never the same line twice */
            if (cur.idx[q] + 1 < nt[q]) {
                tb_node nx = cur;
                nx.key += log(tier[q][cur.idx[q] + 1].wt / tier[q][cur.idx[q] + 1].n) - log(tier[q][cur.idx[q]].wt / tier[q][cur.idx[q]].n);
                nx.idx[q]++; nx.from = q;
                tb_push(heap, &hn, &nx);
            }
    }
    free(heap);
    if (!r->npat) return fail(p, "table: nothing to search");
    r->pat_rest = mass < 1 - 1e-12L ? (double)(1 - mass) : 0;
    r->has_table = true;
    return true;
}

/* ---- what a model leaves out has a default ----
 * No `passes`: no passphrase.  No `schemes`: a BIP39 phrase on the plan `default`.  No plan of that name: the usual paths
 * of the kinds of address among the targets, five addresses each.  No `orders`: any order.  So the shortest model is a
 * target and a rule.  The blocks are made the first time a rule needs them, by the same code that reads a model. */
static bool play_block(parser *p, const char *text, bool (*fn)(parser *))
{
    if (p->nplay >= (int)(sizeof p->play / sizeof p->play[0])) return fail(p, "definitions nested too deep");
    int line = p->line;
    p->play[p->nplay++] = text;
    bool ok = next_line(p) && fn(p);
    p->line = line;
    return ok;
}

static bool default_plan(parser *p)
{
    sh_model *m = p->m;
    if (find_plan(m, "default") >= 0) return true;
    const sh_targets *t = &m->targets;
    bool b44 = !t->n, b49 = false, b84 = false, b86 = false, eth = false, l44 = false, l49 = false, l84 = false, doge = false;
    bool t44 = false, t49 = false, t84 = false, t86 = false;    /* testnet: coin type 1 */
    bool acct = false;                                      /* an extended public key: the key of an account, most often */
    for (int i = 0; i < t->n; i++) {
        const char *a = t->addr[i];
        int k = t->kind[i];
        if (k == SH_ETH) eth = true;
        else if (!strncmp(a, "tb1p", 4)) t86 = true;
        else if (!strncmp(a, "tb1", 3)) t84 = true;
        else if (a[0] == 'm' || a[0] == 'n') t44 = true;
        else if (a[0] == '2') t49 = true;
        else if (k == SH_P2TR) b86 = true;
        else if (!strncmp(a, "ltc1", 4)) l84 = true;
        else if (a[0] == 'L') l44 = true;
        else if (a[0] == 'M') l49 = true;
        else if (a[0] == 'D' || a[0] == 'A' || a[0] == '9') doge = true;
        else if (k == SH_P2SH) b49 = true;
        else if (k == SH_P2WPKH) b84 = true;
        else if (k == SH_P2PKH) b44 = true;
        else { b44 = b49 = b84 = true; if (strlen(a) > 100 && a[0] != '0') acct = true; }     /* a public key, an xpub: wherever a wallet would keep it */
    }
    m->plan = grow(m->plan, m->nplan, sizeof *m->plan);
    sh_named_plan *np = &m->plan[m->nplan];
    memset(np, 0, sizeof *np);
    setname(np->name, "default");
    snprintf(np->text, sizeof np->text, "%s%s%s%s%s%s%s%s%s%s%s%s%s%s", acct ? "m/44'/0'/0' m/49'/0'/0' m/84'/0'/0' m/86'/0'/0' " : "",
             b44 ? "m/44'/0'/0'/0/0-4 " : "", b49 ? "m/49'/0'/0'/0/0-4 " : "", b84 ? "m/84'/0'/0'/0/0-4 " : "", b86 ? "m/86'/0'/0'/0/0-4 " : "",
             eth ? "m/44'/60'/0'/0/0-4 " : "", l44 ? "m/44'/2'/0'/0/0-4 " : "", l49 ? "m/49'/2'/0'/0/0-4 " : "", l84 ? "m/84'/2'/0'/0/0-4 " : "",
             doge ? "m/44'/3'/0'/0/0-4 " : "", t44 ? "m/44'/1'/0'/0/0-4 " : "", t49 ? "m/49'/1'/0'/0/0-4 " : "", t84 ? "m/84'/1'/0'/0/0-4 " : "",
             t86 ? "m/86'/1'/0'/0/0-4 " : "");
    size_t l = strlen(np->text);
    if (l) np->text[l - 1] = 0;
    char e[160];
    if (!l || !sh_plan_parse(&np->plan, np->text, e, sizeof e)) return fail(p, "no default plan for these targets: write a `plan` line (%s)", l ? e : "no usual path");
    snprintf(np->plan.name, sizeof np->plan.name, "default");
    m->nplan++;
    return true;
}

static bool rule_defaults(parser *p, sh_rule *r)
{
    sh_model *m = p->m;
    if (r->passes < 0) {
        if (find_passes(m, "default") < 0 && !play_block(p, "passes default\n  none 1\nend\n", parse_passes)) return false;
        r->passes = find_passes(m, "default");
    }
    if (r->schemes < 0) {
        if (find_schemes(m, "default") < 0 && (!default_plan(p) || !play_block(p, "schemes default\n  bip39 default 1\nend\n", parse_schemes))) return false;
        r->schemes = find_schemes(m, "default");
    }
    if (r->orders < 0 && !r->npat) {
        if (find_orders(m, "default") < 0 && !play_block(p, "orders default\n  free 1\nend\n", parse_orders)) return false;
        r->orders = find_orders(m, "default");
    }
    return r->passes >= 0 && r->schemes >= 0 && (r->npat || r->orders >= 0);
}

static bool parse_rule(parser *p, defaults d, int depth)
{
    sh_model *m = p->m;
    double share = 1;
    if ((p->ntok != 2 && p->ntok != 3) || (p->ntok == 3 && !number(p, p->tok[2], &share))) return fail(p, "usage: rule <name> [<share>]   (the share is 1 when left out)");
    m->rule = grow(m->rule, m->nrule, sizeof *m->rule);
    sh_rule *r = &m->rule[m->nrule];
    memset(r, 0, sizeof *r);
    setname(r->name, p->tok[1]);
    r->words = 12; r->orders = d.orders; r->passes = d.passes; r->schemes = d.schemes;
    add_tnode(m, r->name, depth, share, 'r');
    while (next_line(p)) {
        const char *k = p->tok[0];
        if (!strcmp(k, "end")) break;
        if (r->has_table) return fail(p, "rule %s: after a table only `end`", r->name);
        if (!strcmp(k, "table")) { if (!parse_table(p, r)) return false; continue; }
        if (!strcmp(k, "words")) {
            if (p->ntok != 2 || (r->words = atoi(p->tok[1])) < 1 || r->words > SH_MAXW) return fail(p, "usage: words <1..%d>", SH_MAXW);
            if (r->npat) return fail(p, "`words` must come before the patterns of the rule");
        } else if (!strcmp(k, "phrase") || !strcmp(k, "entropy") || !strcmp(k, "phrases") || !strcmp(k, "entropies") || !strcmp(k, "generator") || !strcmp(k, "subsequence") || !strcmp(k, "layers")) {
            if (sh_wordlist_id() < 0 && strcmp(k, "phrase") && strcmp(k, "phrases") && strcmp(k, "subsequence") && strcmp(k, "layers")) return fail(p, "%s: entropies are BIP39's; the electrum1 list has none", k);
            if (!parse_pattern(p, r)) return false;
        } else if (!strcmp(k, "pick")) {
            /* pick all|k|a-b [odds x] from <words, @lists | any> */
            if (r->npat) return fail(p, "a rule has either pick lines or phrase / entropy lines, not both");
            if (r->nclass >= SH_MAXCLASS) return fail(p, "too many pick lines in a rule (max %d)", SH_MAXCLASS);
            sh_class *c = &r->cls[r->nclass];
            memset(c, 0, sizeof *c);
            c->odds = 1;
            int i = 2;
            if (p->ntok < 4) return fail(p, "usage: pick all|k|a-b [odds x] from <words and @lists | any>");
            if (!strcmp(p->tok[i], "odds")) { if (!number(p, p->tok[i + 1], &c->odds)) return false; i += 2; }
            if (i >= p->ntok || strcmp(p->tok[i], "from")) return fail(p, "expected `from`");
            i++;
            /* ... from <words> short N.  `short` is also a BIP39 word: it is the option only when a number follows it at the
             * end of the line; anywhere else, or followed by a word, it is one of the words of the list. */
            c->rep = 1;
            for (int opt = 0; opt < 2; opt++) {                 /* `short N` and `repeat N` (both also BIP39 words), in either order */
                if (!(p->ntok - 2 > i && p->tok[p->ntok - 1][0] && strspn(p->tok[p->ntok - 1], "0123456789") == strlen(p->tok[p->ntok - 1]))) break;
                if (!strcmp(p->tok[p->ntok - 2], "short") && !c->shortpins) c->shortpins = atoi(p->tok[p->ntok - 1]);
                else if (!strcmp(p->tok[p->ntok - 2], "repeat") && c->rep == 1) {
                    c->rep = atoi(p->tok[p->ntok - 1]);
                    if (c->rep < 2 || c->rep > SH_MAXW) return fail(p, "repeat takes 2..%d (how many times each word of the line stands in the phrase)", SH_MAXW);
                }
                else break;
                p->ntok -= 2;
            }
            if (i == p->ntok - 1 && !strcmp(p->tok[i], "any")) c->any = true;
            else if ((c->n = words_of(p, i, &c->w)) < 0) return false;
            if (!strcmp(p->tok[1], "all")) { if (c->any) return fail(p, "`all from any` makes no sense"); c->lo = c->hi = c->n; }
            else {
                char *e;
                c->lo = c->hi = (int)strtol(p->tok[1], &e, 10);
                if (*e == '-') c->hi = (int)strtol(e + 1, &e, 10);
                if (*e || c->lo < 0 || c->hi < c->lo || c->hi > SH_MAXW) return fail(p, "bad quantity %s", p->tok[1]);
                if (!c->any && c->hi > c->n) return fail(p, "cannot pick %d words from a list of %d", c->hi, c->n);
            }
            r->nclass++;
        } else if (!strcmp(k, "require")) {
            if (!parse_require(p, r)) return false;
        } else if (!strcmp(k, "orders") || !strcmp(k, "passes") || !strcmp(k, "schemes")) {
            if (p->ntok != 2) return fail(p, "usage: %s <name>", k);
            defaults dd = { r->orders, r->passes, r->schemes };
            p->tok[2] = p->tok[1]; p->tok[1] = p->tok[0]; p->ntok = 3;
            if (!parse_use(p, &dd)) return false;
            r->orders = dd.orders; r->passes = dd.passes; r->schemes = dd.schemes;
        } else return fail(p, "unknown statement in a rule: %s", k);
    }
    for (int i = 0; i < r->nreq; i++)
        if (r->req[i].maxpos > r->words) return fail(p, "rule %s: `require %s` names position %d, the rule has %d words", r->name, r->req[i].text, r->req[i].maxpos, r->words);
    if (!rule_defaults(p, r)) return false;
    if (r->npat) {                                           /* patterns carry their own order: the rule gets an empty orders block */
        if (r->passes < 0 || r->schemes < 0) return fail(p, "rule %s: passes and schemes must be set (in the rule or with `use`)", r->name);
        m->orders = grow(m->orders, m->norders, sizeof *m->orders);
        memset(&m->orders[m->norders], 0, sizeof *m->orders);
        snprintf(m->orders[m->norders].name, SH_NAME, "(patterns of %.30s)", r->name);
        r->orders = m->norders++;
        m->nrule++;
        return true;
    }
    if (r->orders < 0 || r->passes < 0 || r->schemes < 0) return fail(p, "rule %s: orders, passes and schemes must be set (in the rule or with `use`)", r->name);
    /* the classes must be disjoint; the `any` class is the rest of the wordlist */
    static uint8_t seen[2048];
    memset(seen, 0, sizeof seen);
    int nany = 0, lo = 0, hi = 0;
    for (int c = 0; c < r->nclass; c++) {
        if (r->cls[c].any) { nany++; continue; }
        for (int i = 0; i < r->cls[c].n; i++) {
            if (seen[r->cls[c].w[i]]) return fail(p, "rule %s: word \"%s\" is in two pick lines", r->name, sh_word(r->cls[c].w[i]));
            seen[r->cls[c].w[i]] = 1;
        }
    }
    if (nany > 1) return fail(p, "rule %s: more than one `from any`", r->name);
    for (int c = 0; c < r->nclass; c++) {
        sh_class *cl = &r->cls[c];
        if (cl->any) {
            cl->w = malloc(2048 * sizeof *cl->w);
            cl->n = 0;
            for (int i = 0; i < sh_nwords(); i++) if (!seen[i]) cl->w[cl->n++] = (uint16_t)i;
        }
        lo += cl->lo * cl->rep; hi += cl->hi * cl->rep;
        if (cl->rep > 1) r->has_rep = true;
    }
    if (lo > r->words || hi < r->words) return fail(p, "rule %s: the pick lines give %d..%d words, the rule has %d", r->name, lo, hi, r->words);
    if (r->has_rep) {                                        /* a phrase holds each repeated word exactly rep times: the pick counts must say so */
        for (int c = 0; c < r->nclass; c++) if (r->cls[c].rep > 1 && r->cls[c].hi * r->cls[c].rep > r->words) return fail(p, "rule %s: a repeated line gives more words than the phrase has", r->name);
    }
    m->nrule++;
    return true;
}

/* --target on the command line: those addresses take the place of the ones the model names (the same campaign, another wallet) */
static const char *g_targets_instead;

void sh_model_targets_instead(const char *list) { g_targets_instead = list; }

static bool parse_group(parser *p, defaults d, int depth)
{
    /* children until `end` (or the end of the file at depth 0) */
    if (depth > 64) return fail(p, "groups inside one another more than 64 deep");
    while (next_line(p)) {
        const char *k = p->tok[0];
        double share = 1;
        const bool named = !strcmp(k, "group") || !strcmp(k, "void");
        if (named && ((p->ntok != 2 && p->ntok != 3) || (p->ntok == 3 && !number(p, p->tok[2], &share))))
            return fail(p, "usage: %s <name> [<share>]   (the share is 1 when left out)", k);
        if (!strcmp(k, "end")) return depth > 0 ? true : fail(p, "`end` without a group");
        if (!strcmp(k, "use")) { if (!parse_use(p, &d)) return false; }
        else if (!strcmp(k, "group")) {
            add_tnode(p->m, p->tok[1], depth, share, 'g');
            if (!parse_group(p, d, depth + 1)) return false;
        } else if (!strcmp(k, "rule")) { if (!parse_rule(p, d, depth)) return false; }
        else if (!strcmp(k, "void")) add_tnode(p->m, p->tok[1], depth, share, 'v');
        else if (depth > 0) return fail(p, "unknown statement in a group: %s", k);
        else if (!strcmp(k, "target")) {
            if (p->ntok != 2 || (!g_targets_instead && !sh_targets_add(&p->m->targets, p->tok[1])))
                return fail(p, "bad target: addresses (1, 3, bc1q, bc1p; Litecoin, Dogecoin, testnet; 0x Ethereum), public keys in hex, xpub/ypub/zpub/tpub");
        } else if (!strcmp(k, "multisig")) {                 /* multisig M <xpub> [<xpub> ...]: the seed is one of the keys */
            int mm = p->ntok >= 3 ? atoi(p->tok[1]) : 0;
            char e2[200];
            if (p->m->targets.ms_m) return fail(p, "only one multisig line per model");
            if (p->ntok < 3 || !sh_targets_multisig(&p->m->targets, mm, (const char *const *)(p->tok + 2), p->ntok - 2, e2, sizeof e2))
                return fail(p, "%s", p->ntok < 3 ? "usage: multisig <m> <xpub of each cosigner> ..." : e2);
        } else if (!strcmp(k, "target-file")) {             /* one address per line; empty lines and lines that start with # are skipped */
            if (p->ntok != 2) return fail(p, "usage: target-file \"name\"");
            char path[1024], line[200];
            bool abs = p->tok[1][0] == '/' || p->tok[1][0] == '\\' || (p->tok[1][0] && p->tok[1][1] == ':');
            snprintf(path, sizeof path, "%s%s", abs ? "" : p->dir, p->tok[1]);
            FILE *f = g_targets_instead ? NULL : mopen(p->m, path);
            if (!f && !g_targets_instead) return fail(p, "cannot open the target file %s", path);
            for (int ln = 1; f && fgets(line, sizeof line, f); ln++) {
                char *e = line + strcspn(line, " \t\r\n");
                *e = 0;
                if (!line[0] || line[0] == '#') continue;
                if (!sh_targets_add(&p->m->targets, line)) { fclose(f); return fail(p, "%s, line %d: bad address %.60s", path, ln, line); }
            }
            if (f) fclose(f);
        } else if (!strcmp(k, "plan")) {
            sh_model *m = p->m;
            if (p->ntok < 3) return fail(p, "usage: plan <name> <paths>");
            if (find_plan(m, p->tok[1]) >= 0) return fail(p, "plan %s is defined twice", p->tok[1]);
            m->plan = grow(m->plan, m->nplan, sizeof *m->plan);
            sh_named_plan *np = &m->plan[m->nplan];
            memset(np, 0, sizeof *np);
            setname(np->name, p->tok[1]);
            size_t l = 0;
            np->text[0] = 0;
            for (int i = 2; i < p->ntok; i++) l += (size_t)snprintf(np->text + l, l < sizeof np->text ? sizeof np->text - l : 0, "%s%s", i > 2 ? " " : "", p->tok[i]);
            char e[160];
            if (l >= sizeof np->text || !sh_plan_parse(&np->plan, np->text, e, sizeof e)) return fail(p, "plan %s: %s", np->name, l >= sizeof np->text ? "too long" : e);
            snprintf(np->plan.name, sizeof np->plan.name, "%.15s", np->name);
            m->nplan++;
        } else if (!strcmp(k, "earlier")) {
            /* earlier <plan> <paths>: the plan was searched before with these (wider) paths; units journaled then count as done.
             * Every address of the plan must be among those of the earlier paths: only then nothing was left unchecked. */
            sh_model *m = p->m;
            int pi = p->ntok >= 3 ? find_plan(m, p->tok[1]) : -1;
            char text[512], e[160];
            size_t l = 0;
            if (pi < 0) return fail(p, "usage: earlier <plan> <paths>, after the plan");
            text[0] = 0;
            for (int i = 2; i < p->ntok; i++) l += (size_t)snprintf(text + l, l < sizeof text ? sizeof text - l : 0, "%s%s", i > 2 ? " " : "", p->tok[i]);
            if (l >= sizeof text || !sh_plan_parse(&m->plan[pi].earlier, text, e, sizeof e)) return fail(p, "earlier %s: %s", p->tok[1], l >= sizeof text ? "too long" : e);
            const sh_plan *now = &m->plan[pi].plan, *was = &m->plan[pi].earlier;
            for (int i = 0; i < now->n; i++) {
                char a[160], b[160];
                bool in = !now->node[i].check;
                sh_plan_path(now, i, a, sizeof a);
                for (int j = 0; j < was->n && !in; j++) { sh_plan_path(was, j, b, sizeof b); in = was->node[j].check && !strcmp(a, b); }
                if (!in) return fail(p, "earlier %s: %s is not among the earlier paths, so earlier work did not check it", p->tok[1], a);
            }
            snprintf(m->plan[pi].earlier.name, sizeof m->plan[pi].earlier.name, "%.15s", m->plan[pi].name);
            m->plan[pi].has_earlier = true;
        } else if (!strcmp(k, "wordlist")) {               /* the word list of the whole model: before any word is named */
            sh_model *m = p->m;
            if (p->ntok != 2) return fail(p, "usage: wordlist english|spanish|french|italian|czech|portuguese|korean|chinese_simplified|chinese_traditional|electrum1");
            if (m->nlist || m->norders || m->nrule || m->npasses) return fail(p, "`wordlist` must come before the lists, orders, passes and rules");
            if (!sh_set_wordlist(p->tok[1])) return fail(p, "unknown word list %s", p->tok[1]);
        } else if (!strcmp(k, "list")) {
            sh_model *m = p->m;
            if (p->ntok < 3) return fail(p, "usage: list <name> <words>");
            uint16_t *w;
            int n = words_of(p, 2, &w), l = find_list(m, p->tok[1]);
            if (n < 0) return false;
            if (l >= 0 && m->list[l].used) { free(w); return fail(p, "list %s: a line above uses it already; write all the lines of a list before its first use", p->tok[1]); }
            if (l < 0) {
                m->list = grow(m->list, m->nlist, sizeof *m->list);
                l = m->nlist++;
                setname(m->list[l].name, p->tok[1]); m->list[l].n = 0; m->list[l].w = NULL; m->list[l].used = false;
            }
            sh_list *L = &m->list[l];
            L->w = realloc(L->w, (size_t)(L->n + n) * sizeof *L->w);
            for (int i = 0; i < n; i++) {
                for (int j = 0; j < L->n; j++) if (L->w[j] == w[i]) return fail(p, "list %s: word \"%s\" twice", L->name, sh_word(w[i]));
                L->w[L->n++] = w[i];
            }
            free(w);
        } else if (!strcmp(k, "horizon")) {                 /* how much work the plan is to hold: the space this model sets out to search */
            char *e;
            double v = p->ntok == 2 ? strtod(p->tok[1], &e) : -1;
            double unit = p->ntok != 2 ? 0 : !*e || !strcmp(e, "d") ? 86400 : !strcmp(e, "h") ? 3600 : !strcmp(e, "y") ? 365 * 86400.0 : 0;
            if (!(v > 0) || !(unit > 0)) return fail(p, "usage: horizon <number>d | <number>h | <number>y   (days, hours, years of work; e.g. horizon 120d)");
            p->m->horizon = v * unit;
        } else if (!strcmp(k, "orders")) { if (!parse_orders(p)) return false; }
        else if (!strcmp(k, "passes")) { if (!parse_passes(p)) return false; }
        else if (!strcmp(k, "schemes")) { if (!parse_schemes(p)) return false; }
        else return fail(p, "unknown statement: %s", k);
    }
    return depth == 0 ? true : fail(p, "group without end");
}

/* absolute priors: the shares of the children of one node are normalised to 1 */
static void set_priors(sh_model *m, int from, int depth, double prior, int *next)
{
    double sum = 0;
    int i = from;
    while (i < m->ntree && m->tree[i].depth >= depth) { if (m->tree[i].depth == depth) sum += m->tree[i].share; i++; }
    int end = i;
    for (i = from; i < end; i++) {
        if (m->tree[i].depth != depth) continue;
        m->tree[i].prior = sum > 0 ? prior * m->tree[i].share / sum : 0;
        if (m->tree[i].kind == 'g') { int n; set_priors(m, i + 1, depth + 1, m->tree[i].prior, &n); }
    }
    *next = end;
}

bool sh_model_load(sh_model *m, const char *path, char *err, size_t errcap)
{
    memset(m, 0, sizeof *m);
    if (g_targets_instead) {
        char bad[120];
        if (!sh_targets_add_list(&m->targets, g_targets_instead, bad, sizeof bad)) { snprintf(err, errcap, "--target: %s", bad); return false; }
    }
    parser *p = calloc(1, sizeof *p);
    p->m = m; p->path = path; p->err = err; p->errcap = errcap;
    snprintf(p->dir, sizeof p->dir, "%s", path);
    { char *sl = strrchr(p->dir, '/'), *bs = strrchr(p->dir, '\\'); if (bs > sl) sl = bs; if (sl) sl[1] = 0; else p->dir[0] = 0; }
    p->f = mopen(m, path);
    if (!p->f) { snprintf(err, errcap, "cannot open %s", path); free(p); return false; }
    defaults d = { -1, -1, -1 };
    bool ok = parse_group(p, d, 0);
    fclose(p->f);
    if (p->fatal) ok = false;
    if (ok && !m->nrule) ok = fail(p, "the model has no rule");
    if (ok && !m->targets.n) ok = fail(p, "the model has no target");
    if (ok && !m->nplan) ok = default_plan(p);              /* brain wallets alone name no path: the known phrase of the checks needs one */
    for (int ri = 0; ok && ri < m->nrule; ri++) {            /* schemes that fit the word list */
        const sh_rule *r = &m->rule[ri];
        const sh_schemes *ss = &m->schemes[r->schemes];
        for (int i = 0; ok && i < ss->n; i++) {
            int sc = ss->s[i].scheme;
            if (sc < 0) continue;
            if (sc == SH_ELECTRUM1 && (sh_wordlist_id() >= 0 || r->words != 12)) ok = fail(p, "rule %s: electrum1 takes 12 words of `wordlist electrum1`", r->name);
            else if (sc != SH_ELECTRUM1 && sc != SH_BRAIN && sh_wordlist_id() < 0) ok = fail(p, "rule %s: %s needs a BIP39 word list, not electrum1", r->name, sh_scheme_name[sc]);
            else if (sh_is_el2(sc) && sh_wordlist_id() != 0) ok = fail(p, "rule %s: %s is understood with the English list only", r->name, sh_scheme_name[sc]);
            if (ok && sc == SH_ELECTRUM1)                     /* its addresses: m/<change>/<index> */
                for (int q = 1; q < m->plan[ss->s[i].plan].plan.n; q++) {
                    const sh_plan *pl = &m->plan[ss->s[i].plan].plan;
                    if (pl->node[q].check && (pl->node[q].parent <= 0 || pl->node[pl->node[q].parent].parent != 0 || ((pl->node[q].index | pl->node[pl->node[q].parent].index) & SH_HARD)))
                        { ok = fail(p, "plan %s: electrum1 addresses are m/<change>/<index> with no hardened step", m->plan[ss->s[i].plan].name); break; }
                }
        }
    }
    for (int i = 0; ok && i < m->nplan; i++) {             /* multisig: the cosigners' keys of every address the plans hold */
        char e2[200];
        if (!sh_targets_multisig_plan(&m->targets, &m->plan[i].plan, e2, sizeof e2) || (m->plan[i].has_earlier && !sh_targets_multisig_plan(&m->targets, &m->plan[i].earlier, e2, sizeof e2)))
            ok = fail(p, "%s", e2);
    }
    for (int i = 0; ok && i < m->targets.n; i++)            /* a target nothing of the model can ever match */
        if (m->targets.kind[i] == SH_P2WSH && !m->targets.ms_m) ok = fail(p, "target %.70s is a script (P2WSH): it needs a `multisig` line", m->targets.addr[i]);
    if (ok && m->targets.ms_m && !m->targets.ms_nat) ok = fail(p, "multisig: no address of the plans ends in /<change>/<index> with both steps not hardened");
    if (ok) {                                               /* what the file defines and never uses: most often a slip of the hand */
        size_t n = 0;
        bool *pu = calloc((size_t)m->npasses + 1, 1), *su = calloc((size_t)m->nschemes + 1, 1), *lu = calloc((size_t)m->nplan + 1, 1);
        for (int i = 0; i < m->nrule; i++) { m->orders[m->rule[i].orders].used = true; pu[m->rule[i].passes] = su[m->rule[i].schemes] = true; }
        for (int i = 0; i < m->nschemes; i++) for (int j = 0; j < m->schemes[i].n; j++) if (su[i] && m->schemes[i].s[j].scheme >= 0) lu[m->schemes[i].s[j].plan] = true;
#define UNUSED(kind, name) do { if (n + strlen(name) + 16 < sizeof m->unused) n += (size_t)snprintf(m->unused + n, sizeof m->unused - n, "%s%s %s", n ? ", " : "", kind, name); } while (0)
        for (int i = 0; i < m->nlist; i++) if (!m->list[i].used) UNUSED("list", m->list[i].name);
        for (int i = 0; i < m->norders; i++) if (!m->orders[i].used) UNUSED("orders", m->orders[i].name);
        for (int i = 0; i < m->npasses; i++) if (!pu[i]) UNUSED("passes", m->passes[i].name);
        for (int i = 0; i < m->nschemes; i++) if (!su[i]) UNUSED("schemes", m->schemes[i].name);
        for (int i = 0; i < m->nplan; i++) if (!lu[i] && strcmp(m->plan[i].name, "default")) UNUSED("plan", m->plan[i].name);
        for (int i = 0; i < p->ndef; i++) if (!p->def[i].used) UNUSED("define", p->def[i].name);
        for (int i = 0; i < p->nvar; i++) if (!p->var[i].used) UNUSED("let", p->var[i].name);
#undef UNUSED
        free(pu); free(su); free(lu);
    }
    for (int i = 0; i < p->ndef; i++) free(p->def[i].text);
    free(p->def); free(p->var);
    free(p);
    if (!ok) return false;
    int n;
    set_priors(m, 0, 0, 1.0, &n);
    for (int i = 0, r = 0; i < m->ntree; i++) if (m->tree[i].kind == 'r') m->rule[r++].prior = m->tree[i].prior;
    return true;
}

/* ---------- frames of a `free` order: the switches that hold, exactly ---------- */
typedef struct {
    int n; uint32_t *mask; double *q, *best; long double *exact, *perms; int *npin;
    double qge[SH_MAXW + 2];           /* qge[k]: share of the frames with at least k pins */
    bool anyorder;
    /* for the first `free` option of a block, whose frames split ALL the orders of a set (see shell_visit): */
    double ege[SH_MAXW + 2];           /* ege[k]: share of all the orders that lie in the frames with at least k pins */
    double *suf2;                      /* suf2[i]: over the frames from i on, the best density a frame can reach when it also holds orders of the other options */
    int any;                           /* the frame without pins, -1 if none */
} frames;

/* a word is forced in a shell when its pick line gives all its words */
static bool shell_forces(const sh_rule *r, const uint8_t *k, int word)
{
    for (int c = 0; c < r->nclass; c++)
        if (!r->cls[c].any && k[c] == r->cls[c].n && r->cls[c].rep == 1)          /* a repeated word takes no pin */
            for (int i = 0; i < r->cls[c].n; i++) if (r->cls[c].w[i] == word) return true;
    return false;
}

/* the switches of a free order that can be used in a shell: their words are forced and their positions exist */
static int usable_switches(const sh_rule *r, const uint8_t *k, const sh_order *o, int *use)
{
    int n = 0;
    for (int s = 0; s < o->nsw; s++) {
        bool ok = true;
        for (int i = 0; i < o->sw[s].n; i++) ok = ok && o->sw[s].pos[i] < r->words && shell_forces(r, k, o->sw[s].word[i]);
        if (ok) use[n++] = s;
    }
    return n;
}

/* the pins of a set of switches: returns their number or -1 when two switches disagree */
static int pins_of(const sh_order *o, const int *use, uint32_t mask, int16_t pinned[SH_MAXW])
{
    int np = 0;
    int16_t posof[2048];
    for (int i = 0; i < SH_MAXW; i++) pinned[i] = -1;
    memset(posof, -1, sizeof posof);
    for (int s = 0; mask >> s; s++) {
        if (!(mask >> s & 1)) continue;
        const sh_switch *sw = &o->sw[use[s]];
        for (int i = 0; i < sw->n; i++) {
            int w = sw->word[i], pos = sw->pos[i];
            if (pinned[pos] == w) continue;
            if (pinned[pos] >= 0 || posof[w] >= 0) return -1;
            pinned[pos] = (int16_t)w; posof[w] = (int16_t)pos; np++;
        }
    }
    return np;
}

/* The switches use[0..g) are independent: each holds with its probability p (sets of switches that contradict each
 * other are ruled out).  An order that satisfies exactly the switches T is possible under every subset S of T, where it
 * is one of (N - pins(S))! orders: that sum is its probability.  The orders that satisfy exactly T are counted by
 * inclusion-exclusion over the supersets of T.  With several cases the probabilities of the switches depend on a hidden
 * alternative (for example "the clock rule is real"): the result is the mixture of the cases. */
static void free_frames(int N, const sh_order *o, const int *use, int g, frames *f)
{
    int total = 1 << g, nc = o->ncase ? o->ncase : 1;
    double *w = malloc((size_t)total * (size_t)nc * sizeof *w), wsum[SH_MAXCASE] = {0}, cw = 0;
    int *np = malloc((size_t)total * sizeof *np);
    int16_t pinned[SH_MAXW];
    for (int c = 0; c < nc; c++) cw += o->ncase ? o->casew[c] : 1;
    for (int T = 0; T < total; T++) {
        np[T] = pins_of(o, use, (uint32_t)T, pinned);
        for (int c = 0; c < nc; c++) {
            double x = np[T] < 0 ? 0 : 1;
            for (int s = 0; s < g && x > 0; s++) x *= T >> s & 1 ? o->sw[use[s]].p[c] : 1 - o->sw[use[s]].p[c];
            w[(size_t)c * (size_t)total + (size_t)T] = x; wsum[c] += x;
        }
    }
    f->n = 0;
    f->mask = malloc((size_t)total * sizeof *f->mask); f->q = malloc((size_t)total * sizeof *f->q); f->best = malloc((size_t)total * sizeof *f->best);
    f->exact = malloc((size_t)total * sizeof *f->exact); f->perms = malloc((size_t)total * sizeof *f->perms); f->npin = malloc((size_t)total * sizeof *f->npin);
    for (int T = 0; T < total; T++) {
        if (np[T] < 0) continue;
        long double dens = 0, exact = 0;
        for (int S = T;; S = (S - 1) & T) {
            if (np[S] >= 0)
                for (int c = 0; c < nc; c++)
                    if (wsum[c] > 0) dens += (long double)((o->ncase ? o->casew[c] : 1) / cw * w[(size_t)c * (size_t)total + (size_t)S] / wsum[c]) / fact_l(N - np[S]);
            if (!S) break;
        }
        int rest = (total - 1) & ~T;
        for (int X = rest;; X = (X - 1) & rest) {
            int U = T | X;
            if (np[U] >= 0) exact += (__builtin_popcount((unsigned)X) & 1 ? -1 : 1) * fact_l(N - np[U]);
            if (!X) break;
        }
        if (exact < 0.5) continue;
        f->mask[f->n] = (uint32_t)T; f->q[f->n] = (double)(dens * exact); f->exact[f->n] = exact; f->perms[f->n] = fact_l(N - np[T]); f->npin[f->n] = np[T];
        f->n++;
    }
    free(w); free(np);
}

/* ---------- units ---------- */
/* Worked out once, before any thread asks (sh_units_build): the hash of a long list of targets, and of the targets of the
 * newer kinds (32-byte programs, Ethereum, keys) whatever their number; `ext` is false when there are none, and then the ids do not depend on it. */
static uint8_t g_tdig[32], g_textdig[32];
static bool g_text;
static const sh_model *g_tdig_of;
static void targets_digests(const sh_model *m)
{
    if (g_tdig_of == m) return;
    pz_sha256((const uint8_t *)m->targets.h160, (size_t)m->targets.n * 20, g_tdig);
    sha_stream h;
    ss_init(&h);
    g_text = false;
    for (int i = 0; i < m->targets.n; i++)
        if (m->targets.kind[i] > SH_P2SH) { uint8_t k = m->targets.kind[i]; ss_add(&h, &k, 1); ss_add(&h, m->targets.prog[i], 32); g_text = true; }
    ss_end(&h, g_textdig);
    g_tdig_of = m;
}
static const uint8_t *targets_digest(const sh_model *m) { targets_digests(m); return g_tdig; }

/* the word lists of the pick lines of a rule, hashed once */
static const uint8_t *rule_digest(const sh_model *m, int ri)
{
    static uint8_t (*dig)[32];
    static const sh_model *of;
    if (of != m) {
        dig = realloc(dig, (size_t)m->nrule * sizeof *dig);
        for (int i = 0; i < m->nrule; i++) {
            const sh_rule *r = &m->rule[i];
            size_t n = 0, cap = 64;
            for (int c = 0; c < r->nclass; c++) cap += 16 + (size_t)r->cls[c].n * 2;
            for (int q = 0; q < r->nreq; q++) cap += 8 + sizeof r->req[q].text;
            uint8_t *b = malloc(cap);
            for (int c = 0; c < r->nclass; c++) {
                uint32_t h[2] = { 0xC1A55, (uint32_t)r->cls[c].n };
                memcpy(b + n, h, 8); n += 8;
                memcpy(b + n, r->cls[c].w, (size_t)r->cls[c].n * 2); n += (size_t)r->cls[c].n * 2;
                if (r->cls[c].rep > 1) { uint32_t t[2] = { 0x2E9EA7, (uint32_t)r->cls[c].rep }; memcpy(b + n, t, 8); n += 8; }   /* hashed only when used: the other ids do not depend on it */
            }
            for (int q = 0; q < r->nreq; q++) {                 /* the conditions, as written (tokens joined by one space) */
                uint32_t t[2] = { 0x2E0017E, (uint32_t)strlen(r->req[q].text) };
                memcpy(b + n, t, 8); n += 8;
                memcpy(b + n, r->req[q].text, t[1]); n += t[1];
            }
            pz_sha256(b, n, dig[i]);
            free(b);
        }
        of = m;
    }
    return dig[ri];
}

static void unit_id_for(const sh_model *m, const sh_unit *u, const sh_plan *plan, uint8_t out[16])
{
    /* everything that defines the candidates and what is checked on them; no weights */
    const sh_rule *r = &m->rule[u->rule];
    const sh_order *o = &m->orders[r->orders].o[u->oidx];
    const sh_schemes *ss = &m->schemes[r->schemes];
    size_t cap = 4096, n = 0;
    uint8_t *b = malloc(cap);
#define PUT(ptr, len) do { size_t l_ = (len); while (n + l_ + 8 > cap) b = realloc(b, cap *= 2); memcpy(b + n, ptr, l_); n += l_; } while (0)
#define PUT32(v) do { uint32_t v_ = (uint32_t)(v); PUT(&v_, 4); } while (0)
    PUT("seedhunt-unit-2", 15);
    PUT32(ss->s[u->sch].scheme); PUT32(r->words);
    PUT(rule_digest(m, (int)u->rule), 32);
    for (int i = 0; i < plan->n; i++) { PUT32(plan->node[i].parent); PUT32(plan->node[i].index); PUT32(plan->node[i].check); }
    PUT32(m->targets.n);
    if (m->targets.n <= 64) { for (int i = 0; i < m->targets.n; i++) PUT(m->targets.h160[i], 20); }
    else PUT(targets_digest(m), 32);                       /* long lists: their hash, worked out once */
    targets_digests(m);                                    /* targets of 32 bytes, Ethereum and keys: hashed only when there are some */
    if (g_text) { PUT32(0x7A26E7); PUT(g_textdig, 32); }
    if (m->targets.ms_m) {
        PUT32(0x3117151); PUT32(m->targets.ms_m); PUT32(m->targets.ms_nx);
        for (int i = 0; i < m->targets.ms_nx; i++) { PUT(m->targets.ms_cc[i], 32); PUT(m->targets.ms_key[i], 33); }
    }
    const sh_passes *ps = &m->passes[r->passes];
    if (sh_wordlist_id() != 0) { PUT32(0x1A9617); PUT(sh_wordlist_name(), strlen(sh_wordlist_name())); }     /* hashed only when used: the other ids do not depend on it */
    if (ss->s[u->sch].rounds > 1) { PUT32(0x202D5); PUT32(ss->s[u->sch].rounds); }
    if (ps->p[u->pass].gen) { PUT32(0x9A55E7 + ps->p[u->pass].gen->kind); PUT(ps->p[u->pass].gen->digest, 32); PUT(&ps->p[u->pass].gen->count, 8); }
    else {                                                 /* what is derived: the passphrase as the scheme hashes it */
        uint8_t norm[SH_PASS_BYTES];
        size_t nl = sh_pass_hashed(ss->s[u->sch].scheme, (const uint8_t *)ps->p[u->pass].text, (size_t)ps->p[u->pass].len, norm);
        PUT32(nl); PUT(norm, nl);
    }
    for (int c = 0; c < r->nclass; c++) PUT32(u->k[c]);
    PUT32(u->okind);
    if (u->okind == SH_ORD_PATTERN) {                       /* the pattern itself, not its place in the rule */
        const sh_pattern *pt = &r->pat[pat_index(u->k)];
        PUT32(0x9A77E2); PUT32(pt->entropy);
        if (pt->src == SH_SRC_LIST) { PUT32(0x115700); PUT(pt->digest, 32); }
        else if (pt->src == SH_SRC_SUBSEQ) { PUT32(0x5B5E00); PUT(pt->digest, 32); }
        else if (pt->src == SH_SRC_LAYERS) { PUT32(0x1A7E00); PUT(pt->digest, 32); }
        else if (pt->src == SH_SRC_GENERATOR) { PUT32(0x6E4E00); PUT(sh_gen_name(pt->gen), strlen(sh_gen_name(pt->gen))); PUT(&pt->first, 8); PUT(&pt->ncand, sizeof pt->ncand); }
        else if (pt->entropy) PUT(pt->hex, (size_t)pt->nhex);
        else for (int q = 0; q < r->words; q++) {
            PUT32(pt->slot[q].kind); PUT32(pt->slot[q].ref); PUT32(pt->slot[q].n);
            if (pt->slot[q].kind == SH_SLOT_SET && pt->slot[q].w) PUT(pt->slot[q].w, (size_t)pt->slot[q].n * 2);
        }
    } else if (u->okind == SH_ORD_FREE) {
        int use[SH_MAXPIN], g = usable_switches(r, u->k, o, use);
        for (int q = 0; q < g; q++) {
            int s = use[q];
            PUT32(0x5117C4); PUT(o->sw[s].word, sizeof o->sw[s].word[0] * (size_t)o->sw[s].n); PUT(o->sw[s].pos, (size_t)o->sw[s].n);
        }
        PUT32(u->mask);
    } else if (u->okind == SH_ORD_SEQ) {
        PUT(m->list[o->list].w, (size_t)m->list[o->list].n * 2); PUT32(o->rot); PUT32(o->rev);
    } else if (u->okind == SH_ORD_TEMPLATE) {
        PUT(o->tpl, (size_t)o->ntpl * sizeof o->tpl[0]);
    } else if (u->okind == SH_ORD_FOLLOW || u->okind == SH_ORD_TOGETHER) {      /* the kind itself is in the id already */
        for (int c = 0; c < o->nfl; c++) { PUT32(0xF0110); PUT(m->list[o->fl[c]].w, (size_t)m->list[o->fl[c]].n * 2); }
    } else {
        for (int c = 0; c < o->nchain; c++) { PUT32(0xC4A1); PUT(o->chain[c].w, (size_t)o->chain[c].n * 2); }
    }
    uint8_t h[32];
    pz_sha256(b, n, h);
    memcpy(out, h, 16);
    free(b);
}

static void unit_id(const sh_model *m, sh_unit *u)
{
    const sh_named_plan *pl = &m->plan[m->schemes[m->rule[u->rule].schemes].s[u->sch].plan];
    if (m->schemes[m->rule[u->rule].schemes].s[u->sch].scheme == SH_BRAIN) {     /* no paths: the unit does not depend on any plan */
        static const sh_plan nopaths;
        unit_id_for(m, u, &nopaths, u->id);
        u->has_id2 = false;
        return;
    }
    unit_id_for(m, u, &pl->plan, u->id);
    u->has_id2 = pl->has_earlier;
    if (pl->has_earlier) unit_id_for(m, u, &pl->earlier, u->id2);
}


/* what the builder needs to know about a rule, worked out once */
typedef struct {
    const sh_rule *r;
    int N;
    int8_t wcls[2048];                                   /* pick line of a word, -1 */
    double *pp, ps[SH_MAXSCH], ppmax;                    /* normalised weights; 0 for `unknown` and `other` */
    double pf[SH_MAXSCH];                                /* a brain wallet has no passphrase: its units carry the whole weight of the scheme, 1 / ppmax times the bound of the others */
    int none;                                            /* the entry of the empty passphrase, -1 if the block has none */
    double *ppe;                              /* the same for Electrum, which also folds case and accents */
    double vf[SH_MAXSCH], te[SH_MAXSCH], rate[SH_MAXSCH];
    long double wsum;
    long double *W[SH_MAXCLASS], *A[SH_MAXCLASS], *B[SH_MAXCLASS];   /* per pick line and count: weight, odds^k, binomial */
    int restmax[SH_MAXCLASS + 1], restmin[SH_MAXCLASS + 1];
    long double amax[SH_MAXCLASS + 1];                   /* the largest product of odds the pick lines from here on can give */
    double bmax;                                         /* the best probability per second of any frame of the rule, per unit of set probability */
    bool seq_ok[SH_MAXORD][SH_MAXCLASS];                 /* every word of the pick line is in the sequence */
    int8_t fl_cls[SH_MAXORD][SH_MAXCLASS];               /* follow: the list that holds the whole pick line, -1 none, -2 only part of it */
    int8_t *fl_word[SH_MAXORD];                          /* follow: the list of each word, -1 none */
    struct fcent { uint8_t m[SH_MAXCHAIN]; frames f; } *fc[SH_MAXORD]; int nfc[SH_MAXORD];   /* follow: frames by words per list */
    frames **ftab[SH_MAXORD];                            /* free options: frames by usable-switch mask */
    frames single[SH_MAXORD];                            /* seq and chain options */
    struct rqent { uint8_t k[SH_MAXCLASS]; bool used; float f, fs; } *rq; size_t rq_cap, rq_n;   /* require: the share that meets it, by shell */
} rctx;

static rctx *g_rc; static int g_nrc; static const sh_model *g_rcm; static sh_costs g_rcc;

static double frame_secs(const rctx *x, const frames *f, int fi, int si)
{
    return (double)(f->perms[fi] * x->te[si] / g_rcc.threads + f->exact[fi] * x->vf[si] / x->rate[si]);
}

/* the same, for a shell of which only the share fv of the candidates is derived (`require`), and only the share fe of the
 * orders is walked (the sets that fail a condition of the set kind are skipped whole) */
static double frame_secs2(const rctx *x, const frames *f, int fi, int si, double fe, double fv)
{
    return (double)(f->perms[fi] * x->te[si] / g_rcc.threads * fe + f->exact[fi] * x->vf[si] / x->rate[si] * fv);
}

static void frames_rank(const rctx *x, frames *f)
{
    const sh_schemes *ss = &g_rcm->schemes[x->r->schemes];
    for (int i = 0; i < f->n; i++) {
        double b = 0;
        for (int si = 0; si < ss->n; si++) if (x->ps[si] > 0 && x->vf[si] > 0) { double v = x->ps[si] * x->pf[si] / frame_secs(x, f, i, si); if (v > b) b = v; }
        f->best[i] = f->q[i] * b * x->ppmax;
    }
    for (int k = 0; k <= SH_MAXW + 1; k++) {
        f->qge[k] = 0;
        for (int i = 0; i < f->n; i++) if (f->anyorder ? f->npin[i] >= k : true) f->qge[k] += f->q[i];
    }
    for (int i = 1; i < f->n; i++) {                       /* by decreasing best probability per second */
        uint32_t mk = f->mask[i]; double q = f->q[i], be = f->best[i]; long double ex = f->exact[i], pe = f->perms[i]; int np = f->npin[i];
        int j = i;
        while (j > 0 && f->best[j - 1] < be) {
            f->mask[j] = f->mask[j - 1]; f->q[j] = f->q[j - 1]; f->best[j] = f->best[j - 1]; f->exact[j] = f->exact[j - 1]; f->perms[j] = f->perms[j - 1]; f->npin[j] = f->npin[j - 1];
            j--;
        }
        f->mask[j] = mk; f->q[j] = q; f->best[j] = be; f->exact[j] = ex; f->perms[j] = pe; f->npin[j] = np;
    }
    f->any = -1;
    f->suf2 = NULL;
    if (!f->anyorder) return;
    long double all = fact_l(x->N);
    for (int k = 0; k <= SH_MAXW + 1; k++) {
        f->ege[k] = 0;
        for (int i = 0; i < f->n; i++) if (f->npin[i] >= k) f->ege[k] += (double)(f->exact[i] / all);
    }
    f->suf2 = malloc((size_t)(f->n + 1) * sizeof *f->suf2);
    f->suf2[f->n] = 0;
    for (int i = f->n - 1; i >= 0; i--) {
        double b = 0;
        for (int si = 0; si < ss->n; si++) if (x->ps[si] > 0 && x->vf[si] > 0) { double v = x->ps[si] * x->pf[si] / frame_secs(x, f, i, si); if (v > b) b = v; }
        double v = (f->q[i] + (double)(f->exact[i] / all)) * b * x->ppmax;         /* its own share and, at most, every other order it holds */
        f->suf2[i] = v > f->suf2[i + 1] ? v : f->suf2[i + 1];
        if (!f->mask[i]) f->any = i;
    }
}

/* the time of one Electrum 1.x stretching (100000 rounds of SHA-256) on one thread, measured once */
static double g_e1t;                                       /* the measured time, also in the key of the plan */
static double electrum1_secs(void)
{
    double t = g_e1t;
    if (t > 0) return t;
    sh_phrase ph = { .n = 12 };
    uint8_t out[32];
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < 3; i++) { ph.w[0] = (uint16_t)i; sh_electrum1_secexp(&ph, out); }
    clock_gettime(CLOCK_MONOTONIC, &b);
    t = ((double)(b.tv_sec - a.tv_sec) + 1e-9 * (double)(b.tv_nsec - a.tv_nsec)) / 3;
    if (!(t > 1e-4)) t = 1e-4;
    return g_e1t = t;
}

/* Entries of a block that a scheme hashes alike - a text in two Unicode forms; for Electrum also in two cases - are one
 * passphrase: one of them takes the weight of all, so that none is tried twice.  It is the one that asks for the fewest
 * pins, the first of those: what any of them would cover stays covered.  Generated entries are left as they are, and so
 * are lists too long to compare. */
static void merge_alike(const sh_passes *ps, int scheme, double *w)
{
    uint8_t (*h)[32] = ps->n <= 2000 ? malloc((size_t)ps->n * sizeof *h) : NULL, form[SH_PASS_BYTES];
    if (!h) return;
    bool *seen = calloc((size_t)ps->n, sizeof *seen);
    for (int i = 0; i < ps->n; i++) {
        if (ps->p[i].len < 0 || ps->p[i].gen) seen[i] = true;
        else pz_sha256(form, sh_pass_hashed(scheme, (const uint8_t *)ps->p[i].text, (size_t)ps->p[i].len, form), h[i]);
    }
    for (int i = 0; i < ps->n; i++) {
        if (seen[i]) continue;
        int best = i;
        double sum = 0;
        for (int j = i; j < ps->n; j++) {
            if (seen[j] || memcmp(h[i], h[j], 32)) continue;
            seen[j] = true;
            sum += w[j]; w[j] = 0;
            if (ps->p[j].minpins < ps->p[best].minpins) best = j;
        }
        w[best] = sum;
    }
    free(seen); free(h);
}

static void rctx_build(const sh_model *m, const sh_costs *c)
{
    g_rcm = m; g_rcc = *c;
    g_rc = calloc((size_t)m->nrule, sizeof *g_rc); g_nrc = m->nrule;
    for (int ri = 0; ri < m->nrule; ri++) {
        rctx *x = &g_rc[ri];
        const sh_rule *r = x->r = &m->rule[ri];
        const sh_orders *os = &m->orders[r->orders];
        const sh_passes *ps = &m->passes[r->passes];
        const sh_schemes *ss = &m->schemes[r->schemes];
        int N = x->N = r->words;
        memset(x->wcls, -1, sizeof x->wcls);
        for (int k = 0; k < r->nclass; k++) for (int i = 0; i < r->cls[k].n; i++) x->wcls[r->cls[k].w[i]] = (int8_t)(r->cls[k].any ? -1 : k);
        double wp = 0, ws = 0;
        x->pp = calloc((size_t)ps->n, sizeof *x->pp); x->ppe = calloc((size_t)ps->n, sizeof *x->ppe);
        for (int i = 0; i < ps->n; i++) wp += ps->p[i].w;
        for (int i = 0; i < ss->n; i++) ws += ss->s[i].w;
        bool cs = N % 3 == 0 && N >= 3, csr = N % 3 == 0 && N >= 12;     /* the checksum exists; `raw` takes it into account */
        for (int i = 0; i < ps->n; i++) x->pp[i] = ps->p[i].len < 0 || !(wp > 0) ? 0 : ps->p[i].w / wp;
        memcpy(x->ppe, x->pp, (size_t)ps->n * sizeof *x->pp);
        merge_alike(ps, SH_ELECTRUM2, x->ppe);
        merge_alike(ps, SH_BIP39, x->pp);
        for (int i = 0; i < ps->n; i++) { if (x->pp[i] > x->ppmax) x->ppmax = x->pp[i]; if (x->ppe[i] > x->ppmax) x->ppmax = x->ppe[i]; }
        x->none = -1;
        for (int i = ps->n - 1; i >= 0; i--) if (ps->p[i].len == 0 && x->pp[i] > 0) x->none = i;
        for (int i = 0; i < ss->n; i++) {
            int scheme = ss->s[i].scheme;
            x->ps[i] = scheme < 0 || !(ws > 0) ? 0 : ss->s[i].w / ws;
            x->vf[i] = scheme == SH_BIP39 ? (cs ? 1.0 / (1 << (N / 3)) : 0) : scheme == SH_ELECTRUM2 ? 1.0 / 256 : scheme == SH_RAW ? (csr ? 1 - 1.0 / (1 << (N / 3)) : 1)
                     : scheme == SH_BRAIN || scheme == SH_ELECTRUM1 ? 1 : scheme == SH_ELECTRUM2SW ? 1.0 / 4096 : 0;
            x->te[i] = sh_is_el2(scheme) ? c->t_enum_electrum : c->t_enum;
            int keys = scheme < 0 ? 1 : m->plan[ss->s[i].plan].plan.nkeys;
            x->rate[i] = c->threads / (c->t_seed + keys * c->t_key);
            if (x->rate[i] > c->rate) x->rate[i] = c->rate;
            x->pf[i] = 1;
            if (scheme == SH_BRAIN || scheme == SH_ELECTRUM1) {     /* on the processor alone (the card does not bound it); no passphrase */
                x->rate[i] = scheme == SH_BRAIN ? c->threads / ((1.5 + 0.02 * (ss->s[i].rounds - 1)) * c->t_key)
                                                : c->threads / (electrum1_secs() + keys * 2 * c->t_key);
                x->pf[i] = x->ppmax > 0 ? 1 / x->ppmax : 1;
                if (x->none < 0) x->ps[i] = 0;              /* a rule whose passphrase is never empty has none of these */
            }
        }
        for (int k = 0; k < r->nclass; k++) {
            int hi = r->cls[k].hi;
            x->W[k] = malloc((size_t)(hi + 1) * sizeof(long double)); x->A[k] = malloc((size_t)(hi + 1) * sizeof(long double)); x->B[k] = malloc((size_t)(hi + 1) * sizeof(long double));
            /* A, the probability of one set (relative), also carries rep!^j: a repeated word makes rep! orders of the positions one
             * phrase, so a set costs rep!^j times less than its orders count; the density of a unit is A * share / frame cost */
            for (int j = 0; j <= hi; j++) {
                x->B[k][j] = sh_binom(r->cls[k].n, j); x->A[k][j] = powl(r->cls[k].odds, j); x->W[k][j] = x->B[k][j] * x->A[k][j];
                if (r->cls[k].rep > 1) x->A[k][j] *= powl(fact_l(r->cls[k].rep), j);
            }
        }
        x->amax[r->nclass] = 1;
        for (int k = r->nclass - 1; k >= 0; k--) {
            x->restmax[k] = x->restmax[k + 1] + r->cls[k].hi * r->cls[k].rep; x->restmin[k] = x->restmin[k + 1] + r->cls[k].lo * r->cls[k].rep;
            long double best = 0;
            for (int j = r->cls[k].lo; j <= r->cls[k].hi; j++) if (x->A[k][j] > best) best = x->A[k][j];
            x->amax[k] = x->amax[k + 1] * best;
        }
        for (int oi = 0; oi < os->n; oi++) {
            const sh_order *o = &os->o[oi];
            frames *f = &x->single[oi];
            if (o->kind == SH_ORD_SKIP) continue;
            if (o->kind == SH_ORD_FREE) { x->ftab[oi] = calloc((size_t)1 << o->nsw, sizeof(frames *)); continue; }
            if (o->kind == SH_ORD_FOLLOW || o->kind == SH_ORD_TOGETHER) {
                int16_t of[2048];
                memset(of, -1, sizeof of);
                for (int j = 0; j < o->nfl; j++) for (int i = 0; i < m->list[o->fl[j]].n; i++) of[m->list[o->fl[j]].w[i]] = (int16_t)j;
                for (int k = 0; k < r->nclass; k++) {
                    int first = r->cls[k].n ? of[r->cls[k].w[0]] : -1;
                    bool same = true;
                    for (int i = 1; i < r->cls[k].n && same; i++) same = of[r->cls[k].w[i]] == first;
                    x->fl_cls[oi][k] = (int8_t)(same ? first : -2);
                }
                x->fl_word[oi] = malloc(2048);
                for (int i = 0; i < 2048; i++) x->fl_word[oi][i] = (int8_t)of[i];
                continue;
            }
            f->n = 1;
            f->mask = calloc(1, sizeof *f->mask); f->q = malloc(sizeof *f->q); f->best = malloc(sizeof *f->best);
            f->exact = malloc(sizeof *f->exact); f->perms = malloc(sizeof *f->perms); f->npin = calloc(1, sizeof *f->npin);
            f->q[0] = 1;
            if (o->kind == SH_ORD_SEQ) {
                f->perms[0] = (o->rot ? N : 1) * (o->rev ? 2 : 1);
                uint8_t in[2048] = {0};
                for (int i = 0; i < m->list[o->list].n; i++) in[m->list[o->list].w[i]] = 1;
                for (int k = 0; k < r->nclass; k++) {
                    x->seq_ok[oi][k] = !r->cls[k].any;
                    for (int i = 0; i < r->cls[k].n && x->seq_ok[oi][k]; i++) x->seq_ok[oi][k] = in[r->cls[k].w[i]];
                }
            } else if (o->kind == SH_ORD_TEMPLATE) {
                int open = 0;
                for (int i = 0; i < o->ntpl; i++) open += o->tpl[i] < 0;
                f->perms[0] = fact_l(open);
            } else { f->perms[0] = fact_l(N); for (int q = 0; q < o->nchain; q++) f->perms[0] /= fact_l(o->chain[q].n); }
            f->exact[0] = f->perms[0];
            frames_rank(x, f);
        }
    }
}

/* follow, together: the orders of N words of which m[j] are in list j.  follow: the words of a list keep its order, N! / prod m[j]!.
 * together: they also stand next to each other, so each list with words is one item, (N - sum (m[j] - 1))!. */
static sh_u128 follow_orders(int kind, int N, const uint8_t m[SH_MAXCHAIN])
{
    if (kind == SH_ORD_TOGETHER) { int items = N; for (int j = 0; j < SH_MAXCHAIN; j++) if (m[j]) items -= m[j] - 1; return fact_u(items); }
    sh_u128 v = fact_u(N);
    for (int j = 0; j < SH_MAXCHAIN; j++) v /= fact_u(m[j]);
    return v;
}

/* follow, together: how many picked words each list holds; false when that is not fixed by the shell or orders nothing */
static bool follow_counts(const rctx *x, int oi, const uint8_t *k, uint8_t m[SH_MAXCHAIN])
{
    bool any = false;
    memset(m, 0, SH_MAXCHAIN);
    for (int c = 0; c < x->r->nclass; c++) {
        if (!k[c]) continue;
        int j = x->fl_cls[oi][c];
        if (j == -2 && !x->r->cls[c].any && k[c] == x->r->cls[c].n) {       /* the line is taken whole: every word is known */
            for (int i = 0; i < x->r->cls[c].n; i++) { int q = x->fl_word[oi][x->r->cls[c].w[i]]; if (q >= 0) m[q]++; }
            continue;
        }
        if (j == -2) return false;
        if (j >= 0) m[j] = (uint8_t)(m[j] + k[c]);
    }
    for (int j = 0; j < SH_MAXCHAIN; j++) any = any || m[j] >= 2;
    return any;
}

/* the frames of option oi of the rule for a shell (free: by the switches the shell can use) */
static const frames *frames_of(rctx *x, int oi, const uint8_t *k)
{
    const sh_order *o = &g_rcm->orders[x->r->orders].o[oi];
    if (o->kind == SH_ORD_FOLLOW || o->kind == SH_ORD_TOGETHER) {
        uint8_t m[SH_MAXCHAIN];
        follow_counts(x, oi, k, m);
        for (int i = 0; i < x->nfc[oi]; i++) if (!memcmp(x->fc[oi][i].m, m, SH_MAXCHAIN)) return &x->fc[oi][i].f;
        x->fc[oi] = realloc(x->fc[oi], (size_t)(x->nfc[oi] + 1) * sizeof *x->fc[oi]);
        struct fcent *e = &x->fc[oi][x->nfc[oi]++];
        memcpy(e->m, m, SH_MAXCHAIN);
        frames *f = &e->f;
        memset(f, 0, sizeof *f);                             /* in particular: not an any-order frame */
        f->n = 1;
        f->mask = calloc(1, sizeof *f->mask); f->q = malloc(sizeof *f->q); f->best = malloc(sizeof *f->best);
        f->exact = malloc(sizeof *f->exact); f->perms = malloc(sizeof *f->perms); f->npin = calloc(1, sizeof *f->npin);
        f->q[0] = 1;
        f->perms[0] = (long double)follow_orders(o->kind, x->N, m);
        f->exact[0] = f->perms[0];
        frames_rank(x, f);
        return f;
    }
    if (o->kind != SH_ORD_FREE) return &x->single[oi];
    int use[SH_MAXPIN], g = 0;
    uint32_t usable = 0;
    for (int s = 0; s < o->nsw; s++) {
        bool ok = true;
        for (int i = 0; i < o->sw[s].n && ok; i++) { int c = x->wcls[o->sw[s].word[i]]; ok = o->sw[s].pos[i] < x->N && c >= 0 && k[c] == x->r->cls[c].n && x->r->cls[c].rep == 1; }
        if (ok) { use[g++] = s; usable |= 1u << s; }
    }
    frames *f = x->ftab[oi][usable];
    if (!f) {
        f = x->ftab[oi][usable] = calloc(1, sizeof *f);
        free_frames(x->N, o, use, g, f);
        f->anyorder = true;                                 /* only here the number of pins says how many orders are left */
        frames_rank(x, f);
    }
    return f;
}

static bool option_applies(const rctx *x, int oi, const uint8_t *k)
{
    const sh_order *o = &g_rcm->orders[x->r->orders].o[oi];
    if (x->r->has_rep && o->kind != SH_ORD_FREE && o->kind != SH_ORD_SKIP)      /* a repeated word has no place in a sequence, chain or ordered list */
        for (int c = 0; c < x->r->nclass; c++) {
            if (!k[c] || x->r->cls[c].rep == 1) continue;
            if (o->kind == SH_ORD_SEQ) return false;
            if (o->kind == SH_ORD_FOLLOW || o->kind == SH_ORD_TOGETHER) { if (x->fl_cls[oi][c] != -1) return false; continue; }
            for (int i = 0; i < x->r->cls[c].n; i++) {
                int w = x->r->cls[c].w[i];
                if (o->kind == SH_ORD_TEMPLATE) { for (int q = 0; q < o->ntpl; q++) if (o->tpl[q] == w) return false; }
                else for (int q = 0; q < o->nchain; q++) for (int j = 0; j < o->chain[q].n; j++) if (o->chain[q].w[j] == w) return false;
            }
        }
    if (o->kind == SH_ORD_SEQ) { for (int c = 0; c < x->r->nclass; c++) if (k[c] && !x->seq_ok[oi][c]) return false; }
    else if (o->kind == SH_ORD_FOLLOW || o->kind == SH_ORD_TOGETHER) { uint8_t m[SH_MAXCHAIN]; return follow_counts(x, oi, k, m); }
    else if (o->kind == SH_ORD_TEMPLATE) {                  /* as long as the phrase, and its words are in the set for sure */
        if (o->ntpl != x->N) return false;
        for (int i = 0; i < o->ntpl; i++) { int c = o->tpl[i] < 0 ? -2 : x->wcls[o->tpl[i]]; if (c == -1 || (c >= 0 && k[c] != x->r->cls[c].n)) return false; }
    }
    else if (o->kind == SH_ORD_CHAIN) {
        uint8_t in[2048] = {0};
        for (int q = 0; q < o->nchain; q++)
            for (int i = 0; i < o->chain[q].n; i++) {
                int w = o->chain[q].w[i], c = x->wcls[w];
                if (c < 0 || k[c] != x->r->cls[c].n || in[w]) return false;
                in[w] = 1;
            }
    }
    return true;
}

/* the times one set of positions is the same phrase: rep! for every word of a repeated line */
static long double rep_factor(const sh_rule *r, const uint8_t *k)
{
    long double v = 1;
    for (int c = 0; c < r->nclass; c++) if (r->cls[c].rep > 1 && k[c]) v *= powl(fact_l(r->cls[c].rep), k[c]);
    return v;
}

static uint64_t mix64(uint64_t *s) { uint64_t z = (*s += 0x9e3779b97f4a7c15ULL); z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL; z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL; return z ^ (z >> 31); }
static void sample_capture(void *arg, const sh_phrase *p) { *(sh_phrase *)arg = *p; }

/* `require`: the share of the candidates of a shell (a rule with its counts, or one pattern) that meet all its conditions,
 * and the share of the sets that meet those of the set kind.  Estimated on 1024 candidates drawn at random (always the
 * same ones for the same shell), from any order; a share that is not seen at all counts as half a candidate in 1024. */
static void require_share(rctx *x, int ri, const uint8_t *k, double *fv, double *fe)
{
    const sh_rule *r = x->r;
    *fv = *fe = 1;
    if (!r->nreq) return;
    if (x->rq_n * 2 + 2 > x->rq_cap) {
        size_t cap = x->rq_cap ? x->rq_cap * 2 : 1024;
        struct rqent *t = calloc(cap, sizeof *t);
        for (size_t i = 0; i < x->rq_cap; i++) if (x->rq[i].used) {
            uint8_t h[32]; pz_sha256(x->rq[i].k, SH_MAXCLASS, h);
            size_t j; memcpy(&j, h, sizeof j); j &= cap - 1;
            while (t[j].used) j = (j + 1) & (cap - 1);
            t[j] = x->rq[i];
        }
        free(x->rq); x->rq = t; x->rq_cap = cap;
    }
    uint8_t h[32];
    pz_sha256(k, SH_MAXCLASS, h);
    size_t j; memcpy(&j, h, sizeof j); j &= x->rq_cap - 1;
    while (x->rq[j].used && memcmp(x->rq[j].k, k, SH_MAXCLASS)) j = (j + 1) & (x->rq_cap - 1);
    if (!x->rq[j].used) {
        sh_unit u;
        memset(&u, 0, sizeof u);
        u.rule = (uint32_t)ri; memcpy(u.k, k, SH_MAXCLASS);
        u.okind = r->npat ? SH_ORD_PATTERN : SH_ORD_FREE;
        sh_ectx e;
        sh_ectx_init(&e, g_rcm, &u);
        e.nofilter = true;
        uint64_t seed; memcpy(&seed, h + 8, sizeof seed);
        int hit = 0, hset = 0, n = 1024;
        for (int i = 0; i < n; i++) {
            sh_u128 v = ((sh_u128)mix64(&seed) << 64 | mix64(&seed)) % e.total;
            sh_phrase ph;
            memset(&ph, 0, sizeof ph);
            sh_enum_range(&e, v, 1, sample_capture, &ph);
            bool all = true, set = true;
            for (int q = 0; q < r->nreq; q++) {
                bool ok = sh_require_holds(&r->req[q], ph.w, ph.n);
                all = all && ok;
                if (r->req[q].set) set = set && ok;
            }
            hit += all; hset += set;
        }
        x->rq[j].used = true; memcpy(x->rq[j].k, k, SH_MAXCLASS);
        x->rq[j].f = (float)((hit ? hit : 0.5) / n);
        x->rq[j].fs = r->req_set && !r->npat ? (float)((hset ? hset : 0.5) / n) : 1.0f;
        if (x->rq[j].fs < x->rq[j].f) x->rq[j].fs = x->rq[j].f;
        x->rq_n++;
    }
    *fv = x->rq[j].f; *fe = x->rq[j].fs;
}

typedef struct {
    sh_units *us; rctx *x; int ri;
    int mode;                      /* 0: add up the shell weights, 1: find the best density, 2: collect the units above dmin */
    double dmin, dmax, minprob, secs;
    size_t cap; bool overflow, pruned, cut, no_order;      /* pruned: by density; cut: by --min-prob */
    size_t alloc, salloc;
    uint8_t k[SH_MAXCLASS];
} bctx;

static void shell_visit(bctx *b, long double w, long double a, long double sets)
{
    rctx *x = b->x;
    const sh_rule *r = x->r;
    if (b->mode == 0) { x->wsum += w; return; }
    double A = (double)(r->prior * a / x->wsum), pshell = (double)(r->prior * w / x->wsum);
    if (!(pshell > 0)) return;
    /* fv, fe: the share of the candidates the `require` lines let through, and of the orders walked (1 without them);
     * R: the orders of the positions that are one phrase (repeated words).  A carries R already (rctx_build); a frame of
     * this shell costs frame_secs2() per set of words, against the density of A, and takes 1 / R of that on the clock. */
    double fv, fe;
    require_share(x, b->ri, b->k, &fv, &fe);
    const double R = (double)rep_factor(r, b->k), Ab = A / fv;      /* Ab: what a frame can reach at most, for the pruning */
    const sh_orders *os = &g_rcm->orders[r->orders];
    const sh_passes *ps = &g_rcm->passes[r->passes];
    const sh_schemes *ss = &g_rcm->schemes[r->schemes];
    double wo = 0;
    bool applies[SH_MAXORD];
    for (int oi = 0; oi < os->n; oi++) { applies[oi] = option_applies(x, oi, b->k); if (applies[oi]) wo += os->o[oi].w; }
    if (!(wo > 0)) { b->no_order = true; return; }
    int smin = 0;                                          /* pins this set asks for: a pick line marked `short` gave fewer words than it can */
    for (int c = 0; c < r->nclass; c++) if (b->k[c] < r->cls[c].hi && r->cls[c].shortpins > smin) smin = r->cls[c].shortpins;
    long shell = -1;
    /* The first `free` option that applies splits ALL the orders of the set into its frames (each order satisfies one set
     * of pins exactly).  The other options - chains, sequences, text order, runs, a second `free` - are hypotheses about
     * the same orders: whatever they hold lies in a frame of the first.  So the frames of the first option carry, besides
     * their own share, the orders of the other options that fall in them (in proportion to the orders they hold); the
     * other options are short cuts: a unit of theirs is kept only where it pays more per second than the frame without
     * pins, which it then relieves of its share (as it relieves the other frames, each for the orders it holds), and is
     * dropped where that frame would have done its work already.
     * Where the frame without pins is outside the reading (`minpins`, a passphrase with `pins N`) nothing repeats the
     * other options: they are units on their own and keep their share, and the frames of the first carry only what is
     * searched nowhere else - the options a set that needs pins (`short`) leaves out. */
    int base = -1;
    double fo_acc = 0, fo_skip = 0;                         /* the other options together; those of them this set leaves out */
    for (int oi = 0; oi < os->n && base < 0; oi++) if (applies[oi] && os->o[oi].kind == SH_ORD_FREE) base = oi;
    for (int oi = 0; oi < os->n && base >= 0; oi++) if (applies[oi] && oi != base && os->o[oi].kind != SH_ORD_SKIP) {
        fo_acc += os->o[oi].w / wo;
        if (smin && os->o[oi].kind != SH_ORD_FREE) fo_skip += os->o[oi].w / wo;
    }
    const frames *fb = base >= 0 ? frames_of(x, base, b->k) : NULL;
    const long double all = fact_l(x->N);
    int bmin = base >= 0 ? os->o[base].minpins : 0;
    if (smin > bmin) bmin = smin;
    double fob = base >= 0 ? os->o[base].w / wo : 0;
    double d0[SH_MAXSCH] = {0}, kept[SH_MAXSCH] = {0};      /* per scheme: the density of the frame without pins; what the short cuts take from it */
    bool has0 = fb && fb->any >= 0 && bmin == 0;            /* the frame without pins is part of the reading */
    if (has0) for (int si = 0; si < ss->n; si++) if (x->ps[si] > 0 && x->vf[si] > 0)
        d0[si] = (fob * fb->q[fb->any] + fo_acc * (double)(fb->exact[fb->any] / all)) / frame_secs2(x, fb, fb->any, si, fe, fv);
    for (int pass = 0; pass < 2; pass++)                    /* the short cuts first: the first option needs to know which of them stay */
    for (int oi = 0; oi < os->n; oi++) {
        if (!applies[oi] || (oi == base) != (pass == 1)) continue;
        double fo = os->o[oi].w / wo;
        bool isbase = oi == base, acc = base >= 0 && !isbase;
        if (os->o[oi].kind == SH_ORD_SKIP) continue;        /* weighs in `wo`, gives no unit and nothing searchable */
        if (smin && os->o[oi].kind != SH_ORD_FREE) continue;       /* a set that needs pins is searched only where pins are counted */
        const frames *f = frames_of(x, oi, b->k);
        int omin = os->o[oi].kind == SH_ORD_FREE ? os->o[oi].minpins : 0;
        if (smin > omin) omin = smin;
        if (b->mode == 1) {
            double top = isbase && fo_acc > 0 ? f->suf2[0] : f->n ? fo * f->best[0] : 0;
            if (f->n && Ab * top > b->dmax) b->dmax = Ab * top;
            if (f->n && (isbase && fo_acc > 0 ? f->suf2[0] : f->best[0]) > x->bmax) x->bmax = isbase && fo_acc > 0 ? f->suf2[0] : f->best[0];
            double sp = 0, spe = 0, sc = 0, sce = 0, spn = 0, scb = 0;      /* what of this shell and option can be searched at all */
            for (int pi = 0; pi < ps->n; pi++) {
                int mn = ps->p[pi].minpins > omin ? ps->p[pi].minpins : omin, k = mn > SH_MAXW ? SH_MAXW + 1 : mn;
                double part = 0;
                if (isbase) part = fo * f->qge[k] + (has0 && ps->p[pi].minpins == 0 ? fo_acc : fo_skip) * f->ege[k];
                else if (!acc || !(has0 && ps->p[pi].minpins == 0)) part = fo * f->qge[k];      /* a short cut adds nothing where the frame without pins is searched */
                sp += x->pp[pi] * part; spe += x->ppe[pi] * part;       /* Electrum: entries hashed alike are one, with the fewest pins */
                if (pi == x->none) spn = part;              /* a brain wallet: the empty passphrase, for sure */
            }
            for (int si = 0; si < ss->n; si++) if (x->vf[si] > 0) {
                if (ss->s[si].scheme == SH_BRAIN || ss->s[si].scheme == SH_ELECTRUM1) scb += x->ps[si];
                else if (sh_is_el2(ss->s[si].scheme)) sce += x->ps[si];
                else sc += x->ps[si];
            }
            b->us->prob_searchable += pshell * (sp * sc + spe * sce + spn * scb);
            b->us->rule_searchable[b->ri] += pshell * (sp * sc + spe * sce + spn * scb);
            continue;
        }
        for (int fi = 0; fi < f->n; fi++) {
            if (isbase && fo_acc > 0) { if (Ab * f->suf2[fi] < b->dmin) { b->pruned = true; break; } }      /* nothing from here on can reach the bar */
            else if (Ab * fo * f->best[fi] < b->dmin) { b->pruned = true; break; }     /* the frames are sorted: the rest is lower */
            const bool again = acc && os->o[oi].kind == SH_ORD_FREE && !f->mask[fi];    /* a second `free` without its pins: every order */
            const double share = fo * f->q[fi], spread = (double)(f->exact[fi] / all);
            for (int si = 0; si < ss->n; si++) {
                if (!(x->ps[si] > 0) || !(x->vf[si] > 0)) continue;
                double cs = frame_secs2(x, f, fi, si, fe, fv);
                bool cut = acc && has0 && share / cs > d0[si];          /* a short cut that pays more than the frame without pins */
                const double *pw = sh_is_el2(ss->s[si].scheme) ? x->ppe : x->pp;
                const bool brain = ss->s[si].scheme == SH_BRAIN || ss->s[si].scheme == SH_ELECTRUM1;     /* no passphrase: the empty one carries it all */
                bool counted = false;
                for (int pi = 0; pi < ps->n; pi++) {
                    double pv = brain ? (pi == x->none ? 1.0 : 0.0) : pw[pi];
                    if (!(pv > 0)) continue;
                    if (f->anyorder && f->npin[fi] < (ps->p[pi].minpins > omin ? ps->p[pi].minpins : omin)) continue;   /* outside the reading */
                    bool any_in = has0 && ps->p[pi].minpins == 0;       /* with this passphrase the frame without pins is searched */
                    if (acc && any_in && (again || !cut)) continue;     /* it would only repeat what that frame does */
                    double sh = share;
                    if (acc && any_in && !counted) { kept[si] += share; counted = true; }
                    if (isbase && any_in) sh += (fo_acc > kept[si] ? fo_acc - kept[si] : 0) * spread;      /* what the short cuts took is no longer here */
                    else if (isbase) sh += fo_skip * spread;
                    double base_p = sh * x->ps[si], csp = cs * (double)sh_pass_forms(&ps->p[pi]);     /* a generated entry: all its forms */
                    double dens = A * base_p * pv / csp, prob = pshell * base_p * pv;
                    if (prob < b->minprob) { b->cut = true; continue; }
                    if (dens < b->dmin) { b->pruned = true; continue; }
                    sh_units *us = b->us;
                    if (us->n >= b->cap) { b->overflow = true; return; }
                    if (shell < 0) {
                        if (us->nshell == b->salloc) us->shell = realloc(us->shell, (b->salloc = b->salloc ? 2 * b->salloc : 4096) * sizeof *us->shell);
                        us->shell[us->nshell].rule = (uint32_t)b->ri; memcpy(us->shell[us->nshell].k, b->k, SH_MAXCLASS);
                        us->shell[us->nshell].freq = (float)fv; us->shell[us->nshell].freq_set = (float)fe;
                        shell = (long)us->nshell++;
                    }
                    if (us->n == b->alloc) us->u = realloc(us->u, (b->alloc = b->alloc ? 2 * b->alloc : 4096) * sizeof *us->u);
                    sh_cunit *u = &us->u[us->n++];
                    u->shell = (uint32_t)shell; u->mask = f->mask[fi]; u->prob = (float)prob; u->secs = (float)((double)sets * csp / R + 1e-9);
                    u->oidx = (uint8_t)oi; u->pass = (uint16_t)pi; u->sch = (uint8_t)si;
                    b->secs += (double)sets * csp / R;
                }
            }
        }
    }
}

static void shells_dfs(bctx *b, int c, int tot, long double w, long double a, long double sets)
{
    rctx *x = b->x;
    if (b->overflow) return;
    if (c == x->r->nclass) { if (tot == x->N) shell_visit(b, w, a, sets); return; }
    /* nothing below this point can reach the bar: the sets here are too unlikely even with the best frame (not known for a
     * rule with `require` lines, whose shells cost what share of them meets the condition) */
    if (b->mode == 2 && !x->r->nreq && (double)(x->r->prior * a * x->amax[c] / x->wsum) * x->bmax < b->dmin) { b->pruned = true; return; }
    int rp = x->r->cls[c].rep;
    for (int k = x->r->cls[c].lo; k <= x->r->cls[c].hi; k++) {
        if (tot + k * rp + x->restmin[c + 1] > x->N) break;
        if (tot + k * rp + x->restmax[c + 1] < x->N) continue;
        if (!(x->W[c][k] > 0)) continue;
        b->k[c] = (uint8_t)k;
        shells_dfs(b, c + 1, tot + k * rp, w * x->W[c][k], a * x->A[c][k], sets * x->B[c][k]);
    }
}

/* the share of the candidates of a pattern that a scheme takes */
static double pattern_vf(const rctx *x, const sh_pattern *pt, int scheme, int si)
{
    double el = scheme == SH_ELECTRUM2SW ? 1.0 / 4096 : 1.0 / 256;
    if (scheme == SH_BRAIN || scheme == SH_ELECTRUM1) return pt->entropy ? 0 : 1;      /* every phrase is a candidate; entropies are BIP39's */
    if (pt->entropy) return scheme == SH_BIP39 ? 1.0 : sh_is_el2(scheme) ? el : 0;     /* valid by construction: nothing for `raw` */
    if (pt->src == SH_SRC_LIST) return scheme == SH_BIP39 ? pt->vfrac : scheme == SH_RAW ? 1 - pt->vfrac : el;      /* counted when the list was read */
    return x->vf[si];
}

/* the units of a rule made of patterns: one per pattern, scheme and passphrase */
static void patterns_visit(bctx *b)
{
    rctx *x = b->x;
    const sh_rule *r = x->r;
    const sh_passes *ps = &g_rcm->passes[r->passes];
    const sh_schemes *ss = &g_rcm->schemes[r->schemes];
    if (b->mode == 0) { for (int i = 0; i < r->npat; i++) x->wsum += r->pat[i].w; x->wsum += r->pat_rest; return; }
    for (int i = 0; i < r->npat && !b->overflow; i++) {
        const sh_pattern *pt = &r->pat[i];
        double pshell = (double)(r->prior * pt->w / x->wsum);
        if (!(pshell > 0)) continue;
        long shell = -1;
        double sp = 0, spe = 0, sc = 0, sce = 0, scb = 0, fv, fe;
        uint8_t pk[SH_MAXCLASS] = { (uint8_t)i, (uint8_t)(i >> 8), (uint8_t)(i >> 16) };
        require_share(x, b->ri, pk, &fv, &fe);
        for (int pi = 0; pi < ps->n; pi++) if (!ps->p[pi].minpins) { sp += x->pp[pi]; spe += x->ppe[pi]; }      /* passphrases that ask for pins are not for patterns */
        for (int si = 0; si < ss->n; si++) {
            int scheme = ss->s[si].scheme;
            const bool nopass = scheme == SH_BRAIN || scheme == SH_ELECTRUM1;       /* no passphrase: the empty one carries the whole scheme */
            double vf = scheme < 0 ? 0 : pattern_vf(x, pt, scheme, si);
            if (!(x->ps[si] > 0) || !(vf > 0)) continue;
            if (nopass) scb += x->ps[si]; else if (sh_is_el2(scheme)) sce += x->ps[si]; else sc += x->ps[si];
            double cs = (double)pt->ncand * x->te[si] / g_rcc.threads + (double)pt->ncand * vf * fv / x->rate[si] + 1e-9;
            if (b->mode == 1) { double top = pshell * x->ps[si] * x->ppmax * x->pf[si] / cs; if (top > b->dmax) b->dmax = top; continue; }
            const double *pw = sh_is_el2(scheme) ? x->ppe : x->pp;
            for (int pi = 0; pi < ps->n; pi++) {
                double pv = nopass ? (pi == x->none ? 1.0 : 0.0) : pw[pi];
                if (!(pv > 0) || ps->p[pi].minpins) continue;
                double csp = cs * (double)sh_pass_forms(&ps->p[pi]);
                double prob = pshell * x->ps[si] * pv, dens = prob / csp;
                if (prob < b->minprob) { b->cut = true; continue; }
                if (dens < b->dmin) { b->pruned = true; continue; }
                sh_units *us = b->us;
                if (us->n >= b->cap) { b->overflow = true; return; }
                if (shell < 0) {
                    if (us->nshell == b->salloc) us->shell = realloc(us->shell, (b->salloc = b->salloc ? 2 * b->salloc : 4096) * sizeof *us->shell);
                    us->shell[us->nshell].rule = (uint32_t)b->ri; memset(us->shell[us->nshell].k, 0, SH_MAXCLASS);
                    us->shell[us->nshell].k[0] = (uint8_t)i; us->shell[us->nshell].k[1] = (uint8_t)(i >> 8); us->shell[us->nshell].k[2] = (uint8_t)(i >> 16);
                    us->shell[us->nshell].freq = (float)fv; us->shell[us->nshell].freq_set = (float)fe;
                    shell = (long)us->nshell++;
                }
                if (us->n == b->alloc) us->u = realloc(us->u, (b->alloc = b->alloc ? 2 * b->alloc : 4096) * sizeof *us->u);
                sh_cunit *u = &us->u[us->n++];
                u->shell = (uint32_t)shell; u->mask = 0; u->prob = (float)prob; u->secs = (float)csp; u->oidx = 0; u->pass = (uint16_t)pi; u->sch = (uint8_t)si;
                b->secs += csp;
            }
        }
        double spn = x->none >= 0 && !ps->p[x->none].minpins ? 1 : 0;
        const double can = pshell * (sp * sc + spe * sce + spn * scb);
        if (b->mode == 1) { b->us->prob_searchable += can; b->us->rule_searchable[b->ri] += can; }
    }
}

static void build_pass(bctx *b, const sh_model *m)
{
    for (int ri = 0; ri < m->nrule && !b->overflow; ri++) {
        b->x = &g_rc[ri]; b->ri = ri;
        memset(b->k, 0, sizeof b->k);
        if (m->rule[ri].npat) patterns_visit(b); else shells_dfs(b, 0, 0, 1, 1, 1);
    }
}

static int cmp_cunit(const void *a, const void *b)
{
    const sh_cunit *x = a, *y = b;
    double dx = (double)x->prob / x->secs, dy = (double)y->prob / y->secs;
    if (dx != dy) return dx > dy ? -1 : 1;
    if (x->shell != y->shell) return x->shell < y->shell ? -1 : 1;
    if (x->oidx != y->oidx) return x->oidx < y->oidx ? -1 : 1;
    if (x->mask != y->mask) return x->mask < y->mask ? -1 : 1;
    if (x->sch != y->sch) return x->sch < y->sch ? -1 : 1;
    return (int)x->pass - (int)y->pass;
}

bool sh_units_build(sh_units *us, const sh_model *m, const sh_costs *c, double minprob, size_t cap, char *err, size_t errcap)
{
    memset(us, 0, sizeof *us);
    targets_digests(m);                                    /* the caches of unit_id, filled here, single-threaded: workers and the */
    if (m->nrule) rule_digest(m, 0);                       /* counting threads of a run only read them */
    us->rule_searchable = calloc((size_t)m->nrule, sizeof *us->rule_searchable);
    rctx_build(m, c);
    bctx b = { .us = us, .minprob = minprob, .cap = cap };
    b.mode = 0; build_pass(&b, m);
    for (int ri = 0; ri < m->nrule; ri++) {
        rctx *x = &g_rc[ri];
        if (!(x->wsum > 0)) { snprintf(err, errcap, "rule %s: no admissible set of words", x->r->name); return false; }
        double sp = 0, ss = 0;
        for (int i = 0; i < m->passes[x->r->passes].n; i++) sp += x->pp[i];
        for (int i = 0; i < m->schemes[x->r->schemes].n; i++) if (x->vf[i] > 0) ss += x->ps[i];
        (void)sp; (void)ss;
    }
    b.mode = 1; build_pass(&b, m);
    if (b.no_order) { snprintf(err, errcap, "a rule has sets of words to which no order option applies: add a `free` line to its orders"); return false; }
    /* lower the bar until the units fill the horizon (or there is nothing left, or the cap is reached) */
    double dmin = b.dmax / 4096, good = 0, fail = 0;
    int refine = 0;
    b.mode = 2;
    for (;;) {
        us->n = 0; us->nshell = 0; b.overflow = b.pruned = b.cut = false; b.secs = 0; b.dmin = dmin;
        build_pass(&b, m);
        if (b.overflow) {                                    /* more units than the bound: the bar must stay above this one */
            fail = dmin;
            if (!(good > 0)) {
                dmin *= 8;
                if (!(dmin < b.dmax * 2)) { snprintf(err, errcap, "too many units even at the top of the plan: raise --max-units"); return false; }
                continue;
            }
            us->capped = true;
        } else {
            if (b.secs >= c->horizon || !b.pruned || !(dmin > 0) || refine > 90) break;      /* refine > 90: back on the lowest bar that fits the cap */
            good = dmin;
            if (!(fail > 0)) { dmin /= 16; continue; }
        }
        /* between a bar that fits and one that does not: close in on the lowest that fits, in a few steps */
        if (refine++ >= 4) { if (b.overflow) { dmin = good; fail = 0; refine = 99; continue; } break; }
        if (refine > 90) break;
        dmin = sqrt(good * fail);
    }
    us->floor = b.pruned ? dmin : 0;
    if (us->n) qsort(us->u, us->n, sizeof *us->u, cmp_cunit);
    double t = 0;
    us->complete = !b.pruned && !b.cut;
    for (size_t i = 0; i < us->n; i++) {
        if (t > c->horizon) { us->floor = (double)us->u[i].prob / us->u[i].secs; us->n = i; us->complete = false; break; }
        t += us->u[i].secs;
        us->prob_total += us->u[i].prob;
    }
    us->secs_total = t;
    {   /* the key of the plan: the same files, costs and bounds give the same plan with this program (its build stamp) */
        uint8_t key[32 + 8 * 8 + 64 + 32];
        size_t n = 0;
        memcpy(key + n, m->source, 32); n += 32;
        const double cf[8] = { c->rate, c->t_enum, c->t_enum_electrum, c->t_seed, c->t_key, c->horizon, (double)c->threads, g_e1t };   /* field by field: no padding */
        memcpy(key + n, cf, sizeof cf); n += sizeof cf;
        memcpy(key + n, &minprob, sizeof minprob); n += sizeof minprob;
        uint64_t capv = (uint64_t)cap, nn = (uint64_t)us->n;
        memcpy(key + n, &capv, 8); n += 8; memcpy(key + n, &nn, 8); n += 8;
        const char stamp[] = __DATE__ " " __TIME__;
        pz_sha256((const uint8_t *)stamp, sizeof stamp, key + n); n += 32;
        pz_sha256(key, n, us->key);
    }
    return true;
}

void sh_unit_get(const sh_model *m, const sh_units *us, size_t i, sh_unit *u)
{
    const sh_cunit *cu = &us->u[i];
    const sh_shell *sh = &us->shell[cu->shell];
    rctx *x = &g_rc[sh->rule];
    const sh_rule *r = &m->rule[sh->rule];
    const sh_order *o = &m->orders[r->orders].o[cu->oidx];
    memset(u, 0, sizeof *u);
    u->rule = sh->rule; memcpy(u->k, sh->k, SH_MAXCLASS);
    u->okind = (uint8_t)o->kind; u->oidx = cu->oidx; u->mask = cu->mask; u->pass = cu->pass; u->sch = cu->sch;
    u->prob = cu->prob; u->secs = cu->secs;
    if (r->npat) {
        const sh_pattern *pt = &r->pat[pat_index(sh->k)];
        u->okind = SH_ORD_PATTERN;
        uint64_t nf = sh_pass_forms(&m->passes[r->passes].p[cu->pass]);
        u->ncand = pt->ncand * nf;
        u->valid = (double)pt->ncand * pattern_vf(x, pt, m->schemes[r->schemes].s[cu->sch].scheme, cu->sch) * sh->freq * (double)nf;
        unit_id(m, u);
        return;
    }
    const frames *f = frames_of(x, cu->oidx, sh->k);
    int fi = 0;
    while (fi < f->n && f->mask[fi] != cu->mask) fi++;
    if (fi == f->n) { fprintf(stderr, "internal error: a unit of the plan has no frame\n"); exit(1); }
    long double sets = 1;
    sh_u128 nsets = 1, pu;
    for (int k = 0; k < r->nclass; k++) { sets *= sh_binom(r->cls[k].n, sh->k[k]); nsets *= binom_u(r->cls[k].n, sh->k[k]); }
    if (o->kind == SH_ORD_FREE) pu = fact_u(r->words - f->npin[fi]);
    else if (o->kind == SH_ORD_SEQ) pu = (sh_u128)((o->rot ? r->words : 1) * (o->rev ? 2 : 1));
    else if (o->kind == SH_ORD_TEMPLATE) { int open = 0; for (int q = 0; q < o->ntpl; q++) open += o->tpl[q] < 0; pu = fact_u(open); }
    else if (o->kind == SH_ORD_FOLLOW || o->kind == SH_ORD_TOGETHER) {
        uint8_t fm[SH_MAXCHAIN];
        follow_counts(x, cu->oidx, sh->k, fm);
        pu = follow_orders(o->kind, r->words, fm);
    }
    else { pu = fact_u(r->words); for (int q = 0; q < o->nchain; q++) pu /= fact_u(o->chain[q].n); }
    long double R = rep_factor(r, sh->k);
    if (r->has_rep) pu /= (sh_u128)(R + 0.5);              /* the orders of a multiset: each phrase once */
    uint64_t nf = sh_pass_forms(&m->passes[r->passes].p[cu->pass]);        /* a generated passphrase entry: every form, in the unit */
    u->ncand = nsets * pu * nf;
    u->valid = (double)(sets * f->exact[fi] * x->vf[cu->sch] / R * sh->freq) * (double)nf;
    unit_id(m, u);
}

size_t sh_where(const sh_model *m, const sh_units *us, const sh_phrase *p, const uint8_t *pass, size_t passlen, sh_where_hit *hits, size_t cap,
                sh_where_rule *rules)
{
    typedef struct { bool shell, ord[SH_MAXORD], sch[SH_MAXSCH]; uint8_t k[SH_MAXCLASS]; uint32_t mask[SH_MAXORD]; int pass_plain, pass_el; } wr;
    wr *w = calloc((size_t)m->nrule, sizeof *w);
    int N = p->n;
    char text[SH_MAXTEXT + 1];
    size_t tl = sh_phrase_text(p, text);
    bool valid = sh_bip39_valid(p), cs = N % 3 == 0 && N >= 12, repeat = false;    /* cs: for `raw` (below 12 words it takes every phrase) */
    int elv = sh_wordlist_id() == 0 ? sh_electrum2_version(text, tl) : 0;
    bool el = elv == 1, elsw = elv == 2;
    uint8_t npass[SH_PASS_BYTES], kpass[SH_PASS_BYTES], tmp[SH_PASS_BYTES];    /* the passphrase as Electrum and as BIP39 hash it */
    size_t nl = sh_pass_hashed(SH_ELECTRUM2, pass, passlen, npass), kl = sh_pass_hashed(SH_BIP39, pass, passlen, kpass);
    for (int i = 0; i < N; i++) for (int j = 0; j < i; j++) repeat = repeat || p->w[i] == p->w[j];
    for (int ri = 0; ri < m->nrule; ri++) {
        rctx *x = &g_rc[ri];
        const sh_rule *r = &m->rule[ri];
        const sh_orders *os = &m->orders[r->orders];
        const sh_passes *ps = &m->passes[r->passes];
        const sh_schemes *ss = &m->schemes[r->schemes];
        sh_where_rule *out = &rules[ri];
        wr *q = &w[ri];
        out->in_model = false; out->why[0] = 0;
        const bool pat = r->npat > 0;
        if (repeat && !pat && !r->has_rep) { snprintf(out->why, sizeof out->why, "a word is used twice (only `repeat` or a rule of patterns allows that)"); continue; }
        if (N != r->words) { snprintf(out->why, sizeof out->why, "the phrase has %d words, the rule %d", N, r->words); continue; }
        int anyc = -1, bad = -1, badrep = -1, times = 0;
        if (!pat) {
        for (int c = 0; c < r->nclass; c++) if (r->cls[c].any) anyc = c;
        for (int i = 0; i < N && bad < 0 && badrep < 0; i++) {
            int c = x->wcls[p->w[i]], cnt = 0, first = 1;
            if (c < 0) c = anyc;
            if (c < 0) { bad = p->w[i]; break; }
            for (int j = 0; j < N; j++) { cnt += p->w[j] == p->w[i]; if (j < i && p->w[j] == p->w[i]) first = 0; }
            if (!first) continue;                           /* a word counts once among the picks, however many times it stands */
            if (cnt != r->cls[c].rep) { badrep = p->w[i]; times = cnt; break; }
            q->k[c]++;
        }
        if (bad >= 0) { snprintf(out->why, sizeof out->why, "\"%s\" is not a word of the rule", sh_word(bad)); continue; }
        if (badrep >= 0) {
            int c = x->wcls[badrep] >= 0 ? x->wcls[badrep] : anyc;
            snprintf(out->why, sizeof out->why, "\"%s\" stands %d time%s, its pick line asks for %d", sh_word(badrep), times, times == 1 ? "" : "s", r->cls[c].rep);
            continue;
        }
        int off = -1;
        for (int c = 0; c < r->nclass && off < 0; c++) if (q->k[c] < r->cls[c].lo || q->k[c] > r->cls[c].hi) off = c;
        if (off >= 0) {
            snprintf(out->why, sizeof out->why, "%d words from the line of \"%s\"%s (the rule allows %d-%d)", q->k[off],
                     r->cls[off].any ? "any" : sh_word(r->cls[off].w[0]), r->cls[off].n > 1 && !r->cls[off].any ? " ..." : "", r->cls[off].lo, r->cls[off].hi);
            continue;
        }
        }
        int failed = -1;
        for (int i = 0; i < r->nreq && failed < 0; i++) if (!sh_require_holds(&r->req[i], p->w, N)) failed = i;
        if (failed >= 0) { snprintf(out->why, sizeof out->why, "the phrase does not meet `require %.80s`", r->req[failed].text); continue; }
        q->shell = true;
        bool anyord = false;
        for (int i = 0; pat && i < r->npat && !anyord; i++) anyord = pattern_holds(&r->pat[i], p);
        for (int oi = 0; oi < os->n; oi++) {
            const sh_order *o = &os->o[oi];
            if (o->kind == SH_ORD_SKIP || !option_applies(x, oi, q->k)) continue;
            bool ok = true;
            if (o->kind == SH_ORD_FREE) {
                int use[SH_MAXPIN], g = usable_switches(r, q->k, o, use);
                for (int s = 0; s < g; s++) {
                    bool holds = true;
                    for (int i = 0; i < o->sw[use[s]].n; i++) holds = holds && p->w[o->sw[use[s]].pos[i]] == o->sw[use[s]].word[i];
                    if (holds) q->mask[oi] |= 1u << s;
                }
                int16_t pinned[SH_MAXW];
                int need = o->minpins;
                for (int c = 0; c < r->nclass; c++) if (q->k[c] < r->cls[c].hi && r->cls[c].shortpins > need) need = r->cls[c].shortpins;
                if (pins_of(o, use, q->mask[oi], pinned) < need) ok = false;            /* fewer pins than the reading asks for */
            } else if (o->kind == SH_ORD_SEQ) {
                int16_t rank[2048];
                uint16_t base[SH_MAXW];
                memset(rank, -1, sizeof rank);
                for (int i = 0; i < m->list[o->list].n; i++) rank[m->list[o->list].w[i]] = (int16_t)i;
                memcpy(base, p->w, sizeof base);
                for (int i = 1; i < N; i++) { uint16_t v = base[i]; int j = i; while (j > 0 && rank[base[j - 1]] > rank[v]) { base[j] = base[j - 1]; j--; } base[j] = v; }
                ok = false;
                for (int rev = 0; rev <= (o->rev ? 1 : 0) && !ok; rev++)
                    for (int rot = 0; rot < (o->rot ? N : 1) && !ok; rot++) {
                        bool same = true;
                        for (int i = 0; i < N && same; i++) same = p->w[i] == base[((rev ? N - 1 - i : i) + rot) % N];
                        ok = same;
                    }
            } else if (o->kind == SH_ORD_TEMPLATE) {
                for (int i = 0; i < o->ntpl && ok; i++) ok = o->tpl[i] < 0 || p->w[i] == o->tpl[i];
            } else {                                         /* chain, follow, together: the words of each chain or list in their order */
                int nch = o->kind == SH_ORD_CHAIN ? o->nchain : o->nfl;
                for (int c = 0; c < nch && ok; c++) {
                    int16_t rank[2048];
                    memset(rank, -1, sizeof rank);
                    if (o->kind == SH_ORD_CHAIN) for (int i = 0; i < o->chain[c].n; i++) rank[o->chain[c].w[i]] = (int16_t)i;
                    else for (int i = 0; i < m->list[o->fl[c]].n; i++) rank[m->list[o->fl[c]].w[i]] = (int16_t)i;
                    int last = -1, lastpos = -1;
                    for (int i = 0; i < N && ok; i++) {
                        int rk = rank[p->w[i]];
                        if (rk < 0) continue;
                        ok = rk > last && (o->kind != SH_ORD_TOGETHER || lastpos < 0 || lastpos == i - 1);   /* together: no gap */
                        last = rk; lastpos = i;
                    }
                }
            }
            q->ord[oi] = ok;
            anyord = anyord || ok;
        }
        q->pass_plain = q->pass_el = -1;
        for (int pi = 0; pi < ps->n; pi++) {
            if (ps->p[pi].len < 0) continue;
            uint64_t v;
            if (ps->p[pi].gen) {                             /* a form of the entry as typed (Electrum then folds it, as the run does) */
                if (sh_pass_find(&ps->p[pi], pass, passlen, &v)) { if (q->pass_plain < 0) q->pass_plain = pi; if (q->pass_el < 0) q->pass_el = pi; }
                continue;
            }
            const uint8_t *entry = (const uint8_t *)ps->p[pi].text;
            if (x->pp[pi] > 0 && sh_pass_hashed(SH_BIP39, entry, (size_t)ps->p[pi].len, tmp) == kl && !memcmp(tmp, kpass, kl)) q->pass_plain = pi;
            if (x->ppe[pi] > 0 && sh_pass_hashed(SH_ELECTRUM2, entry, (size_t)ps->p[pi].len, tmp) == nl && !memcmp(tmp, npass, nl)) q->pass_el = pi;
        }
        bool anysch = false, passok = false;
        for (int si = 0; si < ss->n; si++) {
            int sc = ss->s[si].scheme;
            q->sch[si] = x->ps[si] > 0 && (sc == SH_BIP39 ? valid : sc == SH_RAW ? (cs ? !valid : true) : sc == SH_ELECTRUM2 ? el : sc == SH_ELECTRUM2SW ? elsw
                                           : sc == SH_BRAIN || sc == SH_ELECTRUM1 ? passlen == 0 : false);
            if (q->sch[si]) { anysch = true; passok = passok || (sh_is_el2(sc) ? q->pass_el : q->pass_plain) >= 0; }
        }
        if (!anyord && pat) snprintf(out->why, sizeof out->why, "the phrase fits no phrase or entropy line of the rule (generator lines are not looked into)");
        else if (!anyord) snprintf(out->why, sizeof out->why, "the words fit, but no order option of the rule allows this order");
        else if (!anysch) snprintf(out->why, sizeof out->why, "the words fit, but the checksum fits no scheme of the rule (BIP39 %s, Electrum %s)", valid ? "valid" : "not valid", el ? "yes" : "no");
        else if (!passok) snprintf(out->why, sizeof out->why, "the words fit, but the passphrase is not in the list of the rule");
        else out->in_model = true;
    }
    size_t n = 0;
    double t = 0;
    for (size_t i = 0; i < us->n; i++) {
        const sh_cunit *cu = &us->u[i];
        const sh_shell *sh = &us->shell[cu->shell];
        const wr *q = &w[sh->rule];
        const sh_rule *wr_ = &m->rule[sh->rule];
        if (wr_->npat ? rules[sh->rule].in_model && q->sch[cu->sch] && pattern_holds(&wr_->pat[pat_index(sh->k)], p)
                      : rules[sh->rule].in_model && q->ord[cu->oidx] && q->mask[cu->oidx] == cu->mask && q->sch[cu->sch] && !memcmp(sh->k, q->k, SH_MAXCLASS)) {
            int sc = m->schemes[m->rule[sh->rule].schemes].s[cu->sch].scheme;
            if ((int)cu->pass == (sh_is_el2(sc) ? q->pass_el : q->pass_plain) && n < cap) { hits[n].unit = i; hits[n].secs_before = t; n++; }
        }
        t += cu->secs;
    }
    free(w);
    return n;
}

void sh_unit_describe(const sh_model *m, const sh_unit *u, char *out, size_t cap)
{
    const sh_rule *r = &m->rule[u->rule];
    const sh_order *o = &m->orders[r->orders].o[u->oidx];
    const sh_schemes *ss = &m->schemes[r->schemes];
    const sh_passes *ps = &m->passes[r->passes];
    size_t l = ss->s[u->sch].scheme == SH_BRAIN ? (size_t)snprintf(out, cap, "brain %s", r->name)
             : (size_t)snprintf(out, cap, "%s/%s %s", sh_scheme_name[ss->s[u->sch].scheme], m->plan[ss->s[u->sch].plan].name, r->name);
    bool ranged = false;
    for (int i = 0; i < r->nclass; i++) ranged = ranged || r->cls[i].lo != r->cls[i].hi;
    if (ranged) {                                           /* the picks of the ranged lines, in the order of the rule */
        l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, "[");
        for (int i = 0, q = 0; i < r->nclass; i++)
            if (r->cls[i].lo != r->cls[i].hi) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, "%s%d", q++ ? "," : "", u->k[i]);
        l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, "]");
    }
    if (u->okind == SH_ORD_PATTERN) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " %s%s", r->pat[pat_index(u->k)].entropy ? "entropy " : "", r->pat[pat_index(u->k)].text);
    else if (u->okind == SH_ORD_FREE) {
        if (!u->mask) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " any-order");
        int use[SH_MAXPIN], g = usable_switches(r, u->k, o, use);
        for (int s = 0; s < g; s++)
            if (u->mask >> s & 1)
                for (int j = 0; j < o->sw[use[s]].n; j++)
                    l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " %s@%d", sh_word(o->sw[use[s]].word[j]), o->sw[use[s]].pos[j] + 1);
    } else if (u->okind == SH_ORD_SEQ) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " seq:%s%s%s", m->list[o->list].name, o->rot ? "+rot" : "", o->rev ? "+rev" : "");
    else if (u->okind == SH_ORD_TEMPLATE) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " template");
    else if (u->okind == SH_ORD_FOLLOW) {
        l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " text-order(%d lists)", o->nfl);
    } else if (u->okind == SH_ORD_TOGETHER) {
        l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " together(%d lists)", o->nfl);
    } else {
        l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, " chain:");
        for (int c = 0; c < o->nchain; c++)
            for (int i = 0; i < o->chain[c].n; i++) l += (size_t)snprintf(out + l, l < cap ? cap - l : 0, "%s%s", i ? ">" : c ? "," : "", sh_word(o->chain[c].w[i]));
    }
    if (ps->p[u->pass].len) {
        char shown[600];
        sh_show(shown, sizeof shown, (const uint8_t *)ps->p[u->pass].text, (size_t)ps->p[u->pass].len);
        snprintf(out + l, l < cap ? cap - l : 0, " pass=\"%s\"", shown);
    }
}

/* ---------- enumeration ---------- */
void sh_ectx_init(sh_ectx *e, const sh_model *m, const sh_unit *u)
{
    const sh_rule *r = &m->rule[u->rule];
    const sh_order *o = &m->orders[r->orders].o[u->oidx];
    memset(e, 0, sizeof *e);
    e->N = r->words; e->scheme = m->schemes[r->schemes].s[u->sch].scheme; e->kind = u->okind;
    e->sets = 1; e->rule = r;
    if (u->okind == SH_ORD_PATTERN) { e->pat = &r->pat[pat_index(u->k)]; e->perms = 1; e->sets = e->total = e->pat->ncand; return; }
    for (int c = 0; c < r->nclass; c++) {
        if (!u->k[c]) continue;                             /* classes that give no word do not count */
        int i = e->nclass++;
        e->cn[i] = r->cls[c].n; e->ck[i] = u->k[c]; e->cw[i] = r->cls[c].w; e->crep[i] = r->cls[c].rep;
        e->csets[i] = binom_u(e->cn[i], e->ck[i]);
        e->sets *= e->csets[i];
    }
    for (int i = 0; i < SH_MAXW; i++) e->pinned[i] = -1;
    memset(e->chain_of, -1, sizeof e->chain_of);
    if (e->kind == SH_ORD_FREE) {
        int use[SH_MAXPIN] = {0}, nuse = usable_switches(r, u->k, o, use);
        pins_of(o, use, u->mask, e->pinned);
        for (int s = 0; s < nuse; s++) if (!(u->mask >> s & 1)) e->excl[e->nexcl++] = o->sw[use[s]];
    } else if (e->kind == SH_ORD_TEMPLATE) {
        for (int i = 0; i < o->ntpl; i++) e->pinned[i] = o->tpl[i];
    } else if (e->kind == SH_ORD_SKIP) {
    } else if (e->kind == SH_ORD_FOLLOW || e->kind == SH_ORD_TOGETHER) {   /* one chain per list; its words are filled in for every set */
        e->nchain = o->nfl;
        memset(e->seqrank, -1, sizeof e->seqrank);
        for (int j = 0; j < o->nfl; j++)
            for (int i = 0; i < m->list[o->fl[j]].n; i++) { e->chain_of[m->list[o->fl[j]].w[i]] = (int16_t)j; e->seqrank[m->list[o->fl[j]].w[i]] = (int16_t)i; }
        for (int c = 0; c < r->nclass; c++) {
            if (!u->k[c] || r->cls[c].any) continue;
            if (u->k[c] == r->cls[c].n) { for (int i = 0; i < r->cls[c].n; i++) if (e->chain_of[r->cls[c].w[i]] >= 0) e->chain[e->chain_of[r->cls[c].w[i]]].n++; }
            else if (e->chain_of[r->cls[c].w[0]] >= 0) e->chain[e->chain_of[r->cls[c].w[0]]].n += u->k[c];
        }
    } else if (e->kind == SH_ORD_CHAIN) {
        e->nchain = o->nchain;
        for (int c = 0; c < o->nchain; c++) {
            e->chain[c].n = o->chain[c].n;
            for (int i = 0; i < o->chain[c].n; i++) { e->chain[c].w[i] = o->chain[c].w[i]; e->chain_of[o->chain[c].w[i]] = (int16_t)c; }
        }
    } else {
        memset(e->seqrank, -1, sizeof e->seqrank);
        for (int i = 0; i < m->list[o->list].n; i++) e->seqrank[m->list[o->list].w[i]] = (int16_t)i;
        e->R = o->rot ? e->N : 1; e->V = e->R * (o->rev ? 2 : 1);
    }
    for (int i = 0; i < e->N; i++) if (e->pinned[i] < 0) e->freepos[e->nfree++] = (uint8_t)i;
    if (e->kind == SH_ORD_SEQ) e->perms = (sh_u128)e->V;
    else if (e->kind == SH_ORD_TOGETHER) {                  /* every list with words is one item among the others */
        int items = e->N;
        for (int c = 0; c < e->nchain; c++) if (e->chain[c].n) items -= e->chain[c].n - 1;
        e->perms = fact_u(items);
    } else {
        e->perms = fact_u(e->nfree);
        for (int c = 0; c < e->nchain; c++) e->perms /= fact_u(e->chain[c].n);
    }
    if (r->has_rep) e->perms /= (sh_u128)(rep_factor(r, u->k) + 0.5);       /* a multiset: each phrase once */
    e->total = e->sets * e->perms;
}


/* combination number `rank` (lexicographic) of k out of n */
static void comb_unrank(int n, int k, sh_u128 rank, int *idx)
{
    int v = 0;
    for (int i = 0; i < k; i++) {
        for (;; v++) {
            sh_u128 c = binom_u(n - v - 1, k - i - 1);
            if (rank < c) break;
            rank -= c;
        }
        idx[i] = v++;
    }
}

static bool comb_next(int n, int k, int *idx)
{
    int i = k - 1;
    while (i >= 0 && idx[i] == n - k + i) i--;
    if (i < 0) { for (int j = 0; j < k; j++) idx[j] = j; return false; }
    idx[i]++;
    for (int j = i + 1; j < k; j++) idx[j] = idx[j - 1] + 1;
    return true;
}

/* permutation number `rank` (lexicographic) of the sorted multiset a[0..n) */
static void perm_unrank(uint16_t *a, int n, sh_u128 rank, sh_u128 total)
{
    for (int i = 0; i < n; i++) {
        int j = i;
        while (j < n) {
            int c = 1;
            while (j + c < n && a[j + c] == a[j]) c++;
            sh_u128 cnt = total * (sh_u128)c / (sh_u128)(n - i);
            if (rank < cnt) { total = cnt; break; }
            rank -= cnt;
            j += c;
        }
        uint16_t v = a[j];                                  /* move a[j] to the front of the rest, keeping the rest sorted */
        memmove(a + i + 1, a + i, (size_t)(j - i) * sizeof *a);
        a[i] = v;
    }
}

static inline bool perm_next(uint16_t *a, int n)
{
    int i = n - 2;
    while (i >= 0 && a[i] >= a[i + 1]) i--;
    if (i < 0) return false;
    int j = n - 1;
    while (a[j] <= a[i]) j--;
    uint16_t t = a[i]; a[i] = a[j]; a[j] = t;
    for (int l = i + 1, r = n - 1; l < r; l++, r--) { t = a[l]; a[l] = a[r]; a[r] = t; }
    return true;
}

#define CHAINKEY 4096

/* whether the BIP39 checksum decides between `bip39` and `raw`: from 12 words on, as the standard has it.  A phrase of 3, 6
 * or 9 words has a checksum too (some tools make such phrases): `bip39` takes the valid ones, `raw` every phrase, as before. */
static inline bool cs_filter(int scheme, int N) { return N % 3 == 0 && ((scheme == SH_BIP39 && N >= 3) || (scheme == SH_RAW && N >= 12)); }

/* the `require` lines of the kind asked for (phrase: those that depend on the order; all: every one) */
static inline bool req_ok(const sh_ectx *e, const uint16_t *w, int n, bool set_kind_too)
{
    const sh_rule *r = e->rule;
    if (!r || !r->nreq || e->nofilter) return true;
    for (int q = 0; q < r->nreq; q++) if ((set_kind_too || !r->req[q].set) && !sh_require_holds(&r->req[q], w, n)) return false;
    return true;
}

/* the candidates of a pattern: an odometer over its free slots (or free digits), the last one turning fastest */
static uint64_t pattern_range(const sh_ectx *e, sh_u128 start, uint64_t count, sh_emit_fn fn, void *arg)
{
    const sh_pattern *pt = e->pat;
    int N = e->N;
    sh_phrase ph;
    memset(&ph, 0, sizeof ph);
    ph.n = (uint8_t)N;
    if (pt->src == SH_SRC_LAYERS) {                         /* each candidate from its number */
        const bool bipy = cs_filter(e->scheme, N);
        for (uint64_t done = 0; done < count; done++) {
            ly_get(pt, N, start + done, ph.w);
            if (e->nofilter || ((!bipy || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, true))) fn(arg, &ph);
        }
        return count;
    }
    if (pt->src == SH_SRC_SUBSEQ) {                         /* N places of the text, in order: combination number `start`, then the next ones */
        const bool bips = cs_filter(e->scheme, N);
        int idx[SH_MAXW], st[SH_MAXW];
        if (pt->sq_any) {                                   /* a way for the words of the text, then every word of the list at the free place */
            uint64_t nw = (uint64_t)sh_nwords(), way = (uint64_t)(start / nw), w = (uint64_t)(start % nw);
            sqa_unrank(pt, N, way, idx);
            for (uint64_t done = 0; done < count; done++) {
                for (int q = 0; q < N; q++) ph.w[q] = idx[q] < 0 ? (uint16_t)w : pt->lw[idx[q]];
                if (e->nofilter || ((!bips || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, true))) fn(arg, &ph);
                if (++w == nw) { w = 0; if (++way >= pt->sq_total) break; sqa_unrank(pt, N, way, idx); }
            }
            return count;
        }
        if (pt->sq_rule) sq_unrank(pt, N, (uint64_t)start, idx, st); else comb_unrank(pt->nseq, N, start, idx);
        for (uint64_t done = 0; done < count; done++) {
            for (int q = 0; q < N; q++) ph.w[q] = pt->lw[idx[q]];
            if (e->nofilter || ((!bips || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, true))) fn(arg, &ph);
            if (!(pt->sq_rule ? sq_next(pt, N, idx, st) : comb_next(pt->nseq, N, idx))) break;
        }
        return count;
    }
    if (pt->src != SH_SRC_PATTERN) {                        /* a list or a generator: the candidate is looked up or computed from its number */
        const bool bipl = cs_filter(e->scheme, N);
        int nb = pt->nhex / 2;
        for (uint64_t done = 0; done < count; done++) {
            sh_u128 i = start + done;
            if (!pt->entropy) {
                memcpy(ph.w, pt->lw + (size_t)i * (size_t)N, (size_t)N * sizeof ph.w[0]);
                if (e->nofilter || ((!bipl || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, true))) fn(arg, &ph);
                continue;
            }
            uint8_t ent[32];
            if (pt->src == SH_SRC_LIST) memcpy(ent, pt->le + (size_t)i * (size_t)nb, (size_t)nb);
            else sh_gen_entropy(pt->gen, pt->first + (uint64_t)i, ent, nb);
            entropy_phrase(ent, nb, &ph);
            if (e->nofilter || (e->scheme != SH_RAW && req_ok(e, ph.w, N, true))) fn(arg, &ph);
        }
        return count;
    }
    if (pt->entropy) {
        uint8_t dig[32];
        sh_u128 r = start;
        for (int v = pt->nvar - 1; v >= 0; v--) { dig[v] = (uint8_t)(r & 15); r >>= 4; }
        for (uint64_t done = 0; done < count; done++) {
            uint8_t ent[32] = {0};
            for (int i = 0; i < pt->nhex; i++) { int d = pt->hex[i] >= 0 ? pt->hex[i] : dig[-1 - pt->hex[i]]; ent[i / 2] |= (uint8_t)(d << (i & 1 ? 0 : 4)); }
            entropy_phrase(ent, pt->nhex / 2, &ph);
            if (e->nofilter || (e->scheme != SH_RAW && req_ok(e, ph.w, N, true))) fn(arg, &ph);   /* valid by construction; Electrum filters in the caller */
            for (int v = pt->nvar - 1; v >= 0; v--) { if (++dig[v] < 16) break; dig[v] = 0; }
        }
        return count;
    }
    const bool bip = cs_filter(e->scheme, N);
    uint32_t dig[SH_MAXW];
    sh_u128 r = start;
    for (int i = pt->nfree - 1; i >= 0; i--) { uint32_t n = (uint32_t)pt->slot[pt->freeslot[i]].n; dig[i] = (uint32_t)(r % n); r /= n; }
    for (uint64_t done = 0; done < count; done++) {
        for (int q = 0, f = 0; q < N; q++) {
            const sh_slot *sl = &pt->slot[q];
            if (sl->kind == SH_SLOT_SAME) ph.w[q] = ph.w[sl->ref];
            else if (sl->kind == SH_SLOT_STEP) { int nw = sh_nwords(); ph.w[q] = (uint16_t)((ph.w[q - 1] + nw + sl->ref % nw) % nw); }
            else { uint32_t d = sl->n > 1 ? dig[f++] : 0; ph.w[q] = sl->w ? sl->w[d] : (uint16_t)d; }
        }
        if (e->nofilter || ((!bip || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, true))) fn(arg, &ph);
        for (int i = pt->nfree - 1; i >= 0; i--) { if (++dig[i] < (uint32_t)pt->slot[pt->freeslot[i]].n) break; dig[i] = 0; }
    }
    return count;
}

uint64_t sh_enum_range(const sh_ectx *e, sh_u128 start, uint64_t count, sh_emit_fn fn, void *arg)
{
    if (start >= e->total) return 0;
    if ((sh_u128)count > e->total - start) count = (uint64_t)(e->total - start);
    if (e->kind == SH_ORD_PATTERN) return pattern_range(e, start, count, fn, arg);
    int N = e->N;
    int idx[SH_MAXCLASS][SH_MAXW];
    sh_u128 srank = start / e->perms, prank = start % e->perms;
    for (int c = e->nclass - 1; c >= 0; c--) { comb_unrank(e->cn[c], e->ck[c], srank % e->csets[c], idx[c]); srank /= e->csets[c]; }
    sh_phrase ph;
    ph.n = (uint8_t)N;
    uint16_t key[SH_MAXW], base[SH_MAXW];
    uint64_t done = 0;
    bool bip = cs_filter(e->scheme, N);
    for (;;) {
        /* the words of this set */
        int nw = 0;
        uint16_t set[SH_MAXW];
        for (int c = 0; c < e->nclass; c++) for (int i = 0; i < e->ck[c]; i++) for (int t = 0; t < e->crep[c]; t++) set[nw++] = e->cw[c][idx[c][i]];
        bool skip = false;                                   /* a condition of the set kind that fails: none of its orders is a candidate */
        if (e->rule && e->rule->req_set && !e->nofilter)
            for (int q = 0; q < e->rule->nreq && !skip; q++) skip = e->rule->req[q].set && !sh_require_holds(&e->rule->req[q], set, nw);
        if (skip) {
            sh_u128 left = e->perms - prank;
            if ((sh_u128)(count - done) <= left) return count;
            done += (uint64_t)left;
        } else if (e->kind == SH_ORD_SEQ) {
            for (int i = 1; i < N; i++) {                   /* by position in the sequence */
                uint16_t v = set[i]; int j = i;
                while (j > 0 && e->seqrank[set[j - 1]] > e->seqrank[v]) { set[j] = set[j - 1]; j--; }
                set[j] = v;
            }
            memcpy(base, set, sizeof base);
            for (int v = (int)prank; v < e->V && done < count; v++, done++) {
                int rot = v % e->R, rev = v / e->R;
                for (int i = 0; i < N; i++) ph.w[i] = base[((rev ? N - 1 - i : i) + rot) % N];
                if (e->nofilter || ((!bip || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, false))) fn(arg, &ph);
            }
        } else {
            int nk = 0;
            uint16_t lw[SH_MAXCHAIN][SH_MAXW];              /* the words of each chain, in the order they must keep */
            if (e->kind == SH_ORD_FOLLOW || e->kind == SH_ORD_TOGETHER) {
                int cn[SH_MAXCHAIN] = {0};
                for (int i = 0; i < nw; i++) {
                    int c = e->chain_of[set[i]];
                    if (c < 0) continue;
                    int j = cn[c]++;
                    while (j > 0 && e->seqrank[lw[c][j - 1]] > e->seqrank[set[i]]) { lw[c][j] = lw[c][j - 1]; j--; }
                    lw[c][j] = set[i];
                }
            } else
                for (int c = 0; c < e->nchain; c++) memcpy(lw[c], e->chain[c].w, sizeof lw[c]);
            for (int i = 0; i < N; i++) if (e->pinned[i] >= 0) ph.w[i] = (uint16_t)e->pinned[i];
            for (int i = 0; i < nw; i++) {
                bool pinned = false;
                for (int q = 0; q < N && !pinned; q++) pinned = e->pinned[q] == set[i];
                if (!pinned) key[nk++] = e->chain_of[set[i]] >= 0 ? (uint16_t)(CHAINKEY + e->chain_of[set[i]]) : set[i];
            }
            if (e->kind == SH_ORD_TOGETHER) {               /* one key per list: its words are written out in a row */
                int q = 0;
                bool had[SH_MAXCHAIN] = {0};
                for (int i = 0; i < nk; i++) {
                    if (key[i] >= CHAINKEY) { if (had[key[i] - CHAINKEY]) continue; had[key[i] - CHAINKEY] = true; }
                    key[q++] = key[i];
                }
                nk = q;
            }
            for (int i = 1; i < nk; i++) { uint16_t v = key[i]; int j = i; while (j > 0 && key[j - 1] > v) { key[j] = key[j - 1]; j--; } key[j] = v; }
            if (prank) perm_unrank(key, nk, prank, e->perms);
            for (;;) {
                if (done >= count) return done;
                done++;
                if (e->kind == SH_ORD_TOGETHER) {
                    for (int i = 0, q = 0; i < nk; i++) {
                        if (key[i] < CHAINKEY) { ph.w[q++] = key[i]; continue; }
                        int c = key[i] - CHAINKEY;
                        for (int j = 0; j < e->chain[c].n; j++) ph.w[q++] = lw[c][j];
                    }
                } else if (e->nchain) {
                    int seen[SH_MAXCHAIN] = {0};
                    for (int i = 0; i < nk; i++) ph.w[e->freepos[i]] = key[i] >= CHAINKEY ? lw[key[i] - CHAINKEY][seen[key[i] - CHAINKEY]++] : key[i];
                } else
                    for (int i = 0; i < nk; i++) ph.w[e->freepos[i]] = key[i];
                bool out = false;
                for (int s = 0; s < e->nexcl && !out && !e->nofilter; s++) {
                    bool all = true;
                    for (int i = 0; i < e->excl[s].n && all; i++) all = ph.w[e->excl[s].pos[i]] == e->excl[s].word[i];
                    out = all;
                }
                if (e->nofilter || (!out && (!bip || sh_bip39_valid(&ph) == (e->scheme == SH_BIP39)) && req_ok(e, ph.w, N, false))) fn(arg, &ph);
                if (!perm_next(key, nk)) break;
            }
        }
        if (done >= count) return done;
        prank = 0;
        int c = e->nclass - 1;                               /* next set */
        while (c >= 0 && !comb_next(e->cn[c], e->ck[c], idx[c])) c--;
        if (c < 0) return done;
    }
}
