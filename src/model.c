/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* model.c - reads a model file: the lines and their tokens, `include`, `define`, `let`, the blocks (orders, passes,
 * schemes, plan, list), the tree of groups and rules and what a model leaves out.  Rules made of patterns are read
 * in pattern.c; the units are made in plan.c and their phrases in enumerate.c.  The language: docs/LANGUAGE.md. */
#include "model_private.h"
#include "crypto/hash.h"
#include <math.h>
#include <ctype.h>
#include <stdarg.h>

/* ---------- small helpers ---------- */
long double sh_binom(int n, int k)
{
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    long double r = 1;
    for (int i = 1; i <= k; i++) r = r * (n - k + i) / i;
    return r;
}

sh_u128 binom_u(int n, int k)
{
    if (k < 0 || k > n) return 0;
    if (k > n - k) k = n - k;
    sh_u128 r = 1;
    for (int i = 1; i <= k; i++) r = r * (sh_u128)(n - k + i) / (sh_u128)i;      /* exact: r is C(n-k+i, i) at every step */
    return r;
}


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
    c->t_electrum1 = SH_ELECTRUM1_SECS;
    c->horizon = 20 * 365.0 * 86400;
}

/* ---------- parser ---------- */

void ss_init(sha_stream *h)
{
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(h->st, iv, sizeof iv); h->n = 0; h->len = 0;
}
static void ss_block(sha_stream *h)
{
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)h->buf[4 * i] << 24 | (uint32_t)h->buf[4 * i + 1] << 16 | (uint32_t)h->buf[4 * i + 2] << 8 | h->buf[4 * i + 3];
    sh_sha256_compress(h->st, w);
    h->n = 0;
}
void ss_add(sha_stream *h, const uint8_t *d, size_t n)
{
    h->len += n;
    while (n) { size_t t = 64 - h->n < n ? 64 - h->n : n; memcpy(h->buf + h->n, d, t); h->n += t; d += t; n -= t; if (h->n == 64) ss_block(h); }
}
void ss_end(sha_stream *h, uint8_t out[32])
{
    uint64_t bits = h->len * 8;
    uint8_t pad = 0x80, z = 0;
    ss_add(h, &pad, 1);
    while (h->n != 56) ss_add(h, &z, 1);
    for (int i = 7; i >= 0; i--) { uint8_t b = (uint8_t)(bits >> (8 * i)); ss_add(h, &b, 1); }
    for (int i = 0; i < 8; i++) { out[4 * i] = (uint8_t)(h->st[i] >> 24); out[4 * i + 1] = (uint8_t)(h->st[i] >> 16); out[4 * i + 2] = (uint8_t)(h->st[i] >> 8); out[4 * i + 3] = (uint8_t)h->st[i]; }
}

/* Why the last mopen gave no file though the file is there: it is not UTF-8.  Every reader says "cannot open" when it gets
 * no file; fail() and sh_model_load say this in its place, so the reason is told wherever the file was named. */
static _Thread_local char g_not_utf8[400];

/* opens a file the model reads, and adds its content to the digest of the model's sources (source = SHA-256(source || SHA-256(file))) */
FILE *mopen(sh_model *m, const char *path)
{
    FILE *f = fopen(path, "rb");
    g_not_utf8[0] = 0;
    if (!f) return NULL;
    sha_stream h;
    ss_init(&h);
    static _Thread_local uint8_t buf[65536];
    uint8_t d[64];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) ss_add(&h, buf, n);
    memcpy(d, m->source, 32);
    ss_end(&h, d + 32);
    sh_sha256(d, 64, m->source);
    rewind(f);
    n = fread(buf, 1, 3, f);
    /* UTF-16 (what `>` writes in Windows PowerShell 5, "Unicode" in Notepad): its mark, or a zero byte where text has none */
    if (n >= 2 && ((buf[0] == 0xFF && buf[1] == 0xFE) || (buf[0] == 0xFE && buf[1] == 0xFF) || !buf[0] || !buf[1])) {
        snprintf(g_not_utf8, sizeof g_not_utf8, "%.250s is saved as UTF-16: save it as UTF-8 (Notepad: Save as, Encoding: UTF-8)", path);
        fclose(f);
        return NULL;
    }
    if (n != 3 || memcmp(buf, "\xEF\xBB\xBF", 3)) rewind(f);     /* a byte-order mark (Notepad, PowerShell) is not text */
    return f;
}

bool fail(parser *p, const char *fmt, ...)
{
    va_list ap;
    if (p->fatal) return false;                             /* keep the first, more precise message */
    int n = snprintf(p->err, p->errcap, "%s:%d: ", p->path, p->line);
    if (g_not_utf8[0]) {                                    /* the file this line names was not opened, and this is why */
        snprintf(p->err + n, p->errcap - (size_t)n, "%s", g_not_utf8);
        g_not_utf8[0] = 0;
        return false;
    }
    va_start(ap, fmt);
    vsnprintf(p->err + n, p->errcap - (size_t)n, fmt, ap);
    va_end(ap);
    return false;
}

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

/* next non-empty line split into tokens; "quoted strings" keep their spaces and understand \" \\ \xHH */
bool next_line(parser *p)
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
                    if (*s == '\\' && s[1] == 'x') {         /* a byte by its number; none is zero: the text would end there */
                        char h[3] = { s[2], s[2] ? s[3] : 0, 0 };
                        if (!isxdigit((unsigned char)h[0]) || !isxdigit((unsigned char)h[1]) || !strtol(h, NULL, 16)) {
                            fail(p, "in quotes, \\x takes two hexadecimal digits, not 00: \\x41 is A (a backslash is written \\\\)");
                            p->fatal = true; return false;
                        }
                        *d++ = (char)strtol(h, NULL, 16); s += 4;
                    }
                    else if (*s == '\\' && s[1]) { *d++ = s[1]; s += 2; }
                    else *d++ = *s++;
                }
                if (*s != '"') {                            /* left open, the text would silently take the rest of the line */
                    fail(p, "a text in quotes is not closed on its line (a quote inside a text is written \\\")");
                    p->fatal = true; return false;
                }
                s++;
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
            p->def = sh_xrealloc(p->def, (size_t)(p->ndef + 1) * sizeof *p->def);
            setname(p->def[p->ndef].name, p->tok[1]); p->def[p->ndef].used = false;
            size_t len = 0, cap = 4096;
            char *text = sh_xmalloc(cap);
            int first = p->line;
            bool closed = false;
            while (fgets(p->buf, sizeof p->buf, p->f)) {
                p->line++;
                char a[16] = "", b[16] = "", c[2] = "";
                if (sscanf(p->buf, " %15s %15s %1s", a, b, c) == 2 && !strcmp(a, "end") && !strcmp(b, "define")) { closed = true; break; }
                size_t l = strlen(p->buf);
                if (l == sizeof p->buf - 1 && p->buf[l - 1] != '\n') { free(text); fail(p, "line too long (max %zu characters): split it", sizeof p->buf - 2); p->fatal = true; return false; }
                if (len + l + 2 > cap) text = sh_xrealloc(text, cap = 2 * (len + l + 2));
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
            if (i == p->nvar) { p->var = sh_xrealloc(p->var, (size_t)(p->nvar + 1) * sizeof *p->var); setname(p->var[p->nvar].name, p->tok[1]); p->var[p->nvar++].used = false; }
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

static void *grow(void *ptr, int n, size_t size) { return sh_xrealloc(ptr, (size_t)(n + 1) * size); }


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


/* hit[i] = 1 for the words the selector stands for; returns how many */
int selector_words(const char *t, uint8_t *hit)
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
int words_of(parser *p, int a, uint16_t **out)
{
    int n = 0, cap = 64, nw = sh_nwords();
    uint16_t *w = sh_xmalloc((size_t)cap * sizeof *w);
    uint8_t *hit = sh_xmalloc((size_t)nw);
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
            for (int x = 0; x < nw; x++) if (hit[x]) { if (n == cap) w = sh_xrealloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = (uint16_t)x; }
            continue;
        }
        if (t[0] == '@') {
            int l = find_list(p->m, t + 1);
            if (l < 0) { free(w); free(hit); fail(p, "unknown list %s", t); return -1; }
            p->m->list[l].used = true;
            for (int j = 0; j < p->m->list[l].n; j++) { if (n == cap) w = sh_xrealloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = p->m->list[l].w[j]; }
        } else {
            int x = sh_word_index(t);
            if (x < 0) { free(w); free(hit); fail(p, "\"%s\" is not a BIP39 word", t); return -1; }
            if (n == cap) w = sh_xrealloc(w, (size_t)(cap *= 2) * sizeof *w);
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

bool number(parser *p, const char *t, double *v)
{
    char *e;
    *v = strtod(t, &e);
    if (e == t || *e || !(*v >= 0) || !isfinite(*v)) return fail(p, "\"%s\" is not a non-negative number", t);
    return true;
}

/* A line that begins something new (a rule, a block, a target ...) met inside a block that is still open: the `end` of the
 * block is missing.  It is said as that, with the line where the block began: the message for the line itself ("unknown
 * order option rule") would send its reader to the wrong place.  `selectors`: the block is a rule, where `orders NAME`,
 * `passes NAME` and `schemes NAME` are lines of its own.  True when the line is such a one (and the failure is set). */
bool stray_opener(parser *p, const char *block, const char *name, int opened, bool selectors)
{
    static const char *const opener[] = { "orders", "passes", "schemes", "rule", "group", "void", "target", "target-file", "multisig", "wordlist", "plan", "list", "use",
                                          "horizon", "earlier" };
    if (p->quoted[0]) return false;
    for (size_t i = selectors ? 3 : 0; i < sizeof opener / sizeof *opener; i++)
        if (!strcmp(p->tok[0], opener[i])) { fail(p, "`%s` inside the %s %s, begun at line %d: is its `end` missing?", opener[i], block, name, opened); return true; }
    return false;
}

/* A count (words, pins, rounds, a place): digits alone, nine at most.  Its value, or -1: "12abc", "1e3", "+5", "2.5" and ""
 * are not counts.  Read leniently they would be 12, 1, 5, 2 and 0, and the model would say what its author did not write. */
int whole_number(const char *t)
{
    size_t l = strlen(t);
    return l && l <= 9 && strspn(t, "0123456789") == l ? atoi(t) : -1;
}

/* "A-B", two counts with B not below A; where `single` allows it, "A" alone, which is A-A */
bool whole_range(const char *t, bool single, int *a, int *b)
{
    char first[12];
    const char *dash = strchr(t, '-');
    if (!dash) { *a = *b = whole_number(t); return single && *a >= 0; }
    if (dash - t > 9) return false;
    memcpy(first, t, (size_t)(dash - t)); first[dash - t] = 0;
    *a = whole_number(first); *b = whole_number(dash + 1);
    return *a >= 0 && *b >= *a;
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
    const int opened = p->line;
    while (next_line(p)) {
        const char *k = p->tok[0];
        if (stray_opener(p, "orders block", os->name, opened, false)) return false;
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
            if (p->ntok != 2 || (cur->minpins = whole_number(p->tok[1])) < 0 || cur->minpins > SH_MAXW) return fail(p, "usage: minpins <number of pins, 0..%d>", SH_MAXW);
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
                int w = sh_word_index(p->tok[i]), pos = whole_number(at + 1);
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
    return fail(p, "the orders block %s, begun at line %d, has no `end`", os->name, opened);
}

static sh_pass *pass_new(sh_passes *ps)
{
    if (ps->n == ps->cap) ps->p = sh_xrealloc(ps->p, (size_t)(ps->cap = ps->cap ? 2 * ps->cap : 32) * sizeof *ps->p);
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
        g->set[g->npos] = sh_xmalloc((size_t)n); memcpy(g->set[g->npos], set, (size_t)n); g->setlen[g->npos] = n;
        if (g->count > (UINT64_C(1) << 62) / (uint64_t)n) return fail(p, "mask: more than 2^62 passphrases");
        g->count *= (uint64_t)n; g->npos++;
        s += used;
    }
    if (!g->npos) return fail(p, "mask: empty");
    sh_sha256((const uint8_t *)spec, strlen(spec), g->digest);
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
    const int opened = p->line;
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end") && !p->quoted[0]) { m->npasses++; return ps->n ? true : fail(p, "empty passes block"); }
        if (stray_opener(p, "passes block", ps->name, opened, false)) return false;
        bool pins = p->ntok >= 4 && !p->quoted[p->ntok - 2] && !strcmp(p->tok[p->ntok - 2], "pins");
        int minpins = pins ? whole_number(p->tok[p->ntok - 1]) : 0, nt = pins ? p->ntok - 2 : p->ntok;
        double w;
        if (minpins < 0 || minpins > SH_MAXW) return fail(p, "pins %s: `pins N` takes the number of pinned positions, 0..%d", p->tok[p->ntok - 1], SH_MAXW);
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
            sh_passgen *g = sh_xcalloc(1, sizeof *g);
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
                        g->line[L] = sh_xrealloc(g->line[L], (size_t)(g->nline[L] + 1) * sizeof *g->line[L]);
                        g->llen[L] = sh_xrealloc(g->llen[L], (size_t)(g->nline[L] + 1));
                        g->line[L][g->nline[L]] = sh_xmalloc(l); memcpy(g->line[L][g->nline[L]], line, l); g->llen[L][g->nline[L]] = (uint8_t)l;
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
                    int x, y;
                    if (!whole_range(p->tok[i + 1], false, &x, &y)) return fail(p, "variants: %s takes a range of numbers A-B", p->tok[i]);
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
    return fail(p, "the passes block %s, begun at line %d, has no `end`", ps->name, opened);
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
    const int opened = p->line;
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end")) { m->nschemes++; return ss->n ? true : fail(p, "empty schemes block"); }
        if (stray_opener(p, "schemes block", ss->name, opened, false)) return false;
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
            if (p->ntok == 4 && ((ss->s[ss->n].rounds = whole_number(p->tok[3])) < 1 || ss->s[ss->n].rounds > 1000000)) return fail(p, "brain ... rounds N: 1..1000000");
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
    return fail(p, "the schemes block %s, begun at line %d, has no `end`", ss->name, opened);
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
    const int opened = p->line;
    bool closed = false;
    while (next_line(p)) {
        const char *k = p->tok[0];
        if (!strcmp(k, "end")) { closed = true; break; }
        if (stray_opener(p, "rule", r->name, opened, true)) return false;
        if (r->has_table) return fail(p, "rule %s: after a table only `end`", r->name);
        if (!strcmp(k, "table")) { if (!parse_table(p, r)) return false; continue; }
        if (!strcmp(k, "words")) {
            if (p->ntok != 2 || (r->words = whole_number(p->tok[1])) < 1 || r->words > SH_MAXW) return fail(p, "usage: words <1..%d>", SH_MAXW);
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
                if (!strcmp(p->tok[p->ntok - 2], "short") && !c->shortpins) {
                    if ((c->shortpins = whole_number(p->tok[p->ntok - 1])) < 0) return fail(p, "short %s: a number of pinned positions is expected", p->tok[p->ntok - 1]);
                }
                else if (!strcmp(p->tok[p->ntok - 2], "repeat") && c->rep == 1) {
                    c->rep = whole_number(p->tok[p->ntok - 1]);
                    if (c->rep < 2 || c->rep > SH_MAXW) return fail(p, "repeat takes 2..%d (how many times each word of the line stands in the phrase)", SH_MAXW);
                }
                else break;
                p->ntok -= 2;
            }
            if (i == p->ntok - 1 && !strcmp(p->tok[i], "any")) c->any = true;
            else if ((c->n = words_of(p, i, &c->w)) < 0) return false;
            if (!strcmp(p->tok[1], "all")) { if (c->any) return fail(p, "`all from any` makes no sense"); c->lo = c->hi = c->n; }
            else {
                if (!whole_range(p->tok[1], true, &c->lo, &c->hi) || c->hi > SH_MAXW) return fail(p, "bad quantity %s: N, A-B or all, up to %d", p->tok[1], SH_MAXW);
                if (!c->any && c->hi > c->n) return fail(p, "cannot pick %d words from a list of %d", c->hi, c->n);
            }
            r->nclass++;
        } else if (!strcmp(k, "require")) {
            if (!parse_require(p, r)) return false;
        } else if (!strcmp(k, "orders") || !strcmp(k, "passes") || !strcmp(k, "schemes")) {
            if (p->ntok != 2) return fail(p, "usage: %s <name>", k);
            if ((k[0] == 'o' ? find_orders(m, p->tok[1]) : k[0] == 'p' ? find_passes(m, p->tok[1]) : find_schemes(m, p->tok[1])) < 0)      /* a new block, or a slip in the name */
                return fail(p, "rule %s: no %s block %s above (or is the `end` of the rule, begun at line %d, missing?)", r->name, k, p->tok[1], opened);
            defaults dd = { r->orders, r->passes, r->schemes };
            p->tok[2] = p->tok[1]; p->tok[1] = p->tok[0]; p->ntok = 3;
            if (!parse_use(p, &dd)) return false;
            r->orders = dd.orders; r->passes = dd.passes; r->schemes = dd.schemes;
        } else return fail(p, "unknown statement in a rule: %s", k);
    }
    /* The file ends inside the last rule: read as if the rule were closed, as it always was, but said.  (Inside a group
     * the missing `end` of the group is an error anyway.) */
    if (!closed && !p->fatal && depth == 0 && !m->warning[0])
        snprintf(m->warning, sizeof m->warning, "warning: rule %s (line %d) has no `end`: the file ends inside it", r->name, opened);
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
            cl->w = sh_xmalloc(2048 * sizeof *cl->w);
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

/* node: the place of the group in the tree, where its name is kept (-1: the top of the file) */
static bool parse_group(parser *p, defaults d, int depth, int node)
{
    /* children until `end` (or the end of the file at depth 0) */
    if (depth > 64) return fail(p, "groups inside one another more than 64 deep");
    const int opened = p->line;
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
            if (!parse_group(p, d, depth + 1, p->m->ntree - 1)) return false;
        } else if (!strcmp(k, "rule")) { if (!parse_rule(p, d, depth)) return false; }
        else if (!strcmp(k, "void")) add_tnode(p->m, p->tok[1], depth, share, 'v');
        else if (depth > 0) return stray_opener(p, "group", p->m->tree[node].name, opened, false) ? false : fail(p, "unknown statement in a group: %s", k);
        else if (!strcmp(k, "target")) {
            if (p->ntok != 2 || (!g_targets_instead && !sh_targets_add(&p->m->targets, p->tok[1])))
                return fail(p, "bad target: addresses (1, 3, bc1q, bc1p; Litecoin, Dogecoin, testnet; 0x Ethereum), public keys in hex, xpub/ypub/zpub/tpub");
        } else if (!strcmp(k, "multisig")) {                 /* multisig M <xpub> [<xpub> ...]: the seed is one of the keys */
            int mm = p->ntok >= 3 ? whole_number(p->tok[1]) : 0;
            char e2[200];
            if (p->m->targets.ms_m) return fail(p, "only one multisig line per model");
            if (mm < 0) return fail(p, "multisig: \"%s\" is not a number of signatures (multisig <m> <xpub of each cosigner> ...)", p->tok[1]);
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
            L->w = sh_xrealloc(L->w, (size_t)(L->n + n) * sizeof *L->w);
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
    return depth == 0 ? true : fail(p, "the group %s, begun at line %d, has no `end`", p->m->tree[node].name, opened);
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
    parser *p = sh_xcalloc(1, sizeof *p);
    p->m = m; p->path = path; p->err = err; p->errcap = errcap;
    snprintf(p->dir, sizeof p->dir, "%s", path);
    { char *sl = strrchr(p->dir, '/'), *bs = strrchr(p->dir, '\\'); if (bs > sl) sl = bs; if (sl) sl[1] = 0; else p->dir[0] = 0; }
    p->f = mopen(m, path);
    if (!p->f) { snprintf(err, errcap, "%s%s", g_not_utf8[0] ? g_not_utf8 : "cannot open ", g_not_utf8[0] ? "" : path); free(p); return false; }
    defaults d = { -1, -1, -1 };
    bool ok = parse_group(p, d, 0, -1);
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
        bool *pu = sh_xcalloc((size_t)m->npasses + 1, 1), *su = sh_xcalloc((size_t)m->nschemes + 1, 1), *lu = sh_xcalloc((size_t)m->nplan + 1, 1);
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
