/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* model_private.h - what the four files of the model share: model.c (reading a model file), pattern.c (rules made of
 * patterns), plan.c (the units) and enumerate.c (the phrases of a unit).  The rest of the program uses model.h only. */
#ifndef SH_MODEL_PRIVATE_H
#define SH_MODEL_PRIVATE_H

#include "model.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- the reader of a model file (model.c) ---- */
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

bool fail(parser *p, const char *fmt, ...);                 /* the message "file:line: ..."; returns false */
bool next_line(parser *p);                                  /* the next line, split into tokens */
bool number(parser *p, const char *t, double *v);
bool stray_opener(parser *p, const char *block, const char *name, int opened, bool selectors);   /* a line of the top inside a block */
int whole_number(const char *t);                            /* a count written in digits alone, or -1 */
bool whole_range(const char *t, bool single, int *a, int *b);   /* "A-B" (and "A" when single): two counts, B not below A */
int words_of(parser *p, int a, uint16_t **out);             /* the words named by tokens a.. (lists, forms, words) */
int selector_words(const char *t, uint8_t *hit);            /* the words of the list a form stands for */
FILE *mopen(sh_model *m, const char *path);                 /* opens a file the model reads, and adds it to its digest */

/* the digest of what a model reads: a SHA-256 fed in pieces */
typedef struct { uint32_t st[8]; uint8_t buf[64]; size_t n; uint64_t len; } sha_stream;
void ss_init(sha_stream *h);
void ss_add(sha_stream *h, const uint8_t *d, size_t n);
void ss_end(sha_stream *h, uint8_t out[32]);

/* ---- counting ---- */
sh_u128 binom_u(int n, int k);
static inline sh_u128 fact_u(int n) { sh_u128 r = 1; for (int i = 2; i <= n; i++) r *= (sh_u128)i; return r; }
static inline long double fact_l(int n) { long double r = 1; for (int i = 2; i <= n; i++) r *= i; return r; }
void comb_unrank(int n, int k, sh_u128 rank, int *idx);                 /* enumerate.c */

/* index of a named block, or -1 */
static inline int find_list(const sh_model *m, const char *name) { for (int i = 0; i < m->nlist; i++) if (!strcmp(m->list[i].name, name)) return i; return -1; }
static inline int find_plan(const sh_model *m, const char *name) { for (int i = 0; i < m->nplan; i++) if (!strcmp(m->plan[i].name, name)) return i; return -1; }
static inline int find_orders(const sh_model *m, const char *name) { for (int i = 0; i < m->norders; i++) if (!strcmp(m->orders[i].name, name)) return i; return -1; }
static inline int find_passes(const sh_model *m, const char *name) { for (int i = 0; i < m->npasses; i++) if (!strcmp(m->passes[i].name, name)) return i; return -1; }
static inline int find_schemes(const sh_model *m, const char *name) { for (int i = 0; i < m->nschemes; i++) if (!strcmp(m->schemes[i].name, name)) return i; return -1; }
/* a word with a form (~typo, beginning*, ?): it stands for several words of the list */
static inline bool is_selector(const char *t) { return t[0] == '~' || strchr(t, '*') || strchr(t, '?'); }

/* ---- rules made of patterns (pattern.c) ---- */
static inline int pat_index(const uint8_t *k) { return k[0] | k[1] << 8 | k[2] << 16; }
void entropy_phrase(const uint8_t *ent, int nbytes, sh_phrase *p);
bool pattern_holds(const sh_pattern *pt, const sh_phrase *p);
void sq_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx, int *st);
bool sq_next(const sh_pattern *pt, int N, int *idx, int *st);
void sqa_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx);
void ly_get(const sh_pattern *pt, int N, sh_u128 rank, uint16_t *out);
bool parse_pattern(parser *p, sh_rule *r);
bool parse_require(parser *p, sh_rule *r);
bool parse_table(parser *p, sh_rule *r);

/* ---- the switches of a `free` order (plan.c) ---- */
int usable_switches(const sh_rule *r, const uint8_t *k, const sh_order *o, int *use);
int pins_of(const sh_order *o, const int *use, uint32_t mask, int16_t pinned[SH_MAXW]);
long double rep_factor(const sh_rule *r, const uint8_t *k);

#endif
