/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* model.h - the model file (a tree of hypotheses with nested shares) and the units of work derived from it.
 *
 * A unit is a set of candidate phrases inside which the model makes no difference: one scheme, one rule with a fixed
 * number of words taken from each of its classes, one order frame, one passphrase.  Units are explored by decreasing
 * probability per second of work. */
#ifndef SH_MODEL_H
#define SH_MODEL_H

#include "core.h"
#include "crypto/defs.h"         /* sh_u128 */

#define SH_MAXCLASS 24
#define SH_MAXPIN 16          /* switches of a `free` order */
#define SH_MAXPINW 8          /* pins of one switch */
#define SH_MAXCHAIN 12
#define SH_MAXORD 16
#define SH_MAXPASS 65535      /* a passes block grows as needed up to this */
#define SH_MAXSCH 12
#define SH_NAME 48

typedef struct { char name[SH_NAME]; int n; uint16_t *w; bool used; } sh_list;
/* earlier: the wider paths this plan was searched with before; a unit journaled with them counts as done for this plan */
typedef struct { char name[SH_NAME]; char text[512]; sh_plan plan; bool has_earlier; sh_plan earlier; } sh_named_plan;

#define SH_MAXCASE 4
typedef struct { int n; uint16_t word[SH_MAXPINW]; uint8_t pos[SH_MAXPINW]; double p[SH_MAXCASE]; } sh_switch;   /* pos is 0-based; p per case */
enum { SH_ORD_FREE = 0, SH_ORD_SEQ = 1, SH_ORD_CHAIN = 2, SH_ORD_FOLLOW = 3, SH_ORD_SKIP = 4, SH_ORD_TEMPLATE = 5,   /* skip: an order hypothesis that is not searched */
       SH_ORD_PATTERN = 6,                           /* not an order option: the kind of the units of a rule made of patterns */
       SH_ORD_TOGETHER = 7 };                        /* like follow, and the picked words of a list stand next to each other */
typedef struct {
    int kind;
    double w;
    int nsw; sh_switch sw[SH_MAXPIN];                                   /* free */
    int minpins;                                                        /* free: the frames with fewer pinned positions are not part of the reading */
    int ncase; double casew[SH_MAXCASE];                                /* free: the cases (hidden alternatives) the switch probabilities depend on */
    int list; bool rot, rev;                                            /* seq */
    int nchain; struct { int n; uint16_t w[SH_MAXW]; } chain[SH_MAXCHAIN];   /* chain */
    int ntpl; int16_t tpl[SH_MAXW];                                     /* template: the word at each position, -1 = open */
    int nfl, fl[SH_MAXCHAIN];                                           /* follow, together: the lists whose order the picked words keep */
} sh_order;
typedef struct { char name[SH_NAME]; int n; sh_order o[SH_MAXORD]; bool used; } sh_orders;
/* A passphrase entry that stands for many passphrases, all inside one unit: a mask (one set of bytes per position, the last
 * position turning fastest) or the combination of up to four lists of lines read from files (with a separator between them).
 * Form number v is worked out from v; the entry has `count` forms, at most 2^62. */
enum { SH_PG_MASK = 1, SH_PG_COMBINE = 2 };
#define SH_PG_MAXPOS 40
#define SH_PG_MAXLIST 4
typedef struct {
    int kind;
    int npos; char *set[SH_PG_MAXPOS]; int setlen[SH_PG_MAXPOS];        /* mask */
    int nlist; char **line[SH_PG_MAXLIST]; uint8_t *llen[SH_PG_MAXLIST]; int nline[SH_PG_MAXLIST]; char sep[16]; int seplen;   /* combine */
    uint64_t count;
    uint8_t digest[32];            /* what the forms are: the mask as written, or the lines of the lists */
} sh_passgen;
/* text: the passphrase, or for a generated entry how it is written ("mask ?l?l?d"); len: its length, -1 for `unknown` */
typedef struct { char text[128]; int len; double w; int minpins; sh_passgen *gen; } sh_pass;
/* how many passphrases an entry stands for (1 for a plain one) */
static inline uint64_t sh_pass_forms(const sh_pass *p) { return p->gen ? p->gen->count : 1; }
/* passphrase number v of an entry, into out (at least 160 bytes); returns its length */
size_t sh_pass_form(const sh_pass *p, uint64_t v, uint8_t *out);
/* whether a passphrase is one of the forms of an entry, and which */
bool sh_pass_find(const sh_pass *p, const uint8_t *pass, size_t len, uint64_t *v);
typedef struct { char name[SH_NAME]; int n, cap; sh_pass *p; } sh_passes;
typedef struct { char name[SH_NAME]; int n; struct { int scheme, plan; double w; int rounds; } s[SH_MAXSCH]; } sh_schemes;   /* rounds: brain, SHA-256 applied that many times */

/* shortpins: pins asked for when the line gives fewer words than it can.  rep: every word the line picks stands that many
 * times in the phrase (`repeat N`, 1 = once); a repeated word takes no pin and is in no chain, sequence or ordered list. */
typedef struct { int n; uint16_t *w; int lo, hi; double odds; bool any; int shortpins; int rep; } sh_class;

/* `require <expression>`: a condition on the candidates of a rule, on the numbers of their words.  Compiled to a small
 * stack program over 64-bit integers.  `set` programs use only what does not depend on the order (sum, sumi, constants):
 * they are tried once per set of words, and a set that fails is skipped with all its orders. */
enum { SH_RQ_NUM, SH_RQ_N, SH_RQ_I, SH_RQ_SUM, SH_RQ_SUMI, SH_RQ_INC, SH_RQ_DEC, SH_RQ_ADD, SH_RQ_SUB, SH_RQ_MUL, SH_RQ_DIV, SH_RQ_MOD,
       SH_RQ_NEG, SH_RQ_ABS, SH_RQ_EQ, SH_RQ_NE, SH_RQ_LT, SH_RQ_LE, SH_RQ_GT, SH_RQ_GE, SH_RQ_AND, SH_RQ_OR, SH_RQ_NOT };
typedef struct { uint8_t op; int64_t v; } sh_rqop;
typedef struct { int n; sh_rqop *op; bool set; int maxpos; char text[160]; } sh_require;
/* evaluates one program on a phrase (words w[0..n)); false also on a division by zero */
bool sh_require_holds(const sh_require *q, const uint16_t *w, int n);

/* A pattern: a family of phrases that pick lines cannot describe, because a word may come more than once or because the
 * family is given by the entropy behind the phrase.  One line of a rule, one unit of work per scheme and passphrase.
 *   phrase:  one slot per word.  SET: any word of a list (n words; w NULL = the whole BIP39 list); SAME: the word of the
 *            slot `ref`; STEP: the word `ref` places after the word of the slot before, around the BIP39 list.
 *   entropy: the hex digits of the entropy; a free digit takes every value, free digits with the same number are equal.
 *            The phrase is the one BIP39 makes of that entropy, checksum included.
 *   A pattern can also be a list read from a file (phrases, or entropies) or a generator (weakgen.h) over a range of
 *   numbers: `src` says which. */
enum { SH_SRC_PATTERN = 0, SH_SRC_LIST = 1, SH_SRC_GENERATOR = 2,
       SH_SRC_SUBSEQ = 3,         /* the words of the phrase are taken, in order, from the words of a text (lw: its nseq words of the list) */
       SH_SRC_LAYERS = 4 };       /* the words come from lists that follow each other; within a list any order (lw: the words, list after list) */
enum { SH_SQ_ANY = 0, SH_SQ_STEP = 1, SH_SQ_GAP = 2, SH_SQ_DIGITS = 3, SH_SQ_SENT = 4, SH_SQ_WITH = 5,
       SH_SQ_FREE = 6, SH_SQ_SPAN = 7 };          /* any places, counted with the table: used when one word of the phrase is any word of the list */
enum { SH_SLOT_SET = 0, SH_SLOT_SAME = 1, SH_SLOT_STEP = 2 };
typedef struct { uint8_t kind; int16_t ref; int n; const uint16_t *w; } sh_slot;
typedef struct {
    double w;                      /* weight among the patterns of the rule */
    bool entropy;                  /* the candidates are entropies (always valid phrases); false: phrases, to be filtered */
    uint8_t src;
    uint16_t *lw; uint8_t *le;     /* list: the words of the phrases, or the bytes of the entropies, one after the other */
    double vfrac;                  /* list of phrases: the share with a valid BIP39 checksum */
    int gen; uint64_t first;       /* generator: which one, and the number of its first candidate */
    int nseq;                      /* subsequence: how many words of the list the text holds */
    int ly_n, *ly_off, *ly_must;   /* layers: how many; where each begins in lw (ly_n + 1 offsets); how many of its first words must be taken */
    sh_u128 *ly_T;                 /* layers: [layer][words still to place] -> the ways to place them from that layer on */
    uint8_t sq_any; uint64_t sq_total;   /* subsequence: one word is any word of the list (`any 1`); how many ways the others have */
    uint8_t sq_rule;               /* subsequence: which places may be taken (SH_SQ_...); 0 = any, in order */
    int sq_par, sq_nst;            /* its number (step, gap, digits, sentences skipped, places of the key to keep), and how many states it has */
    int *sq_pos, *sq_sen;          /* of each word of the list in the text: its place among all the words (from 1), its sentence */
    uint8_t *sq_key;               /* `with`: whether the place is one of the key */
    uint64_t *sq_cnt;              /* [word of the phrase][word of the text][state]: how many ways to go on (saturating) */
    uint8_t digest[32];            /* list: SHA-256 of its content, for the id of the unit */
    int nhex, nvar; int8_t hex[64];          /* entropy: a digit 0..15, or -1 - v for the free digit number v */
    sh_slot slot[SH_MAXW];
    int nfree; uint8_t freeslot[SH_MAXW];    /* phrase: the slots with more than one word, in order */
    sh_u128 ncand;
    char text[160];                /* as written, for the description of a unit */
} sh_pattern;
typedef struct {
    char name[SH_NAME];
    double prior;                  /* absolute: the product of the shares down the tree */
    int words, nclass;
    sh_class cls[SH_MAXCLASS];
    int orders, passes, schemes;
    int npat; sh_pattern *pat;     /* a rule has pick lines or patterns, never both */
    double pat_rest;               /* the weight of what the patterns leave out (a `table` cut at its most probable lines): counted, not searched */
    bool has_table;
    int nreq; sh_require *req;     /* all must hold */
    bool req_set, req_phrase;      /* some of them are of the set kind; some depend on the order */
    bool has_rep;                  /* a pick line repeats its words */
} sh_rule;

typedef struct { char name[SH_NAME]; int depth; double share, prior; char kind; } sh_tnode;   /* kind: g group, r rule, v void */

typedef struct {
    sh_targets targets;
    sh_list *list; int nlist;
    sh_named_plan *plan; int nplan;
    sh_orders *orders; int norders;
    sh_passes *passes; int npasses;
    sh_schemes *schemes; int nschemes;
    sh_rule *rule; int nrule;
    sh_tnode *tree; int ntree;
    double horizon;                /* seconds of work the model asks the plan to hold (`horizon`); 0 = not said */
    char unused[1200];             /* what the file defines and never uses, for `plan` to say */
    char warning[400];             /* what the reader accepted and the author should look at (a last rule without `end`), or "" */
    uint8_t source[32];            /* SHA-256 over every file the model read, in order: with the costs, it fixes the plan */
} sh_model;

bool sh_model_load(sh_model *m, const char *path, char *err, size_t errcap);
/* addresses (separated by commas) to search in place of the targets of the models loaded from now on; NULL: the models' own */
void sh_model_targets_instead(const char *list);

/* cost model: seconds = candidates * t_enum / threads + valid / min(rate, threads / (t_seed + keys * t_key)).
 * t_electrum1: one stretching of an Electrum 1.x seed on one thread, which stands for t_seed and the device there. */
typedef struct { double rate, t_enum, t_enum_electrum, t_seed, t_key, t_electrum1, horizon; int threads; } sh_costs;
#define SH_ELECTRUM1_SECS 0.01          /* t_electrum1 of a machine that was not measured: an ordinary processor */
void sh_costs_default(sh_costs *c);
/* The time of one Electrum 1.x stretching (100000 rounds of SHA-256) on one thread of this machine, measured now: `tune`
 * keeps it.  A plan never measures: the same model with the same costs is the same plan, start after start. */
double sh_electrum1_measure(void);

/* a unit, in full */
typedef struct {
    uint32_t rule;
    uint8_t k[SH_MAXCLASS];
    uint8_t okind, oidx;           /* the order option (index in the rule's orders) */
    uint32_t mask;                 /* free: the switches that hold */
    uint16_t pass; uint8_t sch;
    double prob, secs, valid;      /* probability, estimated time and number of derived seeds */
    sh_u128 ncand;                 /* size of the index space */
    uint8_t id[16];                /* hash of what the unit contains and checks: stable across changes of the weights */
    bool has_id2; uint8_t id2[16]; /* the id the same unit had with the earlier, wider paths of its plan (see sh_named_plan) */
} sh_unit;

/* the plan: the units worth running, sorted by decreasing probability per second, held in a compact form */
typedef struct { uint32_t rule; uint8_t k[SH_MAXCLASS]; float freq, freq_set; } sh_shell;   /* freq: the share of the candidates that meet the `require` lines (estimated), freq_set: of the sets */
typedef struct { uint32_t shell, mask; float prob, secs; uint16_t pass; uint8_t oidx, sch; } sh_cunit;
typedef struct {
    sh_cunit *u; size_t n;
    sh_shell *shell; size_t nshell;
    double prob_total, secs_total;
    double prob_searchable;        /* what the readings hold in all: listed passphrases, schemes in the plans, orders not declared out */
    double *rule_searchable;       /* the same, rule by rule */
    double floor;                  /* every unit with at least this probability per second is in the plan */
    bool complete;                 /* nothing was left out (the horizon was not reached) */
    bool capped;                   /* the plan stops before the horizon because of the bound on the number of units */
    uint8_t key[32];               /* what the plan is made of: the files of the model, the costs, the bounds and this program (see sh_units_build) */
} sh_units;
/* the units that fit in the horizon of the cost model (seconds), at most `cap` of them */
bool sh_units_build(sh_units *us, const sh_model *m, const sh_costs *c, double minprob, size_t cap, char *err, size_t errcap);
void sh_unit_get(const sh_model *m, const sh_units *us, size_t i, sh_unit *u);
void sh_unit_describe(const sh_model *m, const sh_unit *u, char *out, size_t cap);

/* where a phrase sits in the plan: the units that contain it (with the time of the units before each), and for every rule
 * whether the model contains the phrase at all or why not */
typedef struct { size_t unit; double secs_before; } sh_where_hit;
typedef struct { bool in_model; char why[120]; } sh_where_rule;
size_t sh_where(const sh_model *m, const sh_units *us, const sh_phrase *p, const uint8_t *pass, size_t passlen, sh_where_hit *hits, size_t cap,
                sh_where_rule *rules);

/* ---- enumeration of the candidates of a unit ---- */
typedef struct {
    int N, scheme, nclass;
    int cn[SH_MAXCLASS], ck[SH_MAXCLASS]; const uint16_t *cw[SH_MAXCLASS]; sh_u128 csets[SH_MAXCLASS];
    int crep[SH_MAXCLASS];                           /* times each word of the class stands in the phrase */
    uint16_t *anybuf;
    sh_u128 sets, perms, total;
    int kind;
    int16_t pinned[SH_MAXW];                         /* word pinned at a position, -1 = free */
    int nfree; uint8_t freepos[SH_MAXW];
    int nexcl; sh_switch excl[SH_MAXPIN];            /* switches that must NOT hold */
    int nchain; struct { int n; uint16_t w[SH_MAXW]; } chain[SH_MAXCHAIN];
    int16_t chain_of[2048];                          /* chain index of a word, -1 */
    int16_t seqrank[2048]; int R, V;                 /* seq */
    const sh_pattern *pat;                           /* a unit of a pattern rule */
    const sh_rule *rule;                             /* for its `require` lines */
    bool nofilter;                                   /* every candidate, unfiltered (the planner samples with it) */
} sh_ectx;

void sh_ectx_init(sh_ectx *e, const sh_model *m, const sh_unit *u);
typedef void (*sh_emit_fn)(void *arg, const sh_phrase *p);
/* walks `count` indexes from `start`; calls fn for each candidate that passes the frame and the checksum of the scheme
 * (Electrum candidates are passed unfiltered: their filter runs in lanes in the caller).  Returns the candidates looked at. */
uint64_t sh_enum_range(const sh_ectx *e, sh_u128 start, uint64_t count, sh_emit_fn fn, void *arg);

long double sh_binom(int n, int k);
void sh_u128_str(sh_u128 v, char *out);

#endif
