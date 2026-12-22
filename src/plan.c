/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* plan.c - the units of a model: the frames of a `free` order, the probability and the cost of every unit, its id
 * (the key of the journal), the order of the plan, `where`, and the description of a unit. */
#include "model_private.h"
#include "weakgen.h"
#include "crypto/hash.h"
#include <math.h>

/* ---------- frames of a `free` order: the switches that hold, exactly ---------- */
typedef struct {
    int n; uint32_t *mask; double *q, *best; long double *exact, *perms; int *npin;
    double qge[SH_MAXW + 2];           /* qge[k]: share of the frames with at least k pins */
    bool anyorder;
    /* for the first `free` option of a block, whose frames split ALL the orders of a set (see shell_visit): */
    double ege[SH_MAXW + 2];           /* ege[k]: share of all the orders that lie in the frames with at least k pins */
    double *suf2;                      /* suf2[i]: over the frames from i on, the best density a frame can reach when it also holds orders of the other options */
    int any;                           /* the frame without pins, -1 if none */
    int32_t *at; uint32_t nat;         /* at[mask]: the place of the frame with these switches after the ranking, -1 none (sh_unit_get asks for every unit of a plan) */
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
int usable_switches(const sh_rule *r, const uint8_t *k, const sh_order *o, int *use)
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
int pins_of(const sh_order *o, const int *use, uint32_t mask, int16_t pinned[SH_MAXW])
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
    double *w = sh_xmalloc((size_t)total * (size_t)nc * sizeof *w), wsum[SH_MAXCASE] = {0}, cw = 0;
    int *np = sh_xmalloc((size_t)total * sizeof *np);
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
    f->mask = sh_xmalloc((size_t)total * sizeof *f->mask); f->q = sh_xmalloc((size_t)total * sizeof *f->q); f->best = sh_xmalloc((size_t)total * sizeof *f->best);
    f->exact = sh_xmalloc((size_t)total * sizeof *f->exact); f->perms = sh_xmalloc((size_t)total * sizeof *f->perms); f->npin = sh_xmalloc((size_t)total * sizeof *f->npin);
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
    sh_sha256((const uint8_t *)m->targets.h160, (size_t)m->targets.n * 20, g_tdig);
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
        dig = sh_xrealloc(dig, (size_t)m->nrule * sizeof *dig);
        for (int i = 0; i < m->nrule; i++) {
            const sh_rule *r = &m->rule[i];
            size_t n = 0, cap = 64;
            for (int c = 0; c < r->nclass; c++) cap += 16 + (size_t)r->cls[c].n * 2;
            for (int q = 0; q < r->nreq; q++) cap += 8 + sizeof r->req[q].text;
            uint8_t *b = sh_xmalloc(cap);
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
            sh_sha256(b, n, dig[i]);
            free(b);
        }
        of = m;
    }
    return dig[ri];
}

static int usable_switches_fast(const sh_model *m, uint32_t rule, const uint8_t *k, const sh_order *o, int *use);

static void unit_id_for(const sh_model *m, const sh_unit *u, const sh_plan *plan, uint8_t out[16])
{
    /* everything that defines the candidates and what is checked on them; no weights */
    const sh_rule *r = &m->rule[u->rule];
    const sh_order *o = &m->orders[r->orders].o[u->oidx];
    const sh_schemes *ss = &m->schemes[r->schemes];
    size_t cap = 4096, n = 0;
    uint8_t *b = sh_xmalloc(cap);
#define PUT(ptr, len) do { size_t l_ = (len); while (n + l_ + 8 > cap) b = sh_xrealloc(b, cap *= 2); memcpy(b + n, ptr, l_); n += l_; } while (0)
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
        int use[SH_MAXPIN], g = usable_switches_fast(m, u->rule, u->k, o, use);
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
    sh_sha256_quick(b, n, h);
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

/* usable_switches for a rule of the plan in use, by the pick line of each word (rctx.wcls) instead of a walk over every word of
 * every line: the same switches in the same order (a word is in one pick line).  Another model, or none built: the plain walk. */
static int usable_switches_fast(const sh_model *m, uint32_t rule, const uint8_t *k, const sh_order *o, int *use)
{
    if (g_rcm != m || !g_rc) return usable_switches(&m->rule[rule], k, o, use);
    const rctx *x = &g_rc[rule];
    int n = 0;
    for (int s = 0; s < o->nsw; s++) {
        bool ok = true;
        for (int i = 0; i < o->sw[s].n && ok; i++) { int c = x->wcls[o->sw[s].word[i]]; ok = o->sw[s].pos[i] < x->N && c >= 0 && k[c] == x->r->cls[c].n && x->r->cls[c].rep == 1; }
        if (ok) use[n++] = s;
    }
    return n;
}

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
    {
        uint32_t top = 0;
        for (int i = 0; i < f->n; i++) if (f->mask[i] > top) top = f->mask[i];
        f->nat = top + 1;
        f->at = sh_xmalloc((size_t)f->nat * sizeof *f->at);
        for (uint32_t q = 0; q < f->nat; q++) f->at[q] = -1;
        for (int i = f->n - 1; i >= 0; i--) f->at[f->mask[i]] = i;       /* the first one with the mask, as a search from the start finds it */
    }
    if (!f->anyorder) return;
    long double all = fact_l(x->N);
    for (int k = 0; k <= SH_MAXW + 1; k++) {
        f->ege[k] = 0;
        for (int i = 0; i < f->n; i++) if (f->npin[i] >= k) f->ege[k] += (double)(f->exact[i] / all);
    }
    f->suf2 = sh_xmalloc((size_t)(f->n + 1) * sizeof *f->suf2);
    f->suf2[f->n] = 0;
    for (int i = f->n - 1; i >= 0; i--) {
        double b = 0;
        for (int si = 0; si < ss->n; si++) if (x->ps[si] > 0 && x->vf[si] > 0) { double v = x->ps[si] * x->pf[si] / frame_secs(x, f, i, si); if (v > b) b = v; }
        double v = (f->q[i] + (double)(f->exact[i] / all)) * b * x->ppmax;         /* its own share and, at most, every other order it holds */
        f->suf2[i] = v > f->suf2[i + 1] ? v : f->suf2[i + 1];
        if (!f->mask[i]) f->any = i;
    }
}

/* The time of one Electrum 1.x stretching (100000 rounds of SHA-256) on one thread: the shortest of those that fit in a
 * quarter of a second.  The tuning measures it and keeps it (sh_costs.t_electrum1).  It was once measured at every start:
 * a few milliseconds more or less, and every start had another plan, with other numbers for its units. */
double sh_electrum1_measure(void)
{
    sh_phrase ph = { .n = 12 };
    uint8_t out[32];
    double best = 0, t0 = sh_now();
    for (int i = 0; i < 3 || (i < 1000 && sh_now() - t0 < 0.25); i++) {
        double a = sh_now();
        ph.w[0] = (uint16_t)i;
        sh_electrum1_secexp(&ph, out);
        double t = sh_now() - a;
        if (!(best > 0) || t < best) best = t;
    }
    return best > 1e-4 ? best : 1e-4;
}

/* Entries of a block that a scheme hashes alike - a text in two Unicode forms; for Electrum also in two cases - are one
 * passphrase: one of them takes the weight of all, so that none is tried twice.  It is the one that asks for the fewest
 * pins, the first of those: what any of them would cover stays covered.  Generated entries are left as they are, and so
 * are lists too long to compare. */
static void merge_alike(const sh_passes *ps, int scheme, double *w)
{
    uint8_t (*h)[32] = ps->n <= 2000 ? sh_xmalloc((size_t)ps->n * sizeof *h) : NULL, form[SH_PASS_BYTES];
    if (!h) return;
    bool *seen = sh_xcalloc((size_t)ps->n, sizeof *seen);
    for (int i = 0; i < ps->n; i++) {
        if (ps->p[i].len < 0 || ps->p[i].gen) seen[i] = true;
        else sh_sha256(form, sh_pass_hashed(scheme, (const uint8_t *)ps->p[i].text, (size_t)ps->p[i].len, form), h[i]);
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
    g_rc = sh_xcalloc((size_t)m->nrule, sizeof *g_rc); g_nrc = m->nrule;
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
        x->pp = sh_xcalloc((size_t)ps->n, sizeof *x->pp); x->ppe = sh_xcalloc((size_t)ps->n, sizeof *x->ppe);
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
                                                : c->threads / ((c->t_electrum1 > 0 ? c->t_electrum1 : SH_ELECTRUM1_SECS) + keys * 2 * c->t_key);
                x->pf[i] = x->ppmax > 0 ? 1 / x->ppmax : 1;
                if (x->none < 0) x->ps[i] = 0;              /* a rule whose passphrase is never empty has none of these */
            }
        }
        for (int k = 0; k < r->nclass; k++) {
            int hi = r->cls[k].hi;
            x->W[k] = sh_xmalloc((size_t)(hi + 1) * sizeof(long double)); x->A[k] = sh_xmalloc((size_t)(hi + 1) * sizeof(long double)); x->B[k] = sh_xmalloc((size_t)(hi + 1) * sizeof(long double));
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
            if (o->kind == SH_ORD_FREE) { x->ftab[oi] = sh_xcalloc((size_t)1 << o->nsw, sizeof(frames *)); continue; }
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
                x->fl_word[oi] = sh_xmalloc(2048);
                for (int i = 0; i < 2048; i++) x->fl_word[oi][i] = (int8_t)of[i];
                continue;
            }
            f->n = 1;
            f->mask = sh_xcalloc(1, sizeof *f->mask); f->q = sh_xmalloc(sizeof *f->q); f->best = sh_xmalloc(sizeof *f->best);
            f->exact = sh_xmalloc(sizeof *f->exact); f->perms = sh_xmalloc(sizeof *f->perms); f->npin = sh_xcalloc(1, sizeof *f->npin);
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
        x->fc[oi] = sh_xrealloc(x->fc[oi], (size_t)(x->nfc[oi] + 1) * sizeof *x->fc[oi]);
        struct fcent *e = &x->fc[oi][x->nfc[oi]++];
        memcpy(e->m, m, SH_MAXCHAIN);
        frames *f = &e->f;
        memset(f, 0, sizeof *f);                             /* in particular: not an any-order frame */
        f->n = 1;
        f->mask = sh_xcalloc(1, sizeof *f->mask); f->q = sh_xmalloc(sizeof *f->q); f->best = sh_xmalloc(sizeof *f->best);
        f->exact = sh_xmalloc(sizeof *f->exact); f->perms = sh_xmalloc(sizeof *f->perms); f->npin = sh_xcalloc(1, sizeof *f->npin);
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
        f = x->ftab[oi][usable] = sh_xcalloc(1, sizeof *f);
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
long double rep_factor(const sh_rule *r, const uint8_t *k)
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
        struct rqent *t = sh_xcalloc(cap, sizeof *t);
        for (size_t i = 0; i < x->rq_cap; i++) if (x->rq[i].used) {
            uint8_t h[32]; sh_sha256(x->rq[i].k, SH_MAXCLASS, h);
            size_t j; memcpy(&j, h, sizeof j); j &= cap - 1;
            while (t[j].used) j = (j + 1) & (cap - 1);
            t[j] = x->rq[i];
        }
        free(x->rq); x->rq = t; x->rq_cap = cap;
    }
    uint8_t h[32];
    sh_sha256(k, SH_MAXCLASS, h);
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
                        if (us->nshell == b->salloc) us->shell = sh_xrealloc(us->shell, (b->salloc = b->salloc ? 2 * b->salloc : 4096) * sizeof *us->shell);
                        us->shell[us->nshell].rule = (uint32_t)b->ri; memcpy(us->shell[us->nshell].k, b->k, SH_MAXCLASS);
                        us->shell[us->nshell].freq = (float)fv; us->shell[us->nshell].freq_set = (float)fe;
                        shell = (long)us->nshell++;
                    }
                    if (us->n == b->alloc) us->u = sh_xrealloc(us->u, (b->alloc = b->alloc ? 2 * b->alloc : 4096) * sizeof *us->u);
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
                    if (us->nshell == b->salloc) us->shell = sh_xrealloc(us->shell, (b->salloc = b->salloc ? 2 * b->salloc : 4096) * sizeof *us->shell);
                    us->shell[us->nshell].rule = (uint32_t)b->ri; memset(us->shell[us->nshell].k, 0, SH_MAXCLASS);
                    us->shell[us->nshell].k[0] = (uint8_t)i; us->shell[us->nshell].k[1] = (uint8_t)(i >> 8); us->shell[us->nshell].k[2] = (uint8_t)(i >> 16);
                    us->shell[us->nshell].freq = (float)fv; us->shell[us->nshell].freq_set = (float)fe;
                    shell = (long)us->nshell++;
                }
                if (us->n == b->alloc) us->u = sh_xrealloc(us->u, (b->alloc = b->alloc ? 2 * b->alloc : 4096) * sizeof *us->u);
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
    us->rule_searchable = sh_xcalloc((size_t)m->nrule, sizeof *us->rule_searchable);
    rctx_build(m, c);
    bctx b = { .us = us, .minprob = minprob, .cap = cap };
    b.mode = 0; build_pass(&b, m);
    for (int ri = 0; ri < m->nrule; ri++) {
        rctx *x = &g_rc[ri];
        if (!(x->wsum > 0)) { snprintf(err, errcap, "rule %s: no admissible set of words", x->r->name); return false; }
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
        const double cf[8] = { c->rate, c->t_enum, c->t_enum_electrum, c->t_seed, c->t_key, c->horizon, (double)c->threads, c->t_electrum1 };   /* field by field: no padding */
        memcpy(key + n, cf, sizeof cf); n += sizeof cf;
        memcpy(key + n, &minprob, sizeof minprob); n += sizeof minprob;
        uint64_t capv = (uint64_t)cap, nn = (uint64_t)us->n;
        memcpy(key + n, &capv, 8); n += 8; memcpy(key + n, &nn, 8); n += 8;
        const char stamp[] = __DATE__ " " __TIME__;
        sh_sha256((const uint8_t *)stamp, sizeof stamp, key + n); n += 32;
        sh_sha256(key, n, us->key);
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
    int fi = cu->mask < f->nat ? f->at[cu->mask] : -1;
    if (fi < 0) { fprintf(stderr, "internal error: a unit of the plan has no frame\n"); exit(1); }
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
    wr *w = sh_xcalloc((size_t)m->nrule, sizeof *w);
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
