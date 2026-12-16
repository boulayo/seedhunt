/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* enumerate.c - the phrases of one unit, from a given rank on: what the workers of a search and `dump` run. */
#include "model_private.h"
#include "weakgen.h"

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
void comb_unrank(int n, int k, sh_u128 rank, int *idx)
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
