/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* pattern.c - rules made of patterns: `phrase` and `entropy` patterns, `subsequence` of a text, `any 1`, `layers`,
 * `generator`, `require` and `table`.  For each: how it is read, how many phrases it holds, the phrase of a given
 * rank, and whether a phrase belongs to it. */
#include "model_private.h"
#include "weakgen.h"
#include "crypto/hash.h"
#include <math.h>

/* ---------- patterns ---------- */

/* the phrase BIP39 makes of an entropy of nbytes bytes (16, 20, 24, 28 or 32) */
void entropy_phrase(const uint8_t *ent, int nbytes, sh_phrase *p)
{
    uint8_t b[36] = {0}, h[32];
    if (nbytes < 16 || nbytes > 32) { p->n = 0; return; }
    memcpy(b, ent, (size_t)nbytes);
    sh_sha256(ent, (size_t)nbytes, h);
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

/* is the phrase one of the pattern's?  Generators are not looked into: they cannot be run backwards. */
bool pattern_holds(const sh_pattern *pt, const sh_phrase *p)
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
        if (n == cap) buf = sh_xrealloc(buf, (cap = cap ? 2 * cap : 1024) * item);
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
    sh_sha256(buf, n * item, pt->digest);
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
 *   span W      all the words of the phrase lie within W words of the text that follow each other (a note, a page)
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
    case SH_SQ_SPAN: { int d = s + p2 - p; return d < pt->sq_par ? d : -2; }   /* the state: how far from the first word */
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
    pt->sq_cnt = sh_xcalloc((size_t)N * (size_t)n * (size_t)S, sizeof *pt->sq_cnt);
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
void sq_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx, int *st)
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

bool sq_next(const sh_pattern *pt, int N, int *idx, int *st)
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
    uint8_t *cur = sh_xcalloc((size_t)n * (size_t)S, 1), *nxt = sh_xcalloc((size_t)n * (size_t)S, 1);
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
    case SH_SQ_SPAN: { int q = s + p2 - p; return q < pt->sq_par ? q : -2; }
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
    pt->sq_cnt = sh_xcalloc((size_t)N * (size_t)n * (size_t)S * 2, sizeof *pt->sq_cnt);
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
void sqa_unrank(const sh_pattern *pt, int N, uint64_t rank, int *idx)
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
    uint8_t *R = sh_xcalloc((size_t)N * lay, 1);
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
        t->w = sh_xrealloc(t->w, (size_t)t->cap * sizeof *t->w); t->pos = sh_xrealloc(t->pos, (size_t)t->cap * sizeof *t->pos); t->sen = sh_xrealloc(t->sen, (size_t)t->cap * sizeof *t->sen);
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
    static const char *usage = "usage: subsequence <weight> [backwards] [any 1] [step B | gap G | span W | digits D | sentences K | with K of <places>] [from P] \"file\" | <the text>";
    int N = r->words, i = 2, from = 1, nkey = 0, keycap = 0, *key = NULL;
    bool back = false;
    sq_text t;
    char what[60] = "";
    memset(&t, 0, sizeof t);
    if (p->ntok < 3 || !number(p, p->tok[1], &pt->w)) return fail(p, "%s", usage);
    for (; i < p->ntok && !p->quoted[i]; i++) {             /* the rule, before the text */
        const char *o = p->tok[i];
        int rule = !strcmp(o, "step") ? SH_SQ_STEP : !strcmp(o, "gap") ? SH_SQ_GAP : !strcmp(o, "span") ? SH_SQ_SPAN : !strcmp(o, "digits") ? SH_SQ_DIGITS : !strcmp(o, "sentences") ? SH_SQ_SENT : !strcmp(o, "with") ? SH_SQ_WITH : 0;
        bool isfrom = !strcmp(o, "from"), isany = !strcmp(o, "any");
        if (!strcmp(o, "backwards")) { back = true; continue; }   /* the text read from its last word to its first */
        if (!rule && !isfrom && !isany) break;
        char *e = NULL;
        long v = i + 1 < p->ntok && !p->quoted[i + 1] ? strtol(p->tok[i + 1], &e, 10) : -1;
        if (v < 0 || !e || e == p->tok[i + 1] || *e) break;   /* not a number: `step`, `gap`, `span`, `with`, `from` as words of the text */
        i++;
        if (isfrom) { if (v < 1 || v > 100000000) { free(key); return fail(p, "subsequence: from 1 on"); } from = (int)v; continue; }
        if (isany) { if (v != 1) { free(key); return fail(p, "subsequence: any 1 (one free word; more would be 2048 times as many again)"); } pt->sq_any = 1; continue; }
        if (pt->sq_rule) { free(key); return fail(p, "subsequence: one rule at a time (step, gap, span, digits, sentences, with)"); }
        pt->sq_rule = (uint8_t)rule; pt->sq_par = (int)v;
        if ((rule == SH_SQ_STEP && (v < 2 || v > 32)) || (rule == SH_SQ_GAP && (v < 1 || v > 1000000)) || (rule == SH_SQ_SPAN && (v < N || v > 100000)) || (rule == SH_SQ_DIGITS && (v < N || v > 9 * N)) || (rule == SH_SQ_SENT && v > 1000) || (rule == SH_SQ_WITH && (v < 1 || v > N))) {
            free(key);
            return fail(p, "subsequence: %s %ld is out of range (step 2-32; gap 1-1000000; span from the words of the phrase to 100000; digits from one a word to nine a word; with 1 to the words of the phrase)", o, v);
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
        sh_sha256((const uint8_t *)t.w, (size_t)n * sizeof *t.w, pt->digest);
        pt->ncand = binom_u(n, N);
        free(key); free(t.pos); free(t.sen);
        return true;
    }
    pt->sq_pos = t.pos; pt->sq_sen = t.sen;
    pt->sq_nst = pt->sq_rule == SH_SQ_STEP ? pt->sq_par * pt->sq_par : pt->sq_rule == SH_SQ_DIGITS || pt->sq_rule == SH_SQ_WITH ? pt->sq_par + 1 : pt->sq_rule == SH_SQ_SPAN ? pt->sq_par : 1;
    if (pt->sq_rule == SH_SQ_WITH) {
        pt->sq_key = calloc((size_t)n, 1);
        for (int j = 0; j < n; j++) for (int q = 0; q < nkey; q++) if (key[q] == t.pos[j]) pt->sq_key[j] = 1;
    }
    free(key);
    bool window = pt->sq_rule == SH_SQ_STEP || pt->sq_rule == SH_SQ_GAP || pt->sq_rule == SH_SQ_SPAN;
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
    pt->ly_T = sh_xcalloc((size_t)(m + 1) * (size_t)(N + 1), sizeof *pt->ly_T);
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
void ly_get(const sh_pattern *pt, int N, sh_u128 rank, uint16_t *out)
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
    uint16_t *w = sh_xmalloc((size_t)cap * sizeof *w);
    int *off = sh_xcalloc((size_t)p->ntok + 2, sizeof *off), *nm = sh_xcalloc((size_t)p->ntok + 2, sizeof *nm);
    bool open = false;                                      /* the current layer holds words: a `/` closes it */
#define LY_FAIL(...) do { free(w); free(off); free(nm); return fail(p, __VA_ARGS__); } while (0)
#define LY_ADD(x) do { if (n == cap) w = sh_xrealloc(w, (size_t)(cap *= 2) * sizeof *w); w[n++] = (uint16_t)(x); } while (0)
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

bool parse_pattern(parser *p, sh_rule *r)
{
    bool ent = !strcmp(p->tok[0], "entropy");
    if (r->nclass) return fail(p, "a rule has either pick lines or phrase / entropy lines, not both");
    if ((r->npat & (r->npat - 1)) == 0) r->pat = sh_xrealloc(r->pat, (size_t)(r->npat ? 2 * r->npat : 1) * sizeof *r->pat);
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
                uint8_t *hit = sh_xmalloc((size_t)sh_nwords());
                int cnt = selector_words(t, hit), k = 0;
                if (!cnt) { free(hit); return fail(p, "phrase: no word of the list fits %s (slot %d)", t, q + 1); }
                uint16_t *many = sh_xmalloc((size_t)cnt * sizeof *many);
                for (int x = 0; x < sh_nwords(); x++) if (hit[x]) many[k++] = (uint16_t)x;
                free(hit);
                sl->kind = SH_SLOT_SET; sl->n = cnt; sl->w = many;
            } else {
                int x = sh_word_index(t);
                if (x < 0) return fail(p, "\"%s\" is not a BIP39 word, a list, a form (s*, ?????, ~word), *, =N or a step", t);
                uint16_t *one = sh_xmalloc(sizeof *one);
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
    if (c->n == c->cap) c->op = sh_xrealloc(c->op, (size_t)(c->cap = c->cap ? 2 * c->cap : 32) * sizeof *c->op);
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
bool parse_require(parser *p, sh_rule *r)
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
    r->req = sh_xrealloc(r->req, (size_t)(r->nreq + 1) * sizeof *r->req);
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

bool parse_table(parser *p, sh_rule *r)
{
    int N = r->words, K = 20000, nt[SH_MAXW] = {0}, nw = sh_nwords();
    static tb_tier tier[SH_MAXW][TB_MAXTIER];
    bool rest_at[SH_MAXW] = {0};
    if (r->npat || r->nclass) return fail(p, "table: a rule is a table alone (no pick lines, no other patterns)");
    if (p->ntok == 3 && !strcmp(p->tok[1], "top")) { K = whole_number(p->tok[2]); if (K < 1 || K > 1000000) return fail(p, "table: top 1..1000000"); }
    else if (p->ntok != 1) return fail(p, "usage: table [top K], then lines `place N words belief / words belief / rest [belief]`, then end");
    memset(tier, 0, sizeof tier);
    uint8_t *named = sh_xmalloc((size_t)nw);
    const int opened = p->line;
    while (next_line(p)) {
        if (!strcmp(p->tok[0], "end")) break;
        if (stray_opener(p, "table of the rule", r->name, opened, false)) { free(named); return false; }
        int q = p->ntok >= 3 && !strcmp(p->tok[0], "place") ? whole_number(p->tok[1]) - 1 : -1;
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
            t->w = sh_xmalloc((size_t)nw * sizeof *t->w); t->n = 0;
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
    tb_node *heap = sh_xmalloc(((size_t)K * (size_t)N + 2) * sizeof *heap), cur;
    int hn = 0;
    memset(&cur, 0, sizeof cur);
    for (int q = 0; q < N; q++) cur.key += log(tier[q][0].wt / tier[q][0].n);
    tb_push(heap, &hn, &cur);
    for (int made = 0; made < K && hn > 0; made++) {
        tb_pop(heap, &hn, &cur);
        if ((r->npat & (r->npat - 1)) == 0) r->pat = sh_xrealloc(r->pat, (size_t)(r->npat ? 2 * r->npat : 1) * sizeof *r->pat);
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
