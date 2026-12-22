/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* run.c - see run.h.
 *
 * Workers take blocks of a unit in order, enumerate them, drop the phrases that fail the checksum, prepare the PBKDF2
 * of the others and collect them in chunks.  A full chunk goes to the GPU queue when there is room, otherwise the worker
 * finishes it itself (8, 4 or 1 phrases at a time: sha512.h); either way a worker then derives the addresses.  That keeps
 * every core busy whatever the balance between the card and the processor.
 *
 * Progress is saved at a drain: dispatching stops, the queues empty, and the position reached is appended to the
 * journal.  The journal names units by a hash of their content, so a model with other weights (another order of the
 * same units) keeps its progress. */
#include "run.h"
#include "crypto/address.h"
#include "crypto/hash.h"
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include "ui.h"
#include <stdarg.h>

/* Phrases travel in chunks.  A worker that finds the queue of the device full derives its chunk on the processor, and
 * for that long it cannot feed the device: the chunk must be short against the time the device takes to empty its queue
 * (two batches).  With chunks of 2048 a hyper-thread is away for a second or more, and a fast card idles a quarter of the time. */
#define CHUNK 256

typedef struct chunk {
    struct chunk *next;
    int n;
    bool canary;                        /* not a candidate: the known phrase of the pipeline check */
    uint8_t kind;                       /* CK_SEED: PBKDF2 to do, then BIP32; CK_KEY: 32-byte keys (brain wallets); CK_E1: Electrum 1.x secrets */
    const sh_plan *plan;
    sh_pbkdf2_prep prep[CHUNK];
    uint64_t seed[CHUNK][8];
    sh_phrase ph[CHUNK];
    uint32_t unit[CHUNK];
    uint64_t var[CHUNK];                /* the form of a generated passphrase entry (mask, combine) the item was made with */
} chunk;

typedef struct { chunk *head, *tail; size_t items; } cqueue;

typedef struct run run;
typedef struct {
    run *r;
    pthread_t th;
    chunk *cur;
    size_t ui;                          /* unit of the context below, (size_t)-1 = none */
    sh_unit unit;
    sh_ectx e;
    int scheme, rounds; const uint8_t *pass; size_t passlen; uint8_t passbuf[SH_PASS_BYTES]; uint64_t var; const sh_pass *pentry;
    sh_phrase lane[SH_LANES]; int nlane;         /* Electrum candidates waiting for the lane filter */
    bool idle;
} worker;

typedef struct { uint8_t id[16]; sh_u128 at; } atrow;

struct run {
    const sh_run_opts *o;
    const sh_model *m;
    const sh_units *us; size_t nu;
    uint64_t *done; size_t done_cap, done_n;     /* units finished according to the journal: a set of 64-bit prefixes of their ids */
    atrow *at; size_t at_n;                      /* units left half-way */
    pthread_mutex_t mu;                 /* cursor, flags, journal */
    size_t cur_ui; sh_u128 cur_pos; bool cur_loaded; sh_unit cur;
    uint8_t (*fin)[16]; size_t fin_n, fin_cap;   /* units finished since the last save */
    double pcov;                        /* probability this run has covered itself: the units it finished, less what the journal had of them */
    double cur_f0;                      /* the share of the current unit that earlier runs had done */
    bool paused, stop, exhausted;
    int nworkers; worker *w;
    pthread_mutex_t qmu; pthread_cond_t qcv;     /* the two queues and the free list */
    cqueue gin, gout; chunk *freelist;
    atomic_long outstanding;            /* chunks dispatched and not yet checked */
    atomic_ullong cand, seeds, gpu_seeds;
    atomic_int gpu_faults; atomic_bool gpu_off, found, fatal;
    atomic_ullong gpu_busy_ns, gpu_wait_ns;      /* device threads: computing; waiting for phrases to arrive */
    double t_post, t_cpu, t_all;                 /* worker threads, summed: deriving addresses; PBKDF2 on the CPU; alive */
    pthread_t gth[8]; size_t gpu_items;   /* threads of the devices; the sum of their batch sizes */
    FILE *journal;
    bool cut, unsaved;                  /* the file ends in the middle of a line; the last save could not be written */
    double t0;
    pthread_mutex_t mk;                 /* the two marks of the speed measurement (sh_run_stats) */
    double mk_t[2], mk_s[2]; int mk_n; bool mk_closed;
    sh_targets tg; int nreal;           /* the targets of the model, then the addresses of the canary phrase (one per plan) */
    sh_pbkdf2_prep canary_prep; sh_phrase canary_ph;
    atomic_int canary_ok; int canary_next, canary_runs;
    double tk_t[2], tk_s[2]; int tk_n;  /* the same from the clock of the main loop, for runs with too few batches */
    /* the fixed report */
    bool live;                          /* it is on the screen: nothing else may be printed until it is left */
    atomic_flag live_lock;              /* guards the three fields below, written by the workers now and then */
    sh_phrase live_ph; uint8_t live_pass[160]; size_t live_passlen; bool live_set;
    pthread_mutex_t nmu; char *notes; size_t notes_n; char last_note[160];   /* what there was to say meanwhile: printed when it is left */
    /* What the journal already holds of the plan, wherever it lies in it: a model that adds units among those of an earlier one
     * leaves done units ahead of the cursor, which the cursor only skips.  Worked out over the whole plan by a thread of its own
     * at the start (a minute for a plan of twenty million units), against a copy of the set of finished units. */
    atomic_bool cov_ready;              /* the four fields below are written, then this is set */
    double cov_before;                  /* probability of the plan done before this run (finished units and the done part of others) */
    double plan_prob;                   /* probability of the plan (of this part of it, with --shard) */
    double goal_work[3];                /* planned time of the work left, at the start, until the plan covers 50%, 95% and all of it */
    double cov_secs;                    /* seconds the counting took */
    uint64_t *snap; size_t snap_cap;    /* the copy of the finished units */
    pthread_t cov_th; bool cov_th_on; atomic_bool cov_quit;
    /* the summary line `P` of the journal: the same sums as a run of this very plan left them at its last save.  Taken as it is
     * when no unit was journaled after it (by a run of another plan, or by `merge`); otherwise the plan is counted again. */
    uint8_t plankey[32]; bool has_key;
    bool p_have, p_dirty, cov_cached;
    double p_cov, p_plan, p_goal[3];
    double secs_worked;                 /* planned time of the work this run did itself: against the clock, how fast the plan really goes */
    double t_saved, t_canary;           /* when the journal was last saved and the pipeline last checked */
    double win_t[64], win_s[64], win_b[64], win_w[64]; int win_n;      /* the last readings of seeds, device busy and wait time: the speed now */
    /* what the earlier runs of this journal spent and tried (its last `T` line): a search taken up again goes on counting */
    double t_before, n_before, c_before; bool totals;
};

static const sh_plan g_brain;           /* stands for "no paths" in a chunk of brain-wallet keys: such a chunk holds 32-byte keys, not seeds */
enum { CK_SEED = 0, CK_KEY = 1, CK_E1 = 2 };
static _Thread_local double tl_post, tl_cpu;     /* this worker's share of the two, added to the run when it ends */
static volatile sig_atomic_t g_sigint;
static void on_sigint(int s) { g_sigint++; signal(s, on_sigint); }      /* Windows forgets the handler each time it calls it */

/* something to tell the user: at once, or, while the fixed report is on the screen, when it is left */
static void note(run *r, FILE *to, const char *fmt, ...)
{
    char text[4400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    if (!r->live) { fputs(text, to); fflush(to); return; }
    pthread_mutex_lock(&r->nmu);
    size_t l = strlen(text);
    r->notes = sh_xrealloc(r->notes, r->notes_n + l + 1);
    memcpy(r->notes + r->notes_n, text, l + 1);
    r->notes_n += l;
    const char *p = text;                                   /* its first line that says something, for the report */
    while (*p == '\n' || *p == '!' || *p == ' ' || *p == '=') p++;
    snprintf(r->last_note, sizeof r->last_note, "%.*s", (int)strcspn(p, "\n"), p);
    pthread_mutex_unlock(&r->nmu);
}

/* ---------- queues ---------- */
static void q_push(cqueue *q, chunk *c)
{
    c->next = NULL;
    if (q->tail) q->tail->next = c; else q->head = c;
    q->tail = c; q->items += (size_t)c->n;
}

static chunk *q_pop(cqueue *q)
{
    chunk *c = q->head;
    if (!c) return NULL;
    q->head = c->next;
    if (!q->head) q->tail = NULL;
    q->items -= (size_t)c->n;
    return c;
}

static chunk *chunk_get(run *r)
{
    pthread_mutex_lock(&r->qmu);
    chunk *c = r->freelist;
    if (c) r->freelist = c->next;
    pthread_mutex_unlock(&r->qmu);
    if (!c) c = sh_xmalloc(sizeof *c);
    c->n = 0; c->next = NULL; c->plan = NULL; c->canary = false;
    return c;
}

static void chunk_put(run *r, chunk *c)
{
    pthread_mutex_lock(&r->qmu);
    c->next = r->freelist; r->freelist = c;
    pthread_mutex_unlock(&r->qmu);
}

/* ---------- a hit ---------- */
bool sh_check_phrase(FILE *out, int scheme, const char *text, const char *pass, size_t passlen, const sh_plan *pl, const sh_targets *tg, int rounds)
{
    static uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], priv[SH_MAXNODES][32];
    uint8_t seed[64];
    bool hit = false;
    sh_plan one = { .node = { { -1, 0, true, true } }, .n = 1, .nkeys = 1 };
    if (scheme == SH_BRAIN) {                                /* the key is the SHA-256 of the text: one "address", no path */
        sh_sha256((const uint8_t *)text, strlen(text), priv[0]);
        for (int i = 1; i < rounds; i++) sh_sha256(priv[0], 32, priv[0]);
        sh_direct_reference(priv[0], h[0]);
        pl = &one;
    } else if (scheme == SH_ELECTRUM1) {
        sh_phrase ph;
        uint8_t sx[32];
        sh_phrase_parse(&ph, text);
        sh_electrum1_secexp_ref(&ph, sx);
        sh_electrum1_reference(sx, pl, tg, h, priv);
    } else {
        sh_seed_from_text(scheme, text, strlen(text), (const uint8_t *)pass, passlen, seed);
        sh_derive_reference(seed, pl, tg, h, priv);
    }
    for (int i = 0; i < pl->n; i++) {
        if (!pl->node[i].check) continue;
        char path[160], a[4][80], tr[80], eth[48], ms[3][80];
        uint8_t raw[21];
        sh_plan_path(pl, i, path, sizeof path);
        sh_hash160_to_address(h[i][SH_FORM_COMP], a[0], sizeof a[0]);
        sh_hash160_to_address(h[i][SH_FORM_UNCOMP], a[3], sizeof a[3]);
        raw[0] = 0x05; memcpy(raw + 1, h[i][SH_FORM_P2SH], 20);
        sh_base58check_encode(raw, 21, a[1], sizeof a[1]);
        sh_hash160_to_segwit_address("bc", h[i][SH_FORM_COMP], a[2], sizeof a[2]);
        sh_form_text(SH_FORM_TAPROOT, h[i][SH_FORM_TAPROOT], tr, sizeof tr);
        sh_form_text(SH_FORM_ETH, h[i][SH_FORM_ETH], eth, sizeof eth);
        bool ms_here = tg && tg->ms_m && h[i][SH_FORM_MS_P2WSH][0] | h[i][SH_FORM_MS_P2WSH][1] | h[i][SH_FORM_MS_P2WSH][2];
        for (int q = 0; q < 3; q++) sh_form_text(SH_FORM_MS_P2SH + q, h[i][SH_FORM_MS_P2SH + q], ms[q], sizeof ms[q]);
        int found = -1;
        for (int f = 0; tg && f < SH_NFORMS && found < 0; f++) if (f < SH_FORM_MS_P2SH || ms_here) found = sh_targets_find(tg, h[i][f], f, 0);
        if (out) {                                          /* three lines per path; Ethereum and multisig when the targets ask for them */
            fprintf(out, "%-22s %-43s %s\n%-22s %-43s %s\n%-22s %s\n", path, a[0], a[3], "", a[2], a[1], "", tr);
            if (tg && tg->any_eth) fprintf(out, "%-22s %s (Ethereum)\n", "", eth);
            if (ms_here) fprintf(out, "%-22s multisig %d of %d: %s\n%-22s %s  %s\n", "", tg->ms_m, tg->ms_nx + 1, ms[1], "", ms[0], ms[2]);
        }
        if (out && found >= 0) fprintf(out, "%-22s ^ TARGET %s\n", "", tg->addr[found]);
        hit = hit || found >= 0;
    }
    return hit;
}

static void report_hit(run *r, const chunk *c, int item, const sh_hit *hit)
{
    sh_unit unit, *u = &unit;
    sh_unit_get(r->m, r->us, c->unit[item], u);
    const sh_rule *rule = &r->m->rule[u->rule];
    int scheme = r->m->schemes[rule->schemes].s[u->sch].scheme;
    uint8_t pbuf[160];                                       /* the passphrase of the item: for a generated entry, its form */
    const sh_pass *pe = &r->m->passes[rule->passes].p[u->pass];
    size_t passlen = sh_pass_form(pe, c->var[item], pbuf);
    const char *pass = (const char *)pbuf;
    char text[SH_MAXTEXT + 1], path[160], wif[64] = "", addr[128] = "", shown[700], hex[300] = "", khex[72] = "";
    text[sh_phrase_text(&c->ph[item], text)] = 0;
    /* second route: bytes, scalar PBKDF2, affine points */
    static uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], priv[SH_MAXNODES][32];
    static pthread_mutex_t hm = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&hm);
    uint8_t seed[64];
    if (scheme == SH_BRAIN) {                               /* second route: the hash again, an affine point, byte-oriented hashes */
        int rounds = r->m->schemes[rule->schemes].s[u->sch].rounds;
        sh_sha256((const uint8_t *)text, strlen(text), priv[0]);
        for (int i = 1; i < rounds; i++) sh_sha256(priv[0], 32, priv[0]);
        sh_direct_reference(priv[0], h[0]);
        if (rounds > 1) snprintf(path, sizeof path, "none: SHA-256 of the phrase, %d times, is the private key", rounds);
        else snprintf(path, sizeof path, "none: SHA-256 of the phrase is the private key");
    } else if (scheme == SH_ELECTRUM1) {                    /* second route: the stretching by one-shot hashes */
        uint8_t sx[32];
        sh_electrum1_secexp_ref(&c->ph[item], sx);
        sh_electrum1_reference(sx, c->plan, &r->tg, h, priv);
        sh_plan_path(c->plan, hit->node, path, sizeof path);
        snprintf(path + strlen(path), sizeof path - strlen(path), ", Electrum 1.x: change %u, address %u", c->plan->node[c->plan->node[hit->node].parent].index, c->plan->node[hit->node].index);
    } else {
        sh_seed_from_text(scheme, text, strlen(text), (const uint8_t *)pass, passlen, seed);
        sh_derive_reference(seed, c->plan, &r->tg, h, priv);
        sh_plan_path(c->plan, hit->node, path, sizeof path);
    }
    bool confirmed = sh_form_fits(hit->form, r->m->targets.kind[hit->target])
                     && !memcmp(h[hit->node][hit->form], r->m->targets.prog[hit->target], (size_t)sh_form_len(hit->form)) && !memcmp(priv[hit->node], hit->priv, 32);
    sh_show(shown, sizeof shown, (const uint8_t *)pass, passlen);         /* as a model file writes it, and byte by byte */
    for (size_t i = 0; i < passlen && i < 140; i++) sprintf(hex + 2 * i, "%02x", (uint8_t)pass[i]);
    sh_privkey_to_wif(hit->priv, hit->compressed, wif, sizeof wif);
    for (int i = 0; i < 32; i++) sprintf(khex + 2 * i, "%02x", hit->priv[i]);      /* a WIF is Bitcoin's form: other coins take the number */
    static const char *const formname[SH_NFORMS] = { "compressed public key", "uncompressed public key", "segwit in P2SH", "Taproot, BIP 86: the key before its tweak",
                                                     "Ethereum", "multisig in P2SH", "multisig in P2WSH", "multisig in P2WSH inside P2SH" };
    snprintf(addr, sizeof addr, "%s", r->m->targets.addr[hit->target]);
    if (!confirmed) {
        note(r, stderr, "\n!! a fast-path hit was NOT confirmed by the reference route (phrase \"%s\"): this is a fault of the fast path, stopping.\n", text);
        atomic_store(&r->fatal, true);
    } else {
        static char block[4096];                            /* every field at its longest is 2600 bytes: never cut a key */
        snprintf(block, sizeof block, "\n==================== FOUND ====================\n"
                 "address     %s\nscheme      %s\nphrase      %s\npassphrase  \"%s\"\n            %zu bytes, in hexadecimal: %s\n"
                 "path        %s (%s)\nprivate key %s\n            in hexadecimal: %s\n"
                 "===============================================\n",
                 addr, sh_scheme_name[scheme], text, shown, passlen, passlen ? hex : "(empty)", path, formname[hit->form], wif, khex);
        FILE *f = r->o->found_path ? fopen(r->o->found_path, "ab") : NULL;      /* the file first: it does not depend on the screen */
        bool kept = f && fputs(block, f) >= 0 && fflush(f) == 0;
        if (f && fclose(f)) kept = false;
        note(r, stdout, "%s", block);
        if (kept) note(r, stdout, "written to %s - keep it private, never commit it.\n", r->o->found_path);
        else if (!r->o->found_path) note(r, stderr, "!! written to no file (none was named): copy the lines above now, and keep them private.\n");
        else note(r, stderr, "!! NOT written to %s, which cannot be written: copy the lines above now, and keep them private.\n", r->o->found_path);
        atomic_store(&r->found, true);
    }
    pthread_mutex_unlock(&hm);
}

/* addresses of a finished chunk */
static void post(run *r, chunk *c)
{
    sh_hit hits[16];
    double t0 = sh_now();
    for (int i = 0; i < c->n; i += SH_LANES) {
        int n = c->n - i < SH_LANES ? c->n - i : SH_LANES;
        int nh;
        if (c->kind == CK_KEY) {
            uint8_t keys[SH_LANES][32];
            for (int l = 0; l < n; l++) memcpy(keys[l], c->seed[i + l], 32);
            nh = sh_direct_check_x8((const uint8_t (*)[32])keys, n, &r->tg, hits, 16);
        } else if (c->kind == CK_E1) {
            nh = 0;
            for (int l = 0; l < n && nh < 16; l++) {
                int k0 = nh;
                nh += sh_electrum1_check((const uint8_t *)c->seed[i + l], c->plan, &r->tg, hits + nh, 16 - nh);
                for (int k = k0; k < nh; k++) hits[k].lane = l;
            }
        } else nh = sh_derive_check_x8((const uint64_t (*)[8])&c->seed[i], n, c->plan, &r->tg, hits, 16);
        for (int k = 0; k < nh; k++) {
            if (hits[k].target >= r->nreal) atomic_fetch_add(&r->canary_ok, 1);      /* the canary address: the pipeline is alive */
            else report_hit(r, c, i + hits[k].lane, &hits[k]);
        }
    }
    tl_post += sh_now() - t0;
    if (!c->canary) atomic_fetch_add(&r->seeds, (unsigned long long)c->n);
    chunk_put(r, c);
    atomic_fetch_sub(&r->outstanding, 1);
}

/* check the chunks the GPU has finished; returns true when it did something */
static bool service(run *r)
{
    bool any = false;
    for (;;) {
        pthread_mutex_lock(&r->qmu);
        chunk *c = q_pop(&r->gout);
        pthread_mutex_unlock(&r->qmu);
        if (!c) return any;
        post(r, c);
        any = true;
    }
}

static void dispatch(worker *w)
{
    run *r = w->r;
    chunk *c = w->cur;
    w->cur = NULL;
    if (!c) return;
    if (!c->n) { chunk_put(r, c); return; }
    atomic_fetch_add(&r->outstanding, 1);
    if (c->kind != CK_SEED) { post(r, c); return; }         /* keys already: nothing for the device to do */
    if (r->o->ngpu && !atomic_load(&r->gpu_off)) {
        pthread_mutex_lock(&r->qmu);
        bool room = r->gin.items < 2 * r->gpu_items;
        if (room) { q_push(&r->gin, c); pthread_cond_broadcast(&r->qcv); }
        pthread_mutex_unlock(&r->qmu);
        if (room) return;
    }
    double t0 = sh_now();
    sh_pbkdf2_finish(c->prep, c->seed, (size_t)c->n);
    tl_cpu += sh_now() - t0;
    if (r->o->ngpu) service(r);
    post(r, c);
}

static void add_item(worker *w, const sh_phrase *p)
{
    run *r = w->r;
    if (!w->cur) {
        w->cur = chunk_get(r);
        w->cur->plan = w->scheme == SH_BRAIN ? &g_brain : &r->m->plan[r->m->schemes[r->m->rule[w->unit.rule].schemes].s[w->unit.sch].plan].plan;
        w->cur->kind = w->scheme == SH_BRAIN ? CK_KEY : w->scheme == SH_ELECTRUM1 ? CK_E1 : CK_SEED;
    }
    chunk *c = w->cur;
    char text[SH_MAXTEXT + 1];
    size_t len = sh_phrase_text(p, text);
    if (w->scheme == SH_BRAIN) {                             /* the key itself: SHA-256 of the text, `rounds` times */
        uint8_t *k = (uint8_t *)c->seed[c->n];
        sh_sha256((const uint8_t *)text, len, k);
        for (int i = 1; i < w->rounds; i++) sh_sha256(k, 32, k);
    } else if (w->scheme == SH_ELECTRUM1) sh_electrum1_secexp(p, (uint8_t *)c->seed[c->n]);    /* the stretched secret: the costly part */
    else sh_pbkdf2_prepare(&c->prep[c->n], (const uint8_t *)text, len, sh_salt_prefix(w->scheme), w->pass, w->passlen);
    c->ph[c->n] = *p; c->unit[c->n] = (uint32_t)w->ui; c->var[c->n] = w->var;
    if (r->live && (c->n & 15) == 0 && !atomic_flag_test_and_set(&r->live_lock)) {      /* now and then: what is being tried, for the report */
        r->live_ph = *p; r->live_passlen = sh_pass_form(w->pentry, w->var, r->live_pass); r->live_set = true;
        atomic_flag_clear(&r->live_lock);
    }
    if (++c->n == CHUNK) { const sh_plan *pl = c->plan; uint8_t kd = c->kind; dispatch(w); w->cur = chunk_get(r); w->cur->plan = pl; w->cur->kind = kd; }
}

/* Electrum v2: the version check of 8 phrases at once */
static void electrum_flush(worker *w)
{
    static uint64_t ist[8], ost[8];
    static atomic_int ready;
    if (!atomic_load(&ready)) {
        static pthread_mutex_t im = PTHREAD_MUTEX_INITIALIZER;
        pthread_mutex_lock(&im);
        if (!atomic_load(&ready)) { sh_hmac_key_states((const uint8_t *)"Seed version", 12, ist, ost); atomic_store(&ready, 1); }
        pthread_mutex_unlock(&im);
    }
    uint64_t ki[SH_LANES][8], ko[SH_LANES][8], blk[16][SH_LANES], tag[SH_LANES][8];
    bool lanes = true;
    char text[SH_LANES][SH_MAXTEXT + 1];
    size_t len[SH_LANES];
    for (int l = 0; l < w->nlane; l++) { len[l] = sh_phrase_text(&w->lane[l], text[l]); text[l][len[l]] = 0; if (len[l] > 111) lanes = false; }
    if (lanes) {
        for (int l = 0; l < SH_LANES; l++) {
            uint8_t b[128] = {0};
            int s = l < w->nlane ? l : 0;
            memcpy(ki[l], ist, 64); memcpy(ko[l], ost, 64);
            memcpy(b, text[s], len[s]); b[len[s]] = 0x80;
            for (int k = 0; k < 15; k++) blk[k][l] = sh_be64(b + 8 * k);
            blk[15][l] = (128 + len[s]) * 8;
        }
        sh_hmac_block_x8(ki, ko, blk, tag);
        for (int l = 0; l < w->nlane; l++) if (w->scheme == SH_ELECTRUM2 ? tag[l][0] >> 56 == 0x01 : tag[l][0] >> 52 == 0x100) add_item(w, &w->lane[l]);
    } else
        for (int l = 0; l < w->nlane; l++) if (sh_electrum2_version(text[l], len[l]) == (w->scheme == SH_ELECTRUM2 ? 1 : 2)) add_item(w, &w->lane[l]);
    w->nlane = 0;
}

static void emit(void *arg, const sh_phrase *p)
{
    worker *w = arg;
    if (sh_is_el2(w->scheme)) { w->lane[w->nlane++] = *p; if (w->nlane == SH_LANES) electrum_flush(w); }
    else add_item(w, p);
}

/* ---------- the cursor ---------- */
/* a block is what a worker finishes before it looks at the cursor again: about a second of work, so a drain is short */
static uint64_t block_size(const run *r, const sh_unit *u)
{
    const sh_rule *rule = &r->m->rule[u->rule];
    if (r->m->schemes[rule->schemes].s[u->sch].scheme == SH_ELECTRUM1) return 64;      /* about ten milliseconds a candidate: a short block */
    double frac = u->valid / (double)u->ncand;
    double b = (r->o->ngpu ? 4096.0 : 2048.0) / (frac > 1e-9 ? frac : 1e-9);
    return b < 1024 ? 1024 : b > 4194304 ? 4194304 : (uint64_t)b;
}

static uint64_t id64(const uint8_t *id) { uint64_t v; memcpy(&v, id, 8); return v ? v : 1; }

static void done_add(run *r, uint64_t v)
{
    if (2 * (r->done_n + 1) > r->done_cap) {
        size_t cap = r->done_cap ? 2 * r->done_cap : 1 << 16;
        uint64_t *t = sh_xcalloc(cap, sizeof *t);
        for (size_t i = 0; i < r->done_cap; i++)
            if (r->done[i]) { size_t h = (size_t)(r->done[i] * 0x9e3779b97f4a7c15ULL) & (cap - 1); while (t[h]) h = (h + 1) & (cap - 1); t[h] = r->done[i]; }
        free(r->done);
        r->done = t; r->done_cap = cap;
    }
    size_t h = (size_t)(v * 0x9e3779b97f4a7c15ULL) & (r->done_cap - 1);
    while (r->done[h]) { if (r->done[h] == v) return; h = (h + 1) & (r->done_cap - 1); }
    r->done[h] = v; r->done_n++;
}

static bool done_has(const run *r, uint64_t v)
{
    if (!r->done_cap) return false;
    size_t h = (size_t)(v * 0x9e3779b97f4a7c15ULL) & (r->done_cap - 1);
    while (r->done[h]) { if (r->done[h] == v) return true; h = (h + 1) & (r->done_cap - 1); }
    return false;
}

/* done according to the journal: under its own id, or under the id it had with the earlier paths of its plan */
static bool unit_done(const run *r, const sh_unit *u) { return done_has(r, id64(u->id)) || (u->has_id2 && done_has(r, id64(u->id2))); }

static bool snap_has(const run *r, uint64_t v)
{
    if (!r->snap_cap) return false;
    size_t h = (size_t)(v * 0x9e3779b97f4a7c15ULL) & (r->snap_cap - 1);
    while (r->snap[h]) { if (r->snap[h] == v) return true; h = (h + 1) & (r->snap_cap - 1); }
    return false;
}

static sh_u128 unit_at(const run *r, const sh_unit *u)
{
    sh_u128 at = 0;
    for (size_t i = 0; i < r->at_n; i++)
        if ((!memcmp(r->at[i].id, u->id, 16) || (u->has_id2 && !memcmp(r->at[i].id, u->id2, 16))) && r->at[i].at > at) at = r->at[i].at;
    return at;
}

/* What the journal holds of the plan when the run starts, wherever it lies, and the planned work from there to half, 95% and all
 * of the plan if the search goes on in the order of the plan: the same sums as `status`.  With an empty journal and no --shard
 * no unit needs to be expanded; otherwise every one is, against r->snap (a copy of the finished units: the run adds to the set). */
typedef struct { size_t i; double f; } cov_part;
typedef struct {                                          /* one share of the first pass of coverage() */
    run *r; size_t lo, hi;
    uint8_t *mine, *full; cov_part *pt; size_t npt;
    double plan, before; bool quit;
} cov_slice;

static void *coverage_slice(void *arg)
{
    cov_slice *c = arg;
    run *r = c->r;
    const sh_units *us = r->us;
    for (size_t i = c->lo; i < c->hi; i++) {
        if ((i & 4095) == 0 && atomic_load(&r->cov_quit)) { c->quit = true; return NULL; }
        sh_unit u;
        sh_unit_get(r->m, us, i, &u);
        if (r->o->shard_n && id64(u.id) % r->o->shard_n != r->o->shard_i) continue;
        c->mine[i / 8] |= (uint8_t)(1u << (i % 8));
        c->plan += us->u[i].prob;
        if (snap_has(r, id64(u.id)) || (u.has_id2 && snap_has(r, id64(u.id2)))) { c->full[i / 8] |= (uint8_t)(1u << (i % 8)); c->before += us->u[i].prob; continue; }
        sh_u128 at = r->at_n ? unit_at(r, &u) : 0;
        if (at > 0 && u.ncand > 0) {
            double f = (double)at / (double)u.ncand;
            if (f > 1) f = 1;
            c->pt = sh_xrealloc(c->pt, (c->npt + 1) * sizeof *c->pt); c->pt[c->npt].i = i; c->pt[c->npt++].f = f;
            c->before += f * us->u[i].prob;
        }
    }
    return NULL;
}

/* What the journal holds of the plan when the run starts, wherever it lies, and the planned work from there to half, 95% and all
 * of the plan if the search goes on in the order of the plan: the same sums as `status`.  With an empty journal and no --shard
 * no unit needs to be expanded; otherwise every one is, against r->snap (a copy of the finished units: the run adds to the set),
 * on as many threads as the search has (each takes a range of units whose bits are whole bytes). */
static void coverage(run *r)
{
    const sh_units *us = r->us;
    double t0 = sh_now();
    bool expand = r->snap_cap || r->at_n || r->o->shard_n;
    uint8_t *mine = NULL, *full = NULL;                    /* bit sets: the unit is of this part; it is finished */
    cov_part *pt = NULL; size_t npt = 0;
    double plan = 0, before = 0;
    if (expand) {
        mine = sh_xcalloc(us->n / 8 + 1, 1); full = sh_xcalloc(us->n / 8 + 1, 1);
        int nt = r->o->threads < 1 ? 1 : r->o->threads > 64 ? 64 : r->o->threads;
        if ((size_t)nt * 65536 > us->n) nt = (int)(us->n / 65536) + 1;
        cov_slice sl[64];
        pthread_t th[64];
        size_t step = ((us->n / (size_t)nt) + 7) & ~(size_t)7;
        bool quit = false;
        for (int t = 0; t < nt; t++) {
            sl[t] = (cov_slice){ .r = r, .lo = (size_t)t * step, .hi = t == nt - 1 ? us->n : (size_t)(t + 1) * step, .mine = mine, .full = full };
            if (sl[t].lo > us->n) sl[t].lo = us->n;
            if (sl[t].hi > us->n) sl[t].hi = us->n;
        }
        bool started[64] = {0};
        for (int t = 1; t < nt; t++) started[t] = pthread_create(&th[t], NULL, coverage_slice, &sl[t]) == 0;
        coverage_slice(&sl[0]);
        for (int t = 1; t < nt; t++) { if (started[t]) pthread_join(th[t], NULL); else coverage_slice(&sl[t]); }
        for (int t = 0; t < nt; t++) {                       /* in the order of the units: the partial ones stay sorted */
            quit = quit || sl[t].quit;
            plan += sl[t].plan; before += sl[t].before;
            if (sl[t].npt) { pt = sh_xrealloc(pt, (npt + sl[t].npt) * sizeof *pt); memcpy(pt + npt, sl[t].pt, sl[t].npt * sizeof *pt); npt += sl[t].npt; }
            free(sl[t].pt);
        }
        if (quit) goto out;
    } else plan = us->prob_total;
    double cov = before, work = 0, goal[3] = { -1, -1, -1 };
    static const double share[2] = { 0.5, 0.95 };
    for (int k = 0; k < 2; k++) if (cov >= share[k] * plan) goal[k] = 0;
    size_t p = 0;
    for (size_t i = 0; i < us->n; i++) {
        double f = 0;
        if (expand) {
            if (!(mine[i / 8] >> (i % 8) & 1)) continue;
            if (full[i / 8] >> (i % 8) & 1) continue;
            while (p < npt && pt[p].i < i) p++;
            if (p < npt && pt[p].i == i) f = pt[p].f;
        }
        cov += (1 - f) * us->u[i].prob; work += (1 - f) * us->u[i].secs;
        for (int k = 0; k < 2; k++) if (goal[k] < 0 && cov >= share[k] * plan) goal[k] = work;
    }
    goal[2] = work;
    for (int k = 0; k < 2; k++) if (goal[k] < 0) goal[k] = work;
    r->cov_before = before; r->plan_prob = plan > 0 ? plan : 1;
    for (int k = 0; k < 3; k++) r->goal_work[k] = goal[k];
    r->cov_secs = sh_now() - t0;
    atomic_store(&r->cov_ready, true);
out:
    free(mine); free(full); free(pt);
}

static void *coverage_main(void *arg) { coverage((run *)arg); return NULL; }

static bool next_block(run *r, worker *w, size_t *ui, sh_u128 *start, uint64_t *count)
{
    bool got = false;
    pthread_mutex_lock(&r->mu);
    while (!r->paused && !r->stop && r->cur_ui < r->nu) {
        if (!r->cur_loaded) {
            sh_unit_get(r->m, r->us, r->cur_ui, &r->cur);
            if (r->o->shard_n && id64(r->cur.id) % r->o->shard_n != r->o->shard_i) { r->cur_ui++; continue; }   /* another part's */
            if (unit_done(r, &r->cur)) { r->cur_ui++; continue; }           /* counted at the start (cov_before) */
            r->cur_pos = unit_at(r, &r->cur);
            r->cur_f0 = r->cur_pos > 0 && r->cur.ncand > 0 ? (double)r->cur_pos / (double)r->cur.ncand : 0;
            if (r->cur_f0 > 1) r->cur_f0 = 1;
            r->cur_loaded = true;
        }
        const sh_unit *u = &r->cur;
        if (r->cur_pos >= u->ncand) {                       /* all its blocks are handed out */
            if (r->fin_n == r->fin_cap) r->fin = sh_xrealloc(r->fin, (r->fin_cap = r->fin_cap ? 2 * r->fin_cap : 1024) * sizeof *r->fin);
            memcpy(r->fin[r->fin_n++], u->id, 16);
            r->pcov += u->prob * (1 - r->cur_f0); r->secs_worked += u->secs * (1 - r->cur_f0);
            r->cur_ui++; r->cur_loaded = false;
            continue;
        }
        uint64_t bs = block_size(r, u);
        *ui = r->cur_ui; *start = r->cur_pos;
        *count = (sh_u128)bs > u->ncand - r->cur_pos ? (uint64_t)(u->ncand - r->cur_pos) : bs;
        r->cur_pos += *count;
        w->idle = false;                                    /* under the lock: a drain never sees a busy worker as idle */
        got = true;
        break;
    }
    if (!got && r->cur_ui >= r->nu) r->exhausted = true;
    pthread_mutex_unlock(&r->mu);
    return got;
}

static void *worker_main(void *arg)
{
    worker *w = arg;
    run *r = w->r;
    double born = sh_now();
    if (r->o->low_priority) {                               /* the search gives way to whatever else the machine is asked to do */
#ifdef _WIN32
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
#else
        setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), 10);
#endif
    }
    for (;;) {
        service(r);
        size_t ui; sh_u128 start; uint64_t count;
        if (atomic_load(&r->found) || atomic_load(&r->fatal) || !next_block(r, w, &ui, &start, &count)) {
            dispatch(w);                                    /* the partial chunk */
            pthread_mutex_lock(&r->mu);
            w->idle = true;
            bool stop = r->stop;
            pthread_mutex_unlock(&r->mu);
            if (stop) {
                service(r);
                pthread_mutex_lock(&r->mu);
                r->t_post += tl_post; r->t_cpu += tl_cpu; r->t_all += sh_now() - born;
                pthread_mutex_unlock(&r->mu);
                return NULL;
            }
            pthread_mutex_lock(&r->qmu);                    /* wait for GPU results or for the run to resume */
            if (!r->gout.head) {
                struct timespec ts;
                clock_gettime(CLOCK_REALTIME, &ts);
                ts.tv_nsec += 20000000; if (ts.tv_nsec >= 1000000000) { ts.tv_nsec -= 1000000000; ts.tv_sec++; }
                pthread_cond_timedwait(&r->qcv, &r->qmu, &ts);
            }
            pthread_mutex_unlock(&r->qmu);
            continue;
        }
        if (ui != w->ui) {
            sh_unit *u = &w->unit;
            sh_unit_get(r->m, r->us, ui, u);
            const sh_rule *rule = &r->m->rule[u->rule];
            int sc = r->m->schemes[rule->schemes].s[u->sch].scheme;
            const sh_plan *pl = sc == SH_BRAIN ? &g_brain : &r->m->plan[r->m->schemes[rule->schemes].s[u->sch].plan].plan;
            uint8_t kind = sc == SH_BRAIN ? CK_KEY : sc == SH_ELECTRUM1 ? CK_E1 : CK_SEED;
            if (w->cur && (w->cur->plan != pl || w->cur->kind != kind)) dispatch(w);   /* a chunk holds one plan and one kind */
            if (w->nlane) electrum_flush(w);
            w->ui = ui;
            sh_ectx_init(&w->e, r->m, u);
            w->scheme = w->e.scheme;
            w->pentry = &r->m->passes[rule->passes].p[u->pass];
            w->var = 0;
            w->pass = w->passbuf;                           /* as the scheme hashes it; a generated entry: form by form below */
            if (!w->pentry->gen) w->passlen = sh_pass_hashed(w->scheme, (const uint8_t *)w->pentry->text, (size_t)w->pentry->len, w->passbuf);
            w->rounds = r->m->schemes[rule->schemes].s[u->sch].rounds;
            if (w->cur) { w->cur->plan = pl; w->cur->kind = kind; }
        }
        uint64_t n = 0;
        if (!w->pentry->gen) n = sh_enum_range(&w->e, start, count, emit, w);
        else {                                               /* index = form * phrases + phrase: the block is cut into runs of one form */
            sh_u128 T = w->e.total, at = start, end = start + count;
            while (at < end) {
                uint64_t v = (uint64_t)(at / T);
                sh_u128 ph = at % T, seg = T - ph < end - at ? T - ph : end - at;
                if (w->nlane) electrum_flush(w);            /* the lanes waiting carry the form before */
                uint8_t raw[160];
                w->passlen = sh_pass_hashed(w->scheme, raw, sh_pass_form(w->pentry, v, raw), w->passbuf);
                w->var = v;
                n += sh_enum_range(&w->e, ph, (uint64_t)seg, emit, w);
                at += seg;
            }
        }
        if (w->nlane) electrum_flush(w);
        atomic_fetch_add(&r->cand, n);
    }
}

/* ---------- the GPU thread ---------- */
typedef struct { run *r; sh_gpu *g; bool first; } gpu_arg;

/* Speed is measured between two marks set after the warm-up.  With a device the marks are set when device 0 returns a
 * batch, so the stretch between them is a whole number of batches and the lumps of the device do not blur the figure. */
static void mark(run *r, bool tick)
{
    double t = sh_now();
    if (!r->o->stats || t - r->t0 < r->o->warm_secs) return;
    pthread_mutex_lock(&r->mk);
    if (!r->mk_closed) {
        double *mt = tick ? r->tk_t : r->mk_t, *ms = tick ? r->tk_s : r->mk_s;
        int *n = tick ? &r->tk_n : &r->mk_n, i = *n ? 1 : 0;
        mt[i] = t; ms[i] = (double)atomic_load(&r->seeds);
        if (*n < 2) (*n)++;
    }
    pthread_mutex_unlock(&r->mk);
}

static void *gpu_main(void *arg)
{
    run *r = ((gpu_arg *)arg)->r;
    sh_gpu *g = ((gpu_arg *)arg)->g;
    size_t batch = sh_gpu_batch(g);
    sh_pbkdf2_prep *in = sh_xmalloc(batch * sizeof *in);
    uint64_t (*out)[8] = sh_xmalloc(batch * 64);
    chunk **cs = sh_xmalloc((batch + 1) * sizeof *cs);
    for (;;) {
        size_t nc = 0, items = 0;
        double idle0 = sh_now();                               /* from here to the start of the computation the device waits */
        pthread_mutex_lock(&r->qmu);
        double t0 = sh_now();
        for (;;) {
            while (r->gin.head && items + (size_t)r->gin.head->n <= batch) { chunk *c = q_pop(&r->gin); cs[nc++] = c; items += (size_t)c->n; }
            bool flush;
            pthread_mutex_unlock(&r->qmu);
            pthread_mutex_lock(&r->mu);
            flush = r->paused || r->stop || r->exhausted;
            bool stop = r->stop;
            pthread_mutex_unlock(&r->mu);
            pthread_mutex_lock(&r->qmu);
            if (r->gin.head && items + (size_t)r->gin.head->n <= batch) continue;
            if (items && (items + CHUNK > batch || flush || sh_now() - t0 > 0.25 || r->gin.head)) break;
            if (!items && stop && !r->gin.head) { pthread_mutex_unlock(&r->qmu); free(in); free(out); free(cs); return NULL; }
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 10000000; if (ts.tv_nsec >= 1000000000) { ts.tv_nsec -= 1000000000; ts.tv_sec++; }
            pthread_cond_timedwait(&r->qcv, &r->qmu, &ts);
            if (!items) t0 = sh_now();
        }
        pthread_mutex_unlock(&r->qmu);
        size_t k = 0;
        for (size_t i = 0; i < nc; i++) { memcpy(in + k, cs[i]->prep, (size_t)cs[i]->n * sizeof *in); k += (size_t)cs[i]->n; }
        double tg = sh_now();
        atomic_fetch_add(&r->gpu_wait_ns, (unsigned long long)((tg - idle0) * 1e9));
        bool ok = !atomic_load(&r->gpu_off) && sh_gpu_pbkdf2(g, in, items, out);
        atomic_fetch_add(&r->gpu_busy_ns, (unsigned long long)((sh_now() - tg) * 1e9));
        if (!ok) {                                           /* the device gave a wrong answer: redo the batch on the processor */
            if (!atomic_load(&r->gpu_off)) {
                int f = atomic_fetch_add(&r->gpu_faults, 1) + 1;
                note(r, stderr, "\n!! wrong result for the control item (fault %d) from %.70s\n   the batch is redone on the CPU%s\n", f, sh_gpu_name(g),
                        f >= 3 ? " and the graphics cards are switched off" : "");
                if (f >= 3) atomic_store(&r->gpu_off, true);
            }
            sh_pbkdf2_finish(in, out, items);
        } else atomic_fetch_add(&r->gpu_seeds, (unsigned long long)items);
        if (((gpu_arg *)arg)->first) mark(r, false);
        k = 0;
        pthread_mutex_lock(&r->qmu);
        for (size_t i = 0; i < nc; i++) { memcpy(cs[i]->seed, out + k, (size_t)cs[i]->n * 64); k += (size_t)cs[i]->n; q_push(&r->gout, cs[i]); }
        pthread_cond_broadcast(&r->qcv);
        pthread_mutex_unlock(&r->qmu);
    }
}

/* ---------- journal ---------- */
/* Text, append-only.  "D <id>": the unit is finished.  "A <id> <index>": it is done up to that index (the furthest one
 * counts).  "T": time, seed phrases and candidates of all the runs so far.  "P": the sums of one plan (see run.p_have).
 * A line that cannot be a record - cut short by a crash, or damaged - is skipped, and said. */
static void hex16(const uint8_t *id, char *out) { for (int i = 0; i < 16; i++) sprintf(out + 2 * i, "%02x", id[i]); }

/* The next line, without its newline: 1; the end of the file: 0; no line ends within a megabyte, so what follows is no
 * journal: -1.  *bad: the line is too long, has a NUL in it, or no newline after it. */
/* The journal is read through a buffer of its own: getc takes the lock of the file for every character, and the journal of a
 * long search has millions of lines.  end: the end of the file was reached (what feof said). */
typedef struct { FILE *f; size_t n, i; bool end; char buf[1 << 16]; } jfile;
static int jf_getc(jfile *j)
{
    if (j->i == j->n) {
        if (j->end) return EOF;
        j->n = fread(j->buf, 1, sizeof j->buf, j->f); j->i = 0;
        if (!j->n) { j->end = true; return EOF; }
    }
    return (unsigned char)j->buf[j->i++];
}

/* the id of a line "D <32 hexadecimal digits>..." as journal_save writes it; false: not of that shape, to be read the long way */
static bool journal_id_fast(const char *line, uint8_t id[16])
{
    if (line[1] != ' ') return false;
    for (int i = 0; i < 32; i++) {
        const int c = (unsigned char)line[2 + i];
        const int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0) return false;                            /* the end of the line included */
        if (i & 1) id[i >> 1] |= (uint8_t)v; else id[i >> 1] = (uint8_t)(v << 4);
    }
    return true;
}

static int journal_line(jfile *f, char *line, size_t cap, bool *bad)
{
    size_t n = 0, seen = 0;
    int ch;
    *bad = false;
    while ((ch = jf_getc(f)) != EOF && ch != '\n') {
        if (!ch || n + 1 >= cap) *bad = true; else line[n++] = (char)ch;
        if (++seen >> 20) return -1;
    }
    line[n] = 0;
    if (ch == EOF && n) *bad = true;
    return ch != EOF || n || *bad;
}

static void journal_load(run *r, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) return;
    jfile *jf = sh_xcalloc(1, sizeof *jf);
    jf->f = f;
    char line[256];
    double tt = 0, tn = 0, tc = 0;
    bool tot = false, bad;
    size_t nbad = 0;
    r->cut = false;
    int got;
    while ((got = journal_line(jf, line, sizeof line, &bad)) > 0) {
        char hex[40], num[64] = "";
        if (bad) { nbad++; r->cut = jf->end; continue; }
        char what = line[0];
        uint8_t fid[16];
        if (what == 'D' && journal_id_fast(line, fid)) { r->p_dirty = true; done_add(r, id64(fid)); continue; }   /* nearly every line */
        if (what == 'T') { double a, b, c; if (sscanf(line + 1, " %lf %lf %lf", &a, &b, &c) == 3) { tt = a; tn = b; tc = c; tot = true; } continue; }   /* the last one counts */
        if (what == 'P') {                                   /* P <key> <covered> <plan> <work to half> <to 95%> <to the end> */
            char kh[80];
            double v[5];
            if (r->has_key && sscanf(line + 1, " %79s %lf %lf %lf %lf %lf", kh, &v[0], &v[1], &v[2], &v[3], &v[4]) == 6 && strlen(kh) == 64) {
                char mine[65];
                for (int i = 0; i < 32; i++) sprintf(mine + 2 * i, "%02x", r->plankey[i]);
                if (!strcmp(kh, mine)) { r->p_have = true; r->p_dirty = false; r->p_cov = v[0]; r->p_plan = v[1]; r->p_goal[0] = v[2]; r->p_goal[1] = v[3]; r->p_goal[2] = v[4]; }
            }
            continue;
        }
        if ((what != 'D' && what != 'A') || sscanf(line + 1, " %32s %63s", hex, num) < 1 || strlen(hex) != 32) continue;
        uint8_t id[16];
        for (int i = 0; i < 16; i++) { unsigned v = 0; sscanf(hex + 2 * i, "%2x", &v); id[i] = (uint8_t)v; }
        r->p_dirty = true;                                   /* a unit after the summary: it no longer says everything */
        if (what == 'D') done_add(r, id64(id));
        else {
            sh_u128 v = 0;
            for (const char *q = num; *q >= '0' && *q <= '9'; q++) v = v * 10 + (sh_u128)(*q - '0');
            size_t i = 0;
            while (i < r->at_n && memcmp(r->at[i].id, id, 16)) i++;
            if (i == r->at_n) { r->at = sh_xrealloc(r->at, (r->at_n + 1) * sizeof *r->at); memcpy(r->at[r->at_n++].id, id, 16); r->at[i].at = 0; }
            if (v > r->at[i].at) r->at[i].at = v;
        }
    }
    fclose(f);
    free(jf);
    if (got < 0) nbad++;
    size_t k = 0;                                           /* a unit finished after it was left half-way is finished */
    for (size_t i = 0; i < r->at_n; i++) if (!done_has(r, id64(r->at[i].id))) r->at[k++] = r->at[i];
    r->at_n = k;
    if (tot) { r->t_before += tt; r->n_before += tn; r->c_before += tc; r->totals = true; }       /* added up when several journals are read (merge) */
    if (nbad) fprintf(stderr, "journal %s: %zu damaged line%s skipped (a write cut short?)\n", path, nbad, S(nbad));
    if (!r->o->quiet) printf("journal %s: %zu unit%s finished, %zu left half-way\n", path, r->done_n, S(r->done_n), r->at_n);
}

/* everything handed out is finished (the caller has drained the run): write where we are */
static void journal_save(run *r)
{
    char hex[33], num[48];
    for (size_t i = 0; i < r->fin_n; i++) {
        done_add(r, id64(r->fin[i]));
        if (r->journal) { hex16(r->fin[i], hex); fprintf(r->journal, "D %s\n", hex); }
    }
    r->fin_n = 0;
    if (r->journal && r->cur_ui < r->nu && r->cur_loaded && r->cur_pos > 0) {
        hex16(r->cur.id, hex);
        sh_u128_str(r->cur_pos, num);
        fprintf(r->journal, "A %s %s\n", hex, num);
    }
    if (r->journal)                                         /* time spent, seed phrases tried, candidates looked at: all the runs of this journal */
        fprintf(r->journal, "T %.0f %.0f %.0f\n", r->t_before + sh_now() - r->t0, r->n_before + (double)atomic_load(&r->seeds), r->c_before + (double)atomic_load(&r->cand));
    if (r->journal && r->has_key && atomic_load(&r->cov_ready)) {      /* the summary for the next run of the same plan (see run.p_have) */
        double cov = r->cov_before + r->pcov, worked = r->secs_worked, g[3];
        if (r->cur_ui < r->nu && r->cur_loaded && r->cur.ncand > 0) {
            double f = (double)r->cur_pos / (double)r->cur.ncand;
            if (f > r->cur_f0) { cov += r->cur.prob * (f - r->cur_f0); worked += r->cur.secs * (f - r->cur_f0); }
        }
        for (int k = 0; k < 3; k++) g[k] = r->goal_work[k] > worked ? r->goal_work[k] - worked : 0;
        fprintf(r->journal, "P ");
        for (int i = 0; i < 32; i++) fprintf(r->journal, "%02x", r->plankey[i]);
        fprintf(r->journal, " %.17g %.17g %.17g %.17g %.17g\n", cov, r->plan_prob, g[0], g[1], g[2]);
    }
    if (r->journal && (fflush(r->journal) || ferror(r->journal))) r->unsaved = true;
}

/* stop dispatching and wait until every chunk has been checked */
static void drain(run *r)
{
    pthread_mutex_lock(&r->mu);
    r->paused = true;
    pthread_mutex_unlock(&r->mu);
    for (;;) {
        pthread_mutex_lock(&r->mu);
        bool idle = true;
        for (int i = 0; i < r->nworkers; i++) idle = idle && r->w[i].idle;
        pthread_mutex_unlock(&r->mu);
        if (idle && atomic_load(&r->outstanding) == 0) break;
        if (g_sigint >= 2) break;
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
}

static void resume(run *r)
{
    pthread_mutex_lock(&r->mu);
    r->paused = false;
    pthread_mutex_unlock(&r->mu);
}

/* ---------- the canary ----------
 * The control item of the device checks PBKDF2 on the card and nothing else.  The canary checks the rest: a known phrase,
 * whose address is among the targets without being one of the model's, goes through the whole pipeline (device, keys,
 * addresses, comparison) like any candidate.  It is sent before the search starts and before every save of the journal:
 * what the journal holds was done by a pipeline that still recognised it. */
static const char canary_text[] = "legal winner thank year wave sausage worth useful legal winner thank yellow";
static const char canary_pass[] = "seedhunt canary";

static void canary_setup(run *r)
{
    const sh_model *m = r->m;
    memset(&r->tg, 0, sizeof r->tg);
    for (int i = 0; i < m->targets.n; i++) sh_targets_add_prog(&r->tg, m->targets.prog[i], m->targets.kind[i], m->targets.addr[i]);
    sh_targets_copy_multisig(&r->tg, &m->targets);
    r->nreal = m->targets.n;
    if (!sh_phrase_parse(&r->canary_ph, canary_text)) memset(&r->canary_ph, 0, sizeof r->canary_ph);     /* another word list: only for show */
    sh_pbkdf2_prepare(&r->canary_prep, (const uint8_t *)canary_text, sizeof canary_text - 1, "mnemonic", (const uint8_t *)canary_pass, sizeof canary_pass - 1);
    uint8_t seed[64];
    static uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], priv[SH_MAXNODES][32];
    sh_seed_from_text(SH_BIP39, canary_text, sizeof canary_text - 1, (const uint8_t *)canary_pass, sizeof canary_pass - 1, seed);
    for (int p = 0; p < m->nplan && !r->o->no_canary; p++) {                /* by the reference route: its first address in every plan */
        sh_derive_reference(seed, &m->plan[p].plan, NULL, h, priv);
        for (int i = 0; i < m->plan[p].plan.n; i++)
            if (m->plan[p].plan.node[i].check) { sh_targets_add_hash(&r->tg, h[i][SH_FORM_COMP], SH_P2WPKH); break; }
    }
}

/* sends the canary through the pipeline with the paths of one plan; the run must be drained.  True when it was recognised. */
static bool canary_check(run *r, int plan)
{
    const char *fault = getenv("SEEDHUNT_TEST_CANARY_FAULT");       /* tests: after this many good checks, damage the table of targets */
    if (fault && r->canary_runs >= atoi(fault))
        for (int i = r->nreal; i < r->tg.n; i++) { r->tg.h160[i][19] ^= 1; r->tg.prog[i][19] ^= 1; }
    chunk *c = chunk_get(r);
    c->plan = &r->m->plan[plan].plan; c->canary = true; c->n = 1; c->kind = CK_SEED;
    c->prep[0] = r->canary_prep; c->ph[0] = r->canary_ph; c->unit[0] = 0;
    int before = atomic_load(&r->canary_ok);
    atomic_fetch_add(&r->outstanding, 1);
    if (r->o->ngpu && !atomic_load(&r->gpu_off)) {          /* the way of a candidate: the queue of the device, then a worker */
        pthread_mutex_lock(&r->qmu);
        q_push(&r->gin, c);
        pthread_cond_broadcast(&r->qcv);
        pthread_mutex_unlock(&r->qmu);
        for (double t0 = sh_now(); atomic_load(&r->outstanding) != 0 && sh_now() - t0 < 120 && g_sigint < 2;) { struct timespec ts = { 0, 2000000 }; nanosleep(&ts, NULL); }
    } else {
        sh_pbkdf2_finish(c->prep, c->seed, 1);
        post(r, c);
    }
    r->canary_runs++;
    return atomic_load(&r->canary_ok) > before;
}

static void canary_failed(run *r)
{
    note(r, stderr, "\n!! THE PIPELINE CHECK FAILED: a known phrase was sent through the search and its address was not recognised.\n"
                    "   Something between the device and the comparison of the addresses is broken (memory, the device, the program).\n"
                    "   The journal was NOT advanced: it stands at the last save, which was made after a good check%s.\n"
                    "   Run `seedhunt selftest`; if it passes, start again and see whether this comes back.\n", r->journal ? "" : " (no journal in this run)");
}

static void fmt_time(double s, char *out)
{
    if (s < 120) sprintf(out, "%.0f s", s);
    else if (s < 7200) sprintf(out, "%.1f min", s / 60);
    else if (s < 172800) sprintf(out, "%.1f h", s / 3600);
    else sprintf(out, "%.1f d", s / 86400);
}

/* ---------- the fixed report ----------
 * One frame: what a person wants to see at a glance, top to bottom: how fast, how much is done, how long it will take,
 * what is being tried right now.  The lines marked 1, 2, 3 are the ones a short window drops first. */
static void draw(run *r, double t, const char *state)
{
    const sh_run_opts *o = r->o;
    double seeds = (double)atomic_load(&r->seeds), cand = (double)atomic_load(&r->cand);
    double busy = (double)atomic_load(&r->gpu_busy_ns), wait = (double)atomic_load(&r->gpu_wait_ns);
    /* the speed now: over the readings of the last five seconds */
    int n = r->win_n < 64 ? r->win_n : 64, at = r->win_n % 64;
    r->win_t[at] = t; r->win_s[at] = seeds; r->win_b[at] = busy; r->win_w[at] = wait; r->win_n++;
    int old = at;
    for (int k = 1; k <= n; k++) { int j = (at - k + 64) % 64; if (t - r->win_t[j] > 5.0) break; old = j; }
    double dt = t - r->win_t[old], speed = dt > 0.2 ? (seeds - r->win_s[old]) / dt : seeds / (t - r->t0 > 0.2 ? t - r->t0 : 0.2);
    double db = busy - r->win_b[old], dw = wait - r->win_w[old], gpu = db + dw > 0 ? 100 * db / (db + dw) : 0;

    char desc[400] = "", el[32], a[48], b[48], c[48], shown[700] = "", text[SH_MAXTEXT + 1] = "";
    double upct = 0, pcov, worked;
    size_t ui;
    pthread_mutex_lock(&r->mu);
    ui = r->cur_ui; pcov = r->pcov; worked = r->secs_worked;
    if (ui < r->nu && r->cur_loaded) {
        double f = r->cur.ncand > 0 ? (double)r->cur_pos / (double)r->cur.ncand : 0;
        sh_unit_describe(r->m, &r->cur, desc, sizeof desc);
        upct = 100 * f;
        if (f > r->cur_f0) { pcov += r->cur.prob * (f - r->cur_f0); worked += r->cur.secs * (f - r->cur_f0); }
    }
    pthread_mutex_unlock(&r->mu);
    bool ready = atomic_load(&r->cov_ready);
    if (ready) pcov += r->cov_before;
    while (atomic_flag_test_and_set(&r->live_lock)) ;      /* held by a worker for the time of a short copy */
    if (r->live_set) { text[sh_phrase_text(&r->live_ph, text)] = 0; sh_show(shown, sizeof shown, r->live_pass, r->live_passlen); }
    bool pass = r->live_set && r->live_passlen > 0;
    atomic_flag_clear(&r->live_lock);

    double total = ready ? r->plan_prob : o->us->prob_total > 0 ? o->us->prob_total : 1, frac = pcov / total;
    /* how fast the plan really goes: the clock against the planned time of what this run has done */
    double wall = t - r->t0, pace = worked > 30 && wall > 30 ? wall / worked : 1;
    if (pace < 0.25) pace = 0.25;
    if (pace > 4) pace = 4;
    static const char *const goal[3] = { "half of the plan", "95% of the plan", "end of the plan" };
    static const double share[3] = { 0.5, 0.95, 1.0 };
    char bar[4 * 60 + 32];
    int cols = sh_ui_cols(), cells = cols >= 100 ? 50 : cols >= 70 ? 30 : 16;
    const char *dot = sh_ui_plain() ? "|" : "\xc2\xb7";

    sh_ui_begin();
    fmt_time(wall, el);
#define L "  " UI_D "%-18s" UI_0                           /* the label of a row */
    char gp[40];
    snprintf(gp, sizeof gp, o->ngpu == 1 ? "1 graphics card" : o->ngpu ? "%d graphics cards" : "no graphics card", o->ngpu);
    sh_ui_line(0, " " UI_B "seedhunt" UI_0 "  %s  %s  %d target%s  %s  %d thread%s, %s", o->label ? o->label : "", dot, r->nreal, r->nreal == 1 ? "" : "s", dot,
               r->nworkers, r->nworkers == 1 ? "" : "s", gp);
    sh_ui_rule(2);
    sh_ui_line(0, L "%s%s" UI_0, "state", strcmp(state, "searching") ? UI_Y : UI_G, state);
    if (r->t_before > 0) { char all[32]; fmt_time(r->t_before + wall, all); sh_ui_line(0, L UI_B "%s" UI_0 "   %s   %s since this start", "running for", all, dot, el); }
    else sh_ui_line(0, L UI_B "%s" UI_0, "running for", el);
    if (o->ngpu) sh_ui_line(0, L UI_B "%.0f" UI_0 " seed phrases a second   %s   graphics card busy %.0f%%", "speed", speed, dot, gpu);
    else sh_ui_line(0, L UI_B "%.0f" UI_0 " seed phrases a second   %s   processor only", "speed", speed, dot);
    sh_count(r->n_before + seeds, a); sh_count(seeds, b); sh_count(cand, c);
    sh_ui_line(0, L UI_B "%s" UI_0 " seed phrases   %s   %s since this start", "tried", a, dot, b);
    sh_ui_line(3, L "%s candidates looked at since this start (one in sixteen has a valid checksum)", "", c);
    sh_ui_line(1, " ");
    if (ready) {
        sh_ui_bar(bar, cells, frac);
        sh_ui_line(0, L "%s  " UI_B "%.2f%%" UI_0, "plan done", bar, 100 * frac);
        sh_ui_line(1, L "probability covered %.4f%% of the %.4f%% the plan holds", "", 100 * pcov, 100 * total);
        for (int k = 0; k < 3; k++) {
            char left[32];
            double rem = (r->goal_work[k] - worked) * pace;
            fmt_time(rem > 0 ? rem : 0, left);
            if (frac >= share[k] - 1e-12) sh_ui_line(k == 1 ? 0 : 1, L UI_G "reached" UI_0, goal[k]);
            else sh_ui_line(k == 1 ? 0 : 1, L "in " UI_B "%s" UI_0, goal[k], left);
        }
    } else {                                                /* the journal is being read against the whole plan */
        sh_ui_line(0, L UI_Y "counting what the journal already holds of the plan ..." UI_0, "plan done");
        sh_ui_line(1, L "the search goes on meanwhile; done units are skipped as before", "");
        for (int k = 0; k < 3; k++) sh_ui_line(k == 1 ? 0 : 1, L "...", goal[k]);
    }
    sh_ui_line(1, " ");
    sh_ui_line(1, L "%zu of %zu   %s   %.0f%% of it done", "unit", ui < r->nu ? ui + 1 : r->nu, r->nu, dot, upct);
    sh_ui_line(2, L "%s", "", desc);
    sh_ui_line(0, L "%s", "trying now", text);
    sh_ui_line(0, L "%s%s%s", "passphrase", pass ? "\"" : "", pass ? shown : "none", pass ? "\"" : "");
    sh_ui_rule(2);
    char sv[32] = "", ck[32] = "";
    if (r->t_saved > 0) fmt_time(t - r->t_saved, sv);
    if (r->t_canary > 0) fmt_time(t - r->t_canary, ck);
    if (o->state_path) sh_ui_line(2, "  " UI_D "journal %s, %s%s%s%s%s%s" UI_0, o->state_path, r->t_saved > 0 ? "saved " : "not saved yet", sv, r->t_saved > 0 ? " ago" : "",
                                  r->t_canary > 0 ? "   pipeline checked " : "", r->t_canary > 0 ? ck : "", r->t_canary > 0 ? " ago" : "");
#undef L
    pthread_mutex_lock(&r->nmu);
    if (r->last_note[0]) sh_ui_line(0, "  " UI_Y "%s" UI_0, r->last_note);
    pthread_mutex_unlock(&r->nmu);
    sh_ui_line(3, "  " UI_D "Ctrl+C stops cleanly; the same command takes the search up again" UI_0);
    sh_ui_end();
}

int sh_run(const sh_run_opts *o)
{
    run *r = sh_xcalloc(1, sizeof *r);
    r->o = o; r->m = o->m; r->us = o->us;
    r->nu = o->last_unit < o->us->n ? o->last_unit : o->us->n;
    r->cur_ui = o->first_unit;
    pthread_mutex_init(&r->mu, NULL);
    pthread_mutex_init(&r->qmu, NULL); pthread_cond_init(&r->qcv, NULL);
    pthread_mutex_init(&r->mk, NULL); pthread_mutex_init(&r->nmu, NULL);
    atomic_flag_clear(&r->live_lock);
    canary_setup(r);
    {   /* the key of this plan, and of this part of it */
        uint8_t b[40];
        memcpy(b, o->us->key, 32);
        uint32_t sh[2] = { o->shard_n, o->shard_i };
        memcpy(b + 32, sh, 8);
        sh_sha256(b, sizeof b, r->plankey);
        r->has_key = true;
    }
    if (o->found_path) {                                    /* a hit must have where to go, and one of an earlier run is not to be missed */
        int there = sh_appendable(o->found_path);
        if (!there) { fprintf(stderr, "cannot write %s, where a hit would go: name another file with --found\n", o->found_path); free(r); return SH_RUN_ERROR; }
        if (there == 2 && !o->quiet) printf("note: %s already holds what an earlier run found\n", o->found_path);
    }
    if (o->state_path) {
        bool busy;
        r->journal = sh_fopen_alone(o->state_path, &busy);
        if (!r->journal) {
            fprintf(stderr, busy ? "another run is using the journal %s: two runs on one journal would do the same work twice\n" : "cannot open the journal %s for writing\n",
                    o->state_path);
            free(r);
            return SH_RUN_ERROR;
        }
        journal_load(r, o->state_path);
        if (r->cut) fputc('\n', r->journal);                /* what is appended must not be glued to a line cut short */
    }
    if (r->p_have && !r->p_dirty) {                         /* the summary the last run of this plan left: nothing to count */
        r->cov_before = r->p_cov; r->plan_prob = r->p_plan > 0 ? r->p_plan : 1;
        for (int k = 0; k < 3; k++) r->goal_work[k] = r->p_goal[k];
        r->cov_cached = true;
        atomic_store(&r->cov_ready, true);
    } else {
        if (r->done_cap) { r->snap = sh_xmalloc(r->done_cap * sizeof *r->snap); memcpy(r->snap, r->done, r->done_cap * sizeof *r->snap); r->snap_cap = r->done_cap; }
        if (r->snap_cap || r->at_n || o->shard_n) r->cov_th_on = pthread_create(&r->cov_th, NULL, coverage_main, r) == 0;
        if (!r->cov_th_on) coverage(r);                     /* nothing to look up (or no thread): a quick sum */
    }
    g_sigint = 0;
    signal(SIGINT, on_sigint);
#ifdef SIGTERM
    signal(SIGTERM, on_sigint);
#endif
    r->t0 = sh_now();
    r->nworkers = o->threads;
    r->w = sh_xcalloc((size_t)r->nworkers, sizeof *r->w);
    static gpu_arg ga[8];
    for (int i = 0; i < o->ngpu; i++) { ga[i].r = r; ga[i].g = o->gpu[i]; ga[i].first = i == 0; r->gpu_items += sh_gpu_batch(o->gpu[i]); pthread_create(&r->gth[i], NULL, gpu_main, &ga[i]); }
    r->paused = true;                                       /* nothing is handed out until the first canary has passed */
    for (int i = 0; i < r->nworkers; i++) { r->w[i].r = r; r->w[i].ui = (size_t)-1; r->w[i].idle = true; pthread_create(&r->w[i].th, NULL, worker_main, &r->w[i]); }

    double last_ck = r->t0, last_rep = r->t0, rep_seeds = 0;
    int rc = SH_RUN_DONE;
    if (!o->no_canary) {                                    /* before anything is searched: the canary through every plan */
        bool good = true;
        for (int p = 0; p < r->m->nplan && good; p++) good = canary_check(r, p);
        if (!good) { canary_failed(r); atomic_store(&r->fatal, true); }
        else r->t_canary = sh_now();
    }
    if (o->ui && !o->quiet && sh_ui_possible()) { sh_ui_enter(o->ui == 2); r->live = sh_ui_active(); }
    double last_draw = 0;
    bool told_cov = false;
    resume(r);
    for (;;) {
        struct timespec ts = { 0, 50000000 };
        nanosleep(&ts, NULL);
        double t = sh_now();
        bool found = atomic_load(&r->found), fatal = atomic_load(&r->fatal);
        pthread_mutex_lock(&r->mu);
        bool exhausted = r->exhausted;
        size_t ui = r->cur_ui; sh_u128 pos = r->cur_pos;
        pthread_mutex_unlock(&r->mu);
        bool timeup = o->max_secs > 0 && t - r->t0 >= o->max_secs;
        if (!told_cov && atomic_load(&r->cov_ready) && !r->live) {
            told_cov = true;
            if ((r->cov_th_on || r->cov_cached) && !o->quiet) {
                char how[40];
                if (r->cov_cached) snprintf(how, sizeof how, "read from the journal"); else snprintf(how, sizeof how, "counted in %.0f s", r->cov_secs);
                printf("journal against the plan: %.2f%% of the plan was already done (%.4f%% of %.4f%%), %s\n",
                       100 * r->cov_before / r->plan_prob, 100 * r->cov_before, 100 * r->plan_prob, how);
            }
        }
        mark(r, true);
        if (timeup || g_sigint) { pthread_mutex_lock(&r->mk); r->mk_closed = true; pthread_mutex_unlock(&r->mk); }   /* what follows is the emptying of the pipeline */
        if (r->live && t - last_draw >= 0.1) { draw(r, t, g_sigint ? "stopping: finishing what is in flight" : "searching"); last_draw = t; }
        if (!o->quiet && !r->live && t - last_rep >= o->report_secs) {
            double seeds = (double)atomic_load(&r->seeds), gs = (double)atomic_load(&r->gpu_seeds);
            char desc[400] = "finishing", el[32];
            double upct = 0, pcov;
            double worked;
            pthread_mutex_lock(&r->mu);
            pcov = r->pcov; worked = r->secs_worked;
            if (ui < r->nu && r->cur_loaded && r->cur_ui == ui) {
                double f = (double)pos / (double)r->cur.ncand;
                sh_unit_describe(r->m, &r->cur, desc, sizeof desc);
                upct = 100.0 * f;
                if (f > r->cur_f0) { pcov += r->cur.prob * (f - r->cur_f0); worked += r->cur.secs * (f - r->cur_f0); }
            }
            pthread_mutex_unlock(&r->mu);
            bool ready = atomic_load(&r->cov_ready);
            fmt_time(r->t_before + t - r->t0, el);          /* all the runs of this journal */
            char line[512];
            char left[32];
            if (ready) fmt_time(r->goal_work[2] > worked ? r->goal_work[2] - worked : 0, left);   /* by the plan: the work it had left, less this run's */
            else snprintf(left, sizeof left, "(counting)");
            /* two lines: the numbers, then where the search is */
            char speed[40], tried[40], now_[40];
            sh_count((seeds - rep_seeds) / (t - last_rep), speed); sh_count(r->n_before + seeds, tried); sh_count(seeds, now_);
            char pc[24];
            if (ready) snprintf(pc, sizeof pc, "%.4f", 100 * (pcov + r->cov_before)); else snprintf(pc, sizeof pc, "?");
            snprintf(line, sizeof line, "[%s] %s seeds/s, GPU %.0f%% | seed phrases tried %s | P %s of %.2f%% | left %s", el, speed,
                     seeds > 0 ? 100 * gs / seeds : 0, tried, pc, 100 * (ready ? r->plan_prob : o->us->prob_total), left);
            sh_fit(line, SH_WIDTH);
            puts(line);
            int l = snprintf(line, sizeof line, "        in this run %s | unit %zu, %.0f%% done | ", now_, ui < r->nu ? ui + 1 : r->nu, upct);
            snprintf(line + l, sizeof line - (size_t)l, "%s", desc);
            sh_fit(line, SH_WIDTH);
            puts(line);
            fflush(stdout);
            last_rep = t; rep_seeds = seeds;
        }
        bool ck = r->journal && t - last_ck >= o->checkpoint_secs;
        if (found || fatal || exhausted || timeup || g_sigint || ck) {
            if (g_sigint == 1 && !o->quiet && !r->live) printf("\nstopping: finishing what is in flight (Ctrl+C again quits at once, from the last checkpoint)\n");
            if (r->live) draw(r, t, g_sigint ? "stopping: finishing what is in flight (Ctrl+C again quits at once)" : found ? "found" : ck ? "saving the journal" : "finishing");
            drain(r);
            if (g_sigint >= 2) { rc = SH_RUN_STOPPED; break; }
            found = atomic_load(&r->found); fatal = atomic_load(&r->fatal);
            if (!fatal && !found && !o->no_canary && !canary_check(r, r->canary_next++ % r->m->nplan)) {
                canary_failed(r);
                atomic_store(&r->fatal, true); fatal = true;
            } else if (!fatal && !found && !o->no_canary) r->t_canary = sh_now();
            if (!fatal) { pthread_mutex_lock(&r->mu); journal_save(r); pthread_mutex_unlock(&r->mu); if (r->journal && !r->unsaved) r->t_saved = sh_now(); }
            if (r->unsaved) {
                note(r, stderr, "\n!! cannot write the journal %s (is the disk full?): stopping. The work since the last save is not recorded.\n", o->state_path);
                fatal = true;
            }
            last_ck = sh_now();
            if (fatal) { rc = SH_RUN_ERROR; break; }
            if (found) { rc = SH_RUN_FOUND; break; }
            pthread_mutex_lock(&r->mu);
            exhausted = r->cur_ui >= r->nu;
            pthread_mutex_unlock(&r->mu);
            if (exhausted) { rc = SH_RUN_DONE; break; }
            if (timeup || g_sigint) { rc = SH_RUN_STOPPED; break; }
            resume(r);
        }
    }
    pthread_mutex_lock(&r->mu);
    r->stop = true;
    pthread_mutex_unlock(&r->mu);
    pthread_mutex_lock(&r->qmu);
    pthread_cond_broadcast(&r->qcv);
    pthread_mutex_unlock(&r->qmu);
    if (g_sigint < 2) {
        for (int i = 0; i < r->nworkers; i++) pthread_join(r->w[i].th, NULL);
        for (int i = 0; i < o->ngpu; i++) pthread_join(r->gth[i], NULL);
    }
    if (r->cov_th_on) {                                     /* a plan run to its end waits for the count; a stopped run does not */
        if (rc != SH_RUN_DONE) atomic_store(&r->cov_quit, true);
        pthread_join(r->cov_th, NULL);
    }
    free(r->snap); r->snap = NULL;
    if (r->journal) fclose(r->journal);
    if (r->live) {                                          /* back to the ordinary screen: what was to be said, then the summary */
        sh_ui_leave();
        r->live = false;
        if (r->notes) { fputs(r->notes, stdout); free(r->notes); r->notes = NULL; }
    }
    if (!o->quiet) {
        double t = sh_now() - r->t0, seeds = (double)atomic_load(&r->seeds), cand = (double)atomic_load(&r->cand);
        char el[32];
        fmt_time(t, el);
        char n1[40], n3[40], n4[40], all[32];
        sh_count(seeds, n1); sh_count(cand, n3); sh_count(r->n_before + seeds, n4);
        fmt_time(r->t_before + t, all);
        printf("%s after %s\n",
               rc == SH_RUN_FOUND ? "FOUND" : rc == SH_RUN_DONE ? (o->first_unit || r->nu < o->us->n ? "the chosen units are done, nothing found" : "all units of the plan done, nothing found") : rc == SH_RUN_STOPPED ? "stopped" : "error", el);
        /* a candidate is a phrase the model proposes; it is tried when its checksum fits: its addresses are derived and compared */
        printf("  seed phrases tried in this run: %.0f%s%s%s, %.0f a second\n", seeds, seeds >= 1e6 ? " (" : "", seeds >= 1e6 ? n1 : "", seeds >= 1e6 ? ")" : "", seeds / (t > 0 ? t : 1));
        printf("  candidates looked at: %.0f%s%s%s\n", cand, cand >= 1e6 ? " (" : "", cand >= 1e6 ? n3 : "", cand >= 1e6 ? ")" : "");
        if (r->n_before > 0) printf("  with the earlier runs of the journal: %s seed phrases tried in %s of search\n", n4, all);
        if (!told_cov && (r->cov_th_on || r->cov_cached) && atomic_load(&r->cov_ready))
            printf("  journal against the plan: %.2f%% of the plan was already done (%.4f%% of %.4f%%), %s\n",
                   100 * r->cov_before / r->plan_prob, 100 * r->cov_before, 100 * r->plan_prob, r->cov_cached ? "read from the journal" : "counted");
    }
    if (!o->quiet && g_sigint < 2 && r->t_all > 1) {       /* where the time went: the first place to look for a bottleneck */
        double busy = (double)atomic_load(&r->gpu_busy_ns), wait = (double)atomic_load(&r->gpu_wait_ns);
        char line[256];
        int l = 0;
        if (o->ngpu && busy + wait > 0) l = snprintf(line, sizeof line, "  GPU busy %.0f%%, waiting for phrases %.0f%% | ", 100 * busy / (busy + wait), 100 * wait / (busy + wait));
        snprintf(line + l, sizeof line - (size_t)l, "%sworkers: addresses %.0f%%, PBKDF2 %.0f%%, other %.0f%%", l ? "" : "  ", 100 * r->t_post / r->t_all,
                 100 * r->t_cpu / r->t_all, 100 * (r->t_all - r->t_post - r->t_cpu) / r->t_all);
        sh_fit(line, SH_WIDTH);
        puts(line);
    }
    if (o->stats) {
        sh_run_stats *st = o->stats;
        double t = sh_now() - r->t0, seeds = (double)atomic_load(&r->seeds), busy = (double)atomic_load(&r->gpu_busy_ns), wait = (double)atomic_load(&r->gpu_wait_ns);
        /* marks at the batches of the device when they span most of the measurement, else the marks of the clock */
        /* a stretch that saw too few chunks finished says little: then the figure is the whole run, emptying included */
        bool ticks = r->tk_n == 2 && r->tk_t[1] - r->tk_t[0] > 0.2 && r->tk_s[1] - r->tk_s[0] >= 8 * CHUNK;
        bool marked = r->mk_n == 2 && r->mk_s[1] - r->mk_s[0] >= 8 * CHUNK && (!ticks || r->mk_t[1] - r->mk_t[0] > 0.6 * (r->tk_t[1] - r->tk_t[0]));
        st->rate = marked ? (r->mk_s[1] - r->mk_s[0]) / (r->mk_t[1] - r->mk_t[0]) : ticks ? (r->tk_s[1] - r->tk_s[0]) / (r->tk_t[1] - r->tk_t[0]) : seeds / (t > 0 ? t : 1);
        st->gpu_busy = busy + wait > 0 ? busy / (busy + wait) : 0;
        st->addresses = r->t_all > 0 ? r->t_post / r->t_all : 0; st->cpu_pbkdf2 = r->t_all > 0 ? r->t_cpu / r->t_all : 0;
        st->interrupted = g_sigint != 0;
        st->gpu_faults = atomic_load(&r->gpu_faults);
    }
    signal(SIGINT, SIG_DFL);
    return rc;
}

/* ---------- the journal of a search, named after its first target ----------
 * seedhunt-<the first characters of the first target>.journal: every puzzle has its own, and the models of one puzzle share it. */
void sh_journal_name(const sh_model *m, char *out, size_t n)
{
    char tag[16];
    int l = 0;
    const char *a = m->targets.n ? m->targets.addr[0] : "";
    for (; *a && l < 8; a++) if ((*a >= '0' && *a <= '9') || (*a >= 'a' && *a <= 'z') || (*a >= 'A' && *a <= 'Z')) tag[l++] = *a;
    tag[l] = 0;
    snprintf(out, n, "seedhunt-%s.journal", l ? tag : "model");
}

/* ---------- where a search stands, from its journal ---------- */
bool sh_run_status(const sh_run_opts *o, sh_status *st)
{
    run *r = sh_xcalloc(1, sizeof *r);
    sh_run_opts quiet = *o;
    quiet.quiet = true;
    r->o = &quiet; r->m = o->m; r->us = o->us;
    memset(st, 0, sizeof *st);
    if (o->state_path) journal_load(r, o->state_path);
    st->journal_done = r->done_n; st->journal_partial = r->at_n;
    st->totals = r->totals; st->spent = r->t_before; st->tried = r->n_before;
    st->rule_prob = sh_xcalloc((size_t)o->m->nrule, sizeof *st->rule_prob); st->rule_done = sh_xcalloc((size_t)o->m->nrule, sizeof *st->rule_done);
    /* the share done of every unit, kept for the second sum: a unit is expanded (two hashes) once.  -1: a unit of another part */
    float *fd = sh_xmalloc((o->us->n + 1) * sizeof *fd);
    double *pd = NULL;                                      /* the few shares that are neither 0 nor 1, in full: (unit, share) */
    size_t npd = 0;
    for (size_t i = 0; i < o->us->n; i++) {
        sh_unit u;
        sh_unit_get(o->m, o->us, i, &u);
        fd[i] = -1;
        if (o->shard_n && id64(u.id) % o->shard_n != o->shard_i) continue;
        double f = unit_done(r, &u) ? 1 : 0;
        if (f < 1) { sh_u128 at = unit_at(r, &u); if (at > 0 && u.ncand > 0) { f = (double)at / (double)u.ncand; if (f > 1) f = 1; } }
        else st->units_done++;
        fd[i] = f >= 1 ? 1.0f : f > 0 ? 0.5f : 0.0f;
        if (f > 0 && f < 1) { pd = sh_xrealloc(pd, (npd + 1) * 2 * sizeof *pd); pd[2 * npd] = (double)i; pd[2 * npd + 1] = f; npd++; }
        st->units++; st->prob += u.prob; st->secs += u.secs; st->prob_done += f * u.prob; st->secs_done += f * u.secs;
        st->seeds += u.valid; st->seeds_done += f * u.valid;
        st->rule_prob[u.rule] += u.prob; st->rule_done[u.rule] += f * u.prob;
    }
    /* the search goes on in the order of the plan: when will what is done, plus what comes next, be half and 95% of it? */
    double cov = st->prob_done, work = 0;
    bool h = cov >= 0.5 * st->prob, n = cov >= 0.95 * st->prob;
    size_t q = 0;
    for (size_t i = 0; i < o->us->n && !(h && n); i++) {
        if (fd[i] < 0) continue;
        double f = fd[i];
        if (f > 0 && f < 1) { while (q < npd && pd[2 * q] < (double)i) q++; f = pd[2 * q + 1]; }
        const double up = o->us->u[i].prob, usecs = o->us->u[i].secs;     /* what sh_unit_get hands out: the plan's own figures */
        cov += (1 - f) * up; work += (1 - f) * usecs;
        if (!h && cov >= 0.5 * st->prob) { st->left50 = work; h = true; }
        if (!n && cov >= 0.95 * st->prob) { st->left95 = work; n = true; }
    }
    free(fd); free(pd);
    free(r->done); free(r->at); free(r);
    return true;
}

bool sh_journal_merge(const char *out, const char *const *in, int nin, size_t *done, size_t *partial)
{
    run *r = sh_xcalloc(1, sizeof *r);
    sh_run_opts quiet = { .quiet = true };
    r->o = &quiet;
    uint8_t (*ids)[16] = NULL;                              /* the full ids of the finished units, in the order they are met */
    size_t nids = 0, cap = 0;
    for (int k = 0; k < nin; k++) {
        FILE *f = fopen(in[k], "rb");
        char line[256];
        if (!f) { free(ids); return false; }
        while (fgets(line, sizeof line, f)) {
            char hex[40];
            uint8_t id[16];
            size_t l = strlen(line);
            if (!l || line[l - 1] != '\n' || line[0] != 'D') continue;
            if (!journal_id_fast(line, id)) {
                if (sscanf(line + 1, " %32s", hex) != 1 || strlen(hex) != 32) continue;
                for (int i = 0; i < 16; i++) { unsigned v = 0; sscanf(hex + 2 * i, "%2x", &v); id[i] = (uint8_t)v; }
            }
            if (done_has(r, id64(id))) continue;
            done_add(r, id64(id));
            if (nids == cap) ids = sh_xrealloc(ids, (cap = cap ? 2 * cap : 4096) * sizeof *ids);
            memcpy(ids[nids++], id, 16);
        }
        fclose(f);
        journal_load(r, in[k]);                             /* the partial units: the furthest point of each */
    }
    FILE *f = fopen(out, "wb");
    if (!f) { free(ids); free(r->done); free(r->at); free(r); return false; }
    char hex[33], num[48];
    for (size_t i = 0; i < nids; i++) { hex16(ids[i], hex); fprintf(f, "D %s\n", hex); }
    size_t np = 0;
    for (size_t i = 0; i < r->at_n; i++) {
        if (done_has(r, id64(r->at[i].id))) continue;       /* finished in another journal */
        hex16(r->at[i].id, hex); sh_u128_str(r->at[i].at, num);
        fprintf(f, "A %s %s\n", hex, num);
        np++;
    }
    if (r->totals) fprintf(f, "T %.0f %.0f %.0f\n", r->t_before, r->n_before, r->c_before);     /* the sum of the journals that had them */
    bool ok = fclose(f) == 0;
    *done = nids; *partial = np;
    free(ids); free(r->done); free(r->at); free(r);
    return ok;
}
