/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* run.h - the search: worker threads, the GPU queue, the journal of finished units, the report of a hit. */
#ifndef SH_RUN_H
#define SH_RUN_H

#include "gpu.h"
#include "model.h"

/* what a run measured: speed between two marks after the warm-up (see run.c), and where the time went */
typedef struct {
    double rate;                       /* seeds a second */
    double gpu_busy;                   /* share of their time the devices spent computing (the rest: waiting for phrases) */
    double addresses, cpu_pbkdf2;      /* shares of the workers' time */
    bool interrupted;                  /* Ctrl+C */
    int gpu_faults;
} sh_run_stats;

typedef struct {
    const sh_model *m;
    const sh_units *us;
    int threads;
    sh_gpu *gpu[8]; int ngpu;          /* OpenCL devices used together; 0 = CPU only */
    const char *state_path;            /* journal of the progress; NULL = none */
    const char *found_path;            /* where a hit is written (NULL: no file, as in the made-up search of a tuning) */
    double checkpoint_secs, report_secs, max_secs;
    size_t first_unit, last_unit;      /* [first, last) in the sorted order */
    bool quiet;
    sh_run_stats *stats;               /* when set: filled at the end */
    double warm_secs;                  /* the speed is measured from this many seconds after the start */
    unsigned shard_i, shard_n;         /* shard_n > 0: only the units whose id falls in part shard_i (0-based) of shard_n */
    bool low_priority;                 /* the workers run below normal priority: the machine stays usable */
    bool no_canary;                    /* skip the known phrase that is sent through the whole pipeline before every save */
    int ui;                            /* 0: a report line now and then; 1: the fixed report (ui.h) if the output is a terminal; 2: the same, ASCII only */
    const char *label;                 /* the name of the model, for the fixed report */
} sh_run_opts;

/* where a search stands according to its journal (nothing is run): totals of the plan, what is done, rule by rule */
typedef struct {
    size_t units, units_done;
    double prob, prob_done, secs, secs_done;
    double seeds, seeds_done;          /* seed phrases the plan tries, and those of the units done (by the plan, not counted one by one) */
    double *rule_prob, *rule_done;     /* by rule of the model: probability in the plan, probability done */
    size_t journal_done, journal_partial;
    bool totals; double spent, tried;  /* what the journal itself says: seconds of search and seed phrases tried, all its runs */
    double left50, left95;             /* planned time still to work before the plan has covered half and 95% of its probability (0: reached) */
} sh_status;
bool sh_run_status(const sh_run_opts *o, sh_status *st);
/* the name of the journal a model gets when none is given */
void sh_journal_name(const sh_model *m, char *out, size_t n);
/* writes to `out` one journal that holds the work of all the journals given; false when one cannot be read or written */
bool sh_journal_merge(const char *out, const char *const *in, int nin, size_t *done, size_t *partial);

enum { SH_RUN_DONE = 0, SH_RUN_FOUND = 10, SH_RUN_STOPPED = 2, SH_RUN_ERROR = 1 };
int sh_run(const sh_run_opts *o);

/* the hash160 of the plan's addresses for one phrase, by the reference route; prints them and returns true on a target */
/* rounds: brain wallets, SHA-256 applied that many times */
bool sh_check_phrase(FILE *out, int scheme, const char *text, const char *pass, size_t passlen, const sh_plan *pl, const sh_targets *tg, int rounds);

#endif
