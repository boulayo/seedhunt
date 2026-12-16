/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* weakgen.h - entropy as weak generators make it: a number (a seed, a counter) in, the bytes of an entropy out.
 *
 * These are the families too large for a list and not describable digit by digit: a pseudo-random generator started
 * from a 32-bit seed has four billion outputs, each one looking random.  A `generator` line of a model names one of
 * these functions and a range of numbers. */
#ifndef SH_WEAKGEN_H
#define SH_WEAKGEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* the generators, by number; -1 when the name is unknown */
int sh_gen_find(const char *name);
int sh_gen_count(void);
const char *sh_gen_name(int g);
const char *sh_gen_about(int g);          /* one line: what it reproduces */
uint64_t sh_gen_last(int g);              /* the largest number the generator takes */
bool sh_gen_takes(int g, int nbytes);     /* can it make an entropy of this many bytes (16..32)? */
/* the entropy number `index` of generator g: nbytes bytes */
void sh_gen_entropy(int g, uint64_t index, uint8_t *out, int nbytes);
/* known answers of every generator; false when one is wrong */
bool sh_gen_selfcheck(void);
void sh_md5(const uint8_t *msg, size_t len, uint8_t out[16]);

#endif
