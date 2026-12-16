/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* seedhunt - the passphrase a wallet hashes is not always the one that was typed.
 *
 * BIP39 hashes the NFKD form of the passphrase ("é" typed as one character is hashed as "e" and an accent).  Electrum
 * folds a passphrase before use: NFKD, lower case, no accents, single blanks and none between CJK characters.  Both
 * are done here as Python does them (the tables of unicode_data.h are asked of Python), so that a passphrase written in
 * a model as it was typed gives the seed the wallet made.  Bytes that are not UTF-8 are kept as they are. */
#ifndef SH_UNICODE_H
#define SH_UNICODE_H
#include <stddef.h>
#include <stdint.h>

#define SH_PASS_TYPED 256                    /* the longest passphrase taken, in bytes as typed */
#define SH_PASS_BYTES (SH_PASS_TYPED * 11)   /* ... and as hashed: no character grows more than eleven times */

/* out holds SH_PASS_BYTES; len is at most SH_PASS_TYPED.  The length of the result. */
size_t sh_nfkd(const uint8_t *in, size_t len, uint8_t *out);
size_t sh_electrum_fold(const uint8_t *in, size_t len, uint8_t *out);
#endif
