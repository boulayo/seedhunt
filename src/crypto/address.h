/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* address.h - the text formats of Bitcoin: Base58Check (P2PKH addresses, WIF private keys), bech32 and bech32m (BIP173, BIP350) and
 * the SegWit addresses built on them.
 *
 * Every function that takes text accepts hostile input: a NULL or over-long string, characters outside the alphabet, mixed case, a
 * wrong checksum and so on are reported by the return value and never read or write outside the buffers. Functions that write
 * text take the size of the buffer and return an error instead of truncating. Thread-safe, no allocation. */
#ifndef SH_CRYPTO_ADDRESS_H
#define SH_CRYPTO_ADDRESS_H

#include "defs.h"

/* ---- Base58Check ---- */

/* the largest payload (without the four checksum bytes) that Base58Check encoding and decoding handle */
#define SH_BASE58CHECK_MAX_PAYLOAD 96
/* a buffer that holds the text of any Base58Check string of at most that payload, with the terminating NUL */
#define SH_BASE58CHECK_MAX_TEXT 140

/* Decodes a Base58Check string and verifies its checksum. Writes the payload (without the checksum) to out, which holds outcap
 * bytes, and returns its length (0 to SH_BASE58CHECK_MAX_PAYLOAD). Returns -1 when the text is not valid: a NULL pointer, a character
 * outside the alphabet (this includes spaces), a bad checksum, a payload longer than SH_BASE58CHECK_MAX_PAYLOAD or than outcap. */
int sh_base58check_decode(const char *s, uint8_t *out, size_t outcap);
/* Encodes payload (len <= SH_BASE58CHECK_MAX_PAYLOAD bytes) with its checksum. Writes the NUL-terminated text to out, which holds
 * outcap bytes, and returns its length; returns -1 and writes an empty string if len is too large or the text does not fit. */
int sh_base58check_encode(const uint8_t *payload, size_t len, char *out, size_t outcap);

/* ---- SegWit addresses (BIP141, BIP173, BIP350) ---- */

/* Builds the address of a witness program: witness version 0 to 16, program of 2 to 40 bytes (20 or 32 for version 0), with the
 * bech32 checksum for version 0 and bech32m for the others. Writes the NUL-terminated text to out (outcap bytes) and returns its length,
 * or returns -1 and writes an empty string. */
int sh_segwit_address_encode(char *out, size_t outcap, const char *hrp, unsigned witver, const uint8_t *prog, size_t proglen);
/* Parses a SegWit address whose human-readable part is hrp (compared without regard to case, "bc" for the main network). Stores the
 * version in *witver and the program in prog, which holds *proglen bytes on entry (40 always suffice) and *proglen is the program length on
 * return. Rejects what the standards reject: the wrong checksum variant for the version, a program of the wrong size, padding that
 * is not zero, mixed case. Returns false and stores nothing on error. */
bool sh_segwit_address_decode(const char *hrp, const char *addr, unsigned *witver, uint8_t *prog, size_t *proglen);

/* ---- Bitcoin addresses and keys ---- */

/* The P2PKH address of a hash160; the buffer must hold SH_P2PKH_ADDRESS_BUF bytes. Returns false only if outcap is smaller. */
#define SH_P2PKH_ADDRESS_BUF 36
bool sh_hash160_to_address(const uint8_t h160[20], char *out, size_t outcap);
/* The P2WPKH address of a hash160 for the human-readable part hrp ("bc" or "tb"); returns the length of the text or -1. */
int sh_hash160_to_segwit_address(const char *hrp, const uint8_t h160[20], char *out, size_t outcap);
/* Wallet Import Format of a private key: version 0x80, the 32 bytes, and 0x01 when the public key is compressed. The buffer must hold
 * SH_WIF_BUF bytes. Returns false only if outcap is smaller. */
#define SH_WIF_BUF 53
bool sh_privkey_to_wif(const uint8_t key_be[32], bool compressed, char *out, size_t outcap);

#endif
