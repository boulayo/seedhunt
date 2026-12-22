/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* core.h - phrases, checksums, address plans, and the walk from a 64-byte seed to the addresses of a plan. */
#ifndef SH_CORE_H
#define SH_CORE_H

#include "sha512.h"
#include "unicode.h"
#include <stdio.h>
#include <time.h>

/* Windows: the program works in UTF-8.  Its arguments are taken from the wide command line (main.c), so a file name is
 * UTF-8 too and is opened through the wide interface; a name that is not valid UTF-8 is opened as the system gives it. */
#ifdef _WIN32
FILE *sh_fopen_utf8(const char *path, const char *mode);
int sh_remove_utf8(const char *path);
#define fopen sh_fopen_utf8
#define remove sh_remove_utf8
#endif
/* a file opened to be appended to by this process alone.  NULL: it cannot be written, or (*busy) another process holds it */
FILE *sh_fopen_alone(const char *path, bool *busy);
/* can the file be appended to?  0: no; 1: yes, and it is empty or not there (it is not made for the asking); 2: yes, and it holds something */
int sh_appendable(const char *path);

/* Memory that is there, or the program ends with a line that says how much was asked for: a plan of millions of units
 * takes hundreds of megabytes at a time, and a NULL carried on would stop the program a little later with no word of why.
 * A request for no bytes may give NULL. */
void *sh_xmalloc(size_t n);
void *sh_xcalloc(size_t n, size_t size);
void *sh_xrealloc(void *p, size_t n);

#define SH_MAXW 24                     /* longest phrase, in words */
#define SH_MAXTEXT (SH_MAXW * 35)      /* longest phrase text: 24 words of up to 34 bytes (Korean in NFKD) and the spaces */
#define SH_MAXNODES 96
#define SH_HARD 0x80000000u

/* SH_BRAIN: no word list rules, no PBKDF2, no paths: the SHA-256 of the phrase as typed (words, single spaces) is the private key.
 * SH_ELECTRUM2SW: an Electrum v2 seed of the segwit kind (version prefix 100).  SH_ELECTRUM1: a seed of Electrum 1.x (its own
 * list of 1626 words, three words a 32-bit number, 100000 rounds of SHA-256, keys by the old deterministic scheme). */
enum { SH_BIP39 = 0, SH_ELECTRUM2 = 1, SH_RAW = 2, SH_BRAIN = 3, SH_ELECTRUM2SW = 4, SH_ELECTRUM1 = 5, SH_NSCHEMES = 6 };
extern const char *const sh_scheme_name[SH_NSCHEMES];
static inline bool sh_is_el2(int s) { return s == 1 || s == 4; }       /* Electrum v2, either kind: salt, folding of the passphrase */

/* the word list of the model: english (the default), the other BIP39 lists, or electrum1.  Not thread-safe: set it before
 * anything else, once.  Indices are positions in the list; sh_word gives the form that is hashed (NFKD for BIP39). */
bool sh_set_wordlist(const char *name);
const char *sh_wordlist_name(void);
int sh_wordlist_id(void);                /* 0 english, 1.. the others, -1 electrum1 */
int sh_nwords(void);                     /* 2048, or 1626 for electrum1 */
/* the version prefix of an Electrum v2 seed: 1 standard (01), 2 segwit (100), 3 two-factor (101 or 102), 0 none */
int sh_electrum2_version(const char *text, size_t len);


typedef struct { uint16_t w[SH_MAXW]; uint8_t n; } sh_phrase;

const char *sh_word(int i);
int sh_word_index(const char *s);                        /* -1 when s is not a BIP39 word */
size_t sh_phrase_text(const sh_phrase *p, char *out);    /* words joined by single spaces; returns the length (no terminator) */
bool sh_phrase_parse(sh_phrase *p, const char *text);    /* false on an unknown word or a bad count */
/* the same, and what is wrong with the text in a few words for the person who typed it (the word that is not of the list) */
bool sh_phrase_parse_why(sh_phrase *p, const char *text, char *why, size_t cap);

/* BIP39 checksum (any length that is a multiple of 3 words, 3..24: one bit of checksum for every three words) */
bool sh_bip39_valid(const sh_phrase *p);
/* the checksum of 12 words from the two halves of the 128 entropy bits: returns the 4 bits the last word must end with */
unsigned sh_bip39_cs12(uint64_t hi, uint64_t lo);
/* Electrum v2 "standard" seed: HMAC-SHA512("Seed version", text) starts with byte 0x01 */

/* ---- address plan: a tree of BIP32 nodes; node 0 is the master ---- */
typedef struct { int16_t parent; uint32_t index; bool check, need_pub; } sh_node;
typedef struct { sh_node node[SH_MAXNODES]; int n, nkeys; char name[16]; } sh_plan;
/* text = paths separated by spaces, the last element may be a range: "m/44'/0'/0'/0/0-2 m/0/0-3 m" */
bool sh_plan_parse(sh_plan *pl, const char *text, char *err, size_t errcap);
void sh_plan_path(const sh_plan *pl, int node, char *out, size_t cap);

/* Kinds of target.  Addresses: 1... (P2PKH, compressed or uncompressed key), bc1q... with 20 bytes (P2WPKH), 3... (a script:
 * P2WPKH inside P2SH, or a multisig script, bare or inside P2WSH), bc1p... (Taproot, BIP 86: the key tweaked with no script),
 * bc1q... with 32 bytes (a multisig script in P2WSH), 0x... (Ethereum).  Keys: a public key or an extended public key (xpub,
 * ypub, zpub, tpub ...), matched by the key itself at the addresses of a plan (to look for the key of an account, the plan names the
 * account: m/44'/0'/0').  The same for Litecoin (L, M, ltc1), Dogecoin (D, A, 9)
 * and testnet (m, n, 2, tb1): only the encoding differs. */
enum { SH_P2PKH = 0, SH_P2WPKH = 1, SH_P2SH = 2, SH_P2TR = 3, SH_P2WSH = 4, SH_KEYC = 5, SH_KEYU = 6, SH_ETH = 7 };
/* Forms of one key that are compared with the targets: the hash160 of the compressed key, of the uncompressed key, of the
 * P2SH script around the first; the x of the Taproot output key; the Ethereum address; the hash of the multisig script with
 * the cosigners of the model, bare in P2SH, in P2WSH (32 bytes), in P2WSH inside P2SH. */
enum { SH_FORM_COMP = 0, SH_FORM_UNCOMP = 1, SH_FORM_P2SH = 2, SH_FORM_TAPROOT = 3, SH_FORM_ETH = 4, SH_FORM_MS_P2SH = 5, SH_FORM_MS_P2WSH = 6,
       SH_FORM_MS_P2SHWSH = 7, SH_NFORMS = 8 };
#define SH_HLEN 32                     /* the longest form */
static inline int sh_form_len(int form) { return form == SH_FORM_TAPROOT || form == SH_FORM_MS_P2WSH ? 32 : 20; }
#define SH_MAXCOSIGN 15
/* any number of targets; a hash table on the first bytes of the hash finds the ones that may match a derived key */
typedef struct {
    int n, cap;
    uint8_t (*h160)[20]; uint8_t (*prog)[32]; uint8_t *kind; char (*addr)[136];    /* h160: the first 20 bytes of prog */
    uint32_t *slot; uint32_t nslot;                       /* open addressing: target index + 1, 0 = empty; nslot is a power of two */
    bool any_p2pkh, any_p2sh, any_p2tr, any_eth, any_ms;  /* any_p2pkh: some target needs the uncompressed key */
    /* multisig: m of (1 + ms_nx) keys, sorted (BIP 67), the cosigners given as extended public keys at the level of the account;
     * their keys for an address are taken at the last two elements of its path (change / index), which must not be hardened */
    int ms_m, ms_nx;
    uint8_t ms_cc[SH_MAXCOSIGN][32], ms_key[SH_MAXCOSIGN][33];
    struct { uint32_t c, i; uint8_t key[SH_MAXCOSIGN][33]; } *ms_at; int ms_nat;   /* the cosigners' keys, by (change, index) */
} sh_targets;
void sh_targets_free(sh_targets *t);
/* the first target at or after `from` that the form f of a key matches, or -1 (call again with the result + 1 for the next) */
int sh_targets_find(const sh_targets *t, const uint8_t *h, int form, int from);
/* prints bytes the way a model file writes them: printable text as it is, " and \ escaped, control bytes as \xHH */
void sh_show(char *out, size_t cap, const uint8_t *in, size_t len);
/* an address, a public key in hexadecimal or an extended public key; false when it is none of them */
bool sh_targets_add(sh_targets *t, const char *address);
/* ... of a list A,B,C; on failure err names the one that was refused */
bool sh_targets_add_list(sh_targets *t, const char *list, char *err, size_t errcap);
/* a target given by its 20-byte hash and kind (no address text) */
void sh_targets_add_hash(sh_targets *t, const uint8_t h[20], int kind);
/* the same for any kind, with the whole program (32 bytes for Taproot and P2WSH) and the text to show */
void sh_targets_add_prog(sh_targets *t, const uint8_t *prog, int kind, const char *text);
/* multisig: m of the keys of the seed and of the cosigners (extended public keys); false on a bad key or count */
bool sh_targets_multisig(sh_targets *t, int m, const char *const *xpubs, int nx, char *err, size_t errcap);
/* works out the cosigners' keys for every address of a plan (call before the search, for every plan) */
bool sh_targets_multisig_plan(sh_targets *t, const sh_plan *pl, char *err, size_t errcap);
/* copies the multisig settings and the cosigners' keys */
void sh_targets_copy_multisig(sh_targets *dst, const sh_targets *src);
/* the text of each form of one key, for `check` (empty when the form does not apply) */
void sh_form_text(int form, const uint8_t *h, char *out, size_t cap);

typedef struct { int lane, node, target, form; bool compressed; uint8_t priv[32]; } sh_hit;
/* seeds[l] = the 64-byte BIP32 seed of lane l as 8 big-endian words; n <= 8 lanes are used.
 * Returns the number of hits written (addresses of the plan equal to a target). */
int sh_derive_check_x8(const uint64_t seeds[SH_LANES][8], int n, const sh_plan *pl, const sh_targets *tg, sh_hit *hits, int maxhits);

/* keys given directly (a brain wallet): the addresses of each key, compressed and uncompressed, against the targets.  node is 0 in the hits. */
int sh_direct_check_x8(const uint8_t keys[SH_LANES][32], int n, const sh_targets *tg, sh_hit *hits, int maxhits);
/* the same for one key by the second route (affine points, byte-oriented hashes) */
void sh_direct_reference(const uint8_t priv[32], uint8_t h[SH_NFORMS][SH_HLEN]);
/* Electrum 1.x: the stretched secret of a phrase of the electrum1 list (12 words) */
void sh_electrum1_secexp(const sh_phrase *p, uint8_t secexp[32]);
/* the same by the second route (one-shot hashes) */
void sh_electrum1_secexp_ref(const sh_phrase *p, uint8_t secexp[32]);
/* the keys of a secret at the addresses of a plan, read as m/<change>/<index> (other nodes are left out): against the targets */
int sh_electrum1_check(const uint8_t secexp[32], const sh_plan *pl, const sh_targets *tg, sh_hit *hits, int maxhits);
/* the same by the reference route: the forms and private keys of every such node */
void sh_electrum1_reference(const uint8_t secexp[32], const sh_plan *pl, const sh_targets *tg, uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], uint8_t priv[SH_MAXNODES][32]);

/* reference walk, one seed, no lanes and no batches: fills addr[node][0 = compressed, 1 = uncompressed] for the nodes to check.
 * Used by the `check` command and to confirm every hit by a second route. */
/* tg: for the multisig forms (their cosigners); NULL leaves them out */
void sh_derive_reference(const uint8_t seed[64], const sh_plan *pl, const sh_targets *tg, uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], uint8_t priv[SH_MAXNODES][32]);
/* does the hash of form f match a target of kind k? */
static inline bool sh_form_fits(int form, int kind)
{
    switch (kind) {
    case SH_P2PKH: return form == SH_FORM_COMP || form == SH_FORM_UNCOMP;
    case SH_P2WPKH: case SH_KEYC: return form == SH_FORM_COMP;
    case SH_KEYU: return form == SH_FORM_UNCOMP;
    case SH_P2SH: return form == SH_FORM_P2SH || form == SH_FORM_MS_P2SH || form == SH_FORM_MS_P2SHWSH;
    case SH_P2TR: return form == SH_FORM_TAPROOT;
    case SH_P2WSH: return form == SH_FORM_MS_P2WSH;
    case SH_ETH: return form == SH_FORM_ETH;
    }
    return false;
}

/* the full chain for one phrase: text -> PBKDF2 (scalar) -> seed bytes */
void sh_seed_from_text(int scheme, const char *text, size_t len, const uint8_t *pass, size_t passlen, uint8_t seed[64]);
const char *sh_salt_prefix(int scheme);
/* the passphrase as the scheme hashes it: its NFKD form for BIP39, folded as Electrum folds it for an Electrum seed.
 * len is at most SH_PASS_TYPED, out holds SH_PASS_BYTES; the length of the result. */
size_t sh_pass_hashed(int scheme, const uint8_t *pass, size_t len, uint8_t *out);

/* the ending of a word that counts n things: "1 unit", "2 units" */
#define S(n) ((n) == 1 ? "" : "s")

/* seconds on a clock that only goes forward */
static inline double sh_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + 1e-9 * (double)ts.tv_nsec;
}

/* every line the program prints fits in this many characters */
extern int sh_width;                   /* 110 unless --width says otherwise */
#define SH_WIDTH ((size_t)sh_width)
/* cuts s to at most width characters, ending it with "..." when something was cut */
static inline void sh_fit(char *s, size_t width)
{
    size_t chars = 0, cut = 0;                              /* characters, not bytes: a word may be in any script */
    for (size_t i = 0; s[i]; i++) {
        if (((unsigned char)s[i] & 0xC0) == 0x80) continue;
        if (chars == width - 3) cut = i;
        if (++chars > width) { s[cut] = s[cut + 1] = s[cut + 2] = '.'; s[cut + 3] = 0; return; }
    }
}

/* A share in percent with `dec` decimals, at least `width` characters wide.  One that is not zero but too small to show a
 * digit that way is written 3.21e-07: a small probability must not read as none.  out: room for 32 characters. */
static inline const char *sh_percent(char *out, double v, int width, int dec)
{
    double least = 0.5;
    for (int i = 0; i < dec; i++) least /= 10;
    if (v > 0 && v < least) snprintf(out, 32, "%*.2e", width, v); else snprintf(out, 32, "%*.*f", width, dec, v);
    return out;
}

/* a count for people: every digit below a million, scientific notation from there on (3.142e10), whatever the size */
static inline void sh_count(double v, char *out)
{
    if (!(v >= 1e6)) { sprintf(out, "%.0f", v < 0 ? 0 : v); return; }
    int e = 0;
    double m = v;
    while (m >= 10) { m /= 10; e++; }
    if (m >= 9.9995) { m = 1; e++; }                        /* 9.9996e9 is written 1.000e10, not 10.000e9 */
    sprintf(out, "%.3fe%d", m, e);
}

void sh_core_init(void);
/* before deriving keys by the million (run, tune, bench): picks the table size of the 8-lane k*G that is fastest here */
void sh_core_bulk(void);
/* switch the 8-lane k*G (AVX-512 IFMA) on or off; returns the previous setting.  It is on after sh_core_init when the CPU has it. */
bool sh_core_ec8(bool on);
/* true when the 8-lane k*G can be used: the CPU has AVX-512 IFMA and the table is built.  The functions of ecmul8.h are not to
 * be called from elsewhere: that file is compiled for AVX-512 and may use it in any of its functions. */
bool sh_core_ec8_ready(void);
/* the same switch for the 16-lane hash160 (AVX-512) */
bool sh_core_hash16(bool on);
/* compares the 16-lane hash160 with the one-at-a-time one; true when they agree (or the CPU has no AVX-512) */
bool sh_hash16_check(void);

#endif
