/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* core.c - see core.h. */
#include "core.h"
#include "ui.h"
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#undef fopen
#undef remove
static wchar_t *wide_of(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (n <= 0) return NULL;
    wchar_t *w = malloc((size_t)n * sizeof *w);
    if (w && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0) { free(w); w = NULL; }
    return w;
}

FILE *sh_fopen_utf8(const char *path, const char *mode)
{
    wchar_t *wp = wide_of(path), *wm = wide_of(mode);
    FILE *f = wp && wm ? _wfopen(wp, wm) : fopen(path, mode);
    free(wp); free(wm);
    return f;
}

int sh_remove_utf8(const char *path)
{
    wchar_t *wp = wide_of(path);
    int rc = wp ? _wremove(wp) : remove(path);
    free(wp);
    return rc;
}
#define fopen sh_fopen_utf8
#define remove sh_remove_utf8
#endif
#ifdef _WIN32
#include <share.h>
FILE *sh_fopen_alone(const char *path, bool *busy)
{
    wchar_t *wp = wide_of(path);
    FILE *f = wp ? _wfsopen(wp, L"ab", _SH_DENYWR) : _fsopen(path, "ab", _SH_DENYWR);
    *busy = !f && GetLastError() == ERROR_SHARING_VIOLATION;
    free(wp);
    return f;
}
#else
#include <errno.h>
#include <sys/file.h>
FILE *sh_fopen_alone(const char *path, bool *busy)
{
    FILE *f = fopen(path, "ab");
    *busy = f && flock(fileno(f), LOCK_EX | LOCK_NB) && errno == EWOULDBLOCK;
    if (*busy) { fclose(f); f = NULL; }
    return f;
}
#endif
static void no_memory(size_t n)
{
    char amount[48];
    if (n >= 1048576) snprintf(amount, sizeof amount, "%.0f MB", (double)n / 1048576.0); else snprintf(amount, sizeof amount, "%zu bytes", n);
    sh_ui_leave();                                          /* the fixed report gives the screen back first: the line must stay on it */
    fprintf(stderr, "out of memory (%s more were asked for): a smaller plan needs less, see --max-units and --horizon\n", amount);
    exit(1);
}

void *sh_xmalloc(size_t n)
{
    void *p = malloc(n);
    if (!p && n) no_memory(n);
    return p;
}

void *sh_xcalloc(size_t n, size_t size)
{
    void *p = calloc(n, size);
    if (!p && n && size) no_memory(size && n > (size_t)-1 / size ? (size_t)-1 : n * size);
    return p;
}

void *sh_xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n);
    if (!q && n) no_memory(n);
    return q;
}

int sh_appendable(const char *path)
{
    FILE *f = fopen(path, "ab");
    if (!f) return 0;
    bool empty = fseek(f, 0, SEEK_END) == 0 && ftell(f) == 0;
    fclose(f);
    if (empty) remove(path);
    return empty ? 1 : 2;
}

#include "wordlist.h"
#include "wordlists_more.h"
#include "ecmul8.h"
#include "hash16.h"
#include "crypto/address.h"
#include "crypto/cpu.h"
#include "crypto/ec.h"
#include "crypto/hash.h"
#include "crypto/u256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__)
#include <immintrin.h>
#endif

const char *const sh_scheme_name[SH_NSCHEMES] = { "bip39", "electrum2", "raw", "brain", "electrum2-segwit", "electrum1" };
static uint8_t g_wlen[2048];
static const char *g_word[2048];                          /* the list in use: the form that is hashed */
static const char *const *g_alt;                          /* its other written form (NFC), or NULL */
static int g_nw = 2048, g_lang = 0;                       /* g_lang: 0 english, 1.. the others, -1 electrum1 */
static uint64_t g_master_ist[8], g_master_ost[8];
int sh_width = 110;
static bool g_shani, g_ec8, g_h16;                         /* SHA extensions; 8-lane k*G with AVX-512 IFMA; 16-lane hash160 */
static bool g_ec8_cpu;                                     /* the processor has what ecmul8.c is built for: nothing of that file is entered otherwise */

void sh_core_init(void)
{
    for (int i = 0; i < 2048; i++) { g_word[i] = sh_wordlist[i]; g_wlen[i] = (uint8_t)strlen(sh_wordlist[i]); }
    sh_hmac_key_states((const uint8_t *)"Bitcoin seed", 12, g_master_ist, g_master_ost);
#if defined(__x86_64__)
    __builtin_cpu_init();
    unsigned a, b, c, d;
    __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(7), "c"(0));
    g_shani = (b >> 29) & 1;
#endif
    sh_ec_init();
    g_ec8_cpu = sh_cpu_has_ifma();           /* asked here: ecmul8.c is built for AVX-512, and its code may use it anywhere */
    g_ec8 = g_ec8_cpu && sh_ecmul8_init(SH_ECMUL8_QUICK);
    g_h16 = sh_hash16_available();
}

bool sh_core_ec8_ready(void) { return g_ec8_cpu && sh_ecmul8_available(); }
void sh_core_bulk(void)
{
    static bool chosen;
    if (g_ec8 && !chosen) g_ec8 = sh_ecmul8_fastest();
    chosen = true;
}
bool sh_core_ec8(bool on) { bool was = g_ec8; g_ec8 = on && sh_core_ec8_ready(); return was; }
bool sh_core_hash16(bool on) { bool was = g_h16; g_h16 = on && sh_hash16_available(); return was; }

const char *sh_word(int i) { return g_word[i]; }

bool sh_set_wordlist(const char *name)
{
    if (!strcmp(name, "english")) { for (int i = 0; i < 2048; i++) g_word[i] = sh_wordlist[i]; g_alt = NULL; g_nw = 2048; g_lang = 0; }
    else if (!strcmp(name, "electrum1")) { for (int i = 0; i < 1626; i++) g_word[i] = sh_electrum1_words[i]; g_alt = NULL; g_nw = 1626; g_lang = -1; }
    else {
        int l = -1;
        for (int i = 0; i < SH_NLANG; i++) if (!strcmp(name, sh_lang_name[i])) l = i;
        if (l < 0) return false;
        for (int i = 0; i < 2048; i++) g_word[i] = sh_lang_nfkd[l][i];
        g_alt = sh_lang_nfc[l]; g_nw = 2048; g_lang = l + 1;
    }
    for (int i = 0; i < g_nw; i++) g_wlen[i] = (uint8_t)strlen(g_word[i]);
    return true;
}
const char *sh_wordlist_name(void) { return g_lang == 0 ? "english" : g_lang < 0 ? "electrum1" : sh_lang_name[g_lang - 1]; }
int sh_wordlist_id(void) { return g_lang; }
int sh_nwords(void) { return g_nw; }

int sh_word_index(const char *s)
{
    if (g_lang == 0) {                                      /* the English list is sorted */
        int lo = 0, hi = 2047;
        while (lo <= hi) {
            int mid = (lo + hi) / 2, c = strcmp(s, sh_wordlist[mid]);
            if (!c) return mid;
            if (c < 0) hi = mid - 1; else lo = mid + 1;
        }
        return -1;
    }
    for (int i = 0; i < g_nw; i++) if (!strcmp(s, g_word[i]) || (g_alt && !strcmp(s, g_alt[i]))) return i;     /* NFKD or NFC */
    return -1;
}

size_t sh_phrase_text(const sh_phrase *p, char *out)
{
    size_t n = 0;
    for (int i = 0; i < p->n; i++) {
        if (i) out[n++] = ' ';
        memcpy(out + n, g_word[p->w[i]], g_wlen[p->w[i]]);
        n += g_wlen[p->w[i]];
    }
    return n;
}

bool sh_phrase_parse_why(sh_phrase *p, const char *text, char *why, size_t cap)
{
    char buf[64];
    p->n = 0;
    if (why && cap) why[0] = 0;
    while (*text) {
        while (*text == ' ' || *text == '\t' || *text == '\n' || *text == '\r') text++;
        if (!*text) break;
        size_t l = 0;
        while (text[l] && text[l] != ' ' && text[l] != '\t' && text[l] != '\n' && text[l] != '\r') l++;
        if (p->n >= SH_MAXW) { if (why) snprintf(why, cap, "the phrase has more than %d words", SH_MAXW); return false; }
        int w = -1;
        if (l < sizeof buf) {
            for (size_t i = 0; i < l; i++) buf[i] = (char)(text[i] >= 'A' && text[i] <= 'Z' ? text[i] + 32 : text[i]);
            buf[l] = 0;
            w = sh_word_index(buf);
        }
        if (w < 0) {                                         /* the word and its place: a slip of the hand is found at once */
            size_t shown = l;
            if (shown > 40) { shown = 40; while (shown && ((unsigned char)text[shown] & 0xC0) == 0x80) shown--; }      /* whole characters */
            if (why) snprintf(why, cap, "word %d of the phrase, \"%.*s\", is not in the %s list", p->n + 1, (int)shown, text, sh_wordlist_name());
            return false;
        }
        p->w[p->n++] = (uint16_t)w;
        text += l;
    }
    if (!p->n && why) snprintf(why, cap, "the phrase has no word");
    return p->n > 0;
}

bool sh_phrase_parse(sh_phrase *p, const char *text) { return sh_phrase_parse_why(p, text, NULL, 0); }

/* ---- SHA-256 of one short block (the entropy of a phrase) ---- */
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

#if defined(__x86_64__)
/* first word of SHA-256(block) from the IV, with the SHA instructions */
__attribute__((target("sha,sse4.1,ssse3")))
static uint32_t sha256_first_word_ni(const uint32_t w[16])
{
    __m128i s0 = _mm_set_epi32((int)0x6a09e667, (int)0xbb67ae85, (int)0x510e527f, (int)0x9b05688c);   /* ABEF */
    __m128i s1 = _mm_set_epi32((int)0x3c6ef372, (int)0xa54ff53a, (int)0x1f83d9ab, (int)0x5be0cd19);   /* CDGH */
    __m128i m[4], t;
    for (int i = 0; i < 4; i++) m[i] = _mm_loadu_si128((const __m128i *)(w + 4 * i));
    for (int r = 0; r < 16; r++) {
        __m128i cur = m[r & 3];
        t = _mm_add_epi32(cur, _mm_loadu_si128((const __m128i *)(K256 + 4 * r)));
        s1 = _mm_sha256rnds2_epu32(s1, s0, t);
        s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(t, 0x0E));
        if (r < 12) {                                 /* next four schedule words */
            __m128i a = _mm_sha256msg1_epu32(m[r & 3], m[(r + 1) & 3]);
            a = _mm_add_epi32(a, _mm_alignr_epi8(m[(r + 3) & 3], m[(r + 2) & 3], 4));
            m[r & 3] = _mm_sha256msg2_epu32(a, m[(r + 3) & 3]);
        }
    }
    /* s0 = ABEF: A is its top lane */
    return (uint32_t)_mm_extract_epi32(s0, 3) + 0x6a09e667u;
}
#endif

#if defined(__x86_64__)
/* Electrum 1.x: rounds 2..100000 of the stretching, h = SHA-256(h || seed words): two compressions a round, with the SHA
 * instructions and everything kept in registers */
#define NI_ROUNDS(s0, s1, m) \
    for (int r = 0; r < 16; r++) { \
        __m128i t = _mm_add_epi32(m[r & 3], _mm_loadu_si128((const __m128i *)(K256 + 4 * r))); \
        s1 = _mm_sha256rnds2_epu32(s1, s0, t); \
        s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(t, 0x0E)); \
        if (r < 12) { \
            __m128i a = _mm_sha256msg1_epu32(m[r & 3], m[(r + 1) & 3]); \
            a = _mm_add_epi32(a, _mm_alignr_epi8(m[(r + 3) & 3], m[(r + 2) & 3], 4)); \
            m[r & 3] = _mm_sha256msg2_epu32(a, m[(r + 3) & 3]); \
        } \
    }
__attribute__((target("sha,sse4.1,ssse3")))
static void electrum1_rounds_ni_reg(uint32_t h[8], const uint32_t sw[8])
{
    const __m128i iv0 = _mm_set_epi32((int)0x6a09e667, (int)0xbb67ae85, (int)0x510e527f, (int)0x9b05688c);   /* ABEF */
    const __m128i iv1 = _mm_set_epi32((int)0x3c6ef372, (int)0xa54ff53a, (int)0x1f83d9ab, (int)0x5be0cd19);   /* CDGH */
    const __m128i p0 = _mm_set_epi32(0, 0, 0, (int)0x80000000u), p3 = _mm_set_epi32(512, 0, 0, 0), z = _mm_setzero_si128();
    __m128i xa = _mm_loadu_si128((const __m128i *)h), xb = _mm_loadu_si128((const __m128i *)(h + 4));   /* A B C D, E F G H: message words 0..7 */
    const __m128i xs2 = _mm_loadu_si128((const __m128i *)sw), xs3 = _mm_loadu_si128((const __m128i *)(sw + 4));
    for (int round = 1; round < 100000; round++) {
        __m128i x0 = iv0, x1 = iv1, m[4] = { xa, xb, xs2, xs3 };
        NI_ROUNDS(x0, x1, m)
        x0 = _mm_add_epi32(x0, iv0); x1 = _mm_add_epi32(x1, iv1);
        const __m128i c0 = x0, c1 = x1;
        m[0] = p0; m[1] = z; m[2] = z; m[3] = p3;            /* the padding block */
        NI_ROUNDS(x0, x1, m)
        x0 = _mm_add_epi32(x0, c0); x1 = _mm_add_epi32(x1, c1);
        /* ABEF, CDGH -> the words A B C D and E F G H in lanes 0..3 */
        xa = _mm_shuffle_epi32(_mm_unpackhi_epi64(x1, x0), 0x1B);
        xb = _mm_shuffle_epi32(_mm_unpacklo_epi64(x1, x0), 0x1B);
    }
    _mm_storeu_si128((__m128i *)h, xa); _mm_storeu_si128((__m128i *)(h + 4), xb);
}
#endif

static uint32_t sha256_first_word(const uint32_t w[16])
{
#if defined(__x86_64__)
    if (g_shani) return sha256_first_word_ni(w);
#endif
    uint32_t st[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    sh_sha256_compress(st, w);
    return st[0];
}

unsigned sh_bip39_cs12(uint64_t hi, uint64_t lo)
{
    uint32_t w[16] = { (uint32_t)(hi >> 32), (uint32_t)hi, (uint32_t)(lo >> 32), (uint32_t)lo, 0x80000000u };
    w[15] = 128;
    return sha256_first_word(w) >> 28;
}

bool sh_bip39_valid(const sh_phrase *p)
{
    int n = p->n;
    if (n < 3 || n > 24 || n % 3) return false;            /* 12 to 24 words by the standard; 3, 6 and 9 as some tools make them */
    if (n == 12) {
        unsigned __int128 e = 0;
        for (int i = 0; i < 11; i++) e = e << 11 | p->w[i];
        e = e << 7 | (p->w[11] >> 4);
        return sh_bip39_cs12((uint64_t)(e >> 64), (uint64_t)e) == (unsigned)(p->w[11] & 15);
    }
    int cs = n / 3, ent = 11 * n - cs;                    /* bits */
    uint8_t bits[33] = {0};
    for (int i = 0; i < n; i++)
        for (int b = 0; b < 11; b++)
            if (p->w[i] >> (10 - b) & 1) bits[(i * 11 + b) >> 3] |= (uint8_t)(0x80 >> ((i * 11 + b) & 7));
    uint32_t w[16] = {0};
    for (int i = 0; i < ent / 8; i++) w[i >> 2] |= (uint32_t)bits[i] << (24 - 8 * (i & 3));
    w[ent / 32] |= 0x80000000u >> (ent % 32);             /* ent is a multiple of 32: the pad starts a word */
    w[15] = (uint32_t)ent;
    unsigned got = sha256_first_word(w) >> (32 - cs);
    unsigned want = 0;
    for (int b = 0; b < cs; b++) want = want << 1 | (bits[(ent + b) >> 3] >> (7 - ((ent + b) & 7)) & 1);
    return got == want;
}

int sh_electrum2_version(const char *text, size_t len)
{
    uint8_t tag[64];
    sh_hmac_sha512((const uint8_t *)"Seed version", 12, (const uint8_t *)text, len, tag);
    if (tag[0] == 0x01) return 1;
    if (tag[0] == 0x10 && (tag[1] >> 4) == 0) return 2;
    if (tag[0] == 0x10 && ((tag[1] >> 4) == 1 || (tag[1] >> 4) == 2)) return 3;
    return 0;
}

/* ---- Electrum 1.x ---- */
/* the seed: every three words a number, x = w1 + n ((w2 - w1) mod n) + n^2 ((w3 - w2) mod n), written as at least 8 hex
 * digits, as Electrum's '%08x' does: 1626^3 is above 2^32, so a group can take 9 digits.  Returns the length (32 to 36). */
static size_t electrum1_hex(const sh_phrase *p, char out[40])
{
    const uint64_t n = 1626;
    size_t l = 0;
    for (int g = 0; g < 4; g++) {
        int64_t w1 = p->w[3 * g], w2 = p->w[3 * g + 1], w3 = p->w[3 * g + 2];
        uint64_t x = (uint64_t)w1 + n * (uint64_t)(((w2 - w1) % 1626 + 1626) % 1626) + n * n * (uint64_t)(((w3 - w2) % 1626 + 1626) % 1626);
        l += (size_t)snprintf(out + l, 40 - l, "%08llx", (unsigned long long)x);
    }
    return l;
}

/* x = seed; 100000 times x = SHA-256(x || seed): from the second round on the message is one block of 64 bytes */
void sh_electrum1_secexp_ref(const sh_phrase *p, uint8_t secexp[32]);
void sh_electrum1_secexp(const sh_phrase *p, uint8_t secexp[32])
{
    char hex[40];
    uint8_t x[32];
    if (electrum1_hex(p, hex) != 32) { sh_electrum1_secexp_ref(p, secexp); return; }     /* a longer seed: the general route */
    uint8_t first[64];
    memcpy(first, hex, 32); memcpy(first + 32, hex, 32);
    sh_sha256(first, 64, x);
    uint32_t sw[8], w[16], pad[16] = { 0x80000000u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 512 };
    for (int i = 0; i < 8; i++) sw[i] = (uint32_t)(uint8_t)hex[4 * i] << 24 | (uint32_t)(uint8_t)hex[4 * i + 1] << 16 | (uint32_t)(uint8_t)hex[4 * i + 2] << 8 | (uint8_t)hex[4 * i + 3];
    uint32_t h[8];
    for (int i = 0; i < 8; i++) h[i] = (uint32_t)x[4 * i] << 24 | (uint32_t)x[4 * i + 1] << 16 | (uint32_t)x[4 * i + 2] << 8 | x[4 * i + 3];
#if defined(__x86_64__)
    if (g_shani) electrum1_rounds_ni_reg(h, sw);            /* the same rounds, over three times as fast; checked against the other route at start */
    else
#endif
    for (int r = 1; r < 100000; r++) {
        uint32_t st[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
        memcpy(w, h, 32); memcpy(w + 8, sw, 32);
        sh_sha256_compress(st, w);
        sh_sha256_compress(st, pad);
        memcpy(h, st, 32);
    }
    for (int i = 0; i < 8; i++) { secexp[4 * i] = (uint8_t)(h[i] >> 24); secexp[4 * i + 1] = (uint8_t)(h[i] >> 16); secexp[4 * i + 2] = (uint8_t)(h[i] >> 8); secexp[4 * i + 3] = (uint8_t)h[i]; }
}

void sh_electrum1_secexp_ref(const sh_phrase *p, uint8_t secexp[32])
{
    char hex[40];
    uint8_t m[80];
    size_t l = electrum1_hex(p, hex);
    memcpy(m, hex, l); memcpy(m + l, hex, l);
    sh_sha256(m, 2 * l, secexp);
    for (int r = 1; r < 100000; r++) { memcpy(m, secexp, 32); memcpy(m + 32, hex, l); sh_sha256(m, 32 + l, secexp); }
}

/* ---- plan ---- */
static int plan_child(sh_plan *pl, int parent, uint32_t index)
{
    for (int i = 1; i < pl->n; i++)
        if (pl->node[i].parent == parent && pl->node[i].index == index) return i;
    if (pl->n >= SH_MAXNODES) return -1;
    pl->node[pl->n] = (sh_node){ (int16_t)parent, index, false, false };
    return pl->n++;
}

bool sh_plan_parse(sh_plan *pl, const char *text, char *err, size_t errcap)
{
    pl->n = 1; pl->node[0] = (sh_node){ -1, 0, false, false };
    const char *s = text;
    while (*s) {
        while (*s == ' ' || *s == '\t') s++;
        if (!*s) break;
        if (*s != 'm') { snprintf(err, errcap, "a path must start with m: %.20s", s); return false; }
        s++;
        int cur = 0;
        if (*s != '/') { pl->node[0].check = true; continue; }
        while (*s == '/') {
            s++;
            char *e;
            unsigned long a = strtoul(s, &e, 10), b = a;
            if (e == s) { snprintf(err, errcap, "bad path element near %.12s", s); return false; }
            s = e;
            bool hard = false;
            if (*s == '-') { s++; b = strtoul(s, &e, 10); if (e == s || b < a) { snprintf(err, errcap, "bad range"); return false; } s = e; }
            if (b >= SH_HARD) { snprintf(err, errcap, "a path element is below 2^31 (a hardened one is written with ')"); return false; }
            if (*s == '\'' || *s == 'h') { hard = true; s++; }
            bool last = *s != '/';
            if (!last && b != a) { snprintf(err, errcap, "a range is allowed only in the last element"); return false; }
            for (unsigned long i = a; i <= b; i++) {
                int c = plan_child(pl, cur, (uint32_t)i | (hard ? SH_HARD : 0));
                if (c < 0) { snprintf(err, errcap, "plan too large (more than %d nodes)", SH_MAXNODES); return false; }
                if (last) pl->node[c].check = true; else cur = c;
            }
        }
    }
    pl->nkeys = 0;
    for (int i = 0; i < pl->n; i++) {
        pl->node[i].need_pub = pl->node[i].check;
        for (int j = i + 1; j < pl->n; j++)
            if (pl->node[j].parent == i && !(pl->node[j].index & SH_HARD)) pl->node[i].need_pub = true;
        pl->nkeys += pl->node[i].need_pub;
    }
    int checks = 0;
    for (int i = 0; i < pl->n; i++) checks += pl->node[i].check;
    if (!checks) { snprintf(err, errcap, "the plan has no address"); return false; }
    return true;
}

void sh_plan_path(const sh_plan *pl, int node, char *out, size_t cap)
{
    int chain[SH_MAXNODES], n = 0;
    for (int i = node; i > 0 && n < SH_MAXNODES; i = pl->node[i].parent) chain[n++] = i;
    size_t l = (size_t)snprintf(out, cap, "m");
    while (n-- > 0 && l < cap)
        l += (size_t)snprintf(out + l, cap - l, "/%u%s", pl->node[chain[n]].index & ~SH_HARD, pl->node[chain[n]].index & SH_HARD ? "'" : "");
}

static uint32_t tslot(const sh_targets *t, const uint8_t *h) { uint64_t v; memcpy(&v, h, 8); return (uint32_t)((v * 0x9e3779b97f4a7c15ULL) >> 32) & (t->nslot - 1); }

static void tinsert(sh_targets *t, int i)
{
    uint32_t q = tslot(t, t->prog[i]);
    while (t->slot[q]) q = (q + 1) & (t->nslot - 1);
    t->slot[q] = (uint32_t)i + 1;
}

static int kind_len(int kind) { return kind == SH_P2TR || kind == SH_P2WSH ? 32 : 20; }

void sh_targets_add_prog(sh_targets *t, const uint8_t *prog, int kind, const char *address)
{
    if (t->n == t->cap) {
        t->cap = t->cap ? 2 * t->cap : 16;
        t->h160 = sh_xrealloc(t->h160, (size_t)t->cap * sizeof *t->h160);
        t->prog = sh_xrealloc(t->prog, (size_t)t->cap * sizeof *t->prog);
        t->kind = sh_xrealloc(t->kind, (size_t)t->cap);
        t->addr = sh_xrealloc(t->addr, (size_t)t->cap * sizeof *t->addr);
    }
    memset(t->prog[t->n], 0, 32);
    memcpy(t->prog[t->n], prog, (size_t)kind_len(kind));
    memcpy(t->h160[t->n], prog, 20); t->kind[t->n] = (uint8_t)kind;
    snprintf(t->addr[t->n], sizeof t->addr[0], "%s", address);
    if (kind == SH_P2PKH || kind == SH_KEYU) t->any_p2pkh = true;
    if (kind == SH_P2SH) t->any_p2sh = true;
    if (kind == SH_P2TR) t->any_p2tr = true;
    if (kind == SH_ETH) t->any_eth = true;
    t->n++;
    if ((uint32_t)t->n * 2 > t->nslot) {                    /* keep the table at most half full */
        t->nslot = t->nslot ? 2 * t->nslot : 64;
        free(t->slot);
        t->slot = sh_xcalloc(t->nslot, sizeof *t->slot);
        for (int i = 0; i < t->n; i++) tinsert(t, i);
    } else tinsert(t, t->n - 1);
}

static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static bool unhex(const char *s, uint8_t *out, size_t n)
{
    if (strlen(s) != 2 * n) return false;
    for (size_t i = 0; i < n; i++) { int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]); if (a < 0 || b < 0) return false; out[i] = (uint8_t)(a << 4 | b); }
    return true;
}

/* ---------- Keccak-256 as Ethereum uses it (the padding 01 of the original, not the 06 of SHA3-256); the tagged hash of BIP 340 ---------- */
static const uint64_t keccak_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL };
static const int keccak_rot[25] = { 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 };

static uint64_t rol64(uint64_t v, int s) { return s ? (v << s) | (v >> (64 - s)) : v; }

static void keccak_f(uint64_t a[25])
{
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        for (int x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        for (int i = 0; i < 25; i++) a[i] ^= d[i % 5];
        for (int x = 0; x < 5; x++)                          /* rho and pi: B[y][2x+3y] = rot(A[x][y]) */
            for (int y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rol64(a[x + 5 * y], keccak_rot[x + 5 * y]);
        for (int x = 0; x < 5; x++)
            for (int y = 0; y < 5; y++) a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
        a[0] ^= keccak_rc[round];
    }
}

static void keccak256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint64_t a[25] = {0};
    uint8_t blk[136];
    for (;;) {
        size_t take = len < 136 ? len : 136;
        memset(blk, 0, sizeof blk);
        if (take) memcpy(blk, data, take);
        if (take < 136) { blk[take] ^= 0x01; blk[135] ^= 0x80; }
        for (int i = 0; i < 17; i++) { uint64_t v = 0; for (int j = 7; j >= 0; j--) v = v << 8 | blk[8 * i + j]; a[i] ^= v; }
        keccak_f(a);
        if (take < 136) break;
        data += 136; len -= 136;
    }
    for (int i = 0; i < 4; i++) for (int j = 0; j < 8; j++) out[8 * i + j] = (uint8_t)(a[i] >> (8 * j));
}

static void tagged_sha256(const char *tag, const uint8_t *data, size_t len, uint8_t out[32])
{
    uint8_t th[32], buf[64 + 128];
    sh_sha256((const uint8_t *)tag, strlen(tag), th);
    if (len > 128) len = 128;                                /* the callers hash 32 or 64 bytes */
    memcpy(buf, th, 32); memcpy(buf + 32, th, 32); memcpy(buf + 64, data, len);
    sh_sha256(buf, 64 + len, out);
}

/* EIP-55: the letters of the address are upper case where the matching nibble of Keccak-256 of the lower-case text is >= 8 */
static void eth_text(const uint8_t a[20], char out[43])
{
    char low[41];
    uint8_t k[32];
    for (int i = 0; i < 20; i++) sprintf(low + 2 * i, "%02x", a[i]);
    keccak256((const uint8_t *)low, 40, k);
    out[0] = '0'; out[1] = 'x';
    for (int i = 0; i < 40; i++) {
        int nib = i & 1 ? k[i / 2] & 15 : k[i / 2] >> 4;
        out[2 + i] = low[i] >= 'a' && nib >= 8 ? (char)(low[i] - 32) : low[i];
    }
    out[42] = 0;
}

bool sh_targets_add(sh_targets *t, const char *address)
{
    uint8_t raw[90], prog[40];
    unsigned witver = 0;
    size_t proglen = sizeof prog;
    if (strlen(address) >= sizeof t->addr[0]) return false;
    /* Ethereum: 0x and 40 hex digits; a mixed-case address must carry the right EIP-55 case */
    if (address[0] == '0' && (address[1] == 'x' || address[1] == 'X') && unhex(address + 2, prog, 20)) {
        bool lower = true, upper = true;
        for (const char *c = address + 2; *c; c++) { if (*c >= 'a' && *c <= 'f') upper = false; if (*c >= 'A' && *c <= 'F') lower = false; }
        if (!lower && !upper) { char e[43]; eth_text(prog, e); if (strcmp(e + 2, address + 2)) return false; }
        sh_targets_add_prog(t, prog, SH_ETH, address);
        return true;
    }
    /* a public key in hexadecimal: compressed (66 digits) or not (130) */
    if (unhex(address, raw, 33) || unhex(address, raw, 65)) {
        size_t n = strlen(address) / 2;
        sh_ge g;
        if (!sh_ge_from_pubkey(&g, raw, n)) return false;
        sh_hash160(raw, n, prog);
        sh_targets_add_prog(t, prog, n == 33 ? SH_KEYC : SH_KEYU, address);
        return true;
    }
    int n = sh_base58check_decode(address, raw, sizeof raw);
    if (n == 78) {                                          /* an extended public key (any version: xpub, ypub, zpub, tpub, Ltub ...) */
        sh_ge g;
        if ((raw[45] != 2 && raw[45] != 3) || !sh_ge_from_pubkey(&g, raw + 45, 33)) return false;      /* a private one is refused */
        sh_hash160(raw + 45, 33, prog);
        sh_targets_add_prog(t, prog, SH_KEYC, address);
        return true;
    }
    if (n == 21) {                                          /* Bitcoin, testnet, Litecoin, Dogecoin */
        static const uint8_t p2pkh[] = { 0x00, 0x6f, 0x30, 0x1e }, p2sh[] = { 0x05, 0xc4, 0x32, 0x16, 0x3a };
        for (size_t i = 0; i < sizeof p2pkh; i++) if (raw[0] == p2pkh[i]) { sh_targets_add_prog(t, raw + 1, SH_P2PKH, address); return true; }
        for (size_t i = 0; i < sizeof p2sh; i++) if (raw[0] == p2sh[i]) { sh_targets_add_prog(t, raw + 1, SH_P2SH, address); return true; }
        return false;
    }
    static const char *const hrp[] = { "bc", "tb", "ltc", "tltc" };
    for (size_t i = 0; i < sizeof hrp / sizeof *hrp; i++) {
        proglen = sizeof prog;
        if (!sh_segwit_address_decode(hrp[i], address, &witver, prog, &proglen)) continue;
        if (witver == 0 && proglen == 20) { sh_targets_add_prog(t, prog, SH_P2WPKH, address); return true; }
        if (witver == 0 && proglen == 32) { sh_targets_add_prog(t, prog, SH_P2WSH, address); return true; }
        if (witver == 1 && proglen == 32) { sh_targets_add_prog(t, prog, SH_P2TR, address); return true; }
        return false;
    }
    return false;
}

bool sh_targets_add_list(sh_targets *t, const char *list, char *err, size_t errcap)
{
    while (*list) {
        char one[200];
        size_t n = strcspn(list, ",");
        snprintf(one, sizeof one, "%.*s", (int)n, list);
        if (!sh_targets_add(t, one)) { snprintf(err, errcap, "bad address %.80s", one); return false; }
        list += n + (list[n] == ',');
    }
    return true;
}

void sh_targets_add_hash(sh_targets *t, const uint8_t h[20], int kind) { sh_targets_add_prog(t, h, kind, "(hash)"); }

/* CKDpub: the child public key of (chain code, key) at a normal index */
static bool ckd_pub(const uint8_t cc[32], const uint8_t key[33], uint32_t index, uint8_t occ[32], uint8_t okey[33])
{
    uint8_t m[37], tag[64];
    memcpy(m, key, 33);
    m[33] = (uint8_t)(index >> 24); m[34] = (uint8_t)(index >> 16); m[35] = (uint8_t)(index >> 8); m[36] = (uint8_t)index;
    sh_hmac_sha512(cc, 32, m, 37, tag);
    sh_u256 il;
    sh_u256_from_be(&il, tag);
    if (sh_u256_cmp(&il, &sh_secp256k1_n) >= 0) return false;
    sh_ge a, b, c;
    if (!sh_ge_from_pubkey(&a, key, 33) || !sh_ec_mul_g(&b, &il) || !sh_ge_add(&c, &a, &b)) return false;
    sh_ge_to_pub33(okey, &c);
    memcpy(occ, tag + 32, 32);
    return true;
}

bool sh_targets_multisig(sh_targets *t, int m, const char *const *xpubs, int nx, char *err, size_t errcap)
{
    if (nx < 1 || nx > SH_MAXCOSIGN || m < 1 || m > nx + 1) { snprintf(err, errcap, "multisig: %d of %d keys is not possible (at most %d cosigners)", m, nx + 1, SH_MAXCOSIGN); return false; }
    for (int i = 0; i < nx; i++) {
        uint8_t raw[90];
        sh_ge g;
        if (sh_base58check_decode(xpubs[i], raw, sizeof raw) != 78 || (raw[45] != 2 && raw[45] != 3) || !sh_ge_from_pubkey(&g, raw + 45, 33)) {
            snprintf(err, errcap, "multisig: \"%.60s\" is not an extended public key", xpubs[i]);
            return false;
        }
        memcpy(t->ms_cc[i], raw + 13, 32); memcpy(t->ms_key[i], raw + 45, 33);
    }
    t->ms_m = m; t->ms_nx = nx; t->any_ms = true;
    return true;
}

/* the entry of the cosigners' keys for node i of a plan, -1 when there is none (no multisig, or a path that does not end in
 * two normal elements) */
static int ms_index(const sh_targets *t, const sh_plan *pl, int i)
{
    if (!t || !t->ms_m || i <= 0 || pl->node[i].parent <= 0) return -1;
    uint32_t a = pl->node[pl->node[i].parent].index, b = pl->node[i].index;
    if ((a | b) & SH_HARD) return -1;
    for (int q = 0; q < t->ms_nat; q++) if (t->ms_at[q].c == a && t->ms_at[q].i == b) return q;
    return -1;
}

bool sh_targets_multisig_plan(sh_targets *t, const sh_plan *pl, char *err, size_t errcap)
{
    if (!t->ms_m) return true;
    for (int i = 1; i < pl->n; i++) {
        if (!pl->node[i].check || pl->node[i].parent <= 0) continue;
        uint32_t a = pl->node[pl->node[i].parent].index, b = pl->node[i].index;
        if ((a | b) & SH_HARD) continue;
        if (ms_index(t, pl, i) >= 0) continue;
        t->ms_at = sh_xrealloc(t->ms_at, (size_t)(t->ms_nat + 1) * sizeof *t->ms_at);
        t->ms_at[t->ms_nat].c = a; t->ms_at[t->ms_nat].i = b;
        for (int x = 0; x < t->ms_nx; x++) {
            uint8_t cc1[32], k1[33], cc2[32];
            if (!ckd_pub(t->ms_cc[x], t->ms_key[x], a, cc1, k1) || !ckd_pub(cc1, k1, b, cc2, t->ms_at[t->ms_nat].key[x])) {
                snprintf(err, errcap, "multisig: cosigner %d has no key at /%u/%u", x + 1, a, b);
                return false;
            }
        }
        t->ms_nat++;
    }
    return true;
}

void sh_targets_copy_multisig(sh_targets *dst, const sh_targets *src)
{
    dst->ms_m = src->ms_m; dst->ms_nx = src->ms_nx; dst->any_ms = src->any_ms;
    memcpy(dst->ms_cc, src->ms_cc, sizeof dst->ms_cc); memcpy(dst->ms_key, src->ms_key, sizeof dst->ms_key);
    free(dst->ms_at);
    dst->ms_at = src->ms_nat ? sh_xmalloc((size_t)src->ms_nat * sizeof *dst->ms_at) : NULL;
    if (src->ms_nat) memcpy(dst->ms_at, src->ms_at, (size_t)src->ms_nat * sizeof *dst->ms_at);
    dst->ms_nat = src->ms_nat;
}

static int cmp33(const void *a, const void *b) { return memcmp(a, b, 33); }

/* the forms of one key beyond the three hash160 ones: out[f - SH_FORM_TAPROOT].  k: its private key; pub65: the key;
 * msi: the entry of the cosigners' keys for its address, -1 none.  Only the forms some target needs are worked out. */
static void extra_forms(const sh_targets *t, const sh_u256 *k, const uint8_t pub65[65], int msi, uint8_t out[SH_NFORMS - SH_FORM_TAPROOT][SH_HLEN])
{
    if (t->any_p2tr) {                                      /* BIP 86: Q = P + H_TapTweak(x(P)) G, with P of even y */
        sh_u256 kk = *k, tw, q, zero = sh_u256_zero();
        uint8_t tag[32];
        if (pub65[64] & 1) sh_u256_submod_n(&kk, &zero, k);
        tagged_sha256("TapTweak", pub65 + 1, 32, tag);
        sh_u256_from_be(&tw, tag);
        sh_ge Q;
        memset(out[SH_FORM_TAPROOT - SH_FORM_TAPROOT], 0, SH_HLEN);
        if (sh_u256_cmp(&tw, &sh_secp256k1_n) < 0) {
            sh_u256_addmod_n(&q, &kk, &tw);
            if (!sh_u256_is_zero(&q) && sh_ec_mul_g(&Q, &q)) { uint8_t b[65]; sh_ge_to_pub65(b, &Q); memcpy(out[SH_FORM_TAPROOT - SH_FORM_TAPROOT], b + 1, 32); }
        }
    }
    if (t->any_eth) { uint8_t h[32]; keccak256(pub65 + 1, 64, h); memcpy(out[SH_FORM_ETH - SH_FORM_TAPROOT], h + 12, 20); }
    if (t->ms_m && msi >= 0) {
        uint8_t keys[SH_MAXCOSIGN + 1][33], script[3 + 34 * (SH_MAXCOSIGN + 1)], w[34], h[32];
        int n = t->ms_nx + 1;
        keys[0][0] = (uint8_t)(2 + (pub65[64] & 1)); memcpy(keys[0] + 1, pub65 + 1, 32);
        for (int x = 0; x < t->ms_nx; x++) memcpy(keys[x + 1], t->ms_at[msi].key[x], 33);
        qsort(keys, (size_t)n, 33, cmp33);                  /* BIP 67 */
        size_t l = 0;
        script[l++] = (uint8_t)(0x50 + t->ms_m);
        for (int x = 0; x < n; x++) { script[l++] = 33; memcpy(script + l, keys[x], 33); l += 33; }
        script[l++] = (uint8_t)(0x50 + n); script[l++] = 0xae;
        sh_hash160(script, l, out[SH_FORM_MS_P2SH - SH_FORM_TAPROOT]);
        sh_sha256(script, l, h);
        memcpy(out[SH_FORM_MS_P2WSH - SH_FORM_TAPROOT], h, 32);
        w[0] = 0x00; w[1] = 0x20; memcpy(w + 2, h, 32);
        sh_hash160(w, 34, out[SH_FORM_MS_P2SHWSH - SH_FORM_TAPROOT]);
    }
}

static bool form_needed(const sh_targets *t, int f, int msi)
{
    switch (f) {
    case SH_FORM_COMP: return true;
    case SH_FORM_UNCOMP: return t->any_p2pkh;
    case SH_FORM_P2SH: return t->any_p2sh;
    case SH_FORM_TAPROOT: return t->any_p2tr;
    case SH_FORM_ETH: return t->any_eth;
    default: return t->ms_m && msi >= 0;
    }
}

void sh_form_text(int form, const uint8_t *h, char *out, size_t cap)
{
    uint8_t raw[21];
    out[0] = 0;
    switch (form) {
    case SH_FORM_COMP: case SH_FORM_UNCOMP: sh_hash160_to_address(h, out, cap); break;
    case SH_FORM_P2SH: case SH_FORM_MS_P2SH: case SH_FORM_MS_P2SHWSH: raw[0] = 0x05; memcpy(raw + 1, h, 20); sh_base58check_encode(raw, 21, out, cap); break;
    case SH_FORM_TAPROOT: sh_segwit_address_encode(out, cap, "bc", 1, h, 32); break;
    case SH_FORM_MS_P2WSH: sh_segwit_address_encode(out, cap, "bc", 0, h, 32); break;
    case SH_FORM_ETH: { char e[43]; eth_text(h, e); snprintf(out, cap, "%s", e); } break;
    }
}

/* the 16-lane hash160 against the one-at-a-time one, for every length class it is used with and the block boundaries */
bool sh_hash16_check(void)
{
    static const size_t lens[] = { 0, 1, 22, 33, 54, 55, 56, 63, 64, 65, 118, 119 };
    uint8_t msg[SH_H16_LANES][SH_H16_MAXLEN], out[SH_H16_LANES][20], want[20];
    uint32_t x = 2463534242u;
    if (!sh_hash16_available()) return true;
    for (size_t k = 0; k < sizeof lens / sizeof *lens; k++) {
        for (int l = 0; l < SH_H16_LANES; l++) for (int i = 0; i < SH_H16_MAXLEN; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; msg[l][i] = (uint8_t)(x >> 11); }
        sh_hash160_x16(msg[0], SH_H16_MAXLEN, lens[k], out);
        for (int l = 0; l < SH_H16_LANES; l++) { sh_hash160(msg[l], lens[k], want); if (memcmp(want, out[l], 20)) return false; }
    }
    return true;
}

void sh_targets_free(sh_targets *t)
{
    free(t->h160); free(t->prog); free(t->kind); free(t->addr); free(t->slot); free(t->ms_at);
    memset(t, 0, sizeof *t);
}

int sh_targets_find(const sh_targets *t, const uint8_t *h, int form, int from)
{
    int best = -1;
    if (!t->nslot) return -1;
    size_t len = (size_t)sh_form_len(form);
    for (uint32_t q = tslot(t, h); t->slot[q]; q = (q + 1) & (t->nslot - 1)) {
        int i = (int)t->slot[q] - 1;
        if (i >= from && (best < 0 || i < best) && sh_form_fits(form, t->kind[i]) && !memcmp(h, t->prog[i], len)) best = i;
    }
    return best;
}

void sh_show(char *out, size_t cap, const uint8_t *in, size_t len)
{
    size_t n = 0;
    for (size_t i = 0; i < len && n + 5 < cap; i++) {
        uint8_t c = in[i];
        if (c == '"' || c == '\\') { out[n++] = '\\'; out[n++] = (char)c; }
        else if (c < 0x20 || c == 0x7f) n += (size_t)snprintf(out + n, cap - n, "\\x%02x", c);
        else out[n++] = (char)c;
    }
    out[n] = 0;
}

static void extra_forms(const sh_targets *t, const sh_u256 *k, const uint8_t pub65[65], int msi, uint8_t out[SH_NFORMS - SH_FORM_TAPROOT][SH_HLEN]);

/* every form of one key, by the reference route (the cosigners' keys from tg, entry msi; -1 or tg NULL: no multisig) */
static void key_forms(const sh_ge *pub, const sh_u256 *k, const sh_targets *tg, int msi, uint8_t h[SH_NFORMS][SH_HLEN])
{
    uint8_t b[65], p65[65];
    memset(h, 0, (size_t)SH_NFORMS * SH_HLEN);
    sh_ge_to_pub33(b, pub); sh_hash160(b, 33, h[SH_FORM_COMP]);
    sh_ge_to_pub65(p65, pub); sh_hash160(p65, 65, h[SH_FORM_UNCOMP]);
    b[0] = 0x00; b[1] = 0x14; memcpy(b + 2, h[SH_FORM_COMP], 20); sh_hash160(b, 22, h[SH_FORM_P2SH]);
    sh_targets all = { .any_p2tr = true, .any_eth = true };
    if (tg && tg->ms_m) { all.ms_m = tg->ms_m; all.ms_nx = tg->ms_nx; all.ms_at = tg->ms_at; all.ms_nat = tg->ms_nat; }
    uint8_t ex[SH_NFORMS - SH_FORM_TAPROOT][SH_HLEN] = {{0}};
    extra_forms(&all, k, p65, tg ? msi : -1, ex);
    for (int f = SH_FORM_TAPROOT; f < SH_NFORMS; f++) memcpy(h[f], ex[f - SH_FORM_TAPROOT], SH_HLEN);
}

/* ---- seed -> addresses, 8 lanes ---- */
typedef struct { sh_u256 k[SH_LANES]; uint64_t c[SH_LANES][4]; sh_ge pub[SH_LANES]; bool ok[SH_LANES]; } node_state;

static void ckd_x8(const node_state *par, uint32_t index, node_state *ch, int n)
{
    uint64_t ist[SH_LANES][8], ost[SH_LANES][8], blk[16][SH_LANES], iv[SH_LANES][8], tag[SH_LANES][8];
    for (int l = 0; l < SH_LANES; l++) memcpy(iv[l], sh_sha512_iv, 64);
    for (int w = 0; w < 16; w++)
        for (int l = 0; l < SH_LANES; l++) blk[w][l] = (w < 4 ? par->c[l < n ? l : 0][w] : 0) ^ 0x3636363636363636ULL;
    sh_block_x8(iv, blk, ist);
    for (int w = 0; w < 16; w++)
        for (int l = 0; l < SH_LANES; l++) blk[w][l] ^= 0x3636363636363636ULL ^ 0x5c5c5c5c5c5c5c5cULL;
    sh_block_x8(iv, blk, ost);
    /* message: 37 bytes (00 || key, or the compressed public key) || index, then the padding; length (128 + 37) * 8 */
    for (int l = 0; l < SH_LANES; l++) {
        uint8_t m[128] = {0};
        int s = l < n ? l : 0;
        if (index & SH_HARD) sh_u256_to_be(&par->k[s], m + 1);
        else sh_ge_to_pub33(m, &par->pub[s]);
        m[33] = (uint8_t)(index >> 24); m[34] = (uint8_t)(index >> 16); m[35] = (uint8_t)(index >> 8); m[36] = (uint8_t)index;
        m[37] = 0x80;
        for (int w = 0; w < 15; w++) blk[w][l] = sh_be64(m + 8 * w);
        blk[15][l] = (128 + 37) * 8;
    }
    sh_hmac_block_x8(ist, ost, blk, tag);
    for (int l = 0; l < n; l++) {
        sh_u256 il = {{ tag[l][3], tag[l][2], tag[l][1], tag[l][0] }};
        ch->ok[l] = par->ok[l] && sh_u256_cmp(&il, &sh_secp256k1_n) < 0;
        if (ch->ok[l]) { sh_u256_addmod_n(&ch->k[l], &il, &par->k[l]); ch->ok[l] = !sh_u256_is_zero(&ch->k[l]); }
        memcpy(ch->c[l], &tag[l][4], 32);
    }
}

static void pubs_x8(node_state *ns, int n)
{
    sh_gej j[SH_LANES];
    sh_u256 one = sh_u256_from_u64(1);
    if (g_ec8) {                                            /* all 8 lanes at once; an unused or invalid lane gets the key 1 */
        sh_u256 k[SH_LANES];
        for (int l = 0; l < SH_LANES; l++) k[l] = l < n && ns->ok[l] ? ns->k[l] : one;
        sh_ecmul8(ns->pub, k);
        return;
    }
    for (int l = 0; l < n; l++) sh_ec_mul_g_j(&j[l], ns->ok[l] ? &ns->k[l] : &one);
    sh_gej_to_ge_batch(ns->pub, j, (size_t)n);
}

static int check_nodes(const node_state *ns, const sh_plan *pl, int n, const sh_targets *tg, sh_hit *hits, int maxhits);

int sh_direct_check_x8(const uint8_t keys[SH_LANES][32], int n, const sh_targets *tg, sh_hit *hits, int maxhits)
{
    static _Thread_local node_state one;
    static const sh_plan direct = { .node = { { -1, 0, true, true } }, .n = 1, .nkeys = 1 };
    for (int l = 0; l < n; l++) {
        sh_u256_from_be(&one.k[l], keys[l]);
        one.ok[l] = !sh_u256_is_zero(&one.k[l]) && sh_u256_cmp(&one.k[l], &sh_secp256k1_n) < 0;
    }
    pubs_x8(&one, n);
    return check_nodes(&one, &direct, n, tg, hits, maxhits);
}

void sh_direct_reference(const uint8_t priv[32], uint8_t h[SH_NFORMS][SH_HLEN])
{
    sh_u256 k;
    sh_ge pub;
    sh_u256_from_be(&k, priv);
    sh_ec_mul_g(&pub, &k);
    key_forms(&pub, &k, NULL, -1, h);
}

int sh_derive_check_x8(const uint64_t seeds[SH_LANES][8], int n, const sh_plan *pl, const sh_targets *tg, sh_hit *hits, int maxhits)
{
    static _Thread_local node_state ns[SH_MAXNODES];
    uint64_t ist[SH_LANES][8], ost[SH_LANES][8], blk[16][SH_LANES], tag[SH_LANES][8];
    for (int l = 0; l < SH_LANES; l++) {
        memcpy(ist[l], g_master_ist, 64); memcpy(ost[l], g_master_ost, 64);
        for (int w = 0; w < 8; w++) blk[w][l] = seeds[l < n ? l : 0][w];
        blk[8][l] = 0x8000000000000000ULL;
        for (int w = 9; w < 15; w++) blk[w][l] = 0;
        blk[15][l] = 1536;
    }
    sh_hmac_block_x8(ist, ost, blk, tag);
    for (int l = 0; l < n; l++) {
        ns[0].k[l] = (sh_u256){{ tag[l][3], tag[l][2], tag[l][1], tag[l][0] }};
        ns[0].ok[l] = !sh_u256_is_zero(&ns[0].k[l]) && sh_u256_cmp(&ns[0].k[l], &sh_secp256k1_n) < 0;
        memcpy(ns[0].c[l], &tag[l][4], 32);
    }
    for (int i = 0; i < pl->n; i++) {
        if (i) ckd_x8(&ns[pl->node[i].parent], pl->node[i].index, &ns[i], n);
        if (pl->node[i].need_pub) pubs_x8(&ns[i], n);
    }
    return check_nodes(ns, pl, n, tg, hits, maxhits);
}

/* the keys of the nodes to check, in node and lane order, hashed sixteen at a time when the CPU can, against the targets */
static int check_nodes(const node_state *ns, const sh_plan *pl, int n, const sh_targets *tg, sh_hit *hits, int maxhits)
{
    int nh = 0;
    uint8_t b65[SH_H16_LANES][65], b33[SH_H16_LANES][33], scr[SH_H16_LANES][22], h[3][SH_H16_LANES][20];
    uint8_t ex[SH_H16_LANES][SH_NFORMS - SH_FORM_TAPROOT][SH_HLEN];
    int who[SH_H16_LANES][3], cnt = 0;
    const bool extra = tg->any_p2tr || tg->any_eth || tg->ms_m;
    for (int i = 0; i <= pl->n; i++) {
        const bool last = i == pl->n;
        if (!last && !pl->node[i].check) continue;
        for (int l = 0; l < (last ? 1 : n); l++) {
            if (!last) {
                if (!ns[i].ok[l]) continue;
                who[cnt][0] = i; who[cnt][1] = l; who[cnt][2] = extra ? ms_index(tg, pl, i) : -1;
                sh_ge_to_pub65(b65[cnt], &ns[i].pub[l]);
                b33[cnt][0] = (uint8_t)(2 + (b65[cnt][64] & 1)); memcpy(b33[cnt] + 1, b65[cnt] + 1, 32);
                if (++cnt < SH_H16_LANES) continue;
            }
            if (!cnt) break;
            if (g_h16) {
                for (int q = cnt; q < SH_H16_LANES; q++) { memcpy(b33[q], b33[0], 33); memcpy(b65[q], b65[0], 65); }   /* idle lanes repeat a key */
                sh_hash160_x16(b33[0], 33, 33, h[SH_FORM_COMP]);
                if (tg->any_p2pkh) sh_hash160_x16(b65[0], 65, 65, h[SH_FORM_UNCOMP]);
                if (tg->any_p2sh) {
                    for (int q = 0; q < SH_H16_LANES; q++) { scr[q][0] = 0x00; scr[q][1] = 0x14; memcpy(scr[q] + 2, h[SH_FORM_COMP][q], 20); }
                    sh_hash160_x16(scr[0], 22, 22, h[SH_FORM_P2SH]);
                }
            } else {
                for (int q = 0; q < cnt; q++) {
                    sh_hash160(b33[q], 33, h[SH_FORM_COMP][q]);
                    if (tg->any_p2pkh) sh_hash160(b65[q], 65, h[SH_FORM_UNCOMP][q]);
                    if (tg->any_p2sh) { scr[q][0] = 0x00; scr[q][1] = 0x14; memcpy(scr[q] + 2, h[SH_FORM_COMP][q], 20); sh_hash160(scr[q], 22, h[SH_FORM_P2SH][q]); }
                }
            }
            if (extra) for (int q = 0; q < cnt; q++) extra_forms(tg, &ns[who[q][0]].k[who[q][1]], b65[q], who[q][2], ex[q]);
            for (int q = 0; q < cnt; q++)
                for (int f = 0; f < SH_NFORMS; f++) {
                    if (!form_needed(tg, f, who[q][2])) continue;
                    const uint8_t *hf = f < 3 ? h[f][q] : ex[q][f - SH_FORM_TAPROOT];
                    for (int t = sh_targets_find(tg, hf, f, 0); t >= 0 && nh < maxhits; t = sh_targets_find(tg, hf, f, t + 1)) {
                        hits[nh] = (sh_hit){ who[q][1], who[q][0], t, f, f != SH_FORM_UNCOMP, {0} };
                        sh_u256_to_be(&ns[who[q][0]].k[who[q][1]], hits[nh].priv);
                        nh++;
                    }
                }
            cnt = 0;
        }
    }
    return nh;
}

/* ---- reference route: one seed, byte-oriented HMAC, affine points ---- */
void sh_derive_reference(const uint8_t seed[64], const sh_plan *pl, const sh_targets *tg, uint8_t h160[SH_MAXNODES][SH_NFORMS][SH_HLEN], uint8_t priv[SH_MAXNODES][32])
{
    uint8_t key[SH_MAXNODES][32], cc[SH_MAXNODES][32], tag[64];
    sh_hmac_sha512((const uint8_t *)"Bitcoin seed", 12, seed, 64, tag);
    memcpy(key[0], tag, 32); memcpy(cc[0], tag + 32, 32);
    for (int i = 0; i < pl->n; i++) {
        sh_u256 k;
        sh_ge pub;
        if (i) {
            int p = pl->node[i].parent;
            uint32_t idx = pl->node[i].index;
            uint8_t m[37];
            sh_u256 kp;
            sh_u256_from_be(&kp, key[p]);
            if (idx & SH_HARD) { m[0] = 0; memcpy(m + 1, key[p], 32); }
            else { sh_ec_mul_g(&pub, &kp); sh_ge_to_pub33(m, &pub); }
            m[33] = (uint8_t)(idx >> 24); m[34] = (uint8_t)(idx >> 16); m[35] = (uint8_t)(idx >> 8); m[36] = (uint8_t)idx;
            sh_hmac_sha512(cc[p], 32, m, 37, tag);
            sh_u256 il;
            sh_u256_from_be(&il, tag);
            sh_u256_addmod_n(&k, &il, &kp);
            sh_u256_to_be(&k, key[i]); memcpy(cc[i], tag + 32, 32);
        }
        memcpy(priv[i], key[i], 32);
        if (!pl->node[i].check) continue;
        sh_u256_from_be(&k, key[i]);
        sh_ec_mul_g(&pub, &k);
        key_forms(&pub, &k, tg, ms_index(tg, pl, i), h160[i]);
    }
}

/* Electrum 1.x: the key of address (change c, index i) is secexp + SHA-256d("i:c:" || mpk), mpk = the 64 bytes x || y of secexp G */
static bool electrum1_key(const uint8_t secexp[32], const uint8_t mpk[64], uint32_t c, uint32_t i, sh_u256 *k)
{
    uint8_t m[24 + 64], z[32];
    int l = snprintf((char *)m, 24, "%u:%u:", i, c);
    memcpy(m + l, mpk, 64);
    sh_sha256d(m, (size_t)l + 64, z);
    sh_u256 a, b;
    sh_u256_from_be(&a, secexp); sh_u256_from_be(&b, z);
    if (sh_u256_cmp(&a, &sh_secp256k1_n) >= 0 || sh_u256_cmp(&b, &sh_secp256k1_n) >= 0) return false;
    sh_u256_addmod_n(k, &a, &b);
    return !sh_u256_is_zero(k);
}

static bool electrum1_mpk(const uint8_t secexp[32], uint8_t mpk[64])
{
    sh_u256 a;
    sh_ge g;
    uint8_t b[65];
    sh_u256_from_be(&a, secexp);
    if (sh_u256_is_zero(&a) || sh_u256_cmp(&a, &sh_secp256k1_n) >= 0 || !sh_ec_mul_g(&g, &a)) return false;
    sh_ge_to_pub65(b, &g);
    memcpy(mpk, b + 1, 64);
    return true;
}

static bool e1_node(const sh_plan *pl, int i, uint32_t *c, uint32_t *idx)
{
    if (i <= 0 || !pl->node[i].check || pl->node[i].parent <= 0 || pl->node[pl->node[i].parent].parent != 0) return false;
    *c = pl->node[pl->node[i].parent].index; *idx = pl->node[i].index;
    return !((*c | *idx) & SH_HARD);
}

void sh_electrum1_reference(const uint8_t secexp[32], const sh_plan *pl, const sh_targets *tg, uint8_t h[SH_MAXNODES][SH_NFORMS][SH_HLEN], uint8_t priv[SH_MAXNODES][32])
{
    uint8_t mpk[64];
    memset(h, 0, (size_t)SH_MAXNODES * SH_NFORMS * SH_HLEN); memset(priv, 0, (size_t)SH_MAXNODES * 32);
    if (!electrum1_mpk(secexp, mpk)) return;
    for (int i = 0; i < pl->n; i++) {
        uint32_t c, idx;
        sh_u256 k;
        sh_ge pub;
        if (!e1_node(pl, i, &c, &idx) || !electrum1_key(secexp, mpk, c, idx, &k) || !sh_ec_mul_g(&pub, &k)) continue;
        sh_u256_to_be(&k, priv[i]);
        key_forms(&pub, &k, tg, -1, h[i]);
    }
}

int sh_electrum1_check(const uint8_t secexp[32], const sh_plan *pl, const sh_targets *tg, sh_hit *hits, int maxhits)
{
    uint8_t mpk[64];
    int nh = 0;
    if (!electrum1_mpk(secexp, mpk)) return 0;
    for (int i = 0; i < pl->n; i++) {
        uint32_t c, idx;
        sh_u256 k;
        sh_ge pub;
        if (!e1_node(pl, i, &c, &idx) || !electrum1_key(secexp, mpk, c, idx, &k) || !sh_ec_mul_g(&pub, &k)) continue;
        uint8_t h[SH_NFORMS][SH_HLEN];
        key_forms(&pub, &k, NULL, -1, h);
        for (int f = 0; f < SH_NFORMS; f++) {
            if (!form_needed(tg, f, -1)) continue;
            for (int t = sh_targets_find(tg, h[f], f, 0); t >= 0 && nh < maxhits; t = sh_targets_find(tg, h[f], f, t + 1)) {
                hits[nh] = (sh_hit){ 0, i, t, f, f != SH_FORM_UNCOMP, {0} };
                sh_u256_to_be(&k, hits[nh].priv);
                nh++;
            }
        }
    }
    return nh;
}

const char *sh_salt_prefix(int scheme) { return sh_is_el2(scheme) ? "electrum" : "mnemonic"; }

size_t sh_pass_hashed(int scheme, const uint8_t *pass, size_t len, uint8_t *out)
{
    return sh_is_el2(scheme) ? sh_electrum_fold(pass, len, out) : sh_nfkd(pass, len, out);
}

void sh_seed_from_text(int scheme, const char *text, size_t len, const uint8_t *pass, size_t passlen, uint8_t seed[64])
{
    sh_pbkdf2_prep p;
    uint64_t o[8];
    uint8_t hashed[SH_PASS_BYTES];
    passlen = sh_pass_hashed(scheme, pass, passlen, hashed);
    sh_pbkdf2_prepare(&p, (const uint8_t *)text, len, sh_salt_prefix(scheme), hashed, passlen);
    sh_pbkdf2_finish_scalar(&p, o);
    for (int i = 0; i < 8; i++) sh_put_be64(seed + 8 * i, o[i]);
}
