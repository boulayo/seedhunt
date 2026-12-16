/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* seedhunt - NFKD and Electrum's folding of a passphrase (see unicode.h). */
#include "unicode.h"
#include <stdbool.h>
#include <string.h>
#include "unicode_data.h"

#define RAW 0x110000u                        /* RAW + b: the byte b, where the text is not UTF-8 */
#define MAXCP (SH_PASS_TYPED * UNI_LONGEST)  /* the code points of the longest passphrase, taken apart */
#define COUNT(a) (sizeof(a) / sizeof *(a))

static size_t decode(const uint8_t *s, size_t len, uint32_t *cp)
{
    static const uint32_t least[4] = { 0, 0x80, 0x800, 0x10000 };
    size_t n = 0;
    for (size_t i = 0; i < len; n++) {
        uint32_t c = s[i], v = c;
        int more = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2 : (c & 0xF8) == 0xF0 ? 3 : -1;
        bool ok = more >= 0 && i + (size_t)more < len;
        if (ok && more) v = c & (0x3Fu >> more);
        for (int j = 1; ok && j <= more; j++) { ok = (s[i + (size_t)j] & 0xC0) == 0x80; v = v << 6 | (s[i + (size_t)j] & 0x3F); }
        ok = ok && v >= least[more < 0 ? 0 : more] && v < 0x110000 && (v < 0xD800 || v > 0xDFFF);
        cp[n] = ok ? v : RAW + c;
        i += ok ? (size_t)more + 1 : 1;
    }
    return n;
}

static size_t encode(const uint32_t *cp, size_t n, uint8_t *out)
{
    size_t l = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = cp[i];
        if (c >= RAW) out[l++] = (uint8_t)(c - RAW);
        else if (c < 0x80) out[l++] = (uint8_t)c;
        else if (c < 0x800) { out[l++] = (uint8_t)(0xC0 | c >> 6); out[l++] = (uint8_t)(0x80 | (c & 0x3F)); }
        else if (c < 0x10000) { out[l++] = (uint8_t)(0xE0 | c >> 12); out[l++] = (uint8_t)(0x80 | (c >> 6 & 0x3F)); out[l++] = (uint8_t)(0x80 | (c & 0x3F)); }
        else { out[l++] = (uint8_t)(0xF0 | c >> 18); out[l++] = (uint8_t)(0x80 | (c >> 12 & 0x3F)); out[l++] = (uint8_t)(0x80 | (c >> 6 & 0x3F)); out[l++] = (uint8_t)(0x80 | (c & 0x3F)); }
    }
    return l;
}

static const uni_map *mapped(const uni_map *t, size_t n, uint32_t cp)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (t[mid].cp < cp) lo = mid + 1; else hi = mid; }
    return lo < n && t[lo].cp == cp ? &t[lo] : NULL;
}

static const uni_range *within(const uni_range *t, size_t n, uint32_t cp)
{
    size_t lo = 0, hi = n;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (t[mid].last < cp) lo = mid + 1; else hi = mid; }
    return lo < n && t[lo].first <= cp ? &t[lo] : NULL;
}

static int ccc(uint32_t cp) { const uni_range *r = within(uni_ccc, COUNT(uni_ccc), cp); return r ? r->value : 0; }

/* the text in code points, every character taken apart (the first half of NFKD: the marks are not put in order yet) */
static size_t apart(const uint8_t *in, size_t len, uint32_t *d)
{
    uint32_t cp[SH_PASS_TYPED];
    size_t n = decode(in, len > SH_PASS_TYPED ? SH_PASS_TYPED : len, cp), m = 0;
    for (size_t i = 0; i < n; i++) {
        const uni_map *e = mapped(uni_decomp, COUNT(uni_decomp), cp[i]);
        if (e) { memcpy(d + m, uni_pool + e->at, e->n * sizeof *d); m += e->n; }
        else if (cp[i] >= 0xAC00 && cp[i] < 0xD7A4) {         /* a Hangul syllable: its two or three jamo */
            uint32_t s = cp[i] - 0xAC00;
            d[m++] = 0x1100 + s / 588; d[m++] = 0x1161 + s % 588 / 28;
            if (s % 28) d[m++] = 0x11A7 + s % 28;
        } else d[m++] = cp[i];
    }
    return m;
}

size_t sh_nfkd(const uint8_t *in, size_t len, uint8_t *out)
{
    uint32_t d[MAXCP];
    size_t n = apart(in, len, d);
    for (size_t i = 1; i < n; i++) {                         /* marks that follow one another: by class, the order kept within a class */
        int c = ccc(d[i]);
        uint32_t v = d[i];
        size_t j = i;
        for (; c && j > 0 && ccc(d[j - 1]) > c; j--) d[j] = d[j - 1];
        d[j] = v;
    }
    return encode(d, n, out);
}

static bool is_space(uint32_t cp) { for (size_t i = 0; i < COUNT(uni_space); i++) if (uni_space[i] == cp) return true; return false; }

/* the scripts between whose characters Electrum drops a blank (CJK_INTERVALS of its mnemonic.py) */
static bool is_cjk(uint32_t c)
{
    static const uint32_t r[][2] = {
        { 0x4E00, 0x9FFF }, { 0x3400, 0x4DBF }, { 0x20000, 0x2A6DF }, { 0x2A700, 0x2B73F }, { 0x2B740, 0x2B81F }, { 0xF900, 0xFAFF },
        { 0x2F800, 0x2FA1D }, { 0x3190, 0x319F }, { 0x2E80, 0x2EFF }, { 0x2F00, 0x2FDF }, { 0x31C0, 0x31EF }, { 0x2FF0, 0x2FFF },
        { 0xE0100, 0xE01EF }, { 0x3100, 0x312F }, { 0x31A0, 0x31BF }, { 0xFF00, 0xFFEF }, { 0x3040, 0x309F }, { 0x30A0, 0x30FF },
        { 0x31F0, 0x31FF }, { 0x1B000, 0x1B0FF }, { 0xAC00, 0xD7AF }, { 0x1100, 0x11FF }, { 0xA960, 0xA97F }, { 0xD7B0, 0xD7FF },
        { 0x3130, 0x318F }, { 0xA4D0, 0xA4FF }, { 0x16F00, 0x16F9F }, { 0xA000, 0xA48F }, { 0xA490, 0xA4CF } };
    for (size_t i = 0; i < COUNT(r); i++) if (c >= r[i][0] && c <= r[i][1]) return true;
    return false;
}

/* Python lowers a capital sigma to the final form when a cased letter stands before it and none after it, the characters
 * that case ignores (accents, apostrophes ...) skipped on both sides */
static bool final_sigma(const uint32_t *d, size_t n, size_t i)
{
    size_t j = i;
    while (j > 0 && within(uni_skipped, COUNT(uni_skipped), d[j - 1])) j--;
    if (!j || !within(uni_cased, COUNT(uni_cased), d[j - 1])) return false;
    for (j = i + 1; j < n && within(uni_skipped, COUNT(uni_skipped), d[j]); j++) ;
    return j == n || !within(uni_cased, COUNT(uni_cased), d[j]);
}

size_t sh_electrum_fold(const uint8_t *in, size_t len, uint8_t *out)
{
    uint32_t d[MAXCP], o[MAXCP + 1];
    size_t n = apart(in, len, d), m = 0, k = 0;
    bool blank = false;                                     /* a blank is owed before the next character */
    for (size_t i = 0; i < n; i++) {
        const uni_map *e = d[i] == 0x3A3 ? NULL : mapped(uni_lower, COUNT(uni_lower), d[i]);
        const uint32_t sigma = final_sigma(d, n, i) ? 0x3C2 : 0x3C3, *low = d[i] == 0x3A3 ? &sigma : e ? uni_pool + e->at : &d[i];
        for (int q = 0; q < (e ? e->n : 1); q++) {
            if (ccc(low[q])) continue;                      /* an accent */
            if (is_space(low[q])) { blank = m > 0; continue; }
            if (blank) o[m++] = ' ';
            blank = false;
            o[m++] = low[q];
        }
    }
    for (size_t i = 0; i < m; i++)
        if (!(o[i] == ' ' && is_cjk(o[i - 1]) && is_cjk(o[i + 1]))) o[k++] = o[i];     /* a blank is never first or last */
    return encode(o, k, out);
}
