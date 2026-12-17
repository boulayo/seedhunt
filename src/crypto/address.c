/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */
/* address.c - Base58Check, bech32/bech32m, SegWit addresses and the Bitcoin address helpers built on them. */
#include "address.h"
#include "hash.h"

/* ---- Base58Check ---- */

static const char B58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/* value of a Base58 character, or -1 */
static int b58_digit(unsigned char c)
{
    if (c >= '1' && c <= '9') return c - '1';
    if (c >= 'A' && c <= 'H') return c - 'A' + 9;
    if (c >= 'J' && c <= 'N') return c - 'J' + 17;
    if (c >= 'P' && c <= 'Z') return c - 'P' + 22;
    if (c >= 'a' && c <= 'k') return c - 'a' + 33;
    if (c >= 'm' && c <= 'z') return c - 'm' + 44;
    return -1;
}

/* the whole data (payload and checksum) of the longest Base58Check string */
#define B58_RAW_MAX (SH_BASE58CHECK_MAX_PAYLOAD + 4)
#define B58_LIMBS ((B58_RAW_MAX + 3) / 4)          /* 32-bit limbs that hold that many bytes */
#define B58_P5 656356768u                           /* 58^5, the largest power of 58 below 2^32 */

int sh_base58check_decode(const char *s, uint8_t *out, size_t outcap)
{
    if (!s) return -1;
    size_t len = 0;
    while (s[len] && len < SH_BASE58CHECK_MAX_TEXT) len++;
    if (s[len]) return -1;                                     /* longer than any valid string */
    uint32_t limbs[B58_LIMBS];                                 /* the number so far, least significant limb first */
    size_t nl = 0, zeros = 0;
    while (zeros < len && s[zeros] == '1') zeros++;
    for (size_t k = zeros; k < len; k++) {
        const int d = b58_digit((unsigned char)s[k]);
        if (d < 0) return -1;
        uint64_t carry = (uint64_t)d;
        for (size_t i = 0; i < nl; i++) {
            const uint64_t v = (uint64_t)limbs[i] * 58 + carry;
            limbs[i] = (uint32_t)v;
            carry = v >> 32;
        }
        if (carry) {
            if (nl >= B58_LIMBS) return -1;
            limbs[nl++] = (uint32_t)carry;
        }
    }
    size_t n = nl * 4;                                          /* significant bytes of the number */
    if (nl) {
        uint32_t top = limbs[nl - 1];
        while (!(top >> 24)) { top <<= 8; n--; }
    }
    const size_t total = zeros + n;
    if (total < 4 || total - 4 > SH_BASE58CHECK_MAX_PAYLOAD) return -1;
    const size_t plen = total - 4;
    if (plen > outcap) return -1;
    uint8_t raw[B58_RAW_MAX];
    memset(raw, 0, zeros);
    for (size_t i = 0; i < n; i++) raw[zeros + i] = (uint8_t)(limbs[(n - 1 - i) / 4] >> (8 * ((n - 1 - i) % 4)));
    uint8_t chk[32];
    sh_sha256d(raw, plen, chk);
    if (memcmp(chk, raw + plen, 4) != 0) return -1;
    if (plen) memcpy(out, raw, plen);
    return (int)plen;
}

int sh_base58check_encode(const uint8_t *payload, size_t len, char *out, size_t outcap)
{
    if (outcap) out[0] = 0;
    if (len > SH_BASE58CHECK_MAX_PAYLOAD || (len && !payload)) return -1;
    uint8_t raw[B58_RAW_MAX], chk[32];
    if (len) memcpy(raw, payload, len);
    sh_sha256d(raw, len, chk);
    memcpy(raw + len, chk, 4);
    const size_t total = len + 4;
    size_t zeros = 0;
    while (zeros < total && raw[zeros] == 0) zeros++;
    uint32_t limbs[B58_RAW_MAX * 8 / 29 + 2];                   /* base 58^5, least significant limb first */
    size_t nl = 0;
    for (size_t i = zeros; i < total; i++) {
        uint64_t carry = raw[i];
        for (size_t j = 0; j < nl; j++) {
            const uint64_t v = ((uint64_t)limbs[j] << 8) + carry;
            limbs[j] = (uint32_t)(v % B58_P5);
            carry = v / B58_P5;
        }
        while (carry) { limbs[nl++] = (uint32_t)(carry % B58_P5); carry /= B58_P5; }
    }
    /* five digits per limb, the top limb without its leading zeros */
    char digits[B58_LIMBS * 8 + 8];                             /* most significant first */
    size_t nd = 0;
    for (size_t j = nl; j > 0; j--) {
        uint32_t v = limbs[j - 1];
        char five[5];
        for (int q = 4; q >= 0; q--) { five[q] = B58[v % 58]; v /= 58; }
        int start = 0;
        if (j == nl) while (start < 4 && five[start] == B58[0]) start++;
        for (int q = start; q < 5; q++) digits[nd++] = five[q];
    }
    const size_t need = zeros + nd;
    if (need + 1 > outcap) return -1;
    size_t o = 0;
    for (size_t i = 0; i < zeros; i++) out[o++] = '1';
    memcpy(out + o, digits, nd);
    o += nd;
    out[o] = 0;
    return (int)o;
}

/* ---- bech32 and bech32m (BIP173, BIP350) ---- */

typedef enum { BECH32 = 1, BECH32M = 2 } bech32_variant;

/* the longest bech32 string, and the longest human-readable part, the standards allow */
#define BECH32_MAX_LEN 90
#define BECH32_MAX_HRP 83

static const char BECH32_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const int8_t BECH32_REV[128] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
};

#define BECH32_CONST  1u
#define BECH32M_CONST 0x2bc830a3u

static uint32_t bech32_polymod_step(uint32_t chk, unsigned v)
{
    const uint32_t top = chk >> 25;
    chk = (chk & 0x1ffffff) << 5 ^ v;
    /* the generator coefficients of the BCH code, added where a bit of `top` is set (without a branch: the bits are unpredictable) */
    chk ^= (0u - ((top >> 0) & 1)) & 0x3b6a57b2u;
    chk ^= (0u - ((top >> 1) & 1)) & 0x26508e6du;
    chk ^= (0u - ((top >> 2) & 1)) & 0x1ea119fau;
    chk ^= (0u - ((top >> 3) & 1)) & 0x3d4233ddu;
    chk ^= (0u - ((top >> 4) & 1)) & 0x2a1462b3u;
    return chk;
}

static uint32_t bech32_hrp_polymod(const char *hrp, size_t hrplen)   /* hrp already lower case; the state after the human-readable part */
{
    uint32_t chk = 1;
    for (size_t i = 0; i < hrplen; i++) chk = bech32_polymod_step(chk, (unsigned char)hrp[i] >> 5);
    chk = bech32_polymod_step(chk, 0);
    for (size_t i = 0; i < hrplen; i++) chk = bech32_polymod_step(chk, (unsigned char)hrp[i] & 31);
    return chk;
}

static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

/* Encodes the 5-bit values data[0..n) behind the lower-case human-readable part hrp (1 to 83 characters of codes 33 to 126, upper-case
 * letters are lowered) with a checksum of the given variant. Writes the NUL-terminated string to out (outcap bytes) and returns
 * its length; returns -1 and writes an empty string if an argument is invalid, a value is above 31 or the result does not fit in
 * BECH32_MAX_LEN characters or in out. */
static int bech32_encode(char *out, size_t outcap, const char *hrp, const uint8_t *data, size_t n, bech32_variant variant)
{
    if (outcap) out[0] = 0;
    if (!hrp || (n && !data) || (variant != BECH32 && variant != BECH32M)) return -1;
    size_t hl = 0;
    while (hrp[hl] && hl <= BECH32_MAX_HRP) {
        if ((unsigned char)hrp[hl] < 33 || (unsigned char)hrp[hl] > 126) return -1;
        hl++;
    }
    if (hl == 0 || hl > BECH32_MAX_HRP) return -1;
    if (hl + 1 + n + 6 > BECH32_MAX_LEN) return -1;
    if (hl + 1 + n + 6 + 1 > outcap) return -1;
    char lh[BECH32_MAX_HRP];
    for (size_t i = 0; i < hl; i++) lh[i] = lower(hrp[i]);
    uint32_t chk = bech32_hrp_polymod(lh, hl);
    for (size_t i = 0; i < n; i++) {
        if (data[i] > 31) return -1;
        chk = bech32_polymod_step(chk, data[i]);
    }
    for (int i = 0; i < 6; i++) chk = bech32_polymod_step(chk, 0);
    chk ^= variant == BECH32 ? BECH32_CONST : BECH32M_CONST;
    size_t o = 0;
    for (size_t i = 0; i < hl; i++) out[o++] = lh[i];
    out[o++] = '1';
    for (size_t i = 0; i < n; i++) out[o++] = BECH32_CHARSET[data[i]];
    for (int i = 0; i < 6; i++) out[o++] = BECH32_CHARSET[(chk >> (5 * (5 - i))) & 31];
    out[o] = 0;
    return (int)o;
}

/* Decodes and verifies a bech32 or bech32m string. The human-readable part, lowered, goes to hrp (hrpcap bytes, with the NUL); the 5-bit
 * values without the checksum go to data, which holds *n values on entry and *n is the number of values on return. The checksum
 * variant that matched is stored in *variant. Returns false for anything the standards reject: a length over 90 or under 8, mixed case,
 * a character outside the alphabet or outside 33..126 in the human-readable part, an empty human-readable part, a missing
 * separator, a bad checksum. When it returns false nothing is stored. */
static bool bech32_decode(const char *s, char *hrp, size_t hrpcap, uint8_t *data, size_t *n, bech32_variant *variant)
{
    if (!s || !n || (*n && !data)) return false;
    size_t len = 0;
    bool has_lower = false, has_upper = false;
    while (s[len]) {
        const unsigned char c = (unsigned char)s[len];
        if (len >= BECH32_MAX_LEN || c < 33 || c > 126) return false;
        if (c >= 'a' && c <= 'z') has_lower = true;
        if (c >= 'A' && c <= 'Z') has_upper = true;
        len++;
    }
    if (len < 8 || (has_lower && has_upper)) return false;
    size_t sep = len;                                  /* the last '1' separates the human-readable part */
    while (sep > 0 && s[sep - 1] != '1') sep--;
    if (sep < 2) return false;                          /* no separator, or an empty human-readable part */
    sep--;
    const size_t hl = sep, dl = len - sep - 1;         /* characters of hrp, of data and checksum */
    if (hl > BECH32_MAX_HRP || dl < 6) return false;
    if (hrp && hl + 1 > hrpcap) return false;
    const size_t nd = dl - 6;
    if (nd > *n) return false;
    char lh[BECH32_MAX_HRP];
    for (size_t i = 0; i < hl; i++) lh[i] = lower(s[i]);
    uint32_t chk = bech32_hrp_polymod(lh, hl);
    uint8_t vals[BECH32_MAX_LEN];
    for (size_t i = 0; i < dl; i++) {
        const unsigned char c = (unsigned char)lower(s[sep + 1 + i]);
        const int v = BECH32_REV[c];                   /* c < 128 here: the loop above rejected anything above 126 */
        if (v < 0) return false;
        vals[i] = (uint8_t)v;
        chk = bech32_polymod_step(chk, (unsigned)v);
    }
    bech32_variant var;
    if (chk == BECH32_CONST) var = BECH32;
    else if (chk == BECH32M_CONST) var = BECH32M;
    else return false;
    if (hrp) { memcpy(hrp, lh, hl); hrp[hl] = 0; }
    if (nd) memcpy(data, vals, nd);
    *n = nd;
    if (variant) *variant = var;
    return true;
}

/* Regroups the bits of in[0..inlen) (frombits wide each, 1 to 8) into values of tobits bits (1 to 8), most significant first. With pad
 * the last value is filled with zero bits; without it, a leftover of more than frombits-1 bits or of non-zero bits is an error. Writes
 * to out, which holds *outlen values on entry, and stores the count in *outlen. Returns false on error, an input value that is too
 * wide, or out too small. */
static bool convert_bits(uint8_t *out, size_t *outlen, unsigned tobits, const uint8_t *in, size_t inlen, unsigned frombits, bool pad)
{
    if (!outlen || (inlen && !in) || frombits < 1 || frombits > 8 || tobits < 1 || tobits > 8) return false;
    uint32_t acc = 0;
    unsigned bits = 0;
    const uint32_t maxv = (1u << tobits) - 1, max_acc = (1u << (frombits + tobits - 1)) - 1;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        if (in[i] >> frombits) return false;
        acc = ((acc << frombits) | in[i]) & max_acc;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            if (o >= *outlen) return false;
            out[o++] = (uint8_t)((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits) {
            if (o >= *outlen) return false;
            out[o++] = (uint8_t)((acc << (tobits - bits)) & maxv);
        }
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv)) {
        return false;
    }
    *outlen = o;
    return true;
}

/* ---- SegWit addresses ---- */

int sh_segwit_address_encode(char *out, size_t outcap, const char *hrp, unsigned witver, const uint8_t *prog, size_t proglen)
{
    if (outcap) out[0] = 0;
    if (witver > 16 || !prog || proglen < 2 || proglen > 40) return -1;
    if (witver == 0 && proglen != 20 && proglen != 32) return -1;
    uint8_t data[1 + 64];
    size_t nd = sizeof data - 1;
    data[0] = (uint8_t)witver;
    if (!convert_bits(data + 1, &nd, 5, prog, proglen, 8, true)) return -1;
    return bech32_encode(out, outcap, hrp, data, nd + 1, witver == 0 ? BECH32 : BECH32M);
}

bool sh_segwit_address_decode(const char *hrp, const char *addr, unsigned *witver, uint8_t *prog, size_t *proglen)
{
    if (!hrp || !addr || !proglen || !witver || (*proglen && !prog)) return false;
    char got[BECH32_MAX_HRP + 1];
    uint8_t data[BECH32_MAX_LEN];
    size_t nd = sizeof data;
    bech32_variant var;
    if (!bech32_decode(addr, got, sizeof got, data, &nd, &var) || nd < 1) return false;
    size_t i = 0;
    for (; got[i] && hrp[i]; i++)
        if (got[i] != lower(hrp[i])) return false;
    if (got[i] || hrp[i]) return false;
    const unsigned v = data[0];
    if (v > 16) return false;
    if ((v == 0) != (var == BECH32)) return false;       /* version 0 uses bech32, the others bech32m */
    uint8_t p[40];
    size_t pl = sizeof p;
    if (!convert_bits(p, &pl, 8, data + 1, nd - 1, 5, false)) return false;
    if (pl < 2 || pl > 40 || (v == 0 && pl != 20 && pl != 32)) return false;
    if (pl > *proglen) return false;
    memcpy(prog, p, pl);
    *proglen = pl;
    *witver = v;
    return true;
}

/* ---- Bitcoin addresses and keys ---- */

bool sh_hash160_to_address(const uint8_t h160[20], char *out, size_t outcap)
{
    uint8_t payload[21];
    payload[0] = 0;
    memcpy(payload + 1, h160, 20);
    return sh_base58check_encode(payload, 21, out, outcap) > 0;
}

int sh_hash160_to_segwit_address(const char *hrp, const uint8_t h160[20], char *out, size_t outcap)
{
    return sh_segwit_address_encode(out, outcap, hrp, 0, h160, 20);
}

bool sh_privkey_to_wif(const uint8_t key_be[32], bool compressed, char *out, size_t outcap)
{
    uint8_t payload[34];
    payload[0] = 0x80;
    memcpy(payload + 1, key_be, 32);
    size_t n = 33;
    if (compressed) payload[n++] = 1;
    return sh_base58check_encode(payload, n, out, outcap) > 0;
}
