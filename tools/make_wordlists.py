#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""Writes the word lists of the program from those of bip_utils: src/wordlist.h (BIP39 English) and src/wordlists_more.h
(the other BIP39 languages and the list of the first Electrum seeds).

    python3 tools/make_wordlists.py            # needs bip_utils (pip install bip_utils), whose lists it copies

Every word is written twice for the BIP39 lists: in NFKD, the form BIP39 hashes, and in NFC, the form people type; a model
may use either.  Non-ASCII bytes are written as \\xHH escapes, each closing its string literal, so that any C compiler reads
the same bytes."""
import hashlib, os, sys, unicodedata

import bip_utils

BASE = os.path.dirname(bip_utils.__file__)
LANGS = ["spanish", "french", "italian", "czech", "portuguese", "korean", "chinese_simplified", "chinese_traditional"]


def literal(s):
    out, cur = [], ""
    for b in s.encode("utf-8"):
        if 0x20 <= b < 0x7f and b not in (0x22, 0x5c):
            cur += chr(b)
        else:
            out.append('"%s\\x%02x"' % (cur, b))
            cur = ""
    out.append('"%s"' % cur)
    return " ".join(x for x in out if x != '""') or '""'


def words(path):
    with open(path, encoding="utf-8") as f:
        return [w.strip() for w in f if w.strip()]


def english(src_dir):
    ws = words(os.path.join(BASE, "bip", "bip39", "wordlist", "english.txt"))
    digest = hashlib.sha256(("\n".join(ws) + "\n").encode()).hexdigest()
    assert len(ws) == 2048 and ws == sorted(ws) and digest == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda", digest
    out = ["/* written by tools/make_wordlists.py from the BIP39 English list (sha256 2f5eed53...dbda): do not edit */",
           "static const char sh_wordlist[2048][9] = {"]
    out += ["    " + ", ".join('"%s"' % w for w in ws[i:i + 8]) + "," for i in range(0, 2048, 8)]
    out.append("};")
    dst = os.path.join(src_dir, "wordlist.h")
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("written", os.path.normpath(dst))


def main():
    src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
    english(src_dir)
    out = ["/* SPDX-License-Identifier: AGPL-3.0-or-later */", "/* SPDX-FileCopyrightText: 2026 Leonardo Boulay */",
           "/* wordlists_more.h - written by tools/make_wordlists.py from the lists of bip_utils; do not edit by hand. */",
           "#ifndef SH_WORDLISTS_MORE_H", "#define SH_WORDLISTS_MORE_H", "",
           "#define SH_NLANG %d" % len(LANGS),
           "static const char *const sh_lang_name[SH_NLANG] = { %s };" % ", ".join('"%s"' % l for l in LANGS), ""]
    for kind, form in (("nfkd", "NFKD"), ("nfc", "NFC")):
        out.append("static const char *const sh_lang_%s[SH_NLANG][2048] = {" % kind)
        for l in LANGS:
            ws = words(os.path.join(BASE, "bip", "bip39", "wordlist", l + ".txt"))
            assert len(ws) == 2048, l
            out.append("  { " + ",\n    ".join(literal(unicodedata.normalize(form, w)) for w in ws) + " },")
        out.append("};")
        out.append("")
    v1 = words(os.path.join(BASE, "electrum", "mnemonic_v1", "wordlist", "english.txt"))
    assert len(v1) == 1626
    out.append("/* the word list of the first Electrum seeds (Electrum 1.x), in its order */")
    out.append("static const char *const sh_electrum1_words[1626] = {\n  " + ",\n  ".join(literal(w) for w in v1) + " };")
    out.append("")
    out.append("#endif")
    dst = os.path.join(src_dir, "wordlists_more.h")
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("written", os.path.normpath(dst))
    return 0


if __name__ == "__main__":
    sys.exit(main())
