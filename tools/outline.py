#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""outline.py - the outline of a text for `subsequence`: its words of the list, the number of other words between them,
and the ends of its sentences.  A model can then be published without the text it searches.

    python outline.py TEXT [WORDLIST] > outline.txt

TEXT is read as UTF-8.  WORDLIST is a file with one word a line (default: the English BIP39 list, read from
src/wordlist.h).  The text is cut exactly as seedhunt cuts it: at white space; the
punctuation at the ends of a piece is dropped; a piece that ends with . ! or ? ends a sentence; `friend's` is the word
`friend`; every piece with a letter or a digit counts as one word.  In the outline `_` is a word that is not of the
list, `_7` seven of them, `.` the end of a sentence.  `seedhunt` reads the outline as it would read the text."""
import pathlib
import re
import sys
import textwrap

EDGE = set("‘’‚‛“”„–—…‐‑‒―•′″")


def wchar(c):
    return c.isascii() and c.isalnum() or (not c.isascii() and c not in EDGE and not "\u0080" <= c <= "\u00bf")


def pieces(text, words):
    """yields (word of the list or None, ends a sentence) for every word of the text"""
    out = []
    for tok in text.split():
        a, b, end = 0, len(tok), False
        while b > a and not wchar(tok[b - 1]):
            end = end or tok[b - 1] in ".!?"
            b -= 1
        while a < b and not wchar(tok[a]):
            a += 1
        if a == b:
            if end and out:
                out[-1] = (out[-1][0], True)
            continue
        w = "".join(c.lower() if c.isascii() else c for c in tok[a:b])
        if w not in words and len(w) > 2 and w[-1] == "s" and w[-2] in "'’":
            w = w[:-2]
        out.append((w if w in words else None, end))
    return out


def outline(pcs):
    parts, gap = [], 0

    def flush():
        nonlocal gap
        if gap:
            parts.append("_" if gap == 1 else "_%d" % gap)
            gap = 0

    for w, end in pcs:
        if w:
            flush()
            parts.append(w)
        else:
            gap += 1
        if end:
            flush()
            parts.append(".")
    flush()
    return parts


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    here = pathlib.Path(__file__).resolve().parent
    if len(sys.argv) > 2:
        words = set(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").split())
    else:
        words = set(re.findall(r'"([a-z]+)"', (here.parent / "src" / "wordlist.h").read_text(encoding="utf-8")))
    pcs = pieces(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"), words)
    print("\n".join(textwrap.wrap(" ".join(outline(pcs)), 110)))
    n = sum(1 for w, _ in pcs if w)
    print("%d words, %d of the list, %d sentences" % (len(pcs), n, sum(1 for _, e in pcs if e)), file=sys.stderr)


if __name__ == "__main__":
    main()
