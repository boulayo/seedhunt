# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""An example of families of your own for make_low_entropy.py.

    python make_low_entropy.py --plugin plugin_example.py --only my-dates,my-acrostic,my-counter --out my-model

A plugin is a Python file.  It gets `family` (the decorator that registers a family) and `WORDLIST` (the 2048 BIP39
words) from make_low_entropy.py.  A family is a function of one argument, c:

    c.n, c.nbytes, c.hexlen     the phrase length in words, its entropy in bytes and in hex digits
    c.texts                     the texts of the text families (bytes), your --wordlist files included
    c.rule(about, lines)        add lines of the model language: phrase / entropy / generator (see the README)
    c.entropies(about, items)   add a list of entropies: bytes of length c.nbytes, or hex strings
    c.phrases(about, items)     add a list of phrases: strings of BIP39 words

@family(name, share, lists=True) marks a family that writes a list file; words=(12,) limits it to some lengths."""
import hashlib


@family("my-dates", 0.02, lists=True)
def my_dates(c):
    # the entropy is the SHA-256 of a name and a year, the way somebody might "make it personal"
    names = ["alice", "bob", "satoshi"]
    c.entropies("SHA-256 of a name followed by a year", [hashlib.sha256(f"{n}{y}".encode()).digest()[:c.nbytes] for n in names for y in range(1950, 2021)])


@family("my-acrostic", 0.01, lists=True, words=(12,))
def my_acrostic(c):
    # phrases whose words start with the letters of a twelve-letter text, taking the first word of the list for each letter
    # (a phrase is searched only if its checksum is valid, unless the model has a `raw` scheme: most made-up phrases are not)
    first = {}
    for w in WORDLIST:
        first.setdefault(w[0], w)
    texts = ["bitcoinpuzzl", "tothemoonnow"]
    c.phrases("the first BIP39 word of each letter of a twelve-letter text", [" ".join(first[ch] for ch in t) for t in texts if all(ch in first for ch in t)])


@family("my-counter", 0.01)
def my_counter(c):
    # no list needed: lines of the model language.  Here: an entropy that is all 5a except its last two bytes
    c.rule("all 5a but the last two bytes", ["entropy 1 " + "5a" * (c.nbytes - 2) + "????"])
