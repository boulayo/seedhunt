#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""Write a seedhunt model of low-entropy phrases: what a person types, a test uses, or a weak generator produces
instead of 128 random bits.

    python make_low_entropy.py                      the standard model, low-entropy.model, next to this file
    python make_low_entropy.py --list               the families, how many phrases each holds, how long each takes
    python make_low_entropy.py --full --out DIR     also the families that need list files (texts, hashes, dates ...)
                                                    (a family named in --only is made even without --full)

The collection is a set of families.  Each family is a small function below that gives lines of the model language
(`phrase`, `entropy`, `generator`) or yields entropies and phrases for a list file.  To change the collection:

    --only a,b / --skip a,b        choose families            --share name=0.2      change the weight of one
    --words 12,18,24               phrase lengths             --group-share 0.001   weight of all of it in the tree
    --target ADDRESS (repeatable)  --plan "paths"             --pass TEXT (repeatable: passphrases to try as well)
    --wordlist FILE (repeatable)   texts of your own for the text and hash families (one per line; needs --full)
    --plugin FILE.py (repeatable)  families of your own: see plugin_example.py

A family written in a plugin is a function `family(c)` that calls c.rule(...), c.entropies(...) or c.phrases(...)."""
import argparse
import datetime
import hashlib
import importlib.util
import itertools
import pathlib
import re
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WORDLIST = re.findall(r'"([a-z]+)"', (HERE.parent.parent / "src" / "wordlist.h").read_text(encoding="utf-8"))
DEFAULT_TARGETS = ["1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ", "1Arzbmrwz1hkTwDtHqZoh4SkdA2MtJbego", "1PrHYe3sL6hLmScuAKhCmn7vQ88kceyHoM"]
DEFAULT_PLAN = "m/44'/0'/0'/0/0-2 m/44'/0'/1'/0/0 m/44'/0'/2'/0/0 m/0'/0/0-2"
FAMILIES = []                       # (name, share, needs list files, function, word counts it makes sense for or None)


def family(name, share, lists=False, words=None):
    """Registers a family: a function of one argument (a Ctx) that adds rules to the model."""
    def register(fn):
        FAMILIES.append((name, share, lists, fn, words))
        return fn
    return register


class Ctx:
    """What a family function gets: the phrase length it is asked for, and the three ways to add to the model."""

    seen = set()                                # the patterns the families called so far hold

    def __init__(self, n, out_dir, texts):
        self.n = n                              # words of the phrase
        self.nbytes = n * 4 // 3                # bytes of its entropy
        self.hexlen = 2 * self.nbytes
        self.out_dir = out_dir
        self.texts = texts                      # texts for the families that hash or pad a text (bytes)
        self.rules = []                         # (name, share, about, lines, seeds)
        self.name = self.share = None
        self.lists = {}

    def tag(self):
        return "" if self.n == 12 else f"-{self.n}"

    def seeds(self, line):
        """How many seeds a line of the model language gives (candidates that pass the BIP39 checksum)."""
        t = line.split()
        if t[0] == "phrase":
            c = 1
            for s in t[2:]:
                c *= 2048 if s == "*" else len(self.lists[s[1:]]) if s.startswith("@") else 1
            return c / 2 ** (self.n // 3)
        if t[0] == "entropy":
            return 16 ** (t[2].count("?") + len(set(ch for ch in t[2] if "G" <= ch <= "Z")))
        if t[0] == "generator":
            a, b = t[3].split("-")
            return int(b, 0) - int(a, 0) + 1
        return 0

    def rule(self, about, lines, name=None, lists=None):
        """A rule of the model: `about` is its comment, `lines` its phrase / entropy / generator lines.
        lists: {name: [words]} for the @lists the lines use."""
        self.lists.update(lists or {})
        pattern = lambda line: (self.n, *line.split()[:1], *line.split()[2:])    # the line without its weight
        lines = [l for l in lines if pattern(l) not in Ctx.seen]                 # searched once: an earlier family holds it
        Ctx.seen.update(map(pattern, lines))
        if not lines:
            return
        self.rules.append(((name or self.name) + self.tag(), self.share, about, list(lines), sum(self.seeds(l) for l in lines)))

    def _write(self, name, items):
        items = sorted(set(items))
        fn = f"low-entropy-{name}{self.tag()}.txt"
        (self.out_dir / fn).write_text("\n".join(items) + "\n", encoding="utf-8")
        return fn, len(items)

    def entropies(self, about, entropies, name=None):
        """A rule whose candidates are the given entropies (bytes of the right length, or hex strings); written to a list file."""
        name = name or self.name
        hexes = [e.hex() if isinstance(e, (bytes, bytearray)) else e.lower() for e in entropies]
        if any(len(h) != self.hexlen for h in hexes):
            raise ValueError(f"family {name}: an entropy that is not {self.nbytes} bytes long")
        fn, n = self._write(name, hexes)
        self.rules.append((name + self.tag(), self.share, f"{about} ({n:,} in {fn})", [f'entropies 1 "{fn}"'], n))

    def phrases(self, about, phrases, name=None):
        """A rule whose candidates are the given phrases (strings of BIP39 words); written to a list file."""
        name = name or self.name
        fn, n = self._write(name, [" ".join(p.split()) for p in phrases])
        self.rules.append((name + self.tag(), self.share, f"{about} ({n:,} in {fn})", [f'phrases 1 "{fn}"'], n / 2 ** (self.n // 3)))


# =====================================================================================================================
# families that need no file

@family("known", 0.12)
def known(c):
    lines = []
    if c.n == 12:                                           # the official BIP39 test vectors of twelve words
        lines += ["phrase 1 " + v for v in """abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
legal winner thank year wave sausage worth useful legal winner thank yellow
letter advice cage absurd amount doctor acoustic avoid letter advice cage above
zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong
ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic
scheme spot photo card baby mountain device kick cradle pact join borrow
cat swing flag economy stadium alone churn speed unique patch report train
vessel ladder alter error federal sibling chat ability sun glass valve picture""".splitlines()]
    nb = c.nbytes
    cyc = lambda s: (s * (c.hexlen // len(s) + 1))[:c.hexlen]
    hand = [bytes(range(nb)).hex(), bytes(range(1, nb + 1)).hex(), bytes(range(nb - 1, -1, -1)).hex(), bytes(range(nb, 0, -1)).hex(),
            cyc(bytes(17 * i for i in range(16)).hex()), cyc(bytes(17 * i for i in range(15, -1, -1)).hex()),
            cyc("0123456789abcdef"), cyc("fedcba9876543210"), cyc("0123456789abcdeffedcba9876543210"), cyc("fedcba98765432100123456789abcdef"),
            cyc("deadbeef"), cyc("cafebabe"), cyc("0badc0de"), cyc("feedface"), cyc("12345678"), cyc("1234567890abcdef"),
            cyc("31415926535897932384626433832795028841971693993751058209749445923"), cyc("27182818284590452353602874713526624977572470936999595749669676277"),
            cyc("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"), cyc("7f"), cyc("80")]
    lines += [f"entropy 1 {h}" for h in dict.fromkeys(hand)]
    c.rule("the official BIP39 test vectors; counting bytes, well-known constants", lines)


@family("repeated-entropy", 0.08)
def repeated_entropy(c):
    lines = ["entropy 3 " + "G" * c.hexlen, "entropy 2 " + "GH" * c.nbytes, "entropy 1 " + "GHIJ" * (c.nbytes // 2)]
    if c.nbytes % 3 == 1:
        lines.append("entropy 1 " + ("GHIJKL" * c.nbytes)[:c.hexlen])
    c.rule("the same hex digit, byte or 16 bits all along the entropy; three bytes repeated where the length leaves a remainder", lines)


@family("one-word", 0.08)
def one_word(c):
    n = c.n
    lines = []
    for k in range(1, n):                                    # the first k places hold one word, the rest another
        lines.append("phrase %d " % (3 if k == n - 1 else 1) + " ".join(["*"] + ["=1"] * (k - 1) + ["*"] + [f"={k + 1}"] * (n - k - 1)))
    for k in range(1, n - 1):                                # one word everywhere but in place k + 1
        lines.append("phrase 1 " + " ".join(["*"] + ["=1"] * (k - 1) + ["*"] + ["=1"] * (n - k - 1)))
    c.rule("one word repeated and a last word that fits the checksum; two runs of one word each, split anywhere; one word everywhere but in one place", lines)


@family("small-number", 0.08)
def small_number(c):
    lines = []
    for free, w in ((4, 4), (6, 3), (8, 2)):
        lines.append(f"entropy {w} " + "0" * (c.hexlen - free) + "?" * free)       # 1, 2, 3 ... as one big number
        lines.append(f"entropy {w} " + "?" * free + "0" * (c.hexlen - free))       # the same bytes at the start (little-endian habits)
    for free, w in ((4, 2), (6, 1)):
        lines.append(f"entropy {w} " + "f" * (c.hexlen - free) + "?" * free)
        lines.append(f"entropy {w} " + "?" * free + "f" * (c.hexlen - free))
    c.rule("entropy = a number below 2^16, 2^24, 2^32, written at either end; and just below the largest value", lines)


@family("two-bytes", 0.06)
def two_bytes(c):
    lines = []
    for bg in "0f":
        for a, b in itertools.combinations(range(c.nbytes), 2):
            h = [bg * 2] * c.nbytes
            h[a] = h[b] = "??"
            lines.append("entropy 1 " + "".join(h))
    c.rule("two bytes of any value, anywhere, all the others 00 (or ff)", lines)


@family("first-words", 0.04, words=(12,))
def first_words(c):
    c.rule("phrases made only of the first four words of the BIP39 list, or only of the last four, in any arrangement",
           ["phrase 1 " + " ".join(["@first4"] * c.n), "phrase 1 " + " ".join(["@last4"] * c.n)],
           lists={"first4": WORDLIST[:4], "last4": WORDLIST[-4:]})


@family("two-words", 0.06, words=(12,))
def two_words(c):
    n = c.n
    lines = []
    for mask in range(1, 1 << (n - 1)):                      # place 1 holds the first word; mask: the places of the second
        second = [i + 1 for i in range(n - 1) if mask >> i & 1]
        lines.append("phrase 1 " + " ".join(["*"] + ["=1" if i not in second else "*" if i == second[0] else f"={second[0] + 1}" for i in range(1, n)]))
    c.rule("phrases made of two words only, in every arrangement", lines)


@family("runs", 0.06)
def runs(c):
    n = c.n
    lines = ["phrase 2 " + " ".join(["*"] + [f"{d:+d}"] * (n - 1)) for d in range(-1023, 1025) if d]
    lines += ["phrase 1 " + " ".join(["*"] + [f"{d:+d}"] * (n - 2) + ["*"]) for d in range(-64, 65) if d]
    c.rule("words at a constant step in the BIP39 list (next word, every second word, backwards ...), around its end;"
           " and the same with a last word that fits the checksum, for steps up to 64", lines)


@family("three-words-cycle", 0.03)
def three_words_cycle(c):
    c.rule("three words repeated all along the phrase", ["phrase 1 * * * " + " ".join(f"={i % 3 + 1}" for i in range(3, c.n))])


@family("repeated-32-bits", 0.03)
def repeated_32_bits(c):
    c.rule("the same 32 bits all along the entropy", ["entropy 1 " + "GHIJKLMN" * (c.nbytes // 4)])


@family("three-bytes", 0.02, words=(12,))
def three_bytes(c):
    lines = []
    for pos in itertools.combinations(range(c.nbytes), 3):
        h = ["00"] * c.nbytes
        for q in pos:
            h[q] = "??"
        lines.append("entropy 1 " + "".join(h))
    c.rule("three bytes of any value, anywhere, all the others 00", lines)


# ---- weak generators: a 32-bit seed in, an entropy out (`seedhunt generators` lists them) --------------------------
FULL32 = "0-4294967295"


@family("milk-sad", 0.10)
def milk_sad(c):
    c.rule("MT19937 from a 32-bit seed, one byte from the top of each output: libbitcoin `bx seed` before 2023 (the Milk Sad flaw; its default is 18 words)",
           [f"generator 1 mt19937-high {FULL32}"])


@family("mersenne-twister", 0.05)
def mersenne_twister(c):
    c.rule("other ways to take bytes from MT19937 seeded with 32 bits: the low byte of each output, whole outputs in either byte order",
           [f"generator 2 mt19937-low {FULL32}", f"generator 1 mt19937-words-le {FULL32}", f"generator 1 mt19937-words-be {FULL32}"])


@family("python-random", 0.06)
def python_random(c):
    c.rule("Python's random module after random.seed(n), n below 2^32: a byte at a time, randbytes, or one big number",
           [f"generator 2 python-getrandbits8 {FULL32}", f"generator 2 python-randbytes {FULL32}", f"generator 1 python-getrandbits-be {FULL32}"])


@family("java-msvc", 0.04)
def java_msvc(c):
    c.rule("java.util.Random(n).nextBytes and Microsoft's srand(n) / rand(), n below 2^32", [f"generator 1 java-random {FULL32}", f"generator 1 msvc-rand {FULL32}"])


@family("hash-of-number", 0.05)
def hash_of_number(c):
    lines = ["generator 2 sha256-decimal 0-999999999", "generator 2 sha256-decimal-nl 0-999999999"]
    if c.nbytes == 16:
        lines += ["generator 1 md5-decimal 0-999999999", "generator 1 md5-decimal-nl 0-999999999"]
    c.rule("the hash of a number below 1e9 written in digits, with and without the line feed that `echo` adds", lines)


# =====================================================================================================================
# families that write list files (--full)

@family("byte-progression", 0.02, lists=True)
def byte_progression(c):
    ents = [bytes((s + i * d) & 255 for i in range(c.nbytes)) for s in range(256) for d in range(256)]
    ents += [bytes.fromhex("".join("%x" % ((s + i * d) & 15) for i in range(c.hexlen))) for s in range(16) for d in range(16)]
    c.entropies("bytes (or hex digits) that grow by a constant step from any start", ents)


PASSWORDS = """password 123456 12345678 123456789 1234567890 qwerty abc123 111111 letmein monkey dragon iloveyou admin welcome login master
hello freedom whatever trustno1 secret passw0rd password1 qwertyuiop asdfghjkl zxcvbnm 000000 666666 7777777 888888 987654321
bitcoin Bitcoin BITCOIN btc BTC satoshi Satoshi nakamoto Nakamoto satoshinakamoto blockchain crypto wallet seed mnemonic entropy
hodl HODL tothemoon moon lambo private key privatekey test testing example default changeme correct horse battery staple
god love sex money secret1 hunter2 football baseball superman batman shadow sunshine princess computer internet""".split()


def texts_builtin():
    t = list(PASSWORDS) + ["correct horse battery staple", "satoshi nakamoto", "to the moon"]
    t += WORDLIST
    t += [str(i) for i in range(10000)]
    day = datetime.date(2009, 1, 3)
    while day <= datetime.date(2020, 12, 31):
        t += [day.strftime(f) for f in ("%Y%m%d", "%Y-%m-%d", "%d/%m/%Y", "%d%m%Y", "%m/%d/%Y", "%d.%m.%Y")]
        day += datetime.timedelta(days=1)
    return [x.encode() for x in t]


@family("text-as-entropy", 0.03, lists=True)
def text_as_entropy(c):
    nb, ents = c.nbytes, []
    for t in c.texts:
        if 0 < len(t) <= nb:
            ents += [t + b"\0" * (nb - len(t)), b"\0" * (nb - len(t)) + t, t + b" " * (nb - len(t)), (t * nb)[:nb]]
    c.entropies("the bytes of a text used as the entropy: padded with zeros at either end, with spaces, or repeated to fill", ents)


@family("hash-of-text", 0.05, lists=True)
def hash_of_text(c):
    nb, ents = c.nbytes, []
    for t in c.texts:
        for m in (t, t + b"\n"):
            ents += [hashlib.sha256(m).digest()[:nb], hashlib.sha512(m).digest()[:nb], hashlib.sha256(hashlib.sha256(m).digest()).digest()[:nb]]
            if nb <= 20:
                ents.append(hashlib.sha1(m).digest()[:nb])
            if nb == 16:
                ents.append(hashlib.md5(m).digest())
    c.entropies("the first bytes of a hash of a text (SHA-256, SHA-512, double SHA-256, SHA-1, MD5), with and without a line feed after it", ents)


# =====================================================================================================================
def main():
    ap = argparse.ArgumentParser(description="write a seedhunt model of low-entropy phrases", epilog="see the top of this file for how to add families")
    ap.add_argument("--list", action="store_true", help="print the families and stop")
    ap.add_argument("--full", action="store_true", help="also the families that write list files")
    ap.add_argument("--out", help="folder to write to (default: next to this file; with --full, a plugin or a word list: low-entropy-full/ in the current folder)")
    ap.add_argument("--only", default="", help="families to make, by name, separated by commas")
    ap.add_argument("--skip", default="", help="families to leave out")
    ap.add_argument("--share", action="append", default=[], metavar="NAME=X", help="weight of a family among the families")
    ap.add_argument("--group-share", type=float, default=0.001, help="weight of the whole collection in the tree (default 0.001)")
    ap.add_argument("--words", default="12", help="phrase lengths, separated by commas (default 12; 12, 15, 18, 21, 24)")
    ap.add_argument("--target", action="append", default=[], help="address to look for (repeatable; default: the three of the BLM puzzle)")
    ap.add_argument("--plan", default=DEFAULT_PLAN, help="derivation paths")
    ap.add_argument("--pass", dest="passes", action="append", default=[], metavar="TEXT", help="a passphrase to try besides none (repeatable)")
    ap.add_argument("--wordlist", action="append", default=[], metavar="FILE", help="texts of your own, one per line, for the text and hash families")
    ap.add_argument("--plugin", action="append", default=[], metavar="FILE.py", help="a Python file that defines more families")
    ap.add_argument("--rate", type=float, default=173000, help="seeds per second, for the times printed (default 173000)")
    ap.add_argument("--plan-name", default="core", help="the plan of the including model the fragment uses (default core)")
    a = ap.parse_args()

    for path in a.plugin:                                    # a plugin registers its families with the decorator of this module
        spec = importlib.util.spec_from_file_location(pathlib.Path(path).stem, path)
        mod = importlib.util.module_from_spec(spec)
        mod.family, mod.WORDLIST = family, WORDLIST
        spec.loader.exec_module(mod)
    words = [int(x) for x in a.words.split(",")]
    if any(n not in (12, 15, 18, 21, 24) for n in words):
        sys.exit("--words: 12, 15, 18, 21 or 24")
    only, skip = set(filter(None, a.only.split(","))), set(filter(None, a.skip.split(",")))
    names = {f[0] for f in FAMILIES}
    shares = dict(s.split("=") for s in a.share)
    for unknown in sorted((only | skip | set(shares)) - names):
        sys.exit(f"no family called {unknown}; there are: {', '.join(sorted(names))}")
    full = a.full or bool(a.wordlist)
    standard = not (full or a.out or a.plugin)
    out_dir = pathlib.Path(a.out) if a.out else HERE if standard else pathlib.Path("low-entropy-full")
    if a.list:                                               # nothing is kept: the lists are only counted
        out_dir = pathlib.Path(tempfile.mkdtemp())
    out_dir.mkdir(parents=True, exist_ok=True)
    texts = None
    rules, lists = [], {}
    for n in words:
        for name, share, needs_lists, fn, for_words in FAMILIES:
            if (only and name not in only) or name in skip or (needs_lists and not full and name not in only) or (for_words and n not in for_words):
                continue
            if needs_lists and texts is None:
                texts = texts_builtin()
                for wl in a.wordlist:
                    texts += [l.rstrip("\r\n").encode() for l in open(wl, encoding="utf-8") if l.strip()]
                texts = list(dict.fromkeys(texts))
            c = Ctx(n, out_dir, texts)
            c.name, c.share = name, float(shares.get(name, share))
            fn(c)
            rules += [(n,) + r for r in c.rules]
            lists.update(c.lists)

    shown, drop = [], False                                  # the options that decide the content: not the folder
    for x in sys.argv[1:]:
        if drop or x == "--out":
            drop = not drop
            continue
        shown.append(x)
    total = sum(r[5] for r in rules)
    table = ["family                         phrases    time at %.0f seeds/s" % a.rate]
    for n, name, share, about, lines, seeds in rules:
        secs = seeds / a.rate
        table.append("%-24s %14s    %s" % (name, f"{seeds:,.0f}", "%.1f h" % (secs / 3600) if secs > 5400 else "%.0f min" % (secs / 60) if secs > 90 else "%.0f s" % secs))
    table.append("%-24s %14s    %.1f h" % ("all", f"{total:,.0f}", total / a.rate / 3600))
    if a.list:
        print("\n".join(table))
        if not full:
            print("not shown (they write list files: add --full):", ", ".join(f[0] for f in FAMILIES if f[2]))
        return

    o = ["# SPDX-License-Identifier: AGPL-3.0-or-later", "# SPDX-FileCopyrightText: 2026 Leonardo Boulay",
         "# low-entropy.model - written by make_low_entropy.py" + "".join(" " + x for x in shown) + ": change the script or its options, not this file.",
         "#",
         "# Phrases of low entropy: the ones a person types, a test uses, or a weak generator produces.  \"Low entropy\" has no",
         "# boundary, so this is a list of families, each one closed and counted; what is in none of them is not searched.",
         "# The families overlap a little (the same phrase can be in two): that costs seconds.",
         "#",
         "# How likely is it that a funded address sits on such a phrase?  Programs watch the obvious families and empty any",
         "# address on them within minutes, so for coins that have stayed put for years the first families are close to",
         "# excluded and the large ones are unlikely.  The share of the whole group is an estimate, not a measurement: change",
         "# it (--group-share) to what you believe.  Inside the group the shares only decide the order of the work: the",
         "# small and classic families first, the large ones last.",
         "#"]
    o += ["# " + l for l in table]
    o += [""] + [f"target {t}" for t in (a.target or DEFAULT_TARGETS)] + ["", f"plan core {a.plan}", "", "passes plain", "  none 1"]
    o += ['  "%s" %g' % (p.replace("\\", "\\\\").replace('"', '\\"'), 0.2 / len(a.passes)) for p in a.passes]
    o += ["end", "schemes wallet", "  bip39 core 1", "end", "use passes plain", "use schemes wallet", ""]
    o += [f"list {k} {' '.join(v)}" for k, v in sorted(lists.items())]
    o += ["", f"group low-entropy {a.group_share:g}"]
    for n, name, share, about, lines, seeds in rules:
        o += [f"  # {about}", f"  rule {name} {share:g}"] + (["    words %d" % n] if n != 12 else []) + ["    " + l for l in lines] + ["  end", ""]
    o += ["end", "", f"void not-low-entropy {1 - a.group_share:g}          # every phrase this model does not describe"]
    (out_dir / "low-entropy.model").write_text("\n".join(o) + "\n", encoding="utf-8")
    # the same collection as a fragment: no targets, no paths, no void.  Another model takes it in with  include "low-entropy.inc"
    # at the top level of its tree; the group then weighs `--group-share` among the top-level nodes of that model.
    f = ["# SPDX-License-Identifier: AGPL-3.0-or-later", "# SPDX-FileCopyrightText: 2026 Leonardo Boulay",
         "# low-entropy.inc - written by make_low_entropy.py" + "".join(" " + x for x in shown) + ": the low-entropy families as a group for another model.",
         "# Use:  include \"low-entropy.inc\"  at the top level of a model that has a plan called `%s`.  See low-entropy.model for what the families are." % a.plan_name,
         "", "passes le_plain", "  none 1"]
    f += ['  "%s" %g' % (p.replace("\\", "\\\\").replace('"', '\\"'), 0.2 / len(a.passes)) for p in a.passes]
    f += ["end", "schemes le_wallet", f"  bip39 {a.plan_name} 1", "end"]
    f += [f"list {k} {' '.join(v)}" for k, v in sorted(lists.items())]
    f += ["", f"group low-entropy {a.group_share:g}", "  use passes le_plain", "  use schemes le_wallet"]
    for n, name, share, about, lines, seeds in rules:
        f += [f"  rule {name} {share:g}"] + (["    words %d" % n] if n != 12 else []) + ["    " + l for l in lines] + ["  end"]
    f += ["end"]
    (out_dir / "low-entropy.inc").write_text("\n".join(f) + "\n", encoding="utf-8")
    print("\n".join(table))
    print("written:", out_dir / "low-entropy.model", "and low-entropy.inc")


if __name__ == "__main__":
    main()
