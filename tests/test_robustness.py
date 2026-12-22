#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""What must hold when something is wrong or unusual: a mistyped option, a model with a mistake, a passphrase in
another alphabet, a damaged journal, a disk that is full, two runs on one journal.

    python tests/test_robustness.py ./seedhunt

A mistake must be refused with a message that names it, and nothing that a search has earned (journal, FOUND file,
tuning) may be lost or written wrong."""
import os, pathlib, random, re, subprocess, sys, tempfile, time, unicodedata
from bip_utils import Bip32Slip10Secp256k1
from coincurve import PublicKey
from reference import address, bip39_seed, electrum_seed

if hasattr(sys.stdout, "reconfigure"):                       # a Windows console in another code page must not stop the report
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
EXE = os.path.abspath(sys.argv[1])
ROOT = pathlib.Path(__file__).resolve().parent.parent
QUIET = ["--tune", "none", "--rate", "100000", "--gpu", "off"]    # the same plan on every machine; the processor alone
ARMY = "army van defense carry jealous true garbage claim echo media make crunch"
ELECTRUM = "belt evidence behave draft affair obvious dawn fashion pact voyage tragic loop"     # a "standard" Electrum seed
NOBODY = "1111111111111111111114oLvT2"                       # the address of the key hash zero: no phrase leads to it
fails = 0


def check(name, cond, detail=""):
    global fails
    print(("ok    " if cond else "FAIL  ") + name + (("  " + str(detail)) if detail and not cond else ""), flush=True)
    fails += 0 if cond else 1


def run(*args, timeout=600):
    p = subprocess.run([EXE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=TMP, timeout=timeout, env=ENV)
    return p.returncode, p.stdout + p.stderr


def model(name, text):
    """Write a model in the folder of the test and give its path."""
    path = pathlib.Path(TMP, name + ".model")
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return str(path)


def refused(name, args, needle):
    rc, out = run(*args)
    check(name, rc == 1 and needle in out, (rc, out[-300:]))


HEAD = "target %s\nplan p m/0/0\nschemes s\n  raw p 1\nend\nuse schemes s\n" % NOBODY
ZOO = "rule r 1\n  words 2\n  phrase 1 zoo zoo\nend\n"
FOUR = "rule r 1\n  words 4\n  pick all from army van zoo carry\nend\n"
# two rules, one small and one large, in a plan of six units (three passphrases) on the default paths: nothing is found
SIX = """target %s
passes p
  none 3
  "unused" 1
  "another one" 0.5
end
orders o
  chain 1 army>van>defense>carry>jealous>true>garbage>claim
end
orders od
  chain 1 abandon>ability>able>about>above>absent>absorb>abstract>absurd
end
use orders o
use passes p
group readings 3
  rule decoy 1
    pick all from abandon ability able about above absent absorb abstract absurd abuse access accident
    orders od
  end
  rule planted 2
    pick all from army van defense carry jealous true garbage claim
    pick 4 from echo media make crunch zoo zone zero
  end
end
void elsewhere 1
""" % NOBODY
# one unit of hours of work
LONG = "target %s\nplan core m/44'/0'/0'/0/0\nrule big\n  phrase 1 army van defense carry jealous true garbage claim echo ? ? ?\nend\n" % NOBODY

with tempfile.TemporaryDirectory() as TMP:
    ENV = dict(os.environ, SEEDHUNT_HOME=str(pathlib.Path(TMP, "home")))    # nothing of the tests is written next to the program
    os.mkdir(ENV["SEEDHUNT_HOME"])
    six, long_one = model("six", SIX), model("long", LONG)

    # ------------------------------------------------------------------------------------------ 1. the command line
    refused("an unknown option is named", ["plan", six, "--bogus", "1"], "unknown option --bogus")
    refused("an option without its value is named", ["plan", six, "--threads"], "--threads needs a value")
    refused("a number with a letter after it is refused", ["plan", six, "--checkpoint", "5m"], "--checkpoint 5m: a number from")
    refused("a number out of range is refused", ["plan", six, "--threads", "5000"], "--threads 5000: a number from 0 to 1024")
    refused("blocks of no phrase are refused", ["run", six, "--block", "0"], "--block 0: a number from")
    refused("a word that is not one of those of its option is refused", ["plan", six, "--ui", "fancy"], "--ui fancy: one of these is expected: auto plain lines")
    refused("--priority takes low or normal, nothing else", ["run", six, "--priority", "high"], "--priority high: one of these is expected: low normal")
    refused("--done 0 is refused before the plan is made", ["plan", six, "--done", "0"], "--done 0: a number from")
    refused("check: an unknown option is not taken for the phrase", ["check", "zoo zoo", "--bogus"], "unknown option --bogus")
    refused("check: a path element of 2^31 or more is refused", ["check", "zoo zoo", "--plan", "m/2147483648"], "below 2^31")
    refused("check: a target that is no address is named", ["check", "zoo zoo", "--target", "04aaaa"], "bad address 04aaaa")
    refused("a passphrase of more than 256 bytes is refused", ["check", "zoo zoo", "--pass-hex", "61" * 257], "more than 256 bytes")
    refused("--pass-hex: a digit that is not hexadecimal is refused", ["check", "zoo zoo", "--pass-hex", "6g"], "--pass-hex: pairs of hexadecimal digits")
    rc, out = run("frobnicate", "--bogus")
    check("an unknown command is named in one line, not under the whole usage text", rc == 1 and len(out.splitlines()) == 1 and "unknown command frobnicate" in out, (rc, out[:300]))
    rc, out = run("check", "zoo zoo", "--pass", "-h")
    check("-h is the help only where a name is expected: after --pass it is the passphrase", rc == 0 and 'passphrase "-h" (2 bytes)' in out, (rc, out[:300]))
    rc, out = run("plan", six, "-h")
    check("-h after a command shows the usage text", rc == 0 and out.startswith("seedhunt ") and "usage: seedhunt COMMAND" in out, (rc, out[:200]))
    refused("check names the word of the phrase that is not in the list", ["check", "army van defnse carry"], 'word 3 of the phrase, "defnse", is not in the english list')
    refused("where names the word of the phrase that is not in the list", ["where", six, "army zoo vann carry", *QUIET], 'word 3 of the phrase, "vann", is not in the english list')
    for units in ("5x", "2-1", "0", "-3", "1-x"):
        refused("--units %s is refused: a unit, a range or a start is expected" % units, ["run", six, *QUIET, "--journal", "none", "--units", units], "--units %s: A, A-B or A- is expected" % units)
    refused("--units beyond the plan is refused, with the size of the plan", ["run", six, *QUIET, "--journal", "none", "--units", "7-9"], "--units 7-9: the plan has 6 units")
    three = model("three", HEAD + "".join("rule r%d 1\n  words 2\n  phrase 1 %s %s\nend\n" % (i, w, w) for i, w in enumerate(("zoo", "army", "van"))))
    for units, count in (("3", 1), ("2-", 2), ("2-99", 2), ("1-2", 2), ("1-", 3)):          # three units of one phrase each
        rc, out = run("run", three, *QUIET, "--journal", "none", "--units", units)
        ran = re.search(r"seed phrases tried in this run: (\d+)", out)
        check("--units %s runs %d of three units" % (units, count), rc == 0 and ran and int(ran.group(1)) == count, (rc, out[-300:]))
    rc, usage = run("help")
    long_lines = [ln for ln in usage.splitlines() if len(ln) > 110]
    check("the usage text has no line over 110 characters", rc == 0 and not long_lines, long_lines[:2])
    source = (ROOT / "src" / "main.c").read_text(encoding="utf-8")
    table = set(re.findall(r'\{ "(--[a-z-]+)"', source[source.index("OPTIONS[]"):source.index("};", source.index("OPTIONS[]"))]))
    told = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", usage)) - {"--help", "--pins"}       # --pins is the one without a value
    check("the usage text tells every option the program takes, and no other", table == told, sorted(table ^ told))

    # ------------------------------------------------------------------------- 2. passphrases in every alphabet
    # A wallet hashes a passphrase in one normal form whatever the keyboard sent: BIP39 in NFKD, Electrum in its own
    # folded form.  The reference is Python's unicodedata; the passphrase goes in as bytes (--pass-hex), composed and
    # decomposed, and both must lead to the address of the reference.
    rnd = random.Random(2026)
    ranges = [(0x20, 0x7E), (0xA0, 0x24F), (0x300, 0x36F), (0x370, 0x3FF), (0x400, 0x4FF), (0x5D0, 0x5EA), (0x621, 0x64A),
              (0x1E00, 0x1EFF), (0x1F00, 0x1F15), (0x2000, 0x200A), (0x2100, 0x2138), (0x2150, 0x217F), (0x2460, 0x24FF),
              (0x3041, 0x3096), (0x30A1, 0x30FA), (0x4E00, 0x9FA5), (0xAC00, 0xD7A3), (0xFB00, 0xFB06), (0xFF01, 0xFFDC)]
    passes = ["Café Ñandú", "ΣΊΣΥΦΟΣ ﬁn ½", "한글 パスワード", "ǅungla Ⅻ ẛ̣", " two  blanks\tand a tab ", "日本 語 abc 語", "İstanbul ΌΣΟΣ Σ"]
    while len(passes) < 40:
        text = ""
        while len(text.encode("utf-8")) < 60:
            lo, hi = rnd.choice(ranges)
            text += chr(rnd.randint(lo, hi))
        passes.append(text)
    wrong = []
    for text in passes:
        for form in ("NFC", "NFD"):
            typed = unicodedata.normalize(form, text).encode("utf-8").hex()
            for scheme, phrase, path, seed in (("bip39", ARMY, "m/44'/0'/0'/0/0", bip39_seed(ARMY, text)), ("electrum2", ELECTRUM, "m/0/3", electrum_seed(ELECTRUM, text))):
                rc, out = run("check", phrase, "--scheme", scheme, "--plan", path, "--pass-hex", typed, "--target", address(seed, path)[0])
                if rc != 10 or "MATCH with a target" not in out:
                    wrong.append((scheme, form, text))
    check("80 passphrases of many alphabets, composed and decomposed, give the addresses of BIP39 and of Electrum", not wrong, wrong[:3])
    cafe = address(bip39_seed(ARMY, "Café"), "m/44'/0'/0'/0/0")
    accents = model("accents", 'target %s\nplan p m/44\'/0\'/0\'/0/0\npasses ps\n  "Café" 1\nend\nuse passes ps\nrule r 1\n  phrase 1 %s\nend\n'
                    % (cafe[0], ARMY.replace("crunch", "?")))
    found = pathlib.Path(TMP, "accents.found")
    rc, out = run("run", accents, *QUIET, "--journal", "none", "--found", str(found))
    text = found.read_text(encoding="utf-8") if found.exists() else ""
    check("a passphrase with an accent in a model is found, with its key", rc == 10 and ARMY in text and cafe[1] in text and cafe[2] in text, (rc, out[-300:]))
    pathlib.Path(TMP, "nfd.txt").write_bytes(unicodedata.normalize("NFD", "Café").encode("utf-8"))
    rc, out = run("where", accents, ARMY, "--pass-file", str(pathlib.Path(TMP, "nfd.txt")), *QUIET)
    check("where: the same passphrase typed decomposed is the one of the plan", rc == 0 and "IN THE PLAN" in out, (rc, out[-300:]))
    alike = model("alike", 'target %s\nplan p m/44\'/0\'/0\'/0/0\nplan e m/0/0\npasses ps\n  none 0.4\n  "%s" 0.3\n  "%s" 0.2\n  "cafe" 0.1\nend\n'
                  'schemes s\n  bip39 p 0.5\n  electrum2 e 0.5\nend\nuse passes ps\nuse schemes s\nrule r 1\n  phrase 1 %s\nend\n'
                  % (NOBODY, unicodedata.normalize("NFC", "Café"), unicodedata.normalize("NFD", "Café"), ARMY.replace("crunch", "?")))
    rc, out = run("plan", alike, *QUIET)
    shares = sorted(round(float(ln.split()[1])) for ln in out.splitlines() if re.match(r" +\d+ +\d+\.\d{5} ", ln))
    rc2, ids = run("ids", alike, *QUIET)
    names = [ln.split()[0] for ln in ids.splitlines() if re.match(r"[0-9a-f]{32} ", ln)]
    check("passphrases a wallet hashes alike are one unit with their weights added: BIP39 joins the two forms of an accent, Electrum the capitals too",
          rc == 0 and rc2 == 0 and shares == [5, 20, 20, 25, 30] and len(set(names)) == 5, (shares, out[-400:]))

    # ------------------------------------------------------------------------------- 3. the sums of the planner
    # pins and chains that share phrases: what the plan says it covers is what its units hold, never more than everything
    orders = {"88.7500": "  free 0.3\n    minpins 1\n    pin 0.5 army@1\n  free 0.7\n",
              "88.7500 ": "  free 0.3\n    minpins 1\n    pin 0.5 army@1\n  chain 0.7 van>zoo\n",
              "90.6250": "  free 0.5\n    pin 0.5 army@1\n  chain 0.5 van>zoo\n"}
    for i, (share, lines) in enumerate(orders.items()):
        extra = 'passes ps\n  none 0.5\n  "moon" 0.5 pins 1\nend\nuse passes ps\n' if i == 2 else ""
        path = model("sum%d" % i, HEAD + "orders o\n" + lines + "end\nuse orders o\n" + extra + FOUR)
        rc, out = run("plan", path, *QUIET)
        units = [float(x) for x in re.findall(r"^\s*\d+\s+([\d.]+)\s+[\d.]+\s", out, re.M)]
        says = re.search(r"units? holds? ([\d.]+)% of the probability", out)
        check("plan: the units of overlapping orders add up to what the plan says it holds (%s%%)" % share.strip(),
              rc == 0 and says and says.group(1) == share.strip() and abs(sum(units) - float(share)) < 1e-3, (rc, out[-400:]))
    # Electrum hashes "moon" and "Moon" alike: the entry without `pins` carries both, so the plan holds no more than can be searched
    twelve = "rule r 1\n  pick all from %s\nend\n" % ARMY
    merged = model("merged", "target %s\nplan p m/0/0\nschemes s\n  bip39 p 0.5\n  electrum2 p 0.5\nend\nuse schemes s\n"
                   'passes ps\n  "moon" 0.5\n  "Moon" 0.5 pins 1\nend\nuse passes ps\norders o\n  free 1\n    pin 0.5 army@1\nend\nuse orders o\n' % NOBODY + twelve)
    rc, out = run("plan", merged, *QUIET)
    row = re.search(r"^  r +([\d.]+) +([\d.]+) +([\d.]+) +([\d.]+)%", out, re.M)
    check("plan: with passphrases that Electrum hashes alike, a rule holds in the plan no more than it can search",
          rc == 0 and row and float(row.group(3)) <= float(row.group(2)) and row.group(4) == "100.0", (rc, out[-500:]))
    # what is left out has a default: the share of a group and of a void is 1, and the plan `default` can be named
    short = model("short", "target %s\nschemes s\n  bip39 default 1\nend\nuse schemes s\ngroup g\n  void v\n  rule r\n    words 3\n    phrase 1 zoo zoo ?\n  end\nend\n" % NOBODY)
    rc, out = run("plan", short, *QUIET)
    check("a group and a void without a share have the share 1; a schemes block may name the plan `default`",
          rc == 0 and re.search(r"^ +v +1\.000 +50\.00000%", out, re.M) and re.search(r"default +m/44'/0'/0'/0/0-4", out), (rc, out[-500:]))
    rc, out = run("where", str(pathlib.Path(TMP, "sum0.model")), "van army zoo carry", *QUIET)
    check("where: a phrase that only the order without pins reaches is in the plan", rc == 0 and "IN THE PLAN: 1 unit" in out, (rc, out[-300:]))
    # a share too small for the decimals of its column is not written as zero
    tiny = model("tiny", HEAD + "void rest 1e9\n" + ZOO)
    rc, out = run("plan", tiny, *QUIET)
    check("plan: a share too small for the decimals of a column is written 1.00e-07, never 0.00000",
          rc == 0 and re.search(r"^ +1 +1\.00e-07 +1\.00e-07 .* raw/p r zoo zoo$", out, re.M) and "1 unit holds 1.00e-07% of the probability" in out
          and re.search(r"^  r +1\.00e-07 +1\.00e-07 +1\.00e-07 +100\.0%", out, re.M) and not re.search(r"\b0\.0+%? ", out), (rc, out[-500:]))
    rc, out = run("overlap", tiny, *QUIET, "--samples", "50")
    check("overlap: a plan without a phrase held twice has no heading of an empty table", rc == 0 and "0.0% of the plan" in out and "where the doubles are" not in out, (rc, out[-300:]))

    # --------------------------------------------------------------------------------------- 4. models with mistakes
    mistakes = [
        ("a name too long to be kept whole", HEAD + "rule " + "n" * 48 + " 1\n  words 2\n  phrase 1 zoo zoo\nend\n", ":7: the name of a rule is at most 47 characters"),
        ("a list that grows after a rule used it", HEAD + "list a army van\nrule r1 1\n  words 2\n  phrase 1 @a @a\nend\nlist a zoo carry\n" + ZOO, ":12: list a: a line above uses it already"),
        ("a passphrase written twice", HEAD + 'passes ps\n  "moon" 0.3\n  "moon" 0.2\n  none 0.5\nend\nuse passes ps\n' + ZOO, ":9: passes ps: the passphrase moon is there twice"),
        ("a scheme written twice", HEAD.replace("  raw p 1\n", "  raw p 0.5\n  raw p 0.5\n") + ZOO, ":5: schemes s: raw p is there twice"),
        ("groups inside one another without end", HEAD + "group g 1\n" * 70 + ZOO + "end\n" * 70, "groups inside one another more than 64 deep"),
        ("a plan of thousands of paths", HEAD.replace("m/0/0", " ".join("m/44'/%d'/0'/0/0-4" % i for i in range(400))) + ZOO, ":2: plan p: too long"),
        ("a line of 70000 characters", HEAD + "#" + "x" * 70000 + "\n" + ZOO, ":7: line too long"),
        ("a line of 9000 words", HEAD + "list a" + " army" * 9000 + "\n" + ZOO, ":7: too many words on one line"),
        ("a gap out of range", HEAD + "rule r 1\n  words 3\n  subsequence 1 any 1 gap 2000000000 zoo army van carry\nend\n", ":9: subsequence: gap 2000000000 is out of range"),
        ("layers that must hold words not in a list", HEAD + "rule r 1\n  words 2\n  layers 1 must gold / vote\nend\n", ":9: layers: must @list"),
        ("a tier of a table with no word", HEAD + "rule r 1\n  words 2\n  table\n    place 1 moon -moon 0.5\n  end\nend\n", ":10: table: place 1: a tier with no word"),
        ("a chain that names a word twice", HEAD + "orders o\n  chain 1 army>van>army\nend\nuse orders o\n" + FOUR, "no order option applies"),
        ("a block that is not closed before the next statement", HEAD + "orders o\n  free 1\n" + ZOO, ":9: `rule` inside the orders block o, begun at line 7: is its `end` missing?"),
        ("a rule that is not closed before the next", HEAD + "rule a 1\n  words 2\n  phrase 1 zoo zoo\n" + ZOO, ":10: `rule` inside the rule a, begun at line 7: is its `end` missing?"),
        ("a rule that is not closed before a block", HEAD + "rule a 1\n  words 2\n  phrase 1 zoo zoo\npasses ps\n  none 1\nend\n" + ZOO,
         ":10: rule a: no passes block ps above (or is the `end` of the rule, begun at line 7, missing?)"),
        ("a table that is not closed before the next rule", HEAD + "rule t 1\n  words 2\n  table\n    place 1 zoo 1\n    place 2 zoo 1\n" + ZOO,
         ":12: `rule` inside the table of the rule t, begun at line 9: is its `end` missing?"),
        ("a group that is not closed", HEAD + "group g 1\n" + ZOO, ":11: the group g, begun at line 7, has no `end`"),
        ("a block that is not closed at the end of the file", HEAD + ZOO + "orders o\n  free 1\n", ":12: the orders block o, begun at line 11, has no `end`"),
        ("a number of words with letters after it", HEAD + "rule r 1\n  words 2abc\n  phrase 1 zoo zoo\nend\n", ":8: usage: words <1..24>"),
        ("pins that is not a number", HEAD + 'passes ps\n  "moon" 1 pins two\nend\nuse passes ps\n' + ZOO, ":8: pins two: `pins N` takes the number of pinned positions"),
        ("a quantity with a letter after it", HEAD + "rule r 1\n  pick 1x from zoo army\nend\n", ":8: bad quantity 1x"),
        ("a place of a table that is not a number", HEAD + "rule r 1\n  words 2\n  table\n    place 1st zoo 1\n  end\nend\n", ":10: table: `place N ...` with N from 1 to 2"),
        ("a text in quotes that is not closed", HEAD + 'passes ps\n  "moon 1\nend\nuse passes ps\n' + ZOO, ":8: a text in quotes is not closed"),
        ("a \\x that is not followed by two hexadecimal digits", HEAD + 'passes ps\n  "ab\\xZZcd" 1\nend\nuse passes ps\n' + ZOO, ":8: in quotes, \\x takes two hexadecimal digits"),
        ("a byte zero in a text", HEAD + 'passes ps\n  "ab\\x00cd" 1\nend\nuse passes ps\n' + ZOO, ":8: in quotes, \\x takes two hexadecimal digits, not 00"),
    ]
    for name, text, needle in mistakes:
        refused("a model is refused, with the line: " + name, ["plan", model("mistake", text), *QUIET], needle)
    rc, out = run("plan", model("bom", b"\xef\xbb\xbf# saved by an editor that marks UTF-8\n" + (HEAD + ZOO).encode()), *QUIET)
    check("a model that starts with a byte order mark loads", rc == 0 and "raw/p r zoo zoo" in out, (rc, out[-300:]))
    for name, data in (("with its mark", b"\xff\xfe" + (HEAD + ZOO).encode("utf-16-le")), ("without a mark", (HEAD + ZOO).encode("utf-16-le"))):
        refused("a model saved as UTF-16 %s is refused, and the message says what to do" % name, ["plan", model("utf16", data), *QUIET], "is saved as UTF-16: save it as UTF-8")
    model("utf16", b"\xff\xfe" + ZOO.encode("utf-16-le"))
    refused("an included file saved as UTF-16 is named, with the line that includes it", ["plan", model("includes", HEAD + 'include "utf16.model"\n'), *QUIET],
            "includes.model:7: ")
    rc, out = run("plan", model("escapes", HEAD + 'passes ps\n  "a\\x41\\"\\\\" 1\nend\nuse passes ps\n' + ZOO), *QUIET)
    check('a text in quotes understands \\x41, \\" and \\\\', rc == 0 and 'pass="aA\\"\\\\"' in out, (rc, out[-300:]))
    rc, out = run("plan", model("open", HEAD + ZOO[:-len("end\n")]), *QUIET)
    check("a file that ends inside its last rule loads, with a warning that names the rule and its line",
          rc == 0 and "raw/p r zoo zoo" in out and "warning: rule r (line 7) has no `end`: the file ends inside it" in out, (rc, out[-400:]))
    rc, out = run("plan", model("closed", HEAD + ZOO), *QUIET)
    check("a file whose last rule is closed has no warning", rc == 0 and "warning" not in out, (rc, out[-300:]))
    rc, out = run("plan", model("brain", "target %s\nschemes s\n  brain 1\nend\nuse schemes s\n%s" % (NOBODY, ZOO)), *QUIET)
    check("a model of brain wallets alone needs no plan of paths", rc == 0 and "brain r zoo zoo" in out, (rc, out[-300:]))
    for path in sorted(ROOT.glob("campaigns/**/*.model")) + sorted(ROOT.glob("examples/*.model")):
        rc, out = run("plan", str(path), *QUIET, "--top", "0")
        check("%s loads" % path.relative_to(ROOT).as_posix(), rc == 0, (rc, out[-300:]))

    # -------------------------------------------------------------------------------------------------- 5. targets
    node = Bip32Slip10Secp256k1.FromSeed(bip39_seed(ARMY))
    key = PublicKey(node.DerivePath("m/44'/0'/0'/0/1").PublicKey().RawCompressed().ToBytes())
    for name, target, path in (("a public key of 66 digits", key.format().hex(), "m/44'/0'/0'/0/1"),
                               ("a public key of 130 digits", key.format(compressed=False).hex(), "m/44'/0'/0'/0/1"),
                               ("an extended public key, at the node it was exported from", node.DerivePath("m/84'/0'/0'").PublicKey().ToExtended(), "m/84'/0'/0'")):
        rc, out = run("check", ARMY, "--plan", path, "--target", target)
        check("a target can be " + name, rc == 10 and "MATCH with a target" in out, (rc, out[-300:]))
    mine = address(bip39_seed(ARMY), "m/44'/0'/0'/0/2")
    rc, out = run("check", ARMY, "--model", six, "--target", mine[0])
    check("--target takes the place of the targets of a model", rc == 10 and "MATCH with a target" in out, (rc, out[-300:]))

    # ------------------------------------------------------------------------------------------------- 6. the journal
    def units_done(journal, which=six):
        rc, out = run("status", which, *QUIET, "--journal", journal)
        m = re.search(r"journal \S+: (\d+) units? finished, (\d+) left half-way", out)
        return (int(m.group(1)), int(m.group(2)), out) if m else (-1, -1, out)

    # two runs on one journal
    first = subprocess.Popen([EXE, "run", long_one, *QUIET, "--journal", "lock.journal", "--max-time", "60", "--ui", "lines"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=TMP, env=ENV)
    try:
        deadline = time.time() + 30
        while not pathlib.Path(TMP, "lock.journal").exists() and time.time() < deadline:
            time.sleep(0.1)
        refused("a second run on the journal of a run that is going is refused", ["run", long_one, *QUIET, "--journal", "lock.journal", "--max-time", "1"],
                "another run is using the journal")
    finally:
        first.kill()
        first.wait()

    # a journal with a damaged stretch, and one cut in the middle of a line
    rc, out = run("run", six, *QUIET, "--journal", "torn.journal", "--units", "1-2")
    torn = pathlib.Path(TMP, "torn.journal")
    whole = torn.read_bytes()
    torn.write_bytes(whole + b"\0" * 300)                    # what a power cut can leave behind: no line end
    rc, out = run("run", six, *QUIET, "--journal", "torn.journal", "--units", "3-3")
    done, half, text = units_done("torn.journal")
    check("a journal with a damaged stretch: what is before and after it is read, and the damage is told",
          rc == 0 and done == 3 and "damaged line" in out + text, (rc, done, out[-300:]))
    cut = pathlib.Path(TMP, "cut.journal")
    cut.write_bytes(whole[:whole.index(b"\nD ") + 9])        # the second record stops half-way
    done, half, text = units_done("cut.journal")
    check("a journal cut in the middle of a record keeps the records before it", done == 1 and "damaged line" in text, (done, text[-300:]))
    rc, out = run("run", six, *QUIET, "--journal", "cut.journal", "--units", "1-3")
    done, half, text = units_done("cut.journal")
    check("the run that follows starts a new line and loses nothing", rc == 0 and done == 3 and b"\n\nD " not in cut.read_bytes() and cut.read_bytes().count(b"\nD ") >= 2, (rc, done))

    # a unit left half-way and finished later is one unit finished
    rc, out = run("run", long_one, *QUIET, "--journal", "half.journal", "--max-time", "1.5")
    half_way = pathlib.Path(TMP, "half.journal")
    record = re.search(r"^A ([0-9a-f]{32}) \d+$", half_way.read_text(), re.M)
    done, half, text = units_done("half.journal", long_one)
    check("a run stopped by --max-time ends with code 2 and leaves its unit half-way", rc == 2 and record and (done, half) == (0, 1), (rc, done, half))
    if record:
        with open(half_way, "a") as f:
            f.write("D %s\n" % record.group(1))
        done, half, text = units_done("half.journal", long_one)
        check("the half-way record of a unit that was finished later no longer counts", (done, half) == (1, 0), (done, half))

    # merge
    run("run", six, *QUIET, "--journal", "a.journal", "--units", "1-2")
    run("run", six, *QUIET, "--journal", "b.journal", "--units", "2-4")
    refused("merge: a journal is never written over", ["merge", "a.journal", "b.journal"], "is there already")
    refused("merge: the same journal twice is a mistake", ["merge", "new.journal", "a.journal", "a.journal"], "is given twice")
    rc, out = run("merge", "ab.journal", "a.journal", "b.journal")
    check("merge: two journals give one with the units of both", rc == 0 and units_done("ab.journal")[0] == 4, (rc, out[-300:]))

    # a disk that is full (Linux has a device that behaves like one)
    if os.path.exists("/dev/full"):
        rc, out = run("run", six, *QUIET, "--journal", "/dev/full", "--found", str(pathlib.Path(TMP, "full.found")))
        check("a journal that cannot be written stops the run with an error", rc == 1 and "cannot write the journal" in out, (rc, out[-300:]))

    # ------------------------------------------------------------------------------------------------ 7. the FOUND file
    planted = address(bip39_seed(ARMY), "m/44'/0'/0'/0/1")
    args = ["run", six, *QUIET, "--journal", "none", "--target", planted[0], "--units", "4-4"]
    refused("a run does not start when a hit could not be written", [*args, "--found", TMP], "where a hit would go")
    rc, out = run(*args, "--found", "hit.txt")
    hit = pathlib.Path(TMP, "hit.txt").read_text(encoding="utf-8") if rc == 10 else ""
    check("a hit is written with the phrase, the key as a WIF and the key in hexadecimal", rc == 10 and ARMY in hit and planted[1] in hit and planted[2] in hit, (rc, out[-300:]))
    rc, out = run(*args, "--found", "hit.txt")
    check("the next run says that the file already holds a hit", "already holds what an earlier run found" in out, (rc, out[-300:]))

    # ---------------------------------------------------------------------------------------------- 8. the tuning
    # a machine is measured once: a plan of another size uses the nearest measurement of this machine; `tune` measures again
    tune = ["--tune", "sizes.tune", "--tune-secs", "0.2"]
    sizes = pathlib.Path(TMP, "sizes.tune")
    rc, out = run("tune", "--plan", "m/0/0", *tune, timeout=1800)
    one = sizes.read_text(encoding="utf-8") if rc == 0 else ""
    rc2, out2 = run("run", six, *tune, "--journal", "none", "--units", "1-1", timeout=1800)
    check("a run on a plan of another size measures nothing: it takes the measurement of this machine for another plan",
          rc == 0 and rc2 == 0 and "measuring this machine" not in out2 and "tuning from" in out2 and "other paths" in out2
          and re.findall(r"^keys (\d+)$", one, re.M) == ["3"] and sizes.read_text(encoding="utf-8") == one, (rc, rc2, out2[:300], one))
    rc3, out3 = run("tune", six, *tune, timeout=1800)
    rc4, out4 = run("run", six, *tune, "--journal", "none", "--units", "1-1", timeout=1800)
    check("`tune MODEL` measures again by hand, for the plan of that model, and the run after it uses that measurement",
          rc3 == 0 and rc4 == 0 and re.findall(r"^keys (\d+)$", sizes.read_text(encoding="utf-8"), re.M) == ["7"] and "tuning from" in out4
          and "other paths" not in out4 and "measuring this machine" not in out4, (rc3, rc4, out4[:300]))
    old = sizes.read_text(encoding="utf-8")
    sizes.write_text(re.sub(r"^machine ", "machine seedhunt 0.9.0 | ", old, flags=re.M), encoding="utf-8")
    rc5, out5 = run("run", six, *tune, "--journal", "none", "--units", "1-1", timeout=1800)
    check("a tuning written by another version of the program, on this machine, is used as it is",
          rc5 == 0 and "measuring this machine" not in out5 and "tuning from" in out5 and "another machine" not in out5, (rc5, out5[:300]))
    # the made-up search of a tuning is in English words and writes no file: the word list of the model and the folder do not matter
    italian = str(ROOT / "examples" / "italian-phrase.model")
    other = ["--tune", "italian.tune", "--tune-secs", "0.2"]
    rc6, out6 = run("tune", italian, *other, timeout=1800)
    rc7, out7 = run("plan", italian, *other, "--top", "0")
    check("a model with another word list is tuned like any other, and its plan uses the tuning",
          rc6 == 0 and "saved in italian.tune" in out6 and rc7 == 0 and "tuning from italian.tune" in out7, (rc6, out6[-300:], rc7, out7[:300]))
    blocked = pathlib.Path(TMP, "blocked")
    (blocked / "FOUND.txt").mkdir(parents=True)              # where a file of hits could not be written
    p = subprocess.run([EXE, "tune", "--plan", "m/0/0", "--tune", "none", "--tune-secs", "0.2"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       cwd=blocked, timeout=1800, env=ENV)
    check("a tuning needs no file of hits: it measures also where none can be written", p.returncode == 0 and "tuned:" in p.stdout and "cannot write" not in p.stdout + p.stderr,
          (p.returncode, (p.stdout + p.stderr)[-300:]))
    # a seed of Electrum 1.x has a cost that is measured by `tune` and kept: the plan is the same at every start
    e1 = model("e1", "wordlist electrum1\ntarget %s\nplan core m/0/0-1 m/1/0\nschemes s\n  electrum1 core 1\nend\nuse schemes s\n"
               "rule one 3\n  phrase 1 like just love know never want time out there make look ?\nend\n"
               "rule two 1\n  phrase 1 like just love know never want time out there make ? ?\nend\n" % NOBODY)
    kept = pathlib.Path(TMP, "italian.tune").read_text(encoding="utf-8") if rc6 == 0 else ""
    cost = re.findall(r"^electrum1 ([\d.]+)$", kept, re.M)
    check("`tune` keeps the time of a seed of Electrum 1.x in the file", len(cost) == 1 and 1e-4 <= float(cost[0]) <= 10, kept[-200:])
    plans = [run("plan", e1, "--tune", t)[1] for t in ("none", "none", "italian.tune", "italian.tune")]
    ids = [run("ids", e1, "--tune", t)[1] for t in ("none", "none", "italian.tune", "italian.tune")]
    check("a plan of Electrum 1.x seeds is the same at every start, without a tuning and with one",
          plans[0] == plans[1] and plans[2] == plans[3] and ids[0] == ids[1] and ids[2] == ids[3] and "electrum1/core two" in plans[0], plans[0][-300:])
    time_of = lambda text: re.search(r"^ +\d+ +[\d.]+ +[\d.]+ +(\S+ \S+) +\S+ \S+ +\S+ +electrum1/core two", text, re.M)
    pathlib.Path(TMP, "slow.tune").write_text(re.sub(r"^electrum1 .*$", "electrum1 0.5", kept, flags=re.M), encoding="utf-8")
    pathlib.Path(TMP, "before.tune").write_text(re.sub(r"^electrum1 .*\n", "", kept, flags=re.M), encoding="utf-8")
    rc8, slow = run("plan", e1, "--tune", "slow.tune")
    rc9, before = run("plan", e1, "--tune", "before.tune")
    check("the plan takes that time from the tuning, and a tuning written before it was kept is read as it is",
          rc8 == 0 and rc9 == 0 and time_of(plans[2]) and time_of(slow) and time_of(slow).group(1) != time_of(plans[2]).group(1) and "tuning from before.tune" in before
          and time_of(before), (rc8, rc9, slow[-200:], before[-200:]))

    # ------------------------------------------------------------------------------------ 9. Windows: a double click
    # started in a console of its own, as a double click in File Explorer starts it, the program waits for Enter before
    # its window closes; with its output taken by another program (every other check here) it never waits
    if os.name == "nt":
        p = subprocess.Popen([EXE, "version"], creationflags=subprocess.CREATE_NEW_CONSOLE, cwd=TMP, env=ENV)
        time.sleep(5)
        waiting = p.poll() is None
        p.kill()
        p.wait()
        t0 = time.time()
        rc, out = run("version")
        check("Windows: in a console of its own the program waits before the window closes; with its output taken it does not",
              waiting and rc == 0 and time.time() - t0 < 60, (waiting, rc, out[-200:]))

print("\n%s" % ("ALL TESTS PASSED" if not fails else f"{fails} TEST(S) FAILED"))
sys.exit(1 if fails else 0)
