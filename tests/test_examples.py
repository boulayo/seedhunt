#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""Positive controls: a phrase is planted as the target, and the program must find it.

    python tests/test_examples.py ./seedhunt

Recipes.  The phrase every model of examples/ is about is written here.  Its addresses are derived here with bip_utils
(for the weak generator, with Python's own random module) and must be the targets the recipe names; `seedhunt run` must
then write that phrase and the private key bip_utils gives.

Campaigns.  Every model of campaigns/ loads.  Then phrases are built here by the rule of a reading - not taken from the
program - and their address takes the place of the campaign's targets (--target): `seedhunt where` must find the phrase
under the rule that describes it, and `seedhunt run` on the unit that holds it must write it."""
import hashlib, itertools, os, pathlib, random, re, subprocess, sys, tempfile
from bip_utils import Bip39MnemonicGenerator
from reference import address, bip39_seed, electrum_seed

if hasattr(sys.stdout, "reconfigure"):                       # a Windows console in another code page must not stop the report
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
EXE = os.path.abspath(sys.argv[1])
ROOT = pathlib.Path(__file__).resolve().parent.parent
WORDS = re.findall(r'"([a-z]+)"', (ROOT / "src" / "wordlist.h").read_text(encoding="utf-8"))
QUIET = ["--tune", "none", "--rate", "173000", "--gpu", "off"]    # the same plan on every machine; the processor alone
fails = 0


def check(name, cond, detail=""):
    global fails
    print(("ok    " if cond else "FAIL  ") + name + (("  " + str(detail)) if detail and not cond else ""), flush=True)
    fails += 0 if cond else 1


def run(*args, timeout=1800):
    p = subprocess.run([EXE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=str(ROOT), timeout=timeout, env=ENV)
    return p.returncode, p.stdout + p.stderr


def valid(words):
    """The BIP39 checksum of a phrase of 3 to 24 words, straight from the definition."""
    bits = 0
    for w in words:
        bits = bits << 11 | WORDS.index(w)
    cs = len(words) * 11 // 33
    ent = (bits >> cs).to_bytes((len(words) * 11 - cs) // 8, "big")
    return hashlib.sha256(ent).digest()[0] >> (8 - cs) == bits & ((1 << cs) - 1)


def first_valid(candidates):
    return next(" ".join(c) for c in candidates if valid(c))


def targets_of(model):
    """The addresses a model file names, on `target` lines and in its `target-file`."""
    text = model.read_text(encoding="utf-8")
    found = re.findall(r"^target\s+(\S+)", text, re.M)
    for name in re.findall(r'^target-file\s+"([^"]+)"', text, re.M):
        found += [ln.split()[0] for ln in (model.parent / name).read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
    return found


def found_blocks(path):
    """The hits of a FOUND file: one dictionary for each block."""
    if not path.exists():
        return []
    blocks = []
    for chunk in path.read_text(encoding="utf-8").split("==================== FOUND ====================")[1:]:
        block = {m.group(1): m.group(2) for m in re.finditer(r"^(address|scheme|phrase|passphrase|path|private key)\s+(.*)$", chunk, re.M)}
        block["key in hexadecimal"] = (re.findall(r"^private key .*\n\s+in hexadecimal: ([0-9a-f]{64})$", chunk, re.M) or [None])[0]
        blocks.append(block)
    return blocks


def found_it(args, phrase, passphrase, expected, name):
    """Run, and compare what FOUND holds with what the reference derived: `expected` is a list of (address, WIF, key in hex)."""
    out_file = pathlib.Path(TMP, re.sub(r"\W+", "-", name) + ".found")
    rc, out = run("run", *args, *QUIET, "--journal", "none", "--found", str(out_file))
    blocks = found_blocks(out_file)
    got = sorted((b.get("address"), b.get("private key"), b.get("key in hexadecimal")) for b in blocks)
    ok = rc == 10 and got == sorted(expected) and all(b.get("phrase") == phrase and b.get("passphrase") == '"%s"' % passphrase for b in blocks)
    check(name, ok, (rc, [(b.get("address"), b.get("phrase"), b.get("passphrase")) for b in blocks], out[-300:]))


with tempfile.TemporaryDirectory() as TMP:
    ENV = dict(os.environ, SEEDHUNT_HOME=TMP)                 # nothing of the tests is written next to the program

    # ------------------------------------------------------------------------------------------------ 1. the recipes
    ARMY = "army van defense carry jealous true garbage claim echo media make crunch"
    ITALIAN = "merlo garzone responso fiume vicinanza scossone idolo solo sbarra corolla pulsante gemello"
    ELECTRUM = "dad gold disorder fox very enough dune traffic flock obtain crop flock"
    random.seed(73412)                                        # the weak generator of the recipe: Python's, seeded with a small number
    WEAK = str(Bip39MnemonicGenerator().FromEntropy(random.randbytes(16)))
    army = bip39_seed(ARMY)
    recipes = [                    # model, phrase, passphrase, [the addresses the phrase must be found at]
        ("one-word-missing", ARMY, "", [address(army, "m/84'/0'/0'/0/0", "bc1q")]),
        ("doubtful-words", ARMY, "", [address(army, "m/49'/0'/0'/0/0", "3")]),
        ("known-words-some-places", ARMY, "", [address(army, "m/44'/0'/0'/0/0", "1")]),
        ("words-in-a-text", ARMY, "", [address(army, "m/44'/0'/0'/0/0", "1")]),
        ("belief-for-every-place", ARMY, "", [address(army, "m/44'/0'/0'/0/0", "1")]),
        ("many-addresses", ARMY, "", [address(army, "m/44'/60'/0'/0/2", "eth"), address(army, "m/44'/2'/0'/0/2", "ltc")]),
        ("passphrase-from-a-file", ARMY, "correct horse", [address(bip39_seed(ARMY, "correct horse"), "m/84'/0'/0'/0/0", "bc1q")]),
        ("passphrase-by-shape", ARMY, "Moon42", [address(bip39_seed(ARMY, "Moon42"), "m/84'/0'/0'/0/0", "bc1q")]),
        ("italian-phrase", ITALIAN, "", [address(bip39_seed(ITALIAN), "m/84'/0'/0'/0/1", "bc1q")]),
        ("electrum-seed", ELECTRUM, "", [address(electrum_seed(ELECTRUM), "m/0'/0/3", "bc1q")]),
        ("weak-generator", WEAK, "", [address(bip39_seed(WEAK), "m/44'/0'/0'/0/0", "1")]),
    ]
    for name, phrase, passphrase, expected in recipes:
        model = ROOT / "examples" / (name + ".model")
        named = set(targets_of(model))
        if not all(e[0] in named for e in expected):
            check(f"recipe {name}: its targets are the addresses of its phrase", False, ([e[0] for e in expected], sorted(named)))
            continue
        found_it([name], phrase, passphrase, expected, f"recipe {name}: the targets are the addresses of its phrase, and the phrase is found")
    # twelve known words in an unknown order are 30 million phrases with a good checksum: too many to run here
    order = [address(army, "m/44'/0'/0'/0/0", "1")[0], address(army, "m/49'/0'/0'/0/0", "3")[0], address(army, "m/84'/0'/0'/0/0", "bc1q")[0]]
    rc, out = run("where", "known-words-unknown-order", *QUIET, ARMY)
    check("recipe known-words-unknown-order: the targets are the addresses of its phrase, and the phrase is in the plan",
          targets_of(ROOT / "examples" / "known-words-unknown-order.model") == order and rc == 0 and "IN THE PLAN: 1 unit" in out, out[-300:])
    shipped = sorted(p.stem for p in (ROOT / "examples").glob("*.model"))
    check("every recipe of examples/ is tried here", shipped == sorted([r[0] for r in recipes] + ["known-words-unknown-order"]), shipped)

    # ------------------------------------------------------------------------------------------------ 2. the campaigns
    for name, marks in (("template", ["order-known-holes"]), ("low-entropy", ["milk-sad", "hash-of-number"]),
                        ("wealth-in-poetry", ["story-key-nearly-right", "step-of-ten", "letter-two-words-wrong", "opening-twelve-units",
                                              "the-poem", "two-fields", "two-words-a-picture", "letter-shifted-along-the-list"]),
                        ("blm", ["sectors", "skeleton", "text-moon13", "milk-sad"]), ("blm/blm-electrum1", ["e1-text"])):
        rc, out = run("plan", name, *QUIET, "--top", "1")
        check(f"campaign model {name}: loads, and defines nothing it does not use", rc == 0 and all(m in out for m in marks) and "never used" not in out, out[-300:])

    def planted(campaign, rule, phrase, passphrase, path, paths="bip39/core", runs=True, extra=()):
        """Give the address of `phrase` as the target of a campaign: `where` names the rule, the unit it names finds the phrase.
        paths: the scheme and the plan of the model that hold `path`, as a unit is labelled."""
        addr, wif, key = address(bip39_seed(phrase, passphrase), path, "1")
        pass_args = ["--pass", passphrase] if passphrase else []
        rc, out = run("where", campaign, "--tune", "none", "--rate", "173000", "--target", addr, "--width", "300", *extra, *pass_args, phrase)
        unit = re.search(r"^\s*unit (\d+) \|.*?\| %s %s[\[ ]" % (re.escape(paths), re.escape(rule)), out, re.M)
        label = f"campaign {campaign}: a phrase made by the rule `{rule}` is in the plan under that rule"
        if not (rc == 0 and unit):
            check(label, False, out[-600:])
        elif not runs:
            check(label, True)
        else:
            n = unit.group(1)
            found_it([campaign, "--target", addr, "--units", f"{n}-{n}", *extra], phrase, passphrase, [(addr, wif, key)], label + ", and its unit finds it")

    # BLM.  The dial as twelve sectors: the word drawn in a sector is the word of that place
    sectors = [["moon"], ["tower"], ["mask", "order", "find"], ["this"], ["food"], ["subject"], ["clock", "receive", "agree", "major"],
               ["time"], ["time", "that"], ["proof", "need"], ["real"], ["first", "future"]]
    planted("blm", "sectors", first_valid(itertools.product(*sectors)), "", "m/44'/0'/0'/0/1")
    # a short phrase: the six marked words and nothing else, in some order; the three hands of the dial and one word more
    strong = ["moon", "tower", "food", "this", "subject", "real"]
    planted("blm", "six-words", first_valid(itertools.permutations(strong)), "", "m/44'/0'/0'/0/0")
    planted("blm", "three-hands", first_valid(p for w in WORDS[1000:] for p in itertools.permutations(["tower", "moon", w])), "", "m/44'/0'/0'/0/2")
    # the dated scenes as a skeleton: subject 1st, real 2nd, tower 3rd, food 4th, this in one of the next five places,
    # black 10th, vote 12th, the open places from the words drawn at a known spot; moon is the passphrase
    opens = ["pyramid", "eye", "camera", "mask", "liberty", "police", "one", "order", "clock", "seed"]
    skeleton = first_valid("subject real tower food this".split() + list(c[:4]) + ["black", c[4], "vote"] for c in itertools.permutations(opens, 5))
    planted("blm", "skeleton-moon13", skeleton, "MOON", "m/44'/0'/0'/0/0", runs=False)
    # the dated scenes as four broad periods: any order inside a period.  Here `subject` (1865) stands before `pyramid` (the
    # seal, 1782) and `real` before `tower`: the periods allow it, the finer chronology of the same rule does not
    later = ["mask", "black", "gold", "can", "matter", "peace", "end", "police", "one", "more", "virus", "hand", "camera"]
    periods = first_valid("subject pyramid real food moon tower".split() + list(c) + "this vote first".split() for c in itertools.permutations(later, 3))
    planted("blm", "eras", periods, "", "m/44'/0'/0'/0/0", runs=False)
    # the author's own sentences as runs of words that stay together: "future this first", "only real"
    runs_ = [["moon"], ["tower"], ["food"], ["subject"], ["black"], ["one"], ["order"], ["future", "this", "first"], ["only", "real"]]
    together = first_valid([w for r in p for w in r] for p in itertools.permutations(runs_))
    planted("blm", "sentences", together, "", "m/44'/0'/0'/0/0", runs=False, extra=("--max-units", "2000000"))

    # Wealth in Poetry.  The key the article prints for its letter, with two words that are not the right ones
    letter = "asset trial load escape symbol story bomb picnic river aerobic mystery honey".split()
    wrong = first_valid(letter[:2] + [a] + letter[3:8] + [b] + letter[9:] for a in WORDS[700:] for b in WORDS[1500:])
    planted("wealth-in-poetry", "letter-two-words-wrong", wrong, "", "m/44'/0'/0'/0/3", "bip39/main")
    # ... the key of the story with its eleventh word, which the printed key gets wrong, any word of the list
    story = "faint lonely scale gate camera shoulder adult game medal language".split()
    planted("wealth-in-poetry", "story-key-one-or-two-words-off-the-text", first_valid(story + [w, "payment"] for w in WORDS[1200:]), "", "m/0'/0/1", "bip39/other")
    # ... and the key of the letter as it is, behind a passphrase that is a word of the article
    vocabulary = (ROOT / "campaigns" / "wealth-in-poetry" / "texts" / "vocabulary.txt").read_text(encoding="utf-8").split()
    planted("wealth-in-poetry", "letter-key", " ".join(letter), vocabulary[len(vocabulary) // 3], "m/44'/0'/0'/0/0", "bip39/main")
    # ... and two words for each of the six pictures of the page, in the order of the page
    pictures = [["bird", "flock", "sunset", "fly"], ["gold", "coin", "boat", "shoe"], ["cash", "paper", "ten", "august"],
                ["device", "card", "metal", "steel"], ["letter", "hidden", "secret", "hand"], ["book", "magic", "title", "key"]]
    planted("wealth-in-poetry", "two-words-a-picture", first_valid(itertools.product(*[p for p in pictures for _ in (0, 1)])), "", "m/44'/0'/0'/0/4",
            "bip39/main")

    # Low entropy, against an address that is not the one the model names
    planted("low-entropy", "small-number", str(Bip39MnemonicGenerator().FromEntropy(bytes(14) + b"\xbe\xef")), "", "m/44'/0'/0'/0/1")
    planted("low-entropy", "one-word", first_valid(["zoo"] * 11 + [w] for w in WORDS), "", "m/44'/0'/1'/0/0")
    # ... and a phrase whose entropy is the SHA-256 of a number written in decimal: the unit is the whole range of the generator
    hashed = str(Bip39MnemonicGenerator().FromEntropy(hashlib.sha256(b"54321").digest()[:16]))
    addr, wif, key = address(bip39_seed(hashed), "m/44'/0'/0'/0/0", "1")
    rc, out = run("plan", "low-entropy", "--tune", "none", "--rate", "173000", "--target", addr, "--top", "100000", "--width", "300")
    unit = re.search(r"^\s*(\d+)\s.* hash-of-number entropy sha256-decimal 0-", out, re.M)
    if not unit:
        check("campaign low-entropy: the unit of the hashes of a number is in the plan", False, out[-300:])
    else:
        n = unit.group(1)
        found_it(["low-entropy", "--target", addr, "--units", f"{n}-{n}"], hashed, "", [(addr, wif, key)],
                 "campaign low-entropy: a phrase that is the SHA-256 of a number is found by the unit of that generator")

print("\n%s" % ("ALL TESTS PASSED" if not fails else f"{fails} TEST(S) FAILED"))
sys.exit(1 if fails else 0)
