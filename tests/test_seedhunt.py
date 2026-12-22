#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""End-to-end tests of seedhunt against independent references (itertools for the enumeration, bip_utils for the keys).

    python tests/test_seedhunt.py ./seedhunt [--opencl] [--cuda-mock]

--opencl repeats the planted-seed search on the first OpenCL device of any kind (a CPU runtime is enough).
--cuda-mock builds tests/mock_cuda.cpp as a stand-in for the CUDA driver library (Linux, needs g++) and runs the CUDA route
through it: the same kernel source runs on the processor, so everything is exercised but the compiler of a real driver."""
import hashlib, hmac, itertools, os, pathlib, random, re, subprocess, sys, tempfile, unicodedata
from bip_utils import (Bip32Slip10Secp256k1, Bip39MnemonicGenerator, Bip39MnemonicValidator, Bip39WordsNum, ElectrumV2MnemonicGenerator,
                       ElectrumV2MnemonicTypes, ElectrumV2WordsNum)
from coincurve import PublicKey

if hasattr(sys.stdout, "reconfigure"):                       # a Windows console in another code page must not stop the report
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
EXE = os.path.abspath(sys.argv[1])
OPENCL = "--opencl" in sys.argv
CUDA_MOCK = "--cuda-mock" in sys.argv
ENV = dict(os.environ)
ROOT = pathlib.Path(__file__).resolve().parent.parent
WORDS = re.findall(r'"([a-z]+)"', (ROOT / "src" / "wordlist.h").read_text(encoding="utf-8"))     # the list the program is built with
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
random.seed(20261119)
fails = 0


def check(name, cond, detail=""):
    global fails
    print(("ok    " if cond else "FAIL  ") + name + (("  " + str(detail)) if detail and not cond else ""))
    fails += 0 if cond else 1


def b58check(b):
    b += hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def address(seed, path, compressed=True):
    k = Bip32Slip10Secp256k1.FromSeed(seed)
    if path != "m":
        k = k.DerivePath(path)
    pub = k.PublicKey().RawCompressed().ToBytes()
    if not compressed:
        pub = PublicKey(pub).format(compressed=False)
    return b58check(b"\0" + hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()), k.PrivateKey().Raw().ToBytes()


def electrum_normalize_text(text):
    """What Electrum does to a phrase and to a passphrase before hashing them: NFKD, lower case, no accents, single blanks."""
    text = unicodedata.normalize("NFKD", text).lower()
    return " ".join("".join(c for c in text if not unicodedata.combining(c)).split())


def run(*args, cwd=None, timeout=600, env=None):
    p = subprocess.run([EXE, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=cwd, timeout=timeout, env={**ENV, **(env or {})})
    return p.returncode, p.stdout, p.stderr


def units(model, cwd):
    rc, out, err = run("plan", model, "--top", "100000", "--horizon", "1e9", "--width", "4000", cwd=cwd)
    assert rc == 0, (rc, err, pathlib.Path(cwd, model).read_text(encoding="utf-8"))   # a model of random words: show it if it fails
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\s+([\d.]+(?:e-\d+)?)\s+([\d.]+(?:e-\d+)?)\s+\S+ \S+\s+\S+ \S+\s+(\S+)\s+(.*)$", line)    # a small share: 3.21e-07
        if m:
            rows.append((int(m.group(1)), float(m.group(2)), m.group(5)))
    total = float(re.search(r"units? holds? ([\d.]+)%", out).group(1))
    return rows, total, out


def dump(model, unit, cwd, block=None):
    args = ["dump", model, "--unit", str(unit), "--horizon", "1e9"] + (["--block", str(block)] if block else [])
    rc, out, err = run(*args, cwd=cwd)
    assert rc == 0, err
    return out.split("\n")[:-1]


HEAD = "target 1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ\nplan core m/44'/0'/0'/0/0-2\nplan el m/0/0-3\n"

with tempfile.TemporaryDirectory() as tmp:
    os.mkdir(os.path.join(tmp, "home"))
    ENV["SEEDHUNT_HOME"] = os.path.join(tmp, "home")      # journals, tuning and FOUND.txt of the tests: not next to the program
    import bip_utils
    check("the English word list the program is built with is the BIP39 list (the copy of bip_utils)",
          WORDS == (pathlib.Path(bip_utils.__file__).parent / "bip" / "bip39" / "wordlist" / "english.txt").read_text(encoding="utf-8").split())
    # ---------------------------------------------------------------- 1. enumeration is exact (6 words, no checksum)
    w = random.sample(WORDS, 10)
    A, B, C = w[:3], w[3:7], w[7:10]
    model = HEAD + f"""
list seqlist {' '.join(random.sample(w, 10))}
passes p
  none 1
end
schemes s
  raw core 1
end
orders o
  free 0.6
  pin 0.5 {A[0]}@1
  pin 0.3 {A[1]}@3 {A[2]}@6
  pin 0.2 {A[1]}@1
  pin 0.4 {B[0]}@2
  seq 0.1 @seqlist rot rev
  chain 0.3 {A[0]}>{A[2]}>{A[1]}
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {' '.join(A)}
  pick 2 from {' '.join(B)}
  pick 1 odds 0.5 from {' '.join(C)}
end
"""
    pathlib.Path(tmp, "enum.model").write_text(model, encoding="utf-8")
    rows, total, _ = units("enum.model", tmp)
    check("probabilities of the units sum to 100%", abs(total - 100) < 1e-6, total)
    sets = [set(A) | set(b) | {c} for b in itertools.combinations(B, 2) for c in C]
    allperms = {" ".join(p) for s in sets for p in itertools.permutations(sorted(s))}
    switches = [[(A[0], 0)], [(A[1], 2), (A[2], 5)], [(A[1], 0)]]           # the pin on B[0] is not usable: B[0] is not forced
    free, chain, seq, per_unit_ok, blocks_ok = [], [], [], True, True
    for idx, prob, desc in rows:
        got = dump("enum.model", idx, tmp)
        if random.random() < 0.3:
            blocks_ok = blocks_ok and got == dump("enum.model", idx, tmp, block=random.choice([1, 7, 100, 1024]))
        if "chain:" in desc:
            chain += got
        elif "seq:" in desc:
            seq += got
        else:
            free += got
            on = [any(f" {w_}@{p + 1}" in desc + " " for w_, p in sw) for sw in switches]
            for ph in got:
                x = ph.split()
                holds = [all(x[p] == w_ for w_, p in sw) for sw in switches]
                per_unit_ok = per_unit_ok and holds == on
    check("free order: every permutation of every set exactly once", sorted(free) == sorted(allperms), (len(free), len(allperms)))
    check("free order: each unit holds exactly the pins it names", per_unit_ok)
    check("blocks of any size join without gaps or repeats", blocks_ok)
    want = {p for p in allperms if (lambda x: x.index(A[0]) < x.index(A[2]) < x.index(A[1]))(p.split())}
    check("chain order: exactly the permutations that respect the chain", sorted(chain) == sorted(want), (len(chain), len(want)))
    order = model.split("list seqlist ")[1].split("\n")[0].split()
    want = set()
    for s in sets:
        base = sorted(s, key=order.index)
        for rot in range(6):
            r_ = base[rot:] + base[:rot]
            want.add(" ".join(r_))
            want.add(" ".join([base[(5 - i + rot) % 6] for i in range(6)]))
    check("seq order: rotations and reversals of the sequence", set(seq) == want and len(seq) == 12 * len(sets), (len(seq), len(want)))
    # the probability of a frame under the generative model: Monte Carlo
    def sample():
        while True:
            on = [random.random() < p for p in (0.5, 0.3, 0.2)]
            if on[0] and on[2] or on[1] and on[2]:
                continue
            return on
    mc, n = {}, 60000
    s0 = sorted(sets[0])
    for _ in range(n):
        on = sample()
        while True:
            x = random.sample(s0, 6)
            if all(all(x[p] == w_ for w_, p in sw) for sw, o in zip(switches, on) if o):
                break
        key = tuple(all(x[p] == w_ for w_, p in sw) for sw in switches)
        mc[key] = mc.get(key, 0) + 1
    worst = 0
    wsum = 0.6 + 0.1 + 0.3
    for idx, prob, desc in rows:
        if "chain:" in desc or "seq:" in desc:
            continue
        on = tuple(any(f" {w_}@{p + 1}" in desc + " " for w_, p in sw) for sw in switches)
        # all shells and sets of the free option share the frame fractions: sum the units of this frame
        worst = max(worst, 0)
    frame_p = {}
    for idx, prob, desc in rows:
        if "chain:" in desc or "seq:" in desc:
            continue
        on = tuple(any(f" {w_}@{p + 1}" in desc + " " for w_, p in sw) for sw in switches)
        frame_p[on] = frame_p.get(on, 0) + prob / 100 / (0.6 / wsum)
    err = max(abs(frame_p.get(k, 0) - v / n) for k, v in mc.items())
    check("frame probabilities match a simulation of the switches", err < 0.01 and abs(sum(frame_p.values()) - 1) < 1e-6, (err, frame_p))

    # switches that depend on a hidden case: the frame "pin holds" has the probability of the mixture
    pathlib.Path(tmp, "case.model").write_text(HEAD + f"""
passes p
  none 1
end
schemes s
  raw core 1
end
orders o
  free 1
    case 0.3
      pin 0.9 {w[0]}@1
    case 0.7
      pin 0.05 {w[0]}@1
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {' '.join(w[:6])}
end
""", encoding="utf-8")
    rows, total, _ = units("case.model", tmp)
    held = sum(prob for _, prob, desc in rows if "@1" in desc) / 100
    want = 0.3 * (0.9 + 0.1 / 6) + 0.7 * (0.05 + 0.95 / 6)
    check("case: the probability of a frame is the mixture of the cases", abs(held - want) < 1e-6 and abs(total - 100) < 1e-6, (held, want))

    # follow: the picked words that are in a list keep the order of the list
    l1, l2 = [A[2], C[1], A[0]], [B[3], A[1], B[1], B[0], B[2]]          # the line taken whole (A) is spread over the two lists
    pathlib.Path(tmp, "follow.model").write_text(HEAD + f"""
list one {' '.join(l1)}
list two {' '.join(l2)}
passes p
  none 1
end
schemes s
  raw core 1
end
orders o
  follow 1 @one @two
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {' '.join(A)}
  pick 2 from {' '.join(B)}
  pick all from {C[1]}
  pick 0 from {C[0]} {C[2]}
end
""", encoding="utf-8")
    rows, total, _ = units("follow.model", tmp)
    got = [ph for idx, _, _ in rows for ph in dump("follow.model", idx, tmp, block=random.choice([None, 5, 97]))]
    keeps = lambda x, lst: [w_ for w_ in x if w_ in lst] == [w_ for w_ in lst if w_ in x]
    want = [p for p in allperms if C[1] in p.split() and keeps(p.split(), l1) and keeps(p.split(), l2)]
    check("follow order: exactly the permutations that keep the order of each list", sorted(got) == sorted(want) and abs(total - 100) < 1e-6, (len(got), len(want)))

    # together: like follow, and the picked words of a list stand next to each other (each list is one item)
    t1, t2 = [A[2], A[0]], [B[3], B[1], B[0], B[2]]                       # A[1] and C[1] are in no list
    pathlib.Path(tmp, "together.model").write_text(HEAD + f"""
list one {' '.join(t1)}
list two {' '.join(t2)}
passes p
  none 1
end
schemes s
  raw core 1
end
orders o
  together 1 @one @two
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {' '.join(A)}
  pick 2 from {' '.join(B)}
  pick all from {C[1]}
  pick 0 from {C[0]} {C[2]}
end
""", encoding="utf-8")
    rows, total, _ = units("together.model", tmp)
    got = [ph for idx, _, _ in rows for ph in dump("together.model", idx, tmp, block=random.choice([None, 5, 97]))]

    def joined(x, lst):                                                  # the words of lst that are in x: in its order, with no gap
        pos = [x.index(w_) for w_ in lst if w_ in x]
        return all(b_ == a_ + 1 for a_, b_ in zip(pos, pos[1:]))
    want = [p for p in allperms if C[1] in p.split() and joined(p.split(), t1) and joined(p.split(), t2)]
    check("together order: exactly the permutations in which the words of each list are consecutive, in its order",
          sorted(got) == sorted(want) and len(got) == 6 * 24 and abs(total - 100) < 1e-6, (len(got), len(want)))

    # a block made with `like` is the other block with other weights: same units (same ids), other probabilities
    case_text = pathlib.Path(tmp, "case.model").read_text(encoding="utf-8")
    assert case_text.count("use orders o") == 1
    pathlib.Path(tmp, "like.model").write_text(case_text.replace("use orders o", "orders o2 like o\n  cases 0.9 0.1\nend\nuse orders o2"), encoding="utf-8")
    rows, total, _ = units("like.model", tmp)
    held = sum(prob for _, prob, desc in rows if "@1" in desc) / 100
    want = 0.9 * (0.9 + 0.1 / 6) + 0.1 * (0.05 + 0.95 / 6)
    ids = lambda model: sorted(l.split()[0] for l in run("ids", model, "--horizon", "1e9", cwd=tmp)[1].splitlines())
    a_, b_ = ids("case.model"), ids("like.model")
    check("like: a copied block with other case weights gives the same units with the new probabilities",
          abs(held - want) < 1e-6 and abs(total - 100) < 1e-6 and a_ == b_ and len(a_) == len(rows) > 1 and len(set(a_)) == len(a_), (held, want, len(a_), len(b_)))
    pathlib.Path(tmp, "bad.model").write_text(case_text.replace("use orders o", "orders o2 like nothing\nend\nuse orders o2"), encoding="utf-8")
    rc, _, err = run("plan", "bad.model", cwd=tmp)
    check("like: a block that names no earlier block is refused", rc != 0 and "nothing" in err, err[:200])

    # the first `free` option holds every order; the others are short cuts: kept where they pay more per second (the chain: 30
    # orders for a share of 0.2), dropped where they would repeat work (the text order: 360 orders for 0.3), and nothing is lost
    pathlib.Path(tmp, "short.model").write_text(HEAD + f"""
list pair {w[4]} {w[5]}
passes p
  none 1
end
schemes s
  raw core 1
end
orders o
  free 0.5
  follow 0.3 @pair
  chain 0.2 {w[0]}>{w[1]}>{w[2]}>{w[3]}
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {' '.join(w[:6])}
end
""", encoding="utf-8")
    rows, total, _ = units("short.model", tmp)
    byd = {("chain" if "chain:" in d_ else "any" if "any-order" in d_ else d_): pr for _, pr, d_ in rows}
    alld = sorted(ph for idx, _, _ in rows for ph in dump("short.model", idx, tmp))
    check("order options over the same orders: the short cut that pays is kept with its share, the other is dropped, the unit of every order holds the rest",
          len(rows) == 2 and abs(byd.get("chain", 0) - 20) < 1e-6 and abs(byd.get("any", 0) - 80) < 1e-6 and abs(total - 100) < 1e-6
          and len(alld) == 30 + 720 and len(set(alld)) == 720, (rows, total, len(alld)))

    # closures: minpins, skip, short and passphrases with `pins` leave out exactly what they say, and it is counted
    pathlib.Path(tmp, "closed.model").write_text(HEAD + f"""
passes p
  none 3
  "x" 1 pins 2
end
schemes s
  raw core 1
end
orders o
  free 0.8
    minpins 1
    pin 0.5 {A[0]}@1
    pin 0.4 {A[1]}@2
  skip 0.2
end
use orders o
use passes p
use schemes s
rule r 1
  words 6
  pick all from {A[0]} {A[1]}
  pick 0-1 odds 5 from {A[2]} short 2
  pick 3-4 from {' '.join(B)}
end
""", encoding="utf-8")
    rows, total, out = units("closed.model", tmp)
    okc = True
    for idx, prob, desc in rows:
        npin = desc.count("@")
        for ph in dump("closed.model", idx, tmp):
            x = ph.split()
            okc = okc and npin >= 1 and (A[2] in x or npin >= 2) and ('pass="x"' not in desc or npin >= 2)
    share = float(re.search(r"the readings hold ([\d.]+)% of everything", out).group(1))
    cov = float(re.search(r"([\d.]+)% of what the readings hold", out).group(1))
    check("closures: no unit below the pins asked for; the plan covers all that is left, and that is less than everything", okc and len(rows) > 3 and cov > 99.9 and 5 < share < 75, (len(rows), cov, share))

    # where: the first phrase of a unit must be reported in that unit (free with pins, seq, chain, follow, together, cases)
    okw, nw = True, 0
    for model in ("enum.model", "follow.model", "together.model", "case.model", "closed.model"):
        rows, _, _ = units(model, tmp)
        for idx, _, desc in random.sample(rows, min(12, len(rows))):
            ph = dump(model, idx, tmp)
            if not ph:
                continue
            pw = re.search(r'pass="([^"]*)"', desc)
            rc, out, _ = run("where", model, "--horizon", "1e9", *(["--pass", pw.group(1)] if pw else []), random.choice(ph), cwd=tmp)
            nw += 1
            okw = okw and rc == 0 and re.search(rf"^  unit {idx} \|", out, re.M) is not None
    rc, out, _ = run("where", "enum.model", "--horizon", "1e9", " ".join(w[:5] + [WORDS[0] if WORDS[0] not in w else WORDS[1]]), cwd=tmp)
    check(f"where: a phrase is found in the unit that enumerates it ({nw} phrases); a foreign phrase is not in the plan", okw and nw >= 8 and rc == 3 and "NOT IN THE PLAN" in out)
    cmds = (["plan", "enum.model", "--top", "500"], ["where", "enum.model", ph[0]], ["--help"], ["selftest", "--gpu", "off"], ["gpus"], ["bench", "--gpu", "off"],
            ["tune", "enum.model", "--tune", "w.tune", "--tune-secs", "1"], ["run", "enum.model", "--tune", "w.tune", "--journal", "none", "--max-time", "3", "--report", "1"],
            ["check", "--plan", "m/44'/0'/0'/0/0-1 m/84'/0'/0'/0/0", "army van defense carry jealous true garbage claim echo media make crunch"],
            ["check", "army van zoo carry", "--pass", "x" * 70], ["check", "army van zoo carry", "--pass", "a" + "\u0436" * 31],       # long, and two bytes a letter
            ["where", "enum.model", ph[0], "--pass", "x" * 70], ["where", "enum.model", ph[0], "--pass", "a" + "\u0436" * 80])
    outs = [(cmd[0], run(*cmd, cwd=tmp)[1]) for cmd in cmds]
    longest = max((len(l), name, l) for name, out in outs for l in out.splitlines())
    whole = all("\ufffd" not in out and ("--pass" not in cmd or 'passphrase "' in out) for cmd, (_, out) in zip(cmds, outs))
    check("output: no line of any command is longer than 110 characters, and a long passphrase is shortened between two characters", longest[0] <= 110 and whole, longest)

    # the parser refuses what it cannot honour; a probability floor does not hang the planner
    def bad(name, text, needle):
        pathlib.Path(tmp, "bad.model").write_text(text, encoding="utf-8")
        rc, out, err = run("plan", "bad.model", cwd=tmp, timeout=60)
        check(name, rc != 0 and needle in err, (rc, err[-200:]))
    base = pathlib.Path(tmp, "case.model").read_text(encoding="utf-8")
    bad("parser: a `case` after the pins is refused", base.replace("    case 0.3\n      pin 0.9", "      pin 0.9").replace("    case 0.7", "    case 0.7"), "before the pins")
    bad("parser: a block defined twice is refused", base.replace("schemes s\n  raw core 1\nend", "schemes s\n  raw core 1\nend\nschemes s\n  raw core 1\nend"), "twice")
    bad("parser: an over-long line is refused", base.replace("rule r 1", "list big " + " ".join(WORDS) * 6 + "\nrule r 1"), "split it")
    # define / insert and let: a model written with them is the same model, unit by unit
    written = base.replace("""    case 0.3
      pin 0.9 %s@1
    case 0.7
      pin 0.05 %s@1""" % (w[0], w[0]), """    case $real
      insert the-pin
    case $not_real
      pin $low %s@1""" % w[0])
    assert written != base
    macro = "let real 0.3\nlet not_real 1 - $real\nlet low 0.1 * 0.5\nlet high 1 - $low * 2 / 2 + 0 - 0.05   # left to right: 0.9\ndefine the-pin\n      pin $high %s@1   # in a definition\nend define\n" % w[0]
    pathlib.Path(tmp, "macro.model").write_text(macro + written, encoding="utf-8")
    ra, _, _ = units("case.model", tmp)
    rb, _, outb_ = units("macro.model", tmp)
    check("define, insert, let: the model written with them has the same units, ids and probabilities as the one written out",
          ids("case.model") == ids("macro.model") and len(ra) == len(rb) > 1 and all(abs(x[1] - y[1]) < 1e-9 and x[2] == y[2] for x, y in zip(ra, rb))
          and re.search(r"never used:.*(let|define) ", outb_) is None, (ra[:2], rb[:2], ids("case.model")[:2], ids("macro.model")[:2]))
    bad("parser: a $name that was never set is refused", written, "is not defined")
    bad("parser: an insert without its definition is refused", "let real 0.3\nlet not_real 0.7\nlet low 0.05\n" + written, "there is no `define the-pin`")
    bad("parser: a definition without its end is refused", macro.replace("end define\n", "") + written, "has no `end define`")
    bad("parser: a definition that inserts itself is refused", macro.replace("      pin $high", "      insert the-pin\n      pin $high") + written, "insert itself")
    # what a file defines and never uses is said by plan; the horizon of a model bounds its plan, --horizon overrides it
    pathlib.Path(tmp, "unused.model").write_text("list spare %s %s\nlet forgotten 3\n" % (w[0], w[1]) + macro + written + "\norders idle\n  free 1\nend\n", encoding="utf-8")
    rcu, outu, _ = run("plan", "unused.model", "--horizon", "1e9", cwd=tmp)
    check("plan: a list, a number and an orders block that nothing uses are named", rcu == 0 and re.search(r"defined and never used: list spare, orders idle, plan el, let forgotten", outu) is not None, outu[-400:])
    pathlib.Path(tmp, "hor.model").write_text("horizon 0.000001d\n" + pathlib.Path(tmp, "enum.model").read_text(encoding="utf-8"), encoding="utf-8")
    rch, outh, _ = run("plan", "hor.model", "--tune", "none", cwd=tmp)
    rch2, outh2, _ = run("plan", "hor.model", "--tune", "none", "--horizon", "1e9", cwd=tmp)
    nun = lambda o: int(re.search(r"(\d+) units? holds?", o).group(1))
    check("horizon: a model that names its horizon gets a plan of that size; --horizon overrides it",
          rch == 0 and rch2 == 0 and 0 < nun(outh) < nun(outh2) and "beyond the horizon" in outh and "half of what the plan holds is covered after" in outh2, (outh[-300:], outh2[-300:]))
    bad("parser: a horizon without a number is refused", "horizon soon\n" + base, "usage: horizon")
    # include, passphrase variants, finding a model by its name
    enum_text = pathlib.Path(tmp, "enum.model").read_text(encoding="utf-8")
    pathlib.Path(tmp, "inc.part").write_text("rule r 1\n" + enum_text.split("rule r 1\n")[1], encoding="utf-8")
    pathlib.Path(tmp, "incl.model").write_text(enum_text.split("rule r 1\n")[0] + 'include "inc.part"\n', encoding="utf-8")
    pathlib.Path(tmp, "incbad.model").write_text(enum_text.split("rule r 1\n")[0] + 'include "missing.part"\n', encoding="utf-8")
    rci, _, eri = run("plan", "incbad.model", cwd=tmp)
    check("include: a model that includes a file is the model with those lines in place; a missing file is refused",
          units("incl.model", tmp)[0] == units("enum.model", tmp)[0] and rci != 0 and "cannot open the included file" in eri, eri[-200:])
    pathlib.Path(tmp, "var.model").write_text(enum_text.replace("passes p\n  none 1\nend", 'passes p\n  none 1\n  "Moon" 1\n  variants "moon" 1 case append 0-2\nend'), encoding="utf-8")
    vp = sorted(set(re.findall(r'pass="([^"]*)"', units("var.model", tmp)[2])))
    check("variants: a passphrase with its case forms and numbers appended, each once, also the ones written apart",
          vp == sorted(["Moon", "moon", "MOON"] + [b + str(i) for b in ("moon", "MOON", "Moon") for i in range(3)]), vp)
    for folder, name in (("campaigns/inner", "inner"), ("examples", "recipe")):
        pathlib.Path(tmp, folder).mkdir(parents=True)
        pathlib.Path(tmp, folder, name + ".model").write_text(enum_text, encoding="utf-8")
    named = [run("plan", name, cwd=tmp) for name in ("enum", "inner", "recipe", "no-such-model")]
    check("a model is found by its bare name: in the folder, among the campaigns (a folder of its name), among the examples;"
          " a name that is nowhere is told with the campaigns that are there",
          [r[0] for r in named] == [0, 0, 0, 1] and "model: enum.model" in named[0][1] and "inner.model" in named[1][1].replace("\\", "/")
          and "examples/recipe.model" in named[2][1].replace("\\", "/") and "no model no-such-model here" in named[3][2]
          and "the campaigns: inner\n" in named[3][2], [(r[0], r[1][:100], r[2][:200]) for r in named])
    pathlib.Path(tmp, "twice.model").write_text(enum_text.replace("rule r 1\n", "rule r 1\n", 1) + enum_text.split("use schemes s\n")[1].replace("rule r 1", "rule again 1"), encoding="utf-8")
    rco, outo, _ = run("overlap", "twice.model", "--samples", "200", "--horizon", "1e9", cwd=tmp)
    rco1, outo1, _ = run("overlap", "enum.model", "--samples", "200", "--horizon", "1e9", cwd=tmp)
    wasted = lambda o: float(re.search(r"also holds: ([\d.]+)%", o).group(1))
    check("overlap: a rule written twice shows half of the work as double; the single rule shows what its own order options share",
          rco == 0 and abs(wasted(outo) - 50) < 12 and rco1 == 0 and wasted(outo1) < wasted(outo) and re.search(r"where the doubles are .*:\n  (r|again) +(r|again) +\d", outo) is not None,
          (outo[-300:], outo1[-200:]))
    # `short` is a BIP39 word and an option of pick: it is the option only with a number after it at the end of the line
    def picked(line):
        text = HEAD + "passes p\n  none 1\nend\nschemes s\n  raw core 1\nend\norders o\n  free 1\nend\nuse orders o\nuse passes p\nuse schemes s\n" \
               f"rule r 1\n  words 3\n  pick all from army\n  {line}\nend\n"
        pathlib.Path(tmp, "kw.model").write_text(text, encoding="utf-8")
        return sorted(set(dump("kw.model", 1, tmp)))
    def want(words):
        return sorted(" ".join(q) for pair in itertools.combinations(words, 2) for q in itertools.permutations(("army",) + pair))
    okk = (picked("pick 2 from zoo zone short apple") == want(["zoo", "zone", "short", "apple"])
           and picked("pick 2 from zoo zone apple short") == want(["zoo", "zone", "apple", "short"])
           and picked("pick 2 from short zoo zone") == want(["short", "zoo", "zone"])
           and picked("pick 2 from zoo zone apple short 1") == want(["zoo", "zone", "apple"]))
    check("parser: the word `short` in a pick list is a word; `short N` at the end of the line is the option", okk)
    rc, out, err = run("plan", "case.model", "--min-prob", "0.3", cwd=tmp, timeout=60)
    check("planner: --min-prob above the units' probability ends", rc == 0, (rc, err[-200:]))

    # ---------------------------------------------------------------- 2. the filters (12 words)
    m12 = random.sample(WORDS, 12)
    for scheme, plan in (("bip39", "core"), ("raw", "core"), ("electrum2", "el")):
        pathlib.Path(tmp, "f.model").write_text(HEAD + f"""
passes p
  none 1
end
schemes s
  {scheme} {plan} 1
end
orders o
  chain 1 {'>'.join(m12[:8])}
end
use orders o
use passes p
use schemes s
rule r 1
  pick all from {' '.join(m12)}
end
""", encoding="utf-8")
        got = dump("f.model", 1, tmp)
        cand = []
        for pos in itertools.combinations(range(12), 8):                 # where the 8 chain words go, in their order
            for rest in itertools.permutations(m12[8:]):
                p, c, r_ = [None] * 12, iter(m12[:8]), iter(rest)
                for i in range(12):
                    p[i] = next(c) if i in pos else next(r_)
                cand.append(tuple(p))
        if scheme == "electrum2":
            want = [" ".join(p) for p in cand if hmac.new(b"Seed version", " ".join(p).encode(), hashlib.sha512).digest()[0] == 1]
        else:
            v = Bip39MnemonicValidator()
            want = [" ".join(p) for p in cand if v.IsValid(" ".join(p)) == (scheme == "bip39")]
        check(f"{scheme}: the phrases that pass the filter ({len(want)} of {len(cand)})", sorted(got) == sorted(want), (len(got), len(want)))

    # ---------------------------------------------------------------- 3. planted seeds
    def planted(name, scheme, passphrase, path, compressed, extra_args, expect_units=None, must_warn=None, must_show=None):
        while True:
            if scheme == "bip39":
                mn = str(Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_12)).split()
            else:
                mn = str(ElectrumV2MnemonicGenerator(ElectrumV2MnemonicTypes.STANDARD).FromWordsNumber(ElectrumV2WordsNum.WORDS_NUM_12)).split()
            if len(set(mn)) == 12:
                break
        salt = ("mnemonic" + passphrase) if scheme == "bip39" else ("electrum" + passphrase.lower())   # Electrum folds the case
        seed = hashlib.pbkdf2_hmac("sha512", " ".join(mn).encode(), salt.encode(), 2048)
        addr, priv = address(seed, path, compressed)
        decoys = random.sample([x for x in WORDS if x not in mn], 3)
        pool = mn[8:] + decoys
        random.shuffle(pool)
        forced = mn[:8]
        chainw = [x for x in mn if x in forced]                       # the 8 forced words in their true relative order
        decoy = random.sample([x for x in WORDS if x not in mn], 12)
        text = f"""target 1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ
target {addr}
plan core m/44'/0'/0'/0/0-2
plan el m/0/0-3
passes p
  none 3
  "{passphrase or 'unused'}" 1
  "another one" 0.5
end
schemes s
  {scheme} {'core' if scheme == 'bip39' else 'el'} 1
end
orders o
  chain 1 {'>'.join(chainw)}
end
orders od
  chain 1 {'>'.join(decoy[:9])}
end
use orders o
use passes p
use schemes s
group readings 3
  rule decoy 1
    pick all from {' '.join(decoy)}
    orders od
  end
  rule planted 2
    pick all from {' '.join(forced)}
    pick 4 from {' '.join(pool)}
  end
end
void elsewhere 1
"""
        pathlib.Path(tmp, name + ".model").write_text(text, encoding="utf-8")
        found = pathlib.Path(tmp, name + ".found")
        rc, out, err = run("run", name + ".model", "--found", str(found), "--report", "2", *extra_args, cwd=tmp)
        ok = rc == 10 and found.exists()
        body = found.read_text() if found.exists() else ""
        wif = b58check(b"\x80" + priv + (b"\x01" if compressed else b""))
        ok = ok and " ".join(mn) in body and wif in body and addr in body and path in body and (must_warn is None or must_warn in err) and (must_show is None or must_show in out)
        check(f"planted seed found: {name}", ok, (rc, out[-600:], err[-300:]))
        return text, mn, addr

    planted("bip39-cpu", "bip39", "moon", "m/44'/0'/0'/0/2", True, ["--gpu", "off", "--journal", "none"])
    planted("bip39-uncompressed", "bip39", "", "m/44'/0'/0'/0/0", False, ["--gpu", "off", "--journal", "none"])
    planted("electrum-cpu (passphrase folded to lower case)", "electrum2", "Moon", "m/0/3", True, ["--gpu", "off", "--journal", "none"])
    if OPENCL:
        planted("bip39-opencl", "bip39", "moon", "m/44'/0'/0'/0/1", True, ["--gpu", "cpu", "--gpu-batch", "4096", "--journal", "none"])
        planted("bip39-opencl, two devices together", "bip39", "", "m/44'/0'/0'/0/0", True, ["--gpu", "0,0", "--gpu-batch", "2048", "--journal", "none"])

    # ---------------------------------------------------------------- 3b. tuning: measured, saved, used, replaced
    rc, out, err = run("tune", "bip39-cpu.model", "--tune", "t.tune", "--tune-secs", "1", cwd=tmp)
    tf = pathlib.Path(tmp, "t.tune")
    kv = dict(l.split(" ", 1) for l in tf.read_text().splitlines() if l and not l.startswith("#")) if tf.exists() else {}
    check("tune: the measurement ends and saves machine, devices, threads and speed",
          rc == 0 and kv.get("gpu") and int(kv.get("threads", 0)) >= 1 and float(kv.get("rate", 0)) > 100 and "tuned:" in out, (rc, out[-400:], err[-200:]))
    rc1, out1, _ = run("plan", "bip39-cpu.model", "--tune", "t.tune", cwd=tmp)
    rc2, out2, _ = run("plan", "bip39-cpu.model", "--tune", "t.tune", "--rate", "1234", "--threads", "2", cwd=tmp)
    rc3, out3, _ = run("plan", "bip39-cpu.model", "--tune", "none", cwd=tmp)
    used = f"at {kv.get('rate')} seeds/s on {kv.get('threads')} thread" + ("" if kv.get("threads") == "1" else "s")
    check("tune: plan takes speed and threads from the saved tuning; the command line comes first; --tune none ignores it",
          rc1 == 0 and "tuning from t.tune" in out1 and used in out1 and "at 1234 seeds/s on 2 threads" in out2 and "at 75000 seeds/s" in out3 and "tuning from" not in out3,
          (out1[:300], used))
    tf.write_text(re.sub(r"^machine ", "machine another processor ", tf.read_text(), flags=re.M))
    rc4, out4, _ = run("plan", "bip39-cpu.model", "--tune", "t.tune", cwd=tmp)
    check("tune: a tuning made on another machine is not used, and the program says so", rc4 == 0 and "another machine" in out4 and "at 75000 seeds/s" in out4, out4[:300])
    # run with nothing fixed on the command line measures first, once, and then searches with what it measured
    seen = []
    orig_run = run
    def run_seen(*a, **k):
        r = orig_run(*a, **k)
        seen.append(r[1])
        return r
    run = run_seen
    planted("run tunes by itself the first time", "bip39", "", "m/44'/0'/0'/0/1", True, ["--journal", "none", "--tune", "auto.tune", "--tune-secs", "1"])
    planted("run uses the saved tuning afterwards", "bip39", "", "m/44'/0'/0'/0/1", True, ["--journal", "none", "--tune", "auto.tune", "--tune-secs", "1"])
    run = orig_run
    check("tune: `run` measures the machine once, saves the result, and does not measure again",
          len(seen) == 2 and "measuring this machine first" in seen[0] and "measuring this machine first" not in seen[1] and "tuning from auto.tune" in seen[1]
          and pathlib.Path(tmp, "auto.tune").exists(), [x[:200] for x in seen])

    if CUDA_MOCK:
        lib = pathlib.Path(tmp, "mockcuda")
        lib.mkdir()
        subprocess.run(["g++", "-O2", "-shared", "-fPIC", "-o", str(lib / "libcuda.so.1"), str(ROOT / "tests" / "mock_cuda.cpp")], check=True)
        ENV["LD_LIBRARY_PATH"] = str(lib) + os.pathsep + ENV.get("LD_LIBRARY_PATH", "")
        rc, out, _ = run("gpus")
        st = [run("selftest", "--gpu", "cuda"), run("selftest", "--gpu", "cuda", env={"MOCK_CUDA_REJECT": "sm_75"}),
              run("selftest", "--gpu", "cuda", env={"MOCK_CUDA_REJECT": "all"}), run("selftest", "--gpu", "cuda", env={"MOCK_CUDA_WRONG": "1"}),
              run("selftest", "--routes", "both", env={"MOCK_CUDA_REJECT": "all"})]
        check("CUDA route: the card is listed; the self-test passes, also when the driver only takes the second header",
              "cuda0" in out and st[0][0] == 0 and "(CUDA driver): ok" in st[0][1] and st[1][0] == 0 and "(CUDA driver): ok" in st[1][1], st[0][1][-300:])
        check("CUDA route: a kernel the driver refuses is an error with its message; wrong results fail the self-test; the default run carries on without it",
              st[2][0] == 1 and "target refused" in st[2][2] and st[3][0] == 1 and "FAILED" in st[3][1] and st[4][0] == 0 and "not usable" in st[4][1],
              (st[2][2][-200:], st[3][1][-200:], st[4][1][-300:]))
        planted("bip39-cuda", "bip39", "moon", "m/44'/0'/0'/0/1", True, ["--gpu", "cuda", "--gpu-batch", "255", "--journal", "none"])
        ENV["MOCK_CUDA_DEVICES"] = "2"
        planted("bip39-cuda, two cards together", "bip39", "", "m/44'/0'/0'/0/0", True, ["--gpu", "cuda0,cuda1", "--gpu-batch", "255", "--journal", "none"])
        ENV["MOCK_CUDA_WRONG"] = "3"                          # the self-check at the start passes, then the card goes wrong
        planted("bip39-cuda, a card that starts returning wrong results (caught by the control item, redone on the CPU)", "bip39", "", "m/44'/0'/0'/0/2", True,
                ["--gpu", "cuda", "--gpu-batch", "255", "--journal", "none"], must_warn="wrong result for the control item")
        del ENV["MOCK_CUDA_WRONG"], ENV["MOCK_CUDA_DEVICES"]
        # the tuning with a card: with one worker thread the (slow) stand-in card adds speed and is taken, by the CUDA route;
        # a card that returns wrong results is never taken
        # (the stand-in card computes on the processor, so on a small machine it would take from the workers what it gives: here
        # it runs in its timing mode, as a card of 8000 seeds a second that costs the processor nothing)
        rc, out, err = run("tune", "bip39-cpu.model", "--tune", "card.tune", "--tune-secs", "3", "--threads", "1", cwd=tmp, env={"MOCK_CUDA_RATE": "8000"})
        kv = dict(l.split(" ", 1) for l in pathlib.Path(tmp, "card.tune").read_text().splitlines() if l and not l.startswith("#"))
        rcw, outw, _ = run("tune", "--tune", "bad.tune", "--tune-secs", "1", "--threads", "1", cwd=tmp, env={"MOCK_CUDA_WRONG": "1"})
        kvw = dict(l.split(" ", 1) for l in pathlib.Path(tmp, "bad.tune").read_text().splitlines() if l and not l.startswith("#"))
        check("tune: a card that adds speed is taken with its group size and batch; one that returns wrong results is left out",
              rc == 0 and kv["gpu"].startswith("cuda0:") and kv["threads"] == "1" and rcw == 0 and kvw["gpu"] == "off" and "WRONG RESULTS" in outw, (kv, kvw, out[-300:]))
        planted("the card and its settings come from the saved tuning", "bip39", "moon", "m/44'/0'/0'/0/0", True, ["--journal", "none", "--tune", "card.tune"],
                must_show="GPU Mock card 0 (CUDA driver)")

    # ---------------------------------------------------------------- 4. the journal: stop, resume, finish
    text, mn, addr = planted("journal", "bip39", "moon", "m/44'/0'/0'/0/1", True, ["--gpu", "off", "--journal", "j0.journal"])
    nohit = text.replace(f"target {addr}\n", "")
    pathlib.Path(tmp, "nohit.model").write_text(nohit, encoding="utf-8")
    rc1, out1, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "j.journal", "--max-time", "2", "--checkpoint", "1", "--report", "1", cwd=tmp)
    rc2, out2, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "j.journal", "--checkpoint", "1", "--report", "1", cwd=tmp)
    rc3, out3, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "j.journal", cwd=tmp)
    seeds = lambda o: float(re.search(r"tried in this run: (\d+)", o).group(1))    # every digit is printed
    rc4, out4, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "none", cwd=tmp)
    full = seeds(out4)
    check("journal: a stopped run exits with code 2, the resumed one finishes with 0", rc1 == 2 and rc2 == 0 and rc4 == 0, (rc1, rc2, rc4))
    check("journal: stop + resume derive every seed once", seeds(out1) > 0 and seeds(out1) + seeds(out2) == full, (seeds(out1), seeds(out2), full))
    check("journal: a finished model has nothing left to do", rc3 == 0 and seeds(out3) == 0, out3[-300:])
    # a search taken up again goes on counting: the journal keeps the time spent and the seed phrases tried by all its runs
    tot = [l.split() for l in pathlib.Path(tmp, "j.journal").read_text().splitlines() if l.startswith("T ")]
    allr = re.search(r"with the earlier runs of the journal: (\S+) seed phrases tried in (.+) of search", out2)
    num = lambda t: float(t)
    rcst, outst, _ = run("status", "nohit.model", "--journal", "j.journal", "--tune", "none", cwd=tmp)
    check("journal: the totals of all the runs are kept (time, seed phrases) and a resumed run and `status` report them",
          len(tot) >= 2 and num(tot[-1][2]) == full and num(tot[-1][1]) >= 2 and allr is not None and abs(num(allr.group(1)) - full) <= 0.001 * full
          and "the earlier runs" not in out1 and re.search(r"spent +\S+ \S+ of search so far, (\S+) seed phrases tried", outst) is not None,
          (tot[-1:], allr and allr.groups(), out2[-300:], outst[-300:]))
    # other weights, same units: the progress stays
    pathlib.Path(tmp, "nohit2.model").write_text(nohit.replace("none 3", "none 0.2").replace("rule decoy 1", "rule decoy 7"), encoding="utf-8")
    rc5, out5, _ = run("run", "nohit2.model", "--gpu", "off", "--journal", "j.journal", cwd=tmp)
    check("journal: changing the weights keeps the progress", rc5 == 0 and seeds(out5) == 0, out5[-300:])

    # ---------------------------------------------------------------- 4b. status, shards and merge, earlier paths, the canary
    rcs1, outs1, _ = run("status", "nohit.model", "--journal", "j.journal", "--tune", "none", cwd=tmp)
    pathlib.Path(tmp, "half.journal").write_text("".join(pathlib.Path(tmp, "j.journal").read_text().splitlines(True)[:3]))
    rcs2, outs2, _ = run("status", "nohit.model", "--journal", "half.journal", "--tune", "none", cwd=tmp)
    pct = lambda o: float(re.search(r"\(([\d.]+)% of the plan\)", o).group(1))
    check("status: a finished journal reads 100% of the plan, a part of it less, with an expected end and the marks of half and 95%",
          rcs1 == 0 and pct(outs1) == 100.0 and rcs2 == 0 and 0 < pct(outs2) < 100 and "it would end on" in outs2
          and "half of the plan reached; 95% of the plan reached" in outs1 and re.search(r"95% of the plan in \d", outs2) is not None, (outs1[-400:], outs2[-400:]))
    # done units that are not at the head of the plan (a model that adds units among those of an earlier one): a run counts
    # them from the start, like `status`, not only when its cursor reaches them
    run("run", "nohit.model", "--gpu", "off", "--journal", "mid.journal", "--units", "2-2", "--tune", "none", cwd=tmp)
    rcs3, outs3, _ = run("status", "nohit.model", "--journal", "mid.journal", "--tune", "none", cwd=tmp)
    rcm3, outm3, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "mid.journal", "--tune", "none", "--ui", "lines", "--report", "1", cwd=tmp)
    got = re.search(r"journal against the plan: ([\d.]+)% of the plan was already done", outm3)
    check("run: units done ahead of the cursor count from the start, as much as `status` says",
          rcs3 == 0 and rcm3 == 0 and 0 < pct(outs3) < 100 and got is not None and abs(float(got.group(1)) - pct(outs3)) < 0.1,
          (pct(outs3) if rcs3 == 0 else outs3[-200:], outm3[-400:]))
    # a unit goes to the part its id names, and the ids follow the random phrase of the test: with few units all may fall in
    # one part, so the test asks only that the parts add up to the whole search (three full parts would be three times it)
    parts = [run("run", "nohit.model", "--gpu", "off", "--journal", f"s{i}.journal", "--shard", f"{i}/3", "--tune", "none", cwd=tmp) for i in (1, 2, 3)]
    rcm, outm, errm = run("merge", "merged.journal", "s1.journal", "s2.journal", "s3.journal", cwd=tmp)
    rcd, outd, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "merged.journal", "--tune", "none", cwd=tmp)
    rcd2, outd2, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "s1.journal", "--tune", "none", cwd=tmp)
    check("shards: three parts of a search derive every seed once between them; their merged journal leaves nothing to do, one part alone does",
          all(q[0] == 0 for q in parts) and sum(seeds(q[1]) for q in parts) == full and rcm == 0
          and rcd == 0 and seeds(outd) == 0 and seeds(outd2) > 0, ([seeds(q[1]) for q in parts], full, outm, errm))
    wide = "plan core m/44'/0'/0'/0/0-2 m/0'/0/0-1"
    split = ("plan core m/44'/0'/0'/0/0-2\nearlier core m/44'/0'/0'/0/0-2 m/0'/0/0-1\nplan alt m/0'/0/0-1\nearlier alt m/44'/0'/0'/0/0-2 m/0'/0/0-1\n"
             "plan deep m/44'/0'/0'/0/3-4")
    three = "  bip39 core 1\n  bip39 alt 0.2\n  bip39 deep 0.1"
    pathlib.Path(tmp, "wide.model").write_text(nohit.replace("plan core m/44'/0'/0'/0/0-2", wide), encoding="utf-8")
    pathlib.Path(tmp, "split.model").write_text(nohit.replace("plan core m/44'/0'/0'/0/0-2", split).replace("  bip39 core 1", three), encoding="utf-8")
    pathlib.Path(tmp, "deeponly.model").write_text(nohit.replace("plan core m/44'/0'/0'/0/0-2", split).replace("  bip39 core 1", "  bip39 deep 1"), encoding="utf-8")
    pathlib.Path(tmp, "notin.model").write_text(nohit.replace("plan core m/44'/0'/0'/0/0-2", "plan core m/44'/0'/0'/0/0-2\nearlier core m/44'/0'/0'/0/0-1"), encoding="utf-8")
    rw, ow, _ = run("run", "wide.model", "--gpu", "off", "--journal", "e.journal", "--tune", "none", cwd=tmp)
    rs, os_, _ = run("run", "split.model", "--gpu", "off", "--journal", "e.journal", "--tune", "none", cwd=tmp)
    rd, od, _ = run("run", "deeponly.model", "--gpu", "off", "--journal", "none", "--tune", "none", cwd=tmp)
    rn, on, _ = run("run", "split.model", "--gpu", "off", "--journal", "none", "--tune", "none", cwd=tmp)
    rb, ob, eb = run("plan", "notin.model", "--tune", "none", cwd=tmp)
    check("earlier paths: units journaled with wider paths count as done for the plans split from them; only the new paths are searched; a path the earlier ones lack is refused",
          rw == 0 and rs == 0 and rd == 0 and seeds(os_) == seeds(od) > 0 and seeds(on) == 3 * seeds(od) and rb != 0 and "not among the earlier paths" in eb,
          (seeds(ow), seeds(os_), seeds(od), seeds(on), eb[-200:]))
    rf, of_, ef = run("run", "nohit.model", "--gpu", "off", "--journal", "c.journal", "--checkpoint", "0.3", "--report", "1", "--tune", "none", cwd=tmp, env={"SEEDHUNT_TEST_CANARY_FAULT": "3"})   # two checks at the start, one save, then the fault
    rr, or_, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "c.journal", "--tune", "none", cwd=tmp)
    r0, o0, e0 = run("run", "nohit.model", "--gpu", "off", "--journal", "c0.journal", "--tune", "none", cwd=tmp, env={"SEEDHUNT_TEST_CANARY_FAULT": "0"})
    empty0 = not pathlib.Path(tmp, "c0.journal").read_text()
    rx, ox, _ = run("run", "nohit.model", "--gpu", "off", "--journal", "c0.journal", "--tune", "none", "--canary", "off", cwd=tmp, env={"SEEDHUNT_TEST_CANARY_FAULT": "0"})
    check("canary: when the known phrase is no longer recognised the run stops with an error and the journal keeps only what was saved after a good check;"
          " a broken pipeline at the start searches nothing",
          rf == 1 and "PIPELINE CHECK FAILED" in ef and rr == 0 and 0 < seeds(or_) < full and r0 == 1 and "PIPELINE CHECK FAILED" in e0
          and empty0 and rx == 0 and seeds(ox) == full, (rf, ef[-200:], seeds(or_), full, r0, empty0, rx, seeds(ox)))

    # ---------------------------------------------------------------- 5. check
    seed = hashlib.pbkdf2_hmac("sha512", " ".join(mn).encode(), b"mnemonicmoon", 2048)
    rc, out, _ = run("check", "--pass", "moon", "--plan", "m/44'/0'/0'/0/0-1 m/0'/0/5 m", "--target", addr, " ".join(mn))
    ok = rc == 10 and all(address(seed, p, c)[0] in out for p in ("m/44'/0'/0'/0/0", "m/44'/0'/0'/0/1", "m/0'/0/5", "m") for c in (True, False))
    check("check: addresses of a phrase equal bip_utils, target recognised", ok, out)

    # ---------------------------------------------------------------- 6. Electrum folds the passphrase; check --model takes the plans
    emn = str(ElectrumV2MnemonicGenerator(ElectrumV2MnemonicTypes.STANDARD).FromWordsNumber(ElectrumV2WordsNum.WORDS_NUM_12))
    ok = True
    for pw in ("Moon", "BITCOIN", "  two   Words ", "\u0427\u0401\u0420\u041d\u042b\u0419 \u0434\u0435\u043d\u044c", "\u043b\u0443\u043d\u0430", "\u0447\u0435\u0440\u043d\u044b\u0438\u0306 \u0434\u0435\u043d\u044c"):
        seed = hashlib.pbkdf2_hmac("sha512", emn.encode(), b"electrum" + electrum_normalize_text(pw).encode(), 2048)
        pathlib.Path(tmp, "pw.txt").write_bytes(pw.encode("utf-8"))
        rc, out, _ = run("check", "--scheme", "electrum2", "--pass-file", str(pathlib.Path(tmp, "pw.txt")), "--plan", "m/0/0", emn)
        ok = ok and address(seed, "m/0/0")[0] in out
    check("Electrum: passphrases folded like Electrum does (case, blanks, Cyrillic accents)", ok)
    pathlib.Path(tmp, "cm.model").write_text(f"target {address(seed, 'm/7/1')[0]}\nplan odd m/7/0-1\n" + base.split("plan el m/0/0-3\n")[1].replace("raw core", "raw odd"), encoding="utf-8")
    rc, out, _ = run("check", "--scheme", "electrum2", "--pass-file", str(pathlib.Path(tmp, "pw.txt")), "--model", str(pathlib.Path(tmp, "cm.model")), emn)
    check("check --model: the paths and the targets of the model are used", rc == 10 and "m/7/1" in out, out[-300:])

    # ---------------------------------------------------------------- 7. 3... and bc1q... addresses
    from bip_utils import P2SHAddrEncoder, P2WPKHAddrEncoder
    emn2 = "army van defense carry jealous true garbage claim echo media make crunch"
    sd = hashlib.pbkdf2_hmac("sha512", emn2.encode(), b"mnemonic", 2048)
    pk = lambda path: Bip32Slip10Secp256k1.FromSeed(sd).DerivePath(path).PublicKey().RawCompressed().ToBytes()
    a49 = P2SHAddrEncoder.EncodeKey(pk("m/49'/0'/0'/0/3"), net_ver=b"\x05")
    a84 = P2WPKHAddrEncoder.EncodeKey(pk("m/84'/0'/0'/0/2"), hrp="bc")
    rc, out, _ = run("check", "--plan", "m/49'/0'/0'/0/3 m/84'/0'/0'/0/2", "--target", a84, emn2)
    check("check: 3... and bc1q... addresses equal bip_utils", rc == 10 and a49 in out and a84 in out, out[-300:])

    # ---------------------------------------------------------------- 8. positive controls: odd passphrases, any number of targets
    import unicodedata
    from bip_utils import Bip39SeedGenerator
    def esc(b):                                            # bytes -> the way a model file writes a passphrase
        out = ""
        for c in b:
            out += "\\" + chr(c) if c in (34, 92) else "\\x%02x" % c if c < 32 or c == 127 else None or ""
            if not (c in (34, 92) or c < 32 or c == 127):
                out += bytes([c]).decode("latin-1")
        return out.encode("latin-1")
    words12 = emn2.split()
    odd = ['p@ss "w0rd" \\ two  spaces\tand a tab', "pässwörd ✓ 日本語 🚀 Ω", " leading and trailing ", "ñ" * 40, "'; DROP TABLE seeds; --", "%s %d %n"]
    okp, shown_ok, n_odd = True, True, 0
    for k, pw in enumerate(odd):
        raw = unicodedata.normalize("NFKD", pw).encode("utf-8")           # what BIP39 asks a wallet to use
        sd = bytes(Bip39SeedGenerator(emn2).Generate(pw))                 # bip_utils normalises by itself: an independent reference
        assert sd == hashlib.pbkdf2_hmac("sha512", emn2.encode(), b"mnemonic" + raw, 2048)
        tgt = P2WPKHAddrEncoder.EncodeKey(Bip32Slip10Secp256k1.FromSeed(sd).DerivePath("m/84'/0'/0'/0/1").PublicKey().RawCompressed().ToBytes(), hrp="bc")
        via_file = k % 2 == 1 and not pw.startswith(" ")
        if via_file:
            pathlib.Path(tmp, f"odd{k}.txt").write_bytes(b"decoy one\n" + raw + b"\nanother decoy\n")
            pline = f'  file "odd{k}.txt" 1'.encode()
        else:
            pline = b'  "decoy" 1\n  "' + esc(raw) + b'" 1'
        model = (f"target {tgt}\nplan all m/84'/0'/0'/0/0-1\npasses p\n  none 1\n").encode() + pline + (
            f"\nend\nschemes s\n  bip39 all 1\nend\norders o\n  template 1 {' '.join(x if i != 4 else '?' for i, x in enumerate(words12))}\nend\n"
            f"use orders o\nuse passes p\nuse schemes s\nrule mine 1\n  pick all from {' '.join(x for i, x in enumerate(words12) if i != 4)}\n  pick 1 from any\nend\n").encode()
        pathlib.Path(tmp, f"odd{k}.model").write_bytes(model)
        found = pathlib.Path(tmp, f"odd{k}.found")
        pr = subprocess.run([EXE, "run", f"odd{k}.model", "--gpu", "off", "--journal", "none", "--found", str(found)], capture_output=True, cwd=tmp, timeout=300)
        body = found.read_bytes() if found.exists() else b""
        okp = okp and pr.returncode == 10 and emn2.encode() in body and raw.hex().encode() in body
        shown_ok = shown_ok and (b'passphrase  "' + esc(raw) + b'"') in body and (b'passphrase  "' + esc(raw) + b'"') in pr.stdout
        n_odd += 1
        # the same passphrase given byte by byte to check and to where
        rc, out, _ = run("check", "--pass-hex", raw.hex(), "--plan", "m/84'/0'/0'/0/1", "--target", tgt, emn2)
        okp = okp and rc == 10
    check(f"positive controls: the phrase is found with {n_odd} odd passphrases (quotes, backslash, tab, accents, Japanese, emoji; typed or from a file)", okp)
    check("positive controls: the passphrase is printed exactly, as text and in hexadecimal, on the screen and in the FOUND file", shown_ok)

    rnd = random.Random(7)
    lines = [b58check(b"\0" + bytes(rnd.getrandbits(8) for _ in range(20))) for _ in range(20000)]
    sd = hashlib.pbkdf2_hmac("sha512", emn2.encode(), b"mnemonic", 2048)
    real = [P2WPKHAddrEncoder.EncodeKey(pk("m/84'/0'/0'/0/0"), hrp="bc"), address(sd, "m/84'/0'/0'/0/0")[0], P2SHAddrEncoder.EncodeKey(pk("m/84'/0'/0'/0/0"), net_ver=b"\x05")]
    lines[7000:7000] = real                                 # three addresses of one key, of the three kinds, in the middle of the crowd
    pathlib.Path(tmp, "many.txt").write_text("# twenty thousand addresses\n" + "\n".join(lines) + "\n")
    pathlib.Path(tmp, "many.model").write_text(pathlib.Path(tmp, "odd0.model").read_text(encoding="utf-8").split("\n", 1)[1].replace("plan all", 'target-file "many.txt"\nplan all', 1), encoding="utf-8")
    found = pathlib.Path(tmp, "many.found")
    rc, out, err = run("run", "many.model", "--gpu", "off", "--journal", "none", "--found", str(found), cwd=tmp)
    body = found.read_text() if found.exists() else ""
    check("targets: 20,003 addresses from a file; the three kinds of address of the planted key are all reported", rc == 10 and all(a in body for a in real), (rc, err[-200:], body[-300:]))

    # ---------------------------------------------------------------- 8b. brain wallets: SHA-256 of the phrase is the private key
    bw = random.sample(WORDS, 9)
    bphrase = " ".join(random.sample(bw[:7], 7))                             # seven words, in an order of its own
    bkey = hashlib.sha256(bphrase.encode()).digest()
    bcomp = random.random() < 0.5
    from coincurve import PrivateKey
    baddr = b58check(b"\0" + hashlib.new("ripemd160", hashlib.sha256(PrivateKey(bkey).public_key.format(compressed=bcomp)).digest()).digest())
    btext = f"""target {baddr}
plan core m/44'/0'/0'/0/0
passes p
  none 0.5
  "x" 0.5
end
passes always
  "x" 1
end
schemes s
  raw core 0.6
  brain 0.4
end
orders o
  free 1
    pin 0.3 {bphrase.split()[0]}@1
end
use orders o
use passes p
use schemes s
rule r 3
  words 7
  pick all from {' '.join(bw[:7])}
end
rule never 1
  words 7
  pick all from {' '.join(bw[2:9])}
  passes always
end
"""
    pathlib.Path(tmp, "brain.model").write_text(btext, encoding="utf-8")
    rows, total, outp = units("brain.model", tmp)
    nbrain = [d_ for _, _, d_ in rows if d_.startswith("brain ")]
    rcb1, outb1, _ = run("run", "brain.model", "--gpu", "off", "--journal", "none", "--found", "FOUND_brain_test.txt", "--tune", "none", cwd=tmp)
    fb = pathlib.Path(tmp, "FOUND_brain_test.txt")
    fbt = fb.read_text() if fb.exists() else ""
    rcb2, outb2, _ = run("where", "brain.model", "--tune", "none", "--horizon", "1e9", bphrase, cwd=tmp)
    rcb3, outb3, _ = run("where", "brain.model", "--tune", "none", "--horizon", "1e9", "--pass", "x", bphrase, cwd=tmp)
    check("brain wallet: the phrase whose SHA-256 is the key of the target is found and confirmed, with a compressed or an uncompressed key; "
          "no brain unit carries a passphrase, and a rule whose passphrase is never empty has none",
          rcb1 == 10 and "scheme      brain" in fbt and bphrase in fbt and bkey.hex() in fbt and ("uncompressed" in fbt) == (not bcomp)
          and len(nbrain) == 2 and all("pass=" not in d_ and " never" not in d_ for d_ in nbrain) and abs(total - 90) < 1e-6    # 100 less brain 0.4 of rule "never" (1 in 4)
          and rcb2 == 0 and "| brain r" in outb2 and "| brain" not in outb3,
          (rcb1, len(nbrain), total, outb2[-300:], fbt[-300:]))
    rcd, outd, _ = run("plan", "brain.model", "--tune", "none", "--horizon", "1e9", "--done", "50", cwd=tmp)
    check("plan --done: says what is behind a search that covered half of the plan, rule by rule, and what is left",
          rcd == 0 and "after the first 50% of the plan" in outd and re.search(r"in the plan %\s+behind %\s+left %", outd) is not None
          and re.search(r"what is left of the plan: [\d.]+%", outd) is not None, outd[-500:])

    # ---------------------------------------------------------------- 9. pattern rules: repeated words, steps, entropy digits
    def valid12(idx):                                       # BIP39 checksum of twelve word numbers, straight from the definition
        bits = 0
        for i in idx:
            bits = bits << 11 | i
        return hashlib.sha256((bits >> 4).to_bytes(16, "big")).digest()[0] >> 4 == bits & 15
    def ent_phrase(h):                                      # the phrase of an entropy, by bip_utils
        return str(Bip39MnemonicGenerator().FromEntropy(bytes.fromhex(h)))
    pw = random.sample(WORDS, 20)
    la, lb, lc = pw[:6], pw[6:11], pw[11:19]
    phead = HEAD + "passes p\n  none 1\nend\nschemes s\n  bip39 core 1\n  raw core 1\nend\nuse passes p\nuse schemes s\n" \
            f"list a {' '.join(la)}\nlist b {' '.join(lb)}\nlist c {' '.join(lc)}\n"
    pathlib.Path(tmp, "pat.model").write_text(phead + "rule w 1\n  phrase 1 @a =1 +7 @b -3 =4 @c =7 =2 abandon +1 *\nend\n"
                                              "rule e 1\n  entropy 1 0123456789abcdef000000000000?G?G\nend\n", encoding="utf-8")
    rows, total, _ = units("pat.model", tmp)
    got = {}
    for idx, _, desc in rows:
        got[desc.split()[0] + " " + desc.split()[1]] = dump("pat.model", idx, tmp)
    IX = {w: i for i, w in enumerate(WORDS)}
    cand = []
    for a in la:
        for b in lb:
            for c in lc:
                for z in WORDS:
                    ia, ib, ic = IX[a], IX[b], IX[c]
                    cand.append([ia, ia, (ia + 7) % 2048, ib, (ib - 3) % 2048, ib, ic, ic, ia, 0, 1, IX[z]])
    want_v = sorted(" ".join(WORDS[i] for i in q) for q in cand if valid12(q))
    want_r = sorted(" ".join(WORDS[i] for i in q) for q in cand if not valid12(q))
    want_e = sorted(ent_phrase("0123456789abcdef000000000000%x%x%x%x" % (x, g, y, g)) for x in range(16) for g in range(16) for y in range(16))
    check("patterns: a phrase line (lists, repeats, steps) gives exactly the phrases of the definition, valid ones to bip39 and the others to raw",
          sorted(got.get("bip39/core w", [])) == want_v and sorted(got.get("raw/core w", [])) == want_r and len(want_v) > 1000, (len(got.get("bip39/core w", [])), len(want_v)))
    check("patterns: an entropy line gives the phrases bip_utils makes of the same entropies (free and tied digits), and none to raw",
          sorted(got.get("bip39/core e", [])) == want_e and len(set(want_e)) == 4096 and "raw/core e" not in got, (len(got.get("bip39/core e", [])), list(got)))
    rc1, out1, _ = run("where", "pat.model", "--horizon", "1e9", want_v[len(want_v) // 2], cwd=tmp)
    rc2, out2, _ = run("where", "pat.model", "--horizon", "1e9", want_e[777], cwd=tmp)
    rc3, out3, _ = run("where", "pat.model", "--horizon", "1e9", " ".join([la[0]] * 12), cwd=tmp)
    check("patterns: where finds a phrase of each kind in its unit, and says why another one is in no pattern",
          rc1 == 0 and "bip39/core w" in out1 and rc2 == 0 and "bip39/core e" in out2 and rc3 == 3 and "fits no phrase or entropy line" in out3, (out1[-200:], out2[-200:], out3[-300:]))
    def refused(name, body, needle):
        pathlib.Path(tmp, "badpat.model").write_text(phead + body, encoding="utf-8")
        rc, out, err = run("plan", "badpat.model", cwd=tmp, timeout=60)
        check(name, rc != 0 and needle in err, (rc, err[-200:]))
    refused("patterns: pick lines and patterns in one rule are refused", "rule x 1\n  pick all from abandon\n  phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 =1 =1 *\nend\n", "not both")
    refused("patterns: a reference to a later slot, a wrong number of slots and a wrong number of hex digits are refused",
            "rule x 1\n  phrase 1 * =3 =1 =1 =1 =1 =1 =1 =1 =1 =1 *\nend\n", "earlier slot")
    refused("patterns: an entropy of the wrong length is refused", "rule x 1\n  entropy 1 00ff\nend\n", "hex digits")
    # planted: a phrase with one word eleven times, and a phrase whose entropy is a small number, each behind its own address
    for name, phrase_, body in (("repeated word", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 =1 =1 *"),
                                ("small number", ent_phrase("0000000000000000000000000000beef"), "entropy 1 0000000000000000000000000000????")):
        sd = hashlib.pbkdf2_hmac("sha512", phrase_.encode(), b"mnemonic", 2048)
        addr, priv = address(sd, "m/44'/0'/0'/0/1")
        pathlib.Path(tmp, "pp.model").write_text(f"target {addr}\nplan core m/44'/0'/0'/0/0-2\npasses p\n  none 1\nend\nschemes s\n  bip39 core 1\nend\n"
                                                 f"use passes p\nuse schemes s\nrule low 1\n  {body}\nend\n", encoding="utf-8")
        found = pathlib.Path(tmp, name.replace(" ", "") + ".found")
        rc, out, err = run("run", "pp.model", "--gpu", "off", "--journal", "none", "--found", str(found), cwd=tmp)
        bodyf = found.read_text() if found.exists() else ""
        check(f"patterns: planted seed found ({name})", rc == 10 and phrase_ in bodyf and b58check(b"\x80" + priv + b"\x01") in bodyf, (rc, out[-300:], err[-200:]))
    # ---------------------------------------------------------------- 10. weak generators and lists, against independent references
    import random as pyrandom
    def mt_ref(seed, n):                                    # MT19937 from its definition: the first n outputs after init_genrand(seed)
        mt = [seed & 0xffffffff]
        for i in range(1, 624):
            mt.append((1812433253 * (mt[-1] ^ (mt[-1] >> 30)) + i) & 0xffffffff)
        outs = []
        for i in range(n):
            y = (mt[i] & 0x80000000) | (mt[i + 1] & 0x7fffffff)
            y = mt[i + 397] ^ (y >> 1) ^ (0x9908b0df if y & 1 else 0)
            y ^= y >> 11; y ^= (y << 7) & 0x9d2c5680; y ^= (y << 15) & 0xefc60000; y ^= y >> 18
            outs.append(y)
        return outs
    def java_ref(seed, nb):
        st, out = (seed ^ 0x5DEECE66D) & ((1 << 48) - 1), b""
        while len(out) < nb:
            st = (st * 0x5DEECE66D + 0xB) & ((1 << 48) - 1)
            out += ((st >> 16) & 0xffffffff).to_bytes(4, "little")
        return out[:nb]
    def msvc_ref(seed, nb):
        st, out = seed & 0xffffffff, []
        for _ in range(nb):
            st = (st * 214013 + 2531011) & 0xffffffff
            out.append((st >> 16) & 0x7fff & 0xff)
        return bytes(out)
    def py_ref(kind, seed, nb):                             # what Python's own random module gives
        pyrandom.seed(seed)
        if kind == "python-getrandbits8":
            return bytes(pyrandom.getrandbits(8) for _ in range(nb))
        return pyrandom.randbytes(nb) if kind == "python-randbytes" else pyrandom.getrandbits(8 * nb).to_bytes(nb, "big")
    REF = {
        "mt19937-high": lambda sd, nb: bytes(y >> 24 for y in mt_ref(sd, nb)),
        "mt19937-low": lambda sd, nb: bytes(y & 255 for y in mt_ref(sd, nb)),
        "mt19937-words-le": lambda sd, nb: b"".join(y.to_bytes(4, "little") for y in mt_ref(sd, nb // 4)),
        "mt19937-words-be": lambda sd, nb: b"".join(y.to_bytes(4, "big") for y in mt_ref(sd, nb // 4)),
        "python-getrandbits8": lambda sd, nb: py_ref("python-getrandbits8", sd, nb),
        "python-randbytes": lambda sd, nb: py_ref("python-randbytes", sd, nb),
        "python-getrandbits-be": lambda sd, nb: py_ref("python-getrandbits-be", sd, nb),
        "java-random": java_ref, "msvc-rand": msvc_ref,
        "sha256-decimal": lambda sd, nb: hashlib.sha256(str(sd).encode()).digest()[:nb],
        "sha256-decimal-nl": lambda sd, nb: hashlib.sha256((str(sd) + "\n").encode()).digest()[:nb],
        "md5-decimal": lambda sd, nb: hashlib.md5(str(sd).encode()).digest(),
        "md5-decimal-nl": lambda sd, nb: hashlib.md5((str(sd) + "\n").encode()).digest(),
    }
    rc, out, _ = run("generators")
    listed = [l.split()[0] for l in out.splitlines() if l and not l.startswith(" ")]
    ranges = [(0, 3), (4294967293, 4294967295), (31337, 31339)]
    okg, bad_g = sorted(listed) == sorted(REF), []
    for nwords in (12, 24):
        nb = nwords * 4 // 3
        gens = [g for g in listed if nwords == 12 or not g.startswith("md5")]
        body = "".join(f"rule {g}_{k} 1\n  words {nwords}\n  generator 1 {g} {a}-{b}\nend\n" for g in gens for k, (a, b) in enumerate(ranges))
        pathlib.Path(tmp, "gens.model").write_text(HEAD + "passes p\n  none 1\nend\nschemes s\n  bip39 core 1\nend\nuse passes p\nuse schemes s\n" + body, encoding="utf-8")
        rows, _, _ = units("gens.model", tmp)
        for idx, _, desc in rows:
            g, k = desc.split()[1].rsplit("_", 1)
            a, b = ranges[int(k)]
            want = [str(Bip39MnemonicGenerator().FromEntropy(REF[g](sd, nb))) for sd in range(a, b + 1)]
            if dump("gens.model", idx, tmp) != want:
                bad_g.append((g, nwords, k))
        okg = okg and len(rows) == len(gens) * len(ranges)
    try:
        import numpy
        np_ok = all(numpy.random.RandomState(sd).bytes(16) == REF["mt19937-words-le"](sd, 16) for sd in (0, 5, 2 ** 32 - 1))
    except ImportError:
        np_ok = True
    milk = "milk sad wage cup reward umbrella raven visa give list decorate bulb gold raise twenty fly manual stand float super gentle climb fold park"
    check(f"generators: all {len(listed)} give the entropies of an independent reference (Python's random itself, hashlib, definitions written apart), 12 and 24 words",
          okg and not bad_g and np_ok, (bad_g, listed))
    check("generators: mt19937-high with seed 0 gives the phrase the Milk Sad flaw is named after",
          str(Bip39MnemonicGenerator().FromEntropy(REF["mt19937-high"](0, 32))) == milk and java_ref(0, 4) == (-1155484576 & 0xffffffff).to_bytes(4, "little")
          and list(msvc_ref(1, 2)) == [41, 18467 & 255] and mt_ref(5489, 1) == [3499211612])
    # lists read from files: phrases (valid ones to bip39, the others to raw) and entropies
    lp = [ent_phrase("%032x" % (7 ** k)) for k in range(1, 40)] + [" ".join(random.sample(WORDS, 12)) for _ in range(60)] + ["zoo " * 11 + "zoo"]
    le = ["%032x" % (11 ** k % 2 ** 128) for k in range(1, 50)]
    pathlib.Path(tmp, "lp.txt").write_text("# phrases\n\n" + "\n".join(lp) + "\n", encoding="utf-8")
    pathlib.Path(tmp, "le.txt").write_text("\n".join(le) + "\n", encoding="utf-8")
    lhead = HEAD + "passes p\n  none 1\nend\nschemes s\n  bip39 core 1\n  raw core 1\nend\nuse passes p\nuse schemes s\n"
    pathlib.Path(tmp, "lists.model").write_text(lhead + 'rule lp 1\n  phrases 1 "lp.txt"\nend\nrule le 1\n  entropies 1 "le.txt"\nend\n', encoding="utf-8")
    rows, _, _ = units("lists.model", tmp)
    gotl = {desc.split()[0] + " " + desc.split()[1]: dump("lists.model", idx, tmp) for idx, _, desc in rows}
    isv = lambda ph_: Bip39MnemonicValidator().IsValid(ph_)
    rcw, outw, _ = run("where", "lists.model", "--horizon", "1e9", ent_phrase(le[17]), cwd=tmp)
    rcw2, outw2, _ = run("where", "lists.model", "--horizon", "1e9", lp[5], cwd=tmp)
    check("lists: phrases from a file go to bip39 when their checksum is valid and to raw when not; entropies from a file give the phrases of bip_utils; where finds both",
          gotl.get("bip39/core lp") == [x for x in lp if isv(x)] and gotl.get("raw/core lp") == [x for x in lp if not isv(x)]
          and gotl.get("bip39/core le") == [ent_phrase(h) for h in le] and "raw/core le" not in gotl and rcw == 0 and "le.txt" in outw and rcw2 == 0 and "lp.txt" in outw2,
          (list(gotl), rcw, rcw2))
    pathlib.Path(tmp, "lbad.txt").write_text("abandon abandon\n", encoding="utf-8")
    refused("lists: a line that is not a phrase of the right length is refused with its line number", 'rule x 1\n  phrases 1 "lbad.txt"\nend\n', "line 1")
    refused("generators: an unknown name is refused and the known ones are listed", "rule x 1\n  generator 1 no-such 0-9\nend\n", "mt19937-high")
    refused("generators: a range beyond what the generator takes is refused", "rule x 1\n  generator 1 msvc-rand 0-4294967296\nend\n", "up to 4294967295")
    # planted: a seed made by Python's random.seed(31337) / randbytes(16), found by running the generator over a range
    phg = str(Bip39MnemonicGenerator().FromEntropy(py_ref("python-randbytes", 31337, 16)))
    sdg = hashlib.pbkdf2_hmac("sha512", phg.encode(), b"mnemonic", 2048)
    addrg, privg = address(sdg, "m/44'/0'/0'/0/2")
    pathlib.Path(tmp, "pg.model").write_text(f"target {addrg}\nplan core m/44'/0'/0'/0/0-2\npasses p\n  none 1\nend\nschemes s\n  bip39 core 1\nend\n"
                                             "use passes p\nuse schemes s\nrule weak 1\n  generator 1 python-randbytes 0-65535\nend\n", encoding="utf-8")
    foundg = pathlib.Path(tmp, "pg.found")
    rc, out, err = run("run", "pg.model", "--gpu", "off", "--journal", "none", "--found", str(foundg), cwd=tmp)
    bodyg = foundg.read_text() if foundg.exists() else ""
    check("generators: planted seed found (Python random.seed(31337), randbytes)", rc == 10 and phg in bodyg and b58check(b"\x80" + privg + b"\x01") in bodyg, (rc, out[-300:]))

    # ---------------------------------------------------------------- 11. the low-entropy model and its generator script
    LOW = ROOT / "campaigns" / "low-entropy"
    script = str(LOW / "make_low_entropy.py")
    def make(*args):
        return subprocess.run([sys.executable, script, *args], capture_output=True, text=True, cwd=tmp)
    gen = pathlib.Path(tmp, "gen")
    make("--out", str(gen))
    same = all((gen / fn_).read_text(encoding="utf-8") == (LOW / fn_).read_text(encoding="utf-8") for fn_ in ("low-entropy.model", "low-entropy.inc"))
    lm = str(LOW / "low-entropy.model")
    rc, out, _ = run("plan", lm, "--tune", "none", "--rate", "173000", cwd=tmp)
    wh = [run("where", lm, "--tune", "none", ph_, cwd=tmp) for ph_ in
          ("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
           "legal winner thank year wave sausage worth useful legal winner thank yellow",
           ent_phrase("00000000000000000000000000c0ffee"), ent_phrase("abababababababababababababababab"),
           " ".join(WORDS[(100 + 5 * i) % 2048] for i in range(12)))]
    run_valid = valid12([(100 + 5 * i) % 2048 for i in range(12)])
    okl = same and rc == 0 and "this is everything the model can search" in out and all(w_[0] == 0 for w_ in wh[:4]) and (wh[4][0] == 0) == run_valid
    check("low-entropy model: the file is what its script writes; it loads; test vectors, small numbers, repeated bytes and runs are in the plan", okl,
          (same, rc, [w_[0] for w_ in wh], run_valid))
    pathlib.Path(tmp, "mine.txt").write_text("my own secret text\nhunter2\n", encoding="utf-8")
    full = pathlib.Path(tmp, "full")
    r1 = make("--only", "byte-progression,text-as-entropy,hash-of-text,known,milk-sad", "--words", "12,24", "--wordlist", str(pathlib.Path(tmp, "mine.txt")), "--out", str(full))
    fm = str(full / "low-entropy.model")
    rcf, outf, errf = run("plan", fm, "--tune", "none", cwd=tmp)
    whf = [run("where", fm, "--tune", "none", ph_, cwd=tmp)[0] for ph_ in
           (ent_phrase(hashlib.md5(b"hunter2").hexdigest()), ent_phrase(hashlib.sha256(b"my own secret text\n").hexdigest()[:32]),
            ent_phrase((b"bitcoin" + bytes(9)).hex()), ent_phrase(bytes((40 + 3 * i) & 255 for i in range(16)).hex()),
            ent_phrase(hashlib.sha256(b"20200510").hexdigest()), ent_phrase("00" * 32))]
    check("script: with a word list of one's own, the text, hash and progression families are written as lists, for 12 and 24 words, and the model holds them",
          r1.returncode == 0 and rcf == 0 and whf == [0] * 6, (r1.stderr[-300:], rcf, errf[-200:], whf))
    plug = pathlib.Path(tmp, "plug")
    r2 = make("--plugin", str(LOW / "plugin_example.py"), "--only", "my-dates,my-acrostic,my-counter", "--out", str(plug))
    rcp = run("where", str(plug / "low-entropy.model"), "--tune", "none", ent_phrase(hashlib.sha256(b"satoshi2009").hexdigest()[:32]), cwd=tmp)[0]
    r3 = make("--list", "--words", "12,18")
    r4 = make("--only", "no-such-family")
    check("script: a plugin adds families of its own; --list prints the families and their sizes; an unknown family is refused",
          r2.returncode == 0 and rcp == 0 and r3.returncode == 0 and "milk-sad-18" in r3.stdout and "all" in r3.stdout and r4.returncode != 0 and "no family called" in r4.stderr,
          (r2.stderr[-300:], rcp, r3.stdout[-200:], r4.stderr[-200:]))

    # the fixed report: in a terminal the run draws frames on the alternate screen, each inside the window, whatever its size
    if os.name == "posix":
        import fcntl, pty, select, signal, struct, termios, time, unicodedata
        sizes = [(100, 30), (48, 9), (160, 40), (30, 6)]
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(tmp)
            os.environ.update(ENV)
            os.environ["TERM"] = "xterm"
            os.execv(EXE, [EXE, "run", "nohit.model", "--gpu", "off", "--tune", "none", "--threads", "1", "--journal", "ui.journal", "--units", "1-100000"])
        setsz = lambda c, r: fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", r, c, 0, 0))
        setsz(*sizes[0])
        data, t0, marks, k, sent = b"", time.time(), [(0, sizes[0])], 1, False
        while True:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    chunk = os.read(fd, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            el = time.time() - t0
            entered = data.find(b"\x1b[?1049h") >= 0
            if entered and k < len(sizes) and data.count(b"\x1b[H") > 8 * k:            # eight frames at each size
                setsz(*sizes[k]); marks.append((data.count(b"\x1b[H"), sizes[k])); k += 1
            if not sent and ((entered and data.count(b"\x1b[H") > 8 * len(sizes)) or el > 90):
                os.kill(pid, signal.SIGINT); sent = True
            if el > 150:
                os.kill(pid, signal.SIGKILL); break
        _, status = os.waitpid(pid, 0)
        data = data.replace(b"\r\r\n", b"\r\n")
        enter, leave = data.find(b"\x1b[?1049h"), data.rfind(b"\x1b[?1049l")
        offs = [m.start() for m in re.finditer(re.escape(b"\x1b[H"), data[:max(leave, 0)]) if m.start() > enter]
        sgr = re.compile(r"\x1b\[[0-9;]*m")
        wid = lambda t: sum(0 if unicodedata.combining(ch) else 1 for ch in t)
        wrong, seen = [], set()
        for i, off in enumerate(offs):
            raw = data[off + 3:offs[i + 1] if i + 1 < len(offs) else leave]
            size = [sz for m_, sz in marks if m_ <= i][-1]
            parts = raw.split(b"\x1b[K\r\n")
            tail = parts.pop()
            lines = [sgr.sub("", q.decode("utf-8", "replace")) for q in parts]
            if not tail.replace(b"\x1b[2J", b"").startswith(b"\x1b[J") or any("\x1b" in l or "\n" in l for l in lines):
                wrong.append(("malformed", i))
            if all(not (m_ <= i < m_ + 3) for m_, sz in marks[1:]):                     # not the frames drawn while the size changed
                seen.add(size)
                if lines and (max(map(wid, lines)) > size[0] - 1 or len(lines) > size[1] - 1):
                    wrong.append((size, max(map(wid, lines)), len(lines)))
        text_all = data.decode("utf-8", "replace")
        after = text_all[text_all.rfind("\x1b[?1049l"):]
        check("fixed report: frames on the alternate screen, every one inside the window at four sizes; the ordinary screen comes back with the summary",
              enter >= 0 and leave > enter and len(offs) >= 20 and not wrong and len(seen) >= 3 and b"\x1b[?25h" in data[leave - 40:leave + 10]
              and "trying now" in text_all and "95% of the plan" in text_all and "seed phrases tried in this run" in after,
              (enter, leave, len(offs), wrong[:3], sorted(seen), after[-300:]))
        rcl, outl, _ = run("run", "nohit.model", "--gpu", "off", "--tune", "none", "--threads", "2", "--journal", "none", "--units", "1-3", cwd=tmp)
        check("fixed report: not when the output is a pipe or a file (status lines as before)", rcl in (0, 2) and "\x1b[" not in outl and "seed phrases tried in this run" in outl, outl[-300:])

    # ecmul8.c is compiled for AVX-512: the compiler may use it in any function of that file, even one that only asks what the
    # CPU has (it did, under the sanitizers, and the program died at start on a CPU without AVX-512).  So the CPU is asked
    # outside that file, and the functions of that file are called from core.c only, behind that answer.
    srcs = {f.name: f.read_text(encoding="utf-8") for f in (ROOT / "src").glob("*.c")}
    gate = re.compile(r"\bsh_ecmul8(_init|_available)?\s*\(")
    stray = sorted(n for n, t in srcs.items() if n not in ("core.c", "ecmul8.c") and gate.search(t))
    core_c = srcs["core.c"]
    asked, entered = core_c.find("g_ec8_cpu = sh_cpu_has_ifma()"), core_c.find("sh_ecmul8_init(")
    check("AVX-512 file: the CPU is asked before any of its functions is called, and only core.c calls them",
          not stray and 0 <= asked < entered and "g_ec8_cpu && sh_ecmul8_init(" in core_c and "g_ec8_cpu && sh_ecmul8_available()" in core_c,
          (stray, asked, entered))

    # ---------------------------------------------------------------- 11. repeat, require; targets; schemes; generated passphrases
    from bip_utils import (Bip39SeedGenerator, Bip39Languages, Bip44, Bip44Coins, Bip44Changes, Bip86, Bip86Coins, SegwitBech32Encoder,
                           ElectrumV1MnemonicGenerator, ElectrumV1SeedGenerator, ElectrumV1, ElectrumV1WordsNum, ElectrumV2SeedGenerator,
                           ElectrumV2Segwit, P2PKHAddr, Secp256k1PublicKey)
    import unicodedata
    T = lambda name: str(pathlib.Path(tmp, name))
    HEAD = "target {t}\n{pre}plan core {plan}\npasses p\n  {passes}\nend\nschemes s\n  {scheme}\nend\norders o\n  {order}\nend\nuse orders o\nuse passes p\nuse schemes s\n"
    def phrases_of(model):                                   # every phrase of every unit, by `dump`
        rc, out, err = run("plan", model, "--top", "100000", "--horizon", "1e9", "--width", "4000", "--tune", "none", cwd=tmp)
        assert rc == 0, err + out
        n = int(re.search(r"(\d+) units?", out).group(1))
        got = []
        for u in range(1, n + 1):
            rc, o, e = run("dump", model, "--unit", str(u), "--horizon", "1e9", "--tune", "none", cwd=tmp)
            got += [l.strip() for l in o.splitlines() if len(l.split()) >= 3 and all(x in WORDS for x in l.split())]
        return got
    def addr44(seed, i=0, coin=Bip44Coins.BITCOIN):
        return Bip44.FromSeed(seed, coin).Purpose().Coin().Account(0).Change(Bip44Changes.CHAIN_EXT).AddressIndex(i).PublicKey().ToAddress()
    tgt0 = address(hashlib.pbkdf2_hmac("sha512", b"x", b"mnemonic", 2048), "m")[0]
    def distinct(make):                                      # a random phrase whose words are all different (a model names them in sets)
        while True:
            x = str(make())
            if len(set(x.split())) == len(x.split()): return x

    # repeat: a word of a line that stands twice; every phrase of the multiset once, nothing else (itertools for the reference)
    w = random.sample(WORDS, 6)
    pathlib.Path(tmp, "rep.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
        + f"rule r 1\n  words 6\n  pick all from {w[0]} {w[1]} {w[2]}\n  pick 1 from {w[3]} {w[4]} {w[5]} repeat 3\nend\n", encoding="utf-8")
    got = phrases_of("rep.model")
    ref = {" ".join(q) for b in w[3:] for q in set(itertools.permutations([w[0], w[1], w[2], b, b, b]))}
    rcw, ow, _ = run("where", "rep.model", "--tune", "none", "--horizon", "1e9", " ".join([w[3], w[0], w[3], w[1], w[3], w[2]]), cwd=tmp)
    rcw2, ow2, _ = run("where", "rep.model", "--tune", "none", "--horizon", "1e9", " ".join([w[3], w[0], w[3], w[1], w[4], w[2]]), cwd=tmp)
    check("repeat: a word picked from a `repeat 3` line stands three times; every phrase of the multiset once (itertools), and where knows",
          len(got) == len(ref) and set(got) == ref and rcw == 0 and "IN THE PLAN" in ow and "NOT IN THE PLAN" not in ow and "NOT IN THE PLAN" in ow2
          and "stands 2 times, its pick line asks for 3" in ow2, (len(got), len(ref), ow[-300:], ow2[-300:]))

    # require: conditions on the numbers of the words, of the set kind (sum) and of the order kind (n1 < n2, i5 odd)
    v = random.sample(WORDS, 8)
    num = {x: WORDS.index(x) + 1 for x in v}
    pathlib.Path(tmp, "req.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
        + f"rule r 1\n  words 5\n  pick all from {v[0]} {v[1]} {v[2]}\n  pick 2 from {' '.join(v[3:])}\n  require sum % 3 == 0\n"
        + "  require n1 < n2 and (i5 % 2 == 1 or n3 > 1000)\nend\n", encoding="utf-8")
    got = phrases_of("req.model")
    ref = set()
    for extra in itertools.combinations(v[3:], 2):
        ws = [v[0], v[1], v[2], *extra]
        if sum(num[x] for x in ws) % 3: continue
        for q in itertools.permutations(ws):
            n_ = [num[x] for x in q]
            if n_[0] < n_[1] and ((n_[4] - 1) % 2 == 1 or n_[2] > 1000): ref.add(" ".join(q))
    bad_ = next(" ".join(q) for q in itertools.permutations([v[0], v[1], v[2], v[3], v[4]]) if " ".join(q) not in ref)
    rcw, ow, _ = run("where", "req.model", "--tune", "none", "--horizon", "1e9", bad_, cwd=tmp)
    pathlib.Path(tmp, "req_bad.model").write_text(pathlib.Path(tmp, "req.model").read_text().replace("require sum % 3 == 0", "require n7 > 3"), encoding="utf-8")
    rcx, _, ex = run("plan", "req_bad.model", "--tune", "none", cwd=tmp)
    check("require: the phrases that meet the conditions, each once (itertools for the reference); where says which one failed; a missing position is refused",
          set(got) == ref and len(got) == len(ref) and len(ref) > 0 and "does not meet `require" in ow and rcx != 0 and "position 7" in ex, (len(got), len(ref), ow[-200:], ex[-200:]))

    # targets: Taproot (BIP 86), Ethereum, Litecoin, Dogecoin, testnet, an xpub and a public key, against bip_utils
    mn = distinct(lambda: Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_12))
    seed = Bip39SeedGenerator(mn).Generate()
    tr = [Bip86.FromSeed(seed, Bip86Coins.BITCOIN).Purpose().Coin().Account(0).Change(Bip44Changes.CHAIN_EXT).AddressIndex(i).PublicKey().ToAddress() for i in range(2)]
    eth = addr44(seed, 1, Bip44Coins.ETHEREUM)
    acct = Bip44.FromSeed(seed, Bip44Coins.BITCOIN).Purpose().Coin().Account(0)
    rc, out, _ = run("check", "--plan", "m/86'/0'/0'/0/0-1 m/44'/60'/0'/0/1", "--target", eth, mn)
    ok = rc == 10 and all(a in out for a in tr) and eth in out
    for tg_, plan in ((addr44(seed, 0, Bip44Coins.LITECOIN), "m/44'/2'/0'/0/0"), (addr44(seed, 0, Bip44Coins.DOGECOIN), "m/44'/3'/0'/0/0"),
                      (addr44(seed, 0, Bip44Coins.BITCOIN_TESTNET), "m/44'/1'/0'/0/0"), (acct.PublicKey().ToExtended(), "m/44'/0'/0'"),
                      (acct.Change(Bip44Changes.CHAIN_EXT).AddressIndex(2).PublicKey().RawCompressed().ToHex(), "m/44'/0'/0'/0/2"), (tr[1], "m/86'/0'/0'/0/1")):
        rc, out, _ = run("check", "--plan", plan, "--target", tg_, mn)
        ok = ok and rc == 10 and "MATCH" in out
    check("targets: Taproot and Ethereum addresses equal bip_utils; Litecoin, Dogecoin, testnet, an xpub and a public key are recognised", ok, out[-300:])

    # multisig 2 of 3 (BIP 67, as BIP 48 wallets): the three scripts by a reference written here (coincurve, hashlib)
    accts = [Bip32Slip10Secp256k1.FromSeed(Bip39SeedGenerator(m_).Generate()).DerivePath("m/48'/0'/0'/2'")
             for m_ in [mn] + [str(Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_12)) for _ in range(2)]]
    keys = sorted(a.ChildKey(0).ChildKey(3).PublicKey().RawCompressed().ToBytes() for a in accts)
    script = bytes([0x52]) + b"".join(bytes([33]) + k_ for k_ in keys) + bytes([0x53, 0xae])
    h160 = lambda b: hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()
    ms = [SegwitBech32Encoder.Encode("bc", 0, hashlib.sha256(script).digest()), b58check(b"\x05" + h160(script)),
          b58check(b"\x05" + h160(b"\x00\x20" + hashlib.sha256(script).digest()))]
    ok = True
    for a in ms:
        pathlib.Path(tmp, "ms.model").write_text(HEAD.format(t=a, pre=f"multisig 2 {accts[1].PublicKey().ToExtended()} {accts[2].PublicKey().ToExtended()}\n",
            plan="m/48'/0'/0'/2'/0/0-3", passes="none 1", scheme="bip39 core 1", order="template 1 " + mn) + f"rule r 1\n  pick all from {mn}\nend\n", encoding="utf-8")
        rc, out, err = run("check", "--model", "ms.model", mn, cwd=tmp)
        ok = ok and rc == 10 and a in out
    check("multisig: 2 of 3 with two cosigners' xpubs, in P2WSH, P2SH and P2WSH inside P2SH: the addresses of a reference written apart", ok, (out[-300:], err[-200:]))

    def planted_run(name, text, mn_, must=()):
        pathlib.Path(tmp, "pl.model").write_text(text, encoding="utf-8")
        f = pathlib.Path(tmp, "FOUND_pl.txt")
        if f.exists(): f.unlink()
        # Electrum 1.x stretches every phrase 100,000 times: under the sanitizers on a slow runner this run takes minutes
        rc, out, err = run("run", "pl.model", "--gpu", "off", "--journal", "none", "--found", "FOUND_pl.txt", "--tune", "none", "--ui", "lines", cwd=tmp, timeout=1800)
        ft = f.read_text(encoding="utf-8") if f.exists() else ""
        if f.exists(): f.unlink()
        return rc == 10 and (mn_ in ft or unicodedata.normalize("NFKD", mn_) in ft) and all(m_ in ft for m_ in must), (rc, err[-300:], ft[-400:])
    def one_open(words, pos):
        return " ".join(words[:pos] + ["?"] + words[pos + 1:]), " ".join(words[:pos] + words[pos + 1:])
    tpl, known = one_open(mn.split(), 4)
    ok1 = planted_run("taproot", HEAD.format(t=tr[1], pre="", plan="m/86'/0'/0'/0/0-1", passes="none 1", scheme="bip39 core 1", order="template 1 " + tpl)
                      + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", mn, ("Taproot",))
    ok2 = planted_run("eth", HEAD.format(t=eth, pre="", plan="m/44'/60'/0'/0/1", passes="none 1", scheme="bip39 core 1", order="template 1 " + tpl)
                      + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", mn, ("Ethereum", "in hexadecimal"))
    check("targets: a phrase with one word open is found by a run with a Taproot and with an Ethereum target, and confirmed", ok1[0] and ok2[0], (ok1, ok2))

    # schemes: Electrum 1.x and Electrum v2 segwit (bip_utils), the other BIP39 lists (NFC and NFKD), brain wallets with rounds
    e1 = distinct(lambda: ElectrumV1MnemonicGenerator().FromWordsNumber(ElectrumV1WordsNum.WORDS_NUM_12))
    ek = ElectrumV1.FromSeed(ElectrumV1SeedGenerator(e1).Generate())
    rc, out, _ = run("check", "--wordlist", "electrum1", "--scheme", "electrum1", "--plan", "m/0/0-2 m/1/1", e1)
    ok = rc == 0 and all(ek.GetAddress(0, i) in out for i in range(3)) and ek.GetAddress(1, 1) in out
    tpl, known = one_open(e1.split(), 11)
    okr = planted_run("e1", "wordlist electrum1\n" + HEAD.format(t=ek.GetAddress(1, 0), pre="", plan="m/0/0-1 m/1/0", passes="none 1", scheme="electrum1 core 1",
                      order="template 1 " + tpl) + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", e1, ("Electrum 1.x", "uncompressed"))
    check("electrum1: the addresses of a phrase equal bip_utils, and a phrase with one word open is found and confirmed", ok and okr[0], (out[-300:], okr))
    # a group whose number is above 2^32: Electrum's '%08x' writes nine digits (bip_utils truncates, so it is not the
    # reference here): the seed and the address from Electrum's definition, written out below
    import bip_utils.electrum.mnemonic_v1 as e1_package
    E1_WORDS = (pathlib.Path(e1_package.__file__).parent / "wordlist" / "english.txt").read_text(encoding="utf-8").split()
    def mn_decode(phrase):                                  # Electrum 1.x: three words are one number, written with '%08x'
        ix, n = [E1_WORDS.index(w_) for w_ in phrase.split()], len(E1_WORDS)
        return "".join("%08x" % (a + n * ((b_ - a) % n) + n * n * ((c_ - b_) % n)) for a, b_, c_ in zip(ix[0::3], ix[1::3], ix[2::3]))
    def e1_addr(h, n, ch):
        sd = h.encode(); x = sd
        for _ in range(100000): x = hashlib.sha256(x + sd).digest()
        Nn = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        mpk = PublicKey.from_secret(x).format(compressed=False)[1:]
        z = int.from_bytes(hashlib.sha256(hashlib.sha256(b"%d:%d:" % (n, ch) + mpk).digest()).digest(), "big")
        pub = PublicKey.from_secret(((int.from_bytes(x, "big") + z) % Nn).to_bytes(32, "big")).format(compressed=False)
        return b58check(b"\0" + hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest())
    big = "weary weapon unseen like like like like like like like like like"     # 1625 + 1626 * 1625 + 1626^2 * 1625 > 2^32
    rc, out, _ = run("check", "--wordlist", "electrum1", "--scheme", "electrum1", "--plan", "m/0/0", big)
    check("electrum1: a group of three words whose number needs nine hex digits gives Electrum's seed (from its definition)",
          rc == 0 and len(mn_decode(big)) == 33 and e1_addr(mn_decode(big), 0, 0) in out, out[-300:])
    es = distinct(lambda: ElectrumV2MnemonicGenerator(ElectrumV2MnemonicTypes.SEGWIT).FromWordsNumber(ElectrumV2WordsNum.WORDS_NUM_12))
    esk = ElectrumV2Segwit.FromSeed(ElectrumV2SeedGenerator(es).Generate(electrum_normalize_text("Pw")))   # Electrum folds the case; bip_utils does not
    tpl, known = one_open(es.split(), 3)
    rc, out, _ = run("check", "--scheme", "electrum2-segwit", "--pass", "Pw", "--plan", "m/0'/0/0-1", es)
    okr = planted_run("es", HEAD.format(t=esk.GetAddress(0, 1), pre="", plan="m/0'/0/0-1", passes='"Pw" 1', scheme="electrum2-segwit core 1",
                      order="template 1 " + tpl) + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", es)
    check("electrum2-segwit: version segwit, addresses equal bip_utils; a phrase with one word open is found and confirmed",
          rc == 0 and "version segwit" in out and all(esk.GetAddress(0, i) in out for i in range(2)) and okr[0], (out[-300:], okr))
    ok, why = True, []
    for lang in ("SPANISH", "FRENCH", "ITALIAN", "CZECH", "PORTUGUESE", "KOREAN", "CHINESE_SIMPLIFIED", "CHINESE_TRADITIONAL"):
        L = getattr(Bip39Languages, lang)
        m_ = str(Bip39MnemonicGenerator(L).FromWordsNumber(Bip39WordsNum.WORDS_NUM_24 if lang == "KOREAN" else Bip39WordsNum.WORDS_NUM_12))
        a = addr44(Bip39SeedGenerator(m_, L).Generate("x"), 1)
        for form in ("NFC", "NFKD"):
            rc, out, _ = run("check", "--wordlist", lang.lower(), "--pass", "x", "--plan", "m/44'/0'/0'/0/0-1", "--target", a, unicodedata.normalize(form, m_))
            if rc != 10: ok = False; why.append((lang, form, out[-200:]))
    L = Bip39Languages.SPANISH
    m_ = unicodedata.normalize("NFC", distinct(lambda: Bip39MnemonicGenerator(L).FromWordsNumber(Bip39WordsNum.WORDS_NUM_12)))
    tpl, known = one_open(m_.split(), 7)
    okr = planted_run("es-bip39", "wordlist spanish\n" + HEAD.format(t=addr44(Bip39SeedGenerator(m_, L).Generate()), pre="", plan="m/44'/0'/0'/0/0", passes="none 1",
                      scheme="bip39 core 1", order="template 1 " + tpl) + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", m_)
    check("word lists: eight other BIP39 lists, written in NFC or NFKD, give the addresses of bip_utils; a Spanish phrase with one word open is found",
          ok and okr[0], (why[:2], okr))
    bw = "army van defense carry jealous true garbage claim echo media make crunch".split()
    k3 = hashlib.sha256(" ".join(bw).encode()).digest()
    for _ in range(2): k3 = hashlib.sha256(k3).digest()
    ba = P2PKHAddr.EncodeKey(Secp256k1PublicKey.FromBytes(PublicKey.from_secret(k3).format(compressed=True)), net_ver=b"\x00")
    tpl, known = one_open(bw, 2)
    okr = planted_run("brain3", HEAD.format(t=ba, pre="", plan="m", passes="none 1", scheme="brain 1 rounds 3", order="template 1 " + tpl)
                      + f"rule r 1\n  pick all from {known}\n  pick 1 from any\nend\n", " ".join(bw), ("3 times",))
    rc, out, _ = run("check", "--scheme", "brain", "--rounds", "3", "--target", ba, " ".join(bw))
    check("brain wallets with `rounds 3`: SHA-256 three times; a phrase with one word open is found and confirmed; check --rounds agrees",
          okr[0] and rc == 10, (okr, out[-200:]))
    def refused2(text, needle):
        pathlib.Path(tmp, "bad.model").write_text(text, encoding="utf-8")
        rc, _, err = run("plan", "bad.model", "--tune", "none", cwd=tmp)
        return rc != 0 and needle in err
    bad_ws = SegwitBech32Encoder.Encode("bc", 0, bytes(range(32)))
    lw = " ".join('variants "satoshinakamoto" 1 case leet'.split())
    check("refused: a P2WSH target without a multisig line, and leet forms beyond 4096",
          refused2(HEAD.format(t=bad_ws, pre="", plan="m/0", passes="none 1", scheme="bip39 core 1", order="free 1") + f"rule r 1\n  pick all from {mn}\nend\n", "needs a `multisig` line")
          and refused2(HEAD.format(t=tgt0, pre="", plan="m/0", passes=lw, scheme="bip39 core 1", order="free 1") + f"rule r 1\n  pick all from {mn}\nend\n", "more than 4096 forms"))

    # short phrases: 3, 6 and 9 words have a checksum too (one bit for every three words); `bip39` takes the valid ones
    def short_mn(nbytes):                                    # from the definition: the entropy and the first bits of its SHA-256
        while True:
            ent = os.urandom(nbytes)
            cs = nbytes * 8 // 32
            v = int.from_bytes(ent, "big") << cs | (hashlib.sha256(ent).digest()[0] >> (8 - cs))
            n = (nbytes * 8 + cs) // 11
            ws = [WORDS[(v >> (11 * (n - 1 - i))) & 2047] for i in range(n)]
            if len(set(ws)) == n: return ws
    ok, why = True, []
    for nbytes in (4, 8, 12):
        sw = short_mn(nbytes)
        a = addr44(hashlib.pbkdf2_hmac("sha512", " ".join(sw).encode(), b"mnemonic", 2048))
        tpl, known = one_open(sw, 1)
        r_ = planted_run("short", HEAD.format(t=a, pre="", plan="m/44'/0'/0'/0/0", passes="none 1", scheme="bip39 core 1", order="template 1 " + tpl)
                         + f"rule r 1\n  words {len(sw)}\n  pick all from {known}\n  pick 1 from any\nend\n", " ".join(sw))
        rc, out, _ = run("check", "--plan", "m/44'/0'/0'/0/0", " ".join(sw))
        if not (r_[0] and "checksum valid" in out): ok = False; why.append((len(sw), r_, out[:200]))
    check("short phrases: a BIP39 phrase of 3, 6 and 9 words (checksum from the definition) is valid for `check` and found by a run", ok, why[:1])

    # subsequence: the phrases whose words stand in order among the words of a text (repeats included); with brain wallets too
    sq = random.sample(WORDS, 6)
    seq = [sq[0], sq[1], sq[2], sq[0], sq[3], sq[4], sq[1], sq[5], sq[0]]
    pathlib.Path(tmp, "cover.txt").write_text("Qqq %s, zzz %s; xx %s's %s (yyy-zzz) %s %s. %s %s %s!" % tuple(x.upper() if i % 3 == 0 else x for i, x in enumerate(seq)))
    refs = [" ".join(seq[i] for i in c) for c in itertools.combinations(range(9), 5)]
    oks = True
    for line in ('subsequence 1 "cover.txt"', "subsequence 1 " + " ".join(seq)):
        pathlib.Path(tmp, "sq.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                                + f"rule r 1\n  words 5\n  {line}\nend\n", encoding="utf-8")
        rc, o, _ = run("dump", "sq.model", "--unit", "1", "--horizon", "1e9", "--tune", "none", cwd=tmp)
        oks = oks and [l.strip() for l in o.splitlines() if len(l.split()) == 5] == refs
    rcw, ow, _ = run("where", "sq.model", "--tune", "none", "--horizon", "1e9", " ".join([seq[4], seq[0], seq[1], seq[2], seq[5]]), cwd=tmp)
    pick = [seq[i] for i in (0, 3, 4, 6, 8)]
    kb = hashlib.sha256(" ".join(pick).encode()).digest()
    ab = P2PKHAddr.EncodeKey(Secp256k1PublicKey.FromBytes(PublicKey.from_secret(kb).format(compressed=True)), net_ver=b"\x00")
    r_ = planted_run("sq-brain", HEAD.format(t=ab, pre="", plan="m", passes="none 1", scheme="brain 1", order="free 1")
                     + f"rule r 1\n  words 5\n  subsequence 1 {' '.join(seq)}\nend\n", " ".join(pick))
    check("subsequence: the words of the phrase in the order of a text, from a file or written out: the combinations of itertools; where knows; "
          "a brain wallet hidden that way is found", oks and "NOT IN THE PLAN" in ow and r_[0], (oks, ow[-200:], r_))
    # subsequence with a rule on the places: the candidates are those itertools keeps under the same rule, in the same order
    def sq_ref(toks, N, keep):
        """toks: list of (word or None, ends a sentence); keep(places, sentences) -> bool; places from 1"""
        el, sen = [], 0
        for pl, (w, e) in enumerate(toks, 1):
            if w: el.append((w, pl, sen))
            if e: sen += 1
        return [" ".join(el[i][0] for i in c) for c in itertools.combinations(range(len(el)), N)
                if keep([el[i][1] for i in c], [el[i][2] for i in c])]
    def phone_ok(pl, D):                                     # read back: each time the fewest digits that give a larger number
        txt, out, prev, i = "".join(map(str, pl)), [], 0, 0
        while i < len(txt):
            j = i + 1
            while j <= len(txt) and int(txt[i:j]) <= prev: j += 1
            if j > len(txt): return False
            prev = int(txt[i:j]); out.append(prev); i = j
        return len(txt) == D and out == pl
    rules = [("step 3", 4, lambda pl, se: max(q - 3 * i for i, q in enumerate(pl)) - min(q - 3 * i for i, q in enumerate(pl)) <= 2
                                           and min(q - 3 * i for i, q in enumerate(pl)) >= 0),
             ("gap 2", 4, lambda pl, se: all(b - a <= 2 for a, b in zip(pl, pl[1:]))),
             ("span 6", 4, lambda pl, se: pl[-1] - pl[0] <= 5),
             ("from 3 span 4", 3, lambda pl, se: pl[0] >= 3 and pl[-1] - pl[0] <= 3),
             ("digits 6", 4, lambda pl, se: phone_ok(pl, 6)),
             ("sentences 0", 3, lambda pl, se: all(b - a == 1 for a, b in zip(se, se[1:]))),
             ("sentences 1", 3, lambda pl, se: all(1 <= b - a <= 2 for a, b in zip(se, se[1:]))),
             ("with 2 of 2 5 9 14", 4, lambda pl, se: len(set(pl) & {2, 5, 9, 14}) >= 2),
             ("from 4 gap 3", 3, lambda pl, se: pl[0] >= 4 and all(b - a <= 3 for a, b in zip(pl, pl[1:])))]
    okr, whyr = True, []
    for trial in range(3):
        pool = random.sample(WORDS, 7)
        toks = []
        for i in range(22):
            w = random.choice(pool) if random.random() < 0.6 else None
            toks.append((w, random.random() < 0.25))
        sk = " ".join(("_" if w is None else w) + (" ." if e else "") for w, e in toks)
        # the same text as a file: other words in place of _, punctuation at the ends, a possessive
        real = " ".join(("xyzzy" if w is None else ('"%s\'s' % w.upper() if i % 5 == 0 else w)) + ("." if e else ",")
                        for i, (w, e) in enumerate(toks))
        pathlib.Path(tmp, "sqr.txt").write_text(real, encoding="utf-8")
        for rule, N, keep in rules:
            ref = sq_ref(toks, N, keep)
            for text in (sk, '"sqr.txt"'):
                pathlib.Path(tmp, "sqr.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                                         + f"rule r 1\n  words {N}\n  subsequence 1 {rule} {text}\nend\n", encoding="utf-8")
                rc, o, e_ = run("dump", "sqr.model", "--unit", "1", "--horizon", "1e9", "--tune", "none", cwd=tmp)
                got = [l.strip() for l in o.splitlines() if len(l.split()) == N]
                if not ref:
                    if rc == 0: okr = False; whyr.append((rule, "no candidate, yet the model loads"))
                    continue
                if got != ref: okr = False; whyr.append((rule, text[:12], len(ref), len(got), e_[-200:]))
                # in blocks of 7, each found by its number, as a run takes them: the same candidates
                if len(ref) > 7:
                    rc, o, _ = run("dump", "sqr.model", "--unit", "1", "--block", "7", "--horizon", "1e9", "--tune", "none", cwd=tmp)
                    got2 = [l.strip() for l in o.splitlines() if len(l.split()) == N]
                    if got2 != ref: okr = False; whyr.append((rule, "in blocks", len(got2)))
            if ref:                                          # where: a phrase of the rule is in the plan, one that breaks it is not
                inside = ref[len(ref) // 3]
                allsub = sq_ref(toks, N, lambda pl, se: True)
                outside = next((x for x in allsub if x not in set(ref)), None)
                rc, o1, _ = run("where", "sqr.model", "--tune", "none", "--horizon", "1e9", inside, cwd=tmp)
                if "NOT IN THE PLAN" in o1 or "IN THE PLAN" not in o1: okr = False; whyr.append((rule, "where inside", o1[-150:]))
                if outside:
                    rc, o2, _ = run("where", "sqr.model", "--tune", "none", "--horizon", "1e9", outside, cwd=tmp)
                    if "NOT IN THE PLAN" not in o2: okr = False; whyr.append((rule, "where outside", o2[-150:]))
    check("subsequence with a rule (step, gap, span, digits, sentences, with, from): the candidates itertools keeps under the same rule, in "
          "order, from a text and from its outline, whole and in blocks; where tells inside from outside", okr, whyr[:3])
    # subsequence with `any 1`: one word of the phrase is any word of the list, at any place; the others follow the rule over the gap
    def sqa_ref(toks, N, keep):
        """keep(levels, places, sentences) for the N - 1 words taken from the text; every word of the list at the free level"""
        el, sen = [], 0
        for pl, (w, e) in enumerate(toks, 1):
            if w: el.append((w, pl, sen))
            if e: sen += 1
        out = []
        for free in range(N):
            lev = [k for k in range(N) if k != free]
            for c in itertools.combinations(range(len(el)), N - 1):
                if keep(lev, [el[i][1] for i in c], [el[i][2] for i in c]):
                    words = [el[i][0] for i in c]
                    for x in WORDS: out.append(" ".join(words[:free] + [x] + words[free:]))
        return out
    arules = [("any 1", lambda lv, pl, se: True),
              ("any 1 step 3", lambda lv, pl, se: max(q - 3 * k for k, q in zip(lv, pl)) - min(q - 3 * k for k, q in zip(lv, pl)) <= 2
                                                  and min(q - 3 * k for k, q in zip(lv, pl)) >= 0),
              ("gap 2 any 1", lambda lv, pl, se: all(pl[i + 1] - pl[i] <= 2 * (lv[i + 1] - lv[i]) for i in range(len(pl) - 1))),
              ("any 1 span 5", lambda lv, pl, se: pl[-1] - pl[0] <= 4),
              ("any 1 with 2 of 2 5 9", lambda lv, pl, se: len(set(pl) & {2, 5, 9}) >= 2),
              ("any 1 sentences 0", lambda lv, pl, se: all(se[i + 1] - se[i] == lv[i + 1] - lv[i] for i in range(len(se) - 1)))]
    oka, whya = True, []
    for trial in range(2):
        pool = random.sample(WORDS, 5)
        toks = [(random.choice(pool) if random.random() < 0.6 else None, random.random() < 0.3) for i in range(11)]
        sk = " ".join(("_" if w is None else w) + (" ." if e else "") for w, e in toks)
        for rule, keep in arules:
            N = 3
            ref = sorted(sqa_ref(toks, N, keep))
            pathlib.Path(tmp, "sqa.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                                     + f"rule r 1\n  words {N}\n  subsequence 1 {rule} {sk}\nend\n", encoding="utf-8")
            rc, o, e_ = run("dump", "sqa.model", "--unit", "1", "--block", "3001", "--horizon", "1e9", "--tune", "none", cwd=tmp)
            got = sorted(l.strip() for l in o.splitlines() if len(l.split()) == N)
            if not ref:
                if rc == 0: oka = False; whya.append((rule, "no candidate, yet the model loads"))
                continue
            if got != ref: oka = False; whya.append((rule, sk, len(ref), len(got), e_[-200:]))
            else:
                inside = ref[len(ref) // 3]
                rc, o1, _ = run("where", "sqa.model", "--tune", "none", "--horizon", "1e9", inside, cwd=tmp)
                if "NOT IN THE PLAN" in o1 or "IN THE PLAN" not in o1: oka = False; whya.append((rule, "where inside", inside, o1[-150:]))
                far = random.sample([w for w in WORDS if w not in pool], N)
                rc, o2, _ = run("where", "sqa.model", "--tune", "none", "--horizon", "1e9", " ".join(far), cwd=tmp)
                if "NOT IN THE PLAN" not in o2: oka = False; whya.append((rule, "where outside", o2[-150:]))
    pathlib.Path(tmp, "sqa.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                             + f"rule r 1\n  words 3\n  subsequence 1 any 1 digits 4 {sk}\nend\n", encoding="utf-8")
    rcx, ox, ex = run("plan", "sqa.model", "--tune", "none", cwd=tmp)
    if rcx == 0 or "does not go with" not in (ox + ex): oka = False; whya.append(("any with digits is accepted", (ox + ex)[-200:]))
    check("subsequence any 1: one word of the phrase is any word of the list, at any place, the others following the rule over the gap "
          "(plain, step, gap, span, with, sentences): the candidates of itertools, each as many times, in blocks; where; `digits` refused",
          oka, whya[:3])

    # subsequence backwards: the text read from its last word; the same units and phrases as the text turned round by hand
    okb, whyb = True, []
    for trial in range(2):
        pool = random.sample(WORDS, 6)
        toks = [(random.choice(pool) if random.random() < 0.6 else None, random.random() < 0.3) for i in range(13)]
        fwd = " ".join(("_" if w is None else w) + (" ." if e else "") for w, e in toks)
        rev = " ".join((". " if e else "") + ("_" if w is None else w) for w, e in reversed(toks))
        for rule in ("", "step 3", "gap 2", "span 6", "sentences 0", "with 2 of 2 5 9", "digits 5", "any 1 step 3", "from 3 step 4"):
            res = []
            for text in (f"backwards {rule} {fwd}", f"{rule} {rev}"):
                pathlib.Path(tmp, "sqb.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1",
                                                                      order="free 1") + f"rule r 1\n  words 3\n  subsequence 1 {text}\nend\n",
                                                          encoding="utf-8")
                rc, o, _ = run("ids", "sqb.model", "--tune", "none", "--horizon", "1e9", cwd=tmp)
                ids = sorted(l.split()[0] for l in o.splitlines() if l.strip()) if rc == 0 else None
                rc, o, _ = run("dump", "sqb.model", "--unit", "1", "--block", "3001", "--horizon", "1e9", "--tune", "none", cwd=tmp)
                res.append((ids, sorted(l.strip() for l in o.splitlines() if len(l.split()) == 3)))
            if res[0] != res[1] or (res[0][0] is not None and not res[0][1]): okb = False; whyb.append((rule, fwd, len(res[0][1]), len(res[1][1])))
    check("subsequence backwards: the units and the phrases of the text turned round by hand, under every rule and with `any 1`", okb, whyb[:3])

    # words chosen by their form (s?n*, ?????, ~word, -word) in lists, pick lines and phrase slots; and the defaults of a model
    import fnmatch
    def lev(a, b):
        row = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            prev, row[0] = row[0], i
            for j, cb in enumerate(b, 1):
                prev, row[j] = row[j], min(prev + (ca != cb), row[j] + 1, row[j - 1] + 1)
        return row[-1]
    la = [w for w in WORDS if fnmatch.fnmatchcase(w, "s?n*") and w != "sun" and not w.startswith("sing")]
    lb = [w for w in WORDS if lev(w, "mooon") <= 1] + [w for w in WORDS if lev(w, "towr") <= 2 and lev(w, "mooon") > 1]
    lq = [w for w in WORDS if w.startswith("q")]
    lz = [w for w in WORDS if "zz" in w]
    l5 = [w for w in WORDS if len(w) == 3 and w[0] == "a"]
    selm = (HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
            + "list a s?n* -sun -sing*\nlist b ~mooon ~~towr\n"
            + "rule r1 1\n  words 2\n  phrase 1 @a @b\nend\nrule r2 1\n  words 2\n  phrase 1 *zz* a??\nend\n"
            + "rule r3 1\n  words 2\n  pick 2 from q*\nend\n")
    pathlib.Path(tmp, "sel.model").write_text(selm, encoding="utf-8")
    want = {" ".join(x) for x in itertools.product(la, lb)} | {" ".join(x) for x in itertools.product(lz, l5)} | {" ".join(x) for x in itertools.permutations(lq, 2)}
    gotsel = set()
    for u_ in ("1", "2", "3"):
        rc, o, e_ = run("dump", "sel.model", "--unit", u_, "--horizon", "1e9", "--tune", "none", cwd=tmp)
        gotsel |= {l.strip() for l in o.splitlines() if len(l.split()) == 2 and all(x in WORDS for x in l.split())}
    pathlib.Path(tmp, "sel2.model").write_text(selm.replace("s?n*", "xq?z*"), encoding="utf-8")
    rcs2, os2, es2 = run("plan", "sel2.model", "--tune", "none", cwd=tmp)
    check("word forms: s?n*, *zz*, a??, q*, ~word, ~~word and -word in lists, pick lines and phrase slots give the words fnmatch and the "
          "edit distance give; a form that fits no word is refused", gotsel == want and len(la) > 3 and "moon" in lb and "tower" in lb
          and rcs2 != 0 and "no word of the list fits" in (os2 + es2), (len(gotsel), len(want), sorted(gotsel ^ want)[:5], (os2 + es2)[-200:]))
    dmn = distinct(lambda: Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_12).ToStr())
    dseed = hashlib.pbkdf2_hmac("sha512", dmn.encode(), b"mnemonic", 2048)
    daddr = address(dseed, "m/44'/0'/0'/0/3")[0]
    dw = dmn.split()
    okd = planted_run("defaults", f"target {daddr}\nrule r\n  phrase 1 {' '.join(dw[:7])} * {' '.join(dw[8:])}\nend\n", dmn)
    check("defaults: a model that is a target and a rule (no plan, passes, schemes, orders, share) searches BIP39 phrases with no "
          "passphrase on the usual paths of the target, and finds a phrase planted on the fourth address", okd[0], okd)

    # table: a belief for every place; tiers of words, `rest` for the others; the lines come by probability per phrase
    tw = random.sample(WORDS, 4)
    def tbm(w1, w2, w3):
        return (f"target {tgt0}\nplan m m/0\nschemes s\n  raw m 1\nend\nuse schemes s\nrule t\n  words 2\n  table top 5\n"
                f"    place 1 {tw[0]} {w1} / {tw[1]} {tw[2]} {w2} / rest\n    place 2 {tw[3]} {w3}\n  end\nend\n")
    pathlib.Path(tmp, "tb.model").write_text(tbm(0.5, 0.3, 0.6), encoding="utf-8")
    rct_, ot_, et_ = run("plan", "tb.model", "--tune", "none", "--rate", "1000", "--top", "9", cwd=tmp)
    rows_t = [(float(m_.group(1)), m_.group(2).strip()) for m_ in re.finditer(r"^\s*\d+\s+([\d.]+)\s+[\d.]+\s.*?raw/m t table (.*)$", ot_, re.M)]
    want_rows = [(30.0, f"{tw[0]} {tw[3]}"), (18.0, "{2} " + tw[3]), (20.0, tw[0] + " *"), (12.0, "* " + tw[3]), (12.0, "{2} *")]
    others1 = [w for w in WORDS if w not in tw[:3]]
    others2 = [w for w in WORDS if w != tw[3]]
    want_tb = [[f"{tw[0]} {tw[3]}"], [f"{x} {tw[3]}" for x in sorted(tw[1:3], key=WORDS.index)], [f"{tw[0]} {y}" for y in others2],
               [f"{x} {tw[3]}" for x in others1], [f"{x} {y}" for x in sorted(tw[1:3], key=WORDS.index) for y in others2]]
    okt = rct_ == 0 and "5 units hold 92.0000%" in ot_ and len(rows_t) == 5 and all(abs(a[0] - b[0]) < 1e-3 and a[1] == b[1] for a, b in zip(rows_t, want_rows))
    whyt = [rows_t, ot_[-300:], et_[-200:]]
    for u_ in range(5):
        rc, o, _ = run("dump", "tb.model", "--unit", str(u_ + 1), "--rate", "1000", "--horizon", "1e9", "--tune", "none", cwd=tmp)
        got = [l.strip() for l in o.splitlines() if len(l.split()) == 2 and all(x in WORDS for x in l.split())]
        if sorted(got) != sorted(want_tb[u_]): okt = False; whyt.append((u_, len(got), len(want_tb[u_])))
    rc, ow_, _ = run("where", "tb.model", "--tune", "none", "--rate", "1000", f"{others1[5]} {others2[7]}", cwd=tmp)
    rc, oi1, _ = run("ids", "tb.model", "--tune", "none", "--rate", "1000", cwd=tmp)
    pathlib.Path(tmp, "tb.model").write_text(tbm(0.4, 0.35, 0.7), encoding="utf-8")        # other beliefs: the same lines, another order
    rc, oi2, _ = run("ids", "tb.model", "--tune", "none", "--rate", "1000", cwd=tmp)
    idset = lambda o: sorted(l.split()[0] for l in o.splitlines() if len(l.split()) > 1 and len(l.split()[0]) == 32)
    check("table: a belief for every place, tiers and `rest`, a word may stand twice: the lines come by probability per phrase with the "
          "probabilities of the product, hold the phrases of the product each once, leave the rest of `top` counted and unsearched; "
          "other beliefs keep the names of the units", okt and "NOT IN THE PLAN" in ow_ and len(idset(oi1)) == 5 and idset(oi1) == idset(oi2), whyt[:4])

    # layers: groups of words that follow each other, any order within a group; `must`: words that every phrase has
    okl, whyl = True, []
    for trial in range(4):
        pool = random.sample(WORDS, 11)
        cuts = sorted(random.sample(range(1, 11), 3))
        lay = [pool[:cuts[0]], pool[cuts[0]:cuts[1]], pool[cuts[1]:cuts[2]], pool[cuts[2]:]]
        need = set(random.sample(pool, trial % 3))
        N = 4
        joined = trial % 2                                   # a list and the words after it: one layer, or two
        where_of = {w: i // 2 if joined else i for i, l in enumerate(lay) for w in l}
        ref = {" ".join(c) for c in itertools.permutations(pool, N)
               if need <= set(c) and all(where_of[c[i]] <= where_of[c[i + 1]] for i in range(N - 1))}
        body = (f"list l0 {' '.join(lay[0])}\nlist l2 {' '.join(lay[2])}\n" + (f"list need {' '.join(sorted(need))}\n" if need else "")
                + f"rule r 1\n  words {N}\n  layers 1 {'must @need ' if need else ''}@l0 {'' if joined else '/ '}{' '.join(lay[1])} / @l2 {'' if joined else '/ '}{' '.join(lay[3])}\nend\n")
        pathlib.Path(tmp, "ly.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1") + body, encoding="utf-8")
        for blk in ("1000003", "5"):
            rc, o, e_ = run("dump", "ly.model", "--unit", "1", "--block", blk, "--horizon", "1e9", "--tune", "none", cwd=tmp)
            got = [l.strip() for l in o.splitlines() if len(l.split()) == N]
            if not ref:
                if rc == 0: okl = False; whyl.append("no candidate, yet the model loads")
                break
            if len(got) != len(ref) or set(got) != ref: okl = False; whyl.append((blk, len(ref), len(got), e_[-200:]))
        if ref:
            inside = sorted(ref)[len(ref) // 2]
            wrong = next((" ".join(c) for c in itertools.permutations(pool, N) if " ".join(c) not in ref), None)
            rc, o1, _ = run("where", "ly.model", "--tune", "none", "--horizon", "1e9", inside, cwd=tmp)
            if "NOT IN THE PLAN" in o1 or "IN THE PLAN" not in o1: okl = False; whyl.append(("where inside", o1[-150:]))
            if wrong:
                rc, o2, _ = run("where", "ly.model", "--tune", "none", "--horizon", "1e9", wrong, cwd=tmp)
                if "NOT IN THE PLAN" not in o2: okl = False; whyl.append(("where outside", wrong, o2[-150:]))
    dupw = random.sample(WORDS, 5)
    pathlib.Path(tmp, "ly2.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                             + f"rule r 1\n  words 4\n  layers 1 {dupw[0]} {dupw[1]} / {dupw[2]} {dupw[0]} / {dupw[3]} {dupw[4]}\nend\n", encoding="utf-8")
    rcd, od, ed = run("plan", "ly2.model", "--tune", "none", cwd=tmp)
    if rcd == 0 or "is there twice" not in (od + ed) or dupw[0] not in (od + ed): okl = False; whyl.append(("a word in two layers", rcd, (od + ed)[-200:]))
    check("layers: the phrases whose words follow the order of the layers (lists, words or both), any order within one, with the words that must be there: "
          "those of itertools, each once, whole and in blocks; where tells inside from outside; a word in two layers is refused by name", okl, whyl[:3])
    outl = subprocess.run([sys.executable, str(ROOT / "tools" / "outline.py"), str(pathlib.Path(tmp, "sqr.txt"))], capture_output=True, text=True)
    pathlib.Path(tmp, "sqr.out").write_text(outl.stdout, encoding="utf-8")
    ids_ = []
    for text in ("sqr.txt", "sqr.out"):
        pathlib.Path(tmp, "sqo.model").write_text(HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
                                                 + f'rule r 1\n  words 3\n  subsequence 1 sentences 1 "{text}"\n  subsequence 1 gap 4 "{text}"\nend\n', encoding="utf-8")
        rc, o, _ = run("ids", "sqo.model", "--tune", "none", "--horizon", "1e9", cwd=tmp)
        ids_.append([l.split()[0] for l in o.splitlines() if len(l.split()) > 1 and len(l.split()[0]) == 32])
    check("outline.py: the outline of a text gives the units the text gives (places and sentences alike)",
          outl.returncode == 0 and len(ids_[0]) == 2 and ids_[0] == ids_[1], (outl.stderr[-200:], ids_))

    # the journal of a puzzle lives in journals/ in the home folder (the folder of the program, or SEEDHUNT_HOME), whatever
    # folder the program is started from
    jd = pathlib.Path(tmp, "jauto"); jd.mkdir()
    jhome = pathlib.Path(tmp, "jhome"); jhome.mkdir()
    jelse = pathlib.Path(tmp, "jelse"); jelse.mkdir()
    envj = {"SEEDHUNT_HOME": str(jhome)}
    jw = random.sample(WORDS, 7)
    jm = (HEAD.format(t=tgt0, pre="", plan="m/0", passes="none 1", scheme="raw core 1", order="free 1")
          + f"rule a 1\n  words 4\n  pick all from {' '.join(jw[:4])}\nend\nrule b 1\n  words 4\n  pick all from {' '.join(jw[3:])}\nend\n")
    pathlib.Path(jd, "j.model").write_text(jm, encoding="utf-8")
    other = "1K4ezpLybootYF23TM4a8Y4NyP7auysnRo" if not tgt0.startswith("1K4ezpLy") else "1Arzbmrwz1hkTwDtHqZoh4SkdA2MtJbego"
    pathlib.Path(jd, "k.model").write_text(jm.replace(tgt0, other), encoding="utf-8")
    common = ("--gpu", "off", "--tune", "none", "--ui", "lines")
    name_j, name_k = "seedhunt-%s.journal" % tgt0[:8], "seedhunt-%s.journal" % other[:8]
    jmodel, kmodel = str(pathlib.Path(jd, "j.model")), str(pathlib.Path(jd, "k.model"))
    rc1, o1, e1_ = run("run", "j.model", *common, cwd=str(jd), env=envj)        # the puzzle, from the folder of its model
    rc2, o2, e2_ = run("run", kmodel, *common, cwd=str(jelse), env=envj)        # another puzzle, started elsewhere: its own journal
    rc3, o3, e3_ = run("run", jmodel, *common, cwd=str(jelse), env=envj)        # the first puzzle, from another folder: nothing left to do
    rc4, o4, e4_ = run("status", jmodel, "--tune", "none", cwd=str(tmp), env=envj)
    pj, pk = pathlib.Path(jhome, "journals", name_j), pathlib.Path(jhome, "journals", name_k)
    tj = pj.read_text() if pj.exists() else ""
    tk = pk.read_text() if pk.exists() else ""
    nd = lambda t: sum(1 for l in t.splitlines() if l.startswith("D "))
    stray = [str(q) for d in (jelse, jd) for q in d.glob("*.journal")] + [str(q) for d in (jelse, jd, jhome) for q in d.glob("FOUND*")]
    check("journal: with no --journal the journal of a puzzle is journals/seedhunt-<first target>.journal in the home folder, from "
          "whatever folder the program is started; another puzzle has its own; nothing is searched twice, and neither a journal nor "
          "an empty FOUND.txt appears anywhere else",
          rc1 == 0 and rc2 == 0 and rc3 == 0 and seeds(o1) > 0 and seeds(o2) > 0 and seeds(o3) == 0 and nd(tj) == 2 and nd(tk) == 2
          and "100.0% of the plan" in o4 and not stray,
          (rc1, rc2, rc3, nd(tk), nd(tj), seeds(o3) if rc3 == 0 else None, o3[-300:], o4[-300:], e3_[-200:], stray))
    # the same with nothing in the environment: a copy of the program in a folder of its own, started from another one
    import shutil
    prog = pathlib.Path(tmp, "prog"); prog.mkdir()
    jfar = pathlib.Path(tmp, "jfar"); jfar.mkdir()
    copy = shutil.copy2(EXE, prog)
    bare = {k: v for k, v in ENV.items() if k != "SEEDHUNT_HOME"}
    pc = subprocess.run([copy, "run", jmodel, "--gpu", "off", "--tune", "none", "--ui", "lines"], capture_output=True, text=True, encoding="utf-8",
                        errors="replace", cwd=str(jfar), timeout=600, env=bare)
    pjc = pathlib.Path(prog, "journals", name_j)
    left = sorted(q.name for q in jfar.iterdir())
    first = pjc.read_text() if pjc.exists() else ""
    # started again from inside its own journals folder: the same journal, nothing more to do
    pin = subprocess.run([copy, "run", jmodel, "--gpu", "off", "--tune", "none", "--ui", "lines"], capture_output=True, text=True, encoding="utf-8",
                         errors="replace", cwd=str(pjc.parent), timeout=600, env=bare) if pjc.exists() else None
    again = pjc.read_text() if pjc.exists() else ""
    check("journal: the folder of the program is asked of the system: a copy of it started from another folder, with no "
          "SEEDHUNT_HOME, writes journals/ next to itself and nothing where it was started",
          pc.returncode == 0 and pjc.exists() and nd(first) == 2 and not left and pin is not None and pin.returncode == 0
          and nd(again) == 2 and sorted(q.name for q in pjc.parent.iterdir()) == [name_j],
          (pc.returncode, pjc.exists(), left, (pc.stdout + pc.stderr)[-300:], pin and (pin.stdout + pin.stderr)[-300:], nd(again)))

    # generated passphrases: a mask, a combination of two lists, leet forms; where finds the form; a stopped run resumes with each form once
    pathlib.Path(tmp, "first.txt").write_text("blue\nred\ngreen\nmoon\nsun\n")
    pathlib.Path(tmp, "second.txt").write_text("tower\n2020\nx\ncat\n")
    ok, why = True, []
    for entry, pw in (('mask "M?l?l?d[!#]" 1', "Mqz7#"), ('combine 1 "first.txt" "second.txt" sep "-"', "moon-2020"), ('variants "satoshi" 1 case leet', "54705h1")):
        a = addr44(Bip39SeedGenerator(mn).Generate(pw))
        text = HEAD.format(t=a, pre="", plan="m/44'/0'/0'/0/0", passes=entry, scheme="bip39 core 1", order="template 1 " + mn) + f"rule r 1\n  pick all from {mn}\nend\n"
        r_ = planted_run("pw", text, mn, (f'"{pw}"',))
        rcw, ow, _ = run("where", "pl.model", "--tune", "none", "--horizon", "1e9", "--pass", pw, mn, cwd=tmp)
        if not (r_[0] and "IN THE PLAN" in ow): ok = False; why.append((entry, r_, ow[-200:]))
    check("passphrases: a mask, a combination of two lists and leet forms; the run finds the phrase with its passphrase, and where the unit", ok, why[:2])
    a = addr44(Bip39SeedGenerator(mn).Generate("zzz99"))
    pathlib.Path(tmp, "mk.model").write_text(HEAD.format(t=a, pre="", plan="m/44'/0'/0'/0/0", passes='mask "?l?l?d?d" 1', scheme="bip39 core 1", order="template 1 " + mn)
                                            + f"rule r 1\n  pick all from {mn}\nend\n", encoding="utf-8")
    seeds_ = lambda o: float(re.search(r"tried in this run: (\d+)", o).group(1))
    rk1, ok1_, _ = run("run", "mk.model", "--gpu", "off", "--journal", "mk.journal", "--tune", "none", "--max-time", "1.5", "--checkpoint", "0.5", "--threads", "1", cwd=tmp)
    rk2, ok2_, _ = run("run", "mk.model", "--gpu", "off", "--journal", "mk.journal", "--tune", "none", "--threads", "1", cwd=tmp)   # the same plan
    check("passphrases: a mask of 67600 forms stopped and taken up again derives every form once, and the journal's summary is read on the second run",
          rk1 == 2 and rk2 == 0 and seeds_(ok1_) + seeds_(ok2_) == 67600 and "read from the journal" in ok2_, (rk1, rk2, seeds_(ok1_), seeds_(ok2_), ok2_[-300:]))

print("\n%s" % ("ALL TESTS PASSED" if not fails else f"{fails} TEST(S) FAILED"))
sys.exit(1 if fails else 0)
