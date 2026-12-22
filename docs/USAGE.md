# Using seedhunt

- [Install](#install)
- [A search from start to end](#a-search-from-start-to-end)
- [Where things are kept](#where-things-are-kept)
- [The journal](#the-journal)
- [What protects a long search](#what-protects-a-long-search)
- [The machine: tuning, graphics cards, threads](#the-machine-tuning-graphics-cards-threads)
- [One phrase: check](#one-phrase-check)
- [Tools for the author of a model](#tools-for-the-author-of-a-model)
- [Options](#options)
- [Speed](#speed)
- [Questions](#questions)

## Install

seedhunt is one program without installation, for 64-bit x86 processors with the BMI2 and ADX instructions (Intel
from the fifth generation of Core, 2014; AMD from Ryzen, 2017), on Windows and Linux. On an older processor it says so
and stops.

- **Windows:** take `seedhunt.exe` from the [releases](https://github.com/boulayo/seedhunt/releases), or build it:
  with a MinGW-w64 gcc on the PATH ([w64devkit](https://github.com/skeeto/w64devkit), MSYS2),
  `powershell -ExecutionPolicy Bypass -File build.ps1`. It runs in a terminal (cmd or PowerShell); a double click
  only shows how to open one.
- **Linux:** take `seedhunt` from the releases (it needs glibc 2.34 or later: Ubuntu 22.04, Debian 12, RHEL 9 and
  later), or build it with `make` (gcc, no library needed). `make windows` cross-builds `seedhunt.exe` with MinGW-w64.

The commands of this guide are written `seedhunt ...`, as cmd takes them in the folder of the program: in PowerShell
type `.\seedhunt ...`, on Linux `./seedhunt ...` (or put the folder on the PATH).

Nothing else is needed to search on the processor: it hashes eight phrases at once with AVX-512, four with AVX2, one
otherwise (see [Speed](#speed)). A graphics card is used through OpenCL, which comes with the drivers of NVIDIA, AMD
and Intel cards: `seedhunt gpus` lists what it sees.

```bash
seedhunt selftest
```

checks every fast path of this machine, the graphics card too, against reference vectors. `run` does the same before
it starts and refuses to search with a path that disagrees.

## A search from start to end

A search is described by a **model**: a text file with the addresses looked for and the phrases worth trying
([the language](LANGUAGE.md)). A model is named by its file or by its name alone: `one-word-missing` is
`examples/one-word-missing.model`, `blm` is `campaigns/blm/blm.model`.

**1. `plan` - what will it cost?** Before anything runs:

```bash
seedhunt plan known-words-unknown-order
```

```text
paths (every address of a plan is compared with every target):
  default       m/44'/0'/0'/0/0-4 m/49'/0'/0'/0/0-4 m/84'/0'/0'/0/0-4
...
1 unit holds 100.0000% of the probability, 100.0% of what the readings hold
(the readings hold 100.0000% of everything: the rest cannot be searched at all)
time for these units: 6.8 min at 75000 seeds/s on 4 threads (this is everything the model can search)
...
   #   prob %      cum %      time     cum time   seeds      unit
   1  100.00000  100.00000    6.8 min    6.8 min  2.994e+07  bip39/default mine any-order
```

The model is cut into **units** of work, run by decreasing probability per second. `plan` prints the tree of the
model with its shares, how much of everything can be searched at all, what the plan covers after an hour, a day, a
year, the share of each rule, and the first units (`--top K` for more). Until the machine has been measured the times
assume 75,000 seed phrases a second: `seedhunt tune MODEL`, or the first `run`, puts the real speed in their place.

**2. `where` - is my guess in it?**

```bash
seedhunt where known-words-unknown-order "army van defense carry jealous true garbage claim echo media make crunch"
```

names the units that hold the phrase and the time the plan needs to reach them, or says rule by rule why the phrase
is in none (a word that is not in the rule, a checksum that fits no scheme, a passphrase that is not listed). It
derives nothing. Exit code 0: in the plan; 3: not in it. `--pass`, `--pass-file` or `--pass-hex` give the passphrase.
The phrases of a `generator` line are not looked into: `where` says so, and answers for the other lines.

**3. `run` - search.**

```bash
seedhunt run known-words-unknown-order
```

The first time, `run` measures the machine for a few minutes and saves the configuration it found best. Then it
searches. In a terminal it shows a report that stays in place:

```text
 seedhunt  blm  ·  3 targets  ·  16 threads, 1 graphics card
────────────────────────────────────────────────────────────────────────────────────────────────
  state             searching
  running for       1.0 d   ·   3.2 h since this start
  speed             173410 seed phrases a second   ·   graphics card busy 99%
  tried             1.498e10 seed phrases   ·   1.998e9 since this start
                    3.197e10 candidates looked at since this start (one in sixteen has a valid checksum)

  plan done         ██████████████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░  43.49%
                    probability covered 1.3195% of the 3.0341% the plan holds
  half of the plan  in 18.5 h
  95% of the plan   in 74.5 d
  end of the plan   in 119.0 d

  unit              1086362 of 16716096   ·   43% of it done
                    bip39/core text[1,1,1,1,1,1,2,1,0,0,0,0,0,0,0] tower@3 pass="MOON"
  trying now        black only tower order one future real first this subject food solution
  passphrase        "MOON"
────────────────────────────────────────────────────────────────────────────────────────────────
  journal seedhunt-1KfZGvwZ.journal, saved 2.1 min ago   pipeline checked 2.1 min ago
  Ctrl+C stops cleanly; the same command takes the search up again
```

A *candidate* is a phrase the model proposes; it becomes a *seed phrase tried* when its checksum fits and its
addresses are derived and compared. Counts are written in full below a million and as 1.498e10 above. Where the
output is not a terminal, or with `--ui lines`, the report is two lines every ten seconds (here on four cores, without
a card):

```text
[10 s] 23954 seeds/s, GPU 0% | seed phrases tried 240238 | P 0.0680 of 2.78% | left 120.0 d
        in this run 240238 | unit 4472, 54% done | bip39/core layout[6,1,5] seq:geo_x+rev
```

**Ctrl+C stops cleanly, and the same command goes on from where it stopped**; a second Ctrl+C quits at once, back to
the last save of the journal. When a run ends it prints its exact figures and where the time went:

```text
  GPU busy 97%, waiting for phrases 2% | workers: addresses 22%, PBKDF2 66%, other 12%
```

A card that waits for phrases means the processor cannot feed it; workers busy with addresses mean the plan has many
paths for this processor.

A hit is checked again by a separate route, printed, and appended to `FOUND.txt`:

```text
==================== FOUND ====================
address     bc1qg0azlj4w2lrq8jssrrz6eprt2fe7f7edm4vpd5
scheme      bip39
phrase      army van defense carry jealous true garbage claim echo media make crunch
passphrase  ""
            0 bytes, in hexadecimal: (empty)
path        m/84'/0'/0'/0/0 (compressed public key)
private key K...
            in hexadecimal: 4c00...
===============================================
```

**Whoever reads that file owns the coins: never commit it, paste it or send it.** The run stops at the first phrase
that holds a target (one block for each address it holds); the same command then goes on with the rest of the plan,
which matters when the targets belong to several wallets.

Exit codes of `run`: 0 every unit done and nothing found, 10 found, 2 stopped (Ctrl+C, `--max-time`), 1 error.

**4. `status` - where does it stand?** At any moment, also while the search runs:

```bash
seedhunt status known-words-unknown-order
```

prints the units and the probability done, the time spent, the time left and the expected end, rule by rule.

## Where things are kept

The **home folder** is the folder of the program, or the one the environment variable `SEEDHUNT_HOME` names (for a
program installed where it cannot write, or a disk shared by several machines). It holds:

| | |
|---|---|
| `journals/` | the progress of every search, one journal per puzzle; the folder comes with the program, empty |
| `FOUND.txt` | the hits (`--found FILE` for another place) |
| `seedhunt.tune` | the configuration measured on this machine |

So a search goes on from whatever folder the program is started in. A run does not start if it could not write a hit.

A model given by name is looked for in the current folder, next to the program and one folder above it; there, as
`NAME`, `campaigns/NAME`, `campaigns/NAME/NAME` and `examples/NAME`, with or without `.model`.

## The journal

The journal of a model is `journals/seedhunt-<first 8 characters of its first target>.journal`: models with the same
first target share it, and that is how a puzzle keeps its progress from one version of its model to the next.
`--journal FILE` names another file; `--journal none` keeps no journal, which suits a trial (a hit is written to
`FOUND.txt` all the same).

- It is a text file that only grows. A unit is named by a hash of what it holds and checks, **not** by its
  probability or its place in the plan: after a change of shares the units come in another order and those done are
  skipped. [What a change of a model keeps](LANGUAGE.md#changing-a-model-without-losing-the-journal).
- Progress is saved every five minutes (`--checkpoint S`) and at the end: a crash or a power cut loses at most the
  work since the last save. A line damaged by a write cut short is skipped and reported; the others count.
- One run at a time uses a journal; a second one on the same file is refused. If the journal cannot be written (a
  full disk), the run stops with an error.

**Several machines.** `--shard I/N` gives a run part I of N of the plan; the units are dealt out by their id, so the
machines agree without talking to each other. Each machine keeps its own journal, and

```bash
seedhunt merge all.journal a.journal b.journal c.journal
```

writes one journal out of several (never over an existing file).

## What protects a long search

- **The self-check** at the start of every run: checksum, PBKDF2, BIP32 and addresses of the reference vectors, by
  every fast path in use.
- **The canary:** before the search and before every save of the journal, a known phrase whose address is added to
  the targets goes through the whole pipeline like any candidate. If it is not found the run stops and the journal is
  not advanced: what the journal holds was done by a pipeline that worked. `--canary off` skips it.
- **The control item:** every call to a graphics card carries an item whose result is known. A wrong answer sends the
  batch to the processor, and after three faults the card is switched off.
- **The second route:** a hit is derived again with separate code before it is reported.

## The machine: tuning, graphics cards, threads

```bash
seedhunt tune MODEL
```

measures this machine with the paths of the model and saves the result in `seedhunt.tune`; `run` does it by itself
the first time on a machine. It decides which fast paths of the processor pay, which graphics cards to use and with
which sizes, and how many threads: the fewest that lose at most 3% against the fastest (`--tune-loss`), because a
processor that works less runs cooler.

```text
  the whole pipeline, 1 s each:
      16359 seeds/s   4 threads, GPU off  (GPU busy 0%; workers: addresses 14%, PBKDF2 78%)
      16102 seeds/s   3 threads, GPU off  (GPU busy 0%; workers: addresses 14%, PBKDF2 82%)
      10979 seeds/s   2 threads, GPU off  (GPU busy 0%; workers: addresses 15%, PBKDF2 82%)
tuned:  --gpu off  --threads 3  --rate 16102
```

Every command that reads a model uses the file; an option on the command line comes first, and any of `--gpu`,
`--threads`, `--rate` (or `--tune none`) skips the measurement. The file is tied to the machine (processor and
cards), not to the model or to the version of the program: `run` measures by itself only on a machine that has no
tuning yet, or after a card appears or disappears. A model whose plan derives another number of keys a seed uses the
measurement made with the nearest number, and says so (`measured with other paths`). `tune MODEL` measures again by
hand, with the paths of that model, and starts the file afresh: run it after a driver update, a change of power
settings, or for a model whose plan derives many more keys than the one measured.

The file also keeps the time one seed of Electrum 1.x takes on this machine (`electrum1`, in seconds); without a
tuning, or with one written before that line existed, 10 ms is assumed. Either way the figure is a fixed one, so a
model with such seeds gives the same plan, with the same units, at every start.

- `seedhunt gpus` lists the cards; `--gpu` takes `auto` (the first), `all`, `off`, or names from that list (`0,1`).
  `tune` measures every card whatever `--gpu` says.
- NVIDIA cards have a second route through the CUDA driver (`--gpu cuda`, `cuda0,cuda1`). `tune --routes both`
  measures both and keeps the faster; the journal is the same for either.
- `seedhunt bench` times the parts one by one: checksum filter, PBKDF2 on the processor and on each card, addresses.
- The workers run at low priority so that the machine stays usable; `--priority normal` changes that.

## One phrase: check

```bash
seedhunt check "army van defense carry jealous true garbage claim echo media make crunch" --pass moon
```

prints the addresses of one phrase on the usual paths (the first addresses of BIP44, BIP49 and BIP84, and the old
`m/0/i`, `m/0'/0/0`, `m/0'/0'/0'` and `m`), by the reference route, and says whether the BIP39 checksum and the
Electrum version fit. `--plan "m/44'/0'/0'/0/0-9"` gives other paths, `--target A,B` says `MATCH` when one of the
addresses is among them (exit code 10), `--model MODEL` takes paths, targets and word list from a model. `--scheme
electrum2`, `electrum2-segwit`, `electrum1` (with `--wordlist electrum1`) or `brain` (`--rounds N`) derive as those
wallets do, `--wordlist italian` reads a phrase in another language.

**Passphrases.** A passphrase is hashed as the wallet would: any alphabet, typed composed or decomposed, gives the
same result. A shell may alter what follows `--pass` (quotes, `$`, `!`): for an unusual passphrase use
`--pass-file FILE` (its first line) or `--pass-hex HEX` (its bytes in UTF-8). A hit prints the passphrase as text and
byte by byte.

## Tools for the author of a model

| command | use |
|---|---|
| `plan MODEL --pins` | lists the pins that can never act in a rule (a word the rule may lack) |
| `ids MODEL` | the id of every unit; the ids two versions of a model share are the units a journal keeps |
| `dump MODEL --unit N [--limit K]` | the phrases of unit N (the first when left out), as the search would try them |
| `overlap MODEL` | draws phrases from the plan and counts the units that hold each: how much work is done twice, and between which rules |
| `generators` | the weak random generators a `generator` line can name |

## Options

The plan (`plan`, `run`, `status`, `where`, `overlap`, `ids`):

| option | meaning |
|---|---|
| `--target A[,B]` | search these addresses in place of the model's targets (the journal follows the first) |
| `--horizon Y` | plan the units that fit in Y years of work (default: the model's `horizon`, else 0.5) |
| `--rate R` | seeds a second of this machine, used to order the units and to tell times (default: the tuning, else 75000) |
| `--min-prob P` | leave out the units below this probability |
| `--max-units N` | the most units a plan may hold, 20 bytes each (default 30e6) |
| `--shard I/N` | `run`, `status`: part I of N of the plan |
| `--top K` | `plan`: how many units to list (default 40) |
| `--done P` | `plan`: what a search that covered P% of the plan without a hit has behind it |
| `--pins` | `plan`: list the pins that can never act |

The machine (`run`, `tune`, `bench`, `selftest`):

| option | meaning |
|---|---|
| `--threads N` | worker threads (default: the tuning, else every logical processor) |
| `--gpu G` | `run`, `bench`, `selftest`: `auto`, `all`, `off`, `cuda`, `cpu` (an OpenCL device of any kind, for tests), or names from `seedhunt gpus` |
| `--gpu-batch N`, `--gpu-local N` | phrases in one call to a card (default 131072; 2048 at least); threads in a work group (default 256) |
| `--routes both` | `tune`, `bench`, `selftest`: also the CUDA route to NVIDIA cards |
| `--tune FILE` | the tuning to read and write; `none`: no tuning |
| `--tune-secs S`, `--tune-loss P` | seconds of each measurement (default 8); the speed that fewer threads may lose (default 3%) |

A run:

| option | meaning |
|---|---|
| `--journal FILE` | the journal; `none`: no journal is kept |
| `--found FILE` | where a hit is written |
| `--checkpoint S` | seconds between two saves of the journal (default 300) |
| `--max-time S` | stop after S seconds |
| `--units A-B` | only the units A to B of the plan, numbered as `plan` lists them; `A`: that unit alone; `A-`: from A to the end |
| `--ui MODE` | `auto` (the fixed report in a terminal, lines elsewhere), `plain` (no colours), `lines` |
| `--report S` | seconds between two report lines (default 10) |
| `--priority P` | `low` (default) or `normal` |
| `--canary off` | skip the pipeline check before the saves |

One phrase (`check`, `where`): `--pass TEXT`, `--pass-file FILE`, `--pass-hex HEX`; for `check` also `--target`,
`--scheme`, `--rounds`, `--wordlist`, `--plan`, `--model`.

Other: `--unit N`, `--limit K`, `--block B` (`dump`); `--samples N`, `--seed S` (`overlap`); `--width N`, the longest
line printed (default 110).

A number that is not one or is out of range, a word that is not among those of its option, and an option that does
not exist are refused, not ignored. `seedhunt help` prints the same list, `seedhunt version` the version and the
license.

## Speed

A phrase with a valid checksum costs PBKDF2-HMAC-SHA512 with 2048 rounds, then one HMAC-SHA512 and one point
multiplication for every key of the plan.

| stage | where | measured |
|---|---|---|
| listing phrases, BIP39 checksum | processor | 21 million phrases a second per thread |
| PBKDF2 | graphics card (OpenCL or CUDA) | the bulk of the speed: see below |
| PBKDF2 | processor, 8 lanes with AVX-512 | 6300 seeds a second per thread |
| PBKDF2 | processor, 4 lanes with AVX2 | 2500 seeds a second per thread |
| PBKDF2 | processor, no vector instructions | 900 seeds a second per thread |
| BIP32 and addresses, 10 keys | processor; 8 lanes with AVX-512 IFMA, hash160 on 16 lanes | 12 µs a seed per thread |

(Processor figures: one thread of a 2.3 GHz Xeon.) `seedhunt bench` gives the figures of your machine.

The number of targets does not change the speed; the number of keys the paths derive does. A brain wallet costs one
hash and one multiplication a phrase, about a thousandth of a BIP39 seed; a seed of Electrum 1.x costs a hundred
thousand hashes and runs on the processor only.

## Questions

**The search found nothing: was the work wasted?** No: `plan MODEL --done P` and `status` say what is now excluded,
rule by rule, and a new version of the model keeps the units it shares with the old one.

**Can I change the model while a search is half-way?** Yes, see
[what a change keeps](LANGUAGE.md#changing-a-model-without-losing-the-journal). `seedhunt ids` shows it beforehand.

**The speed is lower than the tuning said.** The measurements are short; a laptop that slows down when hot keeps a
lower pace over days. `run` prints the real speed.

**No graphics card is listed.** Install the vendor's driver (it brings OpenCL); on Linux also the OpenCL loader
(`ocl-icd-libopencl1`). `seedhunt gpus` must list the card.

**A phrase or a passphrase with accents on Windows.** The program reads its arguments as Unicode and switches the
console to UTF-8, so text arrives as typed; when in doubt use `--pass-file` or `--pass-hex`.
