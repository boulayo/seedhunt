# seedhunt

[![CI](https://github.com/boulayo/seedhunt/actions/workflows/ci.yml/badge.svg)](https://github.com/boulayo/seedhunt/actions/workflows/ci.yml)

**seedhunt finds the seed phrase behind an address when part of it is known, or only guessed.** You write what you
know and what you believe in a small text file, the *model*; seedhunt turns it into a plan that tries the most
probable phrases first, tells you beforehand how long that takes and how much it covers, and searches on the
processor and on graphics cards. A search can be stopped at any moment and taken up again.

It is made for

- **recovering your own wallet**: a word that cannot be read, words whose order is lost, a forgotten passphrase,
  a phrase copied from a faded sheet;
- **public puzzles**, where a phrase is hidden in a picture or a text and every reading of the clues is a
  hypothesis with a weight ([two campaigns](campaigns/) are included);
- **checking weak phrases**: the ones a person types or a flawed generator produces.

## How it works

```model
target bc1qg0azlj4w2lrq8jssrrz6eprt2fe7f7edm4vpd5

orders clues
  free 0.7                       # most likely the order is lost ...
    pin 0.9 army@1 van@2         #   ... but the phrase almost surely begins with "army van"
    pin 0.6 crunch@12            #   ... and "crunch" is probably the last word
  chain 0.3 army>van>echo>media  # or only this is sure: these four follow each other in this order
end

rule mine
  pick all from army carry claim crunch defense echo garbage jealous make media true van
  orders clues
end
```

A model says **what** is looked for (addresses, public keys), **how** a phrase becomes an address (BIP39, Electrum,
a brain wallet; paths; passphrases) and **which** phrases are worth trying: a tree of rules, each with a weight.
seedhunt cuts it into *units* of work, measures your machine, and runs the units by decreasing probability per
second. `seedhunt plan` shows the result before anything runs:

```text
5 units hold 100.0000% of the probability, 100.0% of what the readings hold
time for these units: 7.1 min at 75000 seeds/s on 4 threads (this is everything the model can search)
half of what the plan holds is covered after 3 s, 95% after 54 s, all of it after 7.1 min
...
   #   prob %      cum %      time     cum time   seeds      unit
   1  40.36030   40.36030       <1 s       <1 s  2.268e+04  bip39/default mine army@1 van@2 crunch@12
   2  22.69909   63.05939        3 s        3 s  2.041e+05  bip39/default mine army@1 van@2
   3  30.00000   93.05939       17 s       20 s  1.247e+06  bip39/default mine chain:army>van>echo>media
   4   4.39303   97.45242       34 s       54 s  2.472e+06  bip39/default mine crunch@12
   5   2.54758  100.00000    6.2 min    7.1 min  2.724e+07  bip39/default mine any-order
```

Here two thirds of the belief are covered in three seconds; the last unit, every order of the twelve words, takes
six minutes and holds the 2.5% that is left.

The words of a rule may be a set with odds, a pattern with doubtful places, the words of a text in their order,
groups whose order is known only by period, a belief for every place, a list in a file, or the output of a weak
random generator. [The language](docs/LANGUAGE.md) describes all of it, with examples.

## Quick start

Take `seedhunt.exe` (Windows) or `seedhunt` (Linux) from the [releases](https://github.com/boulayo/seedhunt/releases),
or build it (`make` on Linux, `build.ps1` on Windows: see [Install](docs/USAGE.md#install)). Then, in a terminal
opened in the folder of the program (on Windows: type `cmd` in the address bar of File Explorer):

```bash
seedhunt run one-word-missing --journal none
```

The guides write the command as `seedhunt`: that is what cmd takes; in PowerShell type `.\seedhunt`, on Linux
`./seedhunt`.

[`examples/one-word-missing.model`](examples/one-word-missing.model) is an address and eleven words, with a `?` where
the seventh should be. The first run measures the machine, once (a minute, more with graphics cards); then:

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

The commands of a real search:

```bash
seedhunt plan MODEL
```

```bash
seedhunt where MODEL "twelve words I would bet on"
```

```bash
seedhunt run MODEL
```

```bash
seedhunt status MODEL
```

`plan` tells the cost, `where` whether a given phrase is in the plan and after how long, `run` searches (Ctrl+C stops
it, the same command goes on), `status` reads the journal. [Using seedhunt](docs/USAGE.md) explains each of
them, the journal, the tuning of the machine and every option.

## Recipes and campaigns

[`examples/`](examples/) holds twelve short models, one for each common case: a missing word, doubtful words, a lost
order, words hidden in a text, a passphrase from a file or known by its shape, an Electrum seed, a phrase in another
language, many addresses at once, a weak generator. Copy the nearest one and put your words in it;
[`campaigns/template.model`](campaigns/template.model) is a commented skeleton for a larger model.

[`campaigns/`](campaigns/) holds complete searches:

| campaign | what it is |
|---|---|
| [`blm`](campaigns/blm/) | the "BLM 0.2 BTC" picture puzzle of 2020: a large tree of readings of a collage, with weights |
| [`wealth-in-poetry`](campaigns/wealth-in-poetry/) | "Securing Wealth in Poetry" (2019): a phrase hidden among the words of an article |
| [`low-entropy`](campaigns/low-entropy/) | phrases of low entropy, family by family; a script writes the model for any address |

## What it supports

- **Seeds:** BIP39 in nine languages, with passphrase; Electrum 2 (standard and segwit) and Electrum 1.x; brain
  wallets (SHA-256 of a phrase, once or many times). A model can mix them, each with its share.
- **Targets:** Bitcoin addresses of every kind (`1...`, `3...`, `bc1q...`, `bc1p...`), Litecoin, Dogecoin, Ethereum,
  testnet, public keys, extended public keys, M-of-N multisig. Any number at once, at no cost in speed.
- **Passphrases:** lists, files, variants of a word, masks, combinations of files; in any alphabet, hashed as the
  wallet would.
- **Machines:** 64-bit x86 with BMI2 and ADX (Intel since 2014, AMD since 2017) on Windows and Linux. The processor
  hashes eight phrases at once with AVX-512, four with AVX2; graphics cards work through OpenCL (NVIDIA, AMD, Intel)
  or CUDA. A search can be split among machines and its journals merged.
- **Safeguards:** every fast path is checked against reference vectors before a search starts, a known phrase goes
  through the whole pipeline before every save, the journal survives a crash, and a hit is derived again by the
  reference route before it is written to `FOUND.txt`.

`seedhunt bench` measures the speed of your machine; [Speed](docs/USAGE.md#speed) has the figures stage by stage.

## Build and test

```bash
make
```

```bash
make test
```

`make` needs gcc and nothing else; `make windows` cross-builds `seedhunt.exe` with MinGW-w64, and `build.ps1` builds
it on Windows. The tests need Python 3 with the packages of `tests/requirements.txt`: they compare every command with
independent implementations, plant phrases in every recipe and campaign and find them again, and load every example
of the guides. [CONTRIBUTING.md](CONTRIBUTING.md) says how the code is laid out.

## Responsible use

seedhunt is meant for wallets that are yours, for public puzzles whose author invites everybody to search, and for
research on weak phrases. Do not use it against wallets that are not yours. A phrase or a key it finds is written
only to `FOUND.txt` on your machine: keep that file private. The author takes no responsibility for how the program
is used.

## Support the project

seedhunt is free and developed in spare time. If it saved you time or taught you something, a donation is
appreciated and never expected.

| **Bitcoin (on-chain)** | **Bitcoin (Lightning address)** |
|:---:|:---:|
| <img src="docs/img/donate-bitcoin.svg" width="190" alt="QR code of the Bitcoin address"> | <img src="docs/img/donate-lightning.svg" width="190" alt="QR code of the Lightning address"> |
| `bc1qfw2y5xzvsy6w70rwqfq6n65tahk906678c7tvz` | `trivialalarm90@cake.cash` |

Scan a code with your wallet, or copy the text. The only official place for these addresses is this README in the
official repository: be wary of copies elsewhere.

## License

seedhunt is free software under the **GNU Affero General Public License, version 3 or (at your option) any later
version** (AGPL-3.0-or-later): you may use, study, modify and redistribute it, and a modified version that you
distribute, or let others use over a network, must be released with its source under the same license. The full
text is in [LICENSE](LICENSE).

**Additional terms (AGPL section 7).** Whoever redistributes the program, modified or not, must keep the copyright
notice, the license and the [NOTICE](NOTICE) file, keep the notice that `seedhunt version` prints, mark a modified
version as different from the original and not present it as the original. The terms are in [NOTICE](NOTICE).

**Commercial license.** For a use the AGPL does not allow, a separate license can be agreed with the author. Open an
issue titled "Commercial license" (without confidential details) or write to leonardo@boulayo.it. Contributions are
welcome under the terms of [CONTRIBUTING.md](CONTRIBUTING.md).

Copyright (C) 2026 Leonardo Boulay.
