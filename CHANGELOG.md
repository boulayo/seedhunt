# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). A version that changes the names of the units of a search, and so what a
journal keeps, says so here.

## [Unreleased]

- A machine is measured once: the tuning serves every model and every version of the program on the same machine.
  A plan that derives another number of keys a seed uses the nearest measurement and says so; `seedhunt tune MODEL`
  measures again by hand. Tunings saved by 1.0.0 are kept.
- The folder `journals/` comes with the program, empty, so that it is there before the first search.
- A model that is not found is told with the campaigns that are there.
- "Securing Wealth in Poetry", fifth version of the model: one word a paragraph, words read by their first four
  letters, words of a few themes, the pictures, the letter's phrase shifted along the list, and a little more weight
  on the worked examples. Every unit of the fourth version keeps its name: a journal goes on.
- The campaign models tell each reading in plain words just before the lines that search it; comments change no
  unit.

## [1.0.0] - 2026-12-16

First public release.

- A model language for what is known or believed about a seed phrase: sets of words with odds, patterns, orders with
  beliefs, words hidden in a text, layers, a belief for every place, lists in files, weak generators.
- A planner that cuts a model into units, orders them by probability per second, and tells the cost and the coverage
  before anything runs.
- BIP39 in nine languages, Electrum 2 and 1.x seeds, brain wallets; passphrases in any alphabet, hashed as the wallet
  would.
- Bitcoin addresses of every kind, Litecoin, Dogecoin, Ethereum, public keys, extended public keys, multisig; any
  number of targets at once.
- PBKDF2 on the processor (AVX-512, AVX2) and on graphics cards (OpenCL, CUDA), with a tuning that measures the
  machine; BIP32 and addresses on eight lanes with AVX-512 IFMA.
- A journal that survives a crash, a search that can be split among machines, and checks of every fast path against
  reference vectors before and during a search.
- Ready-made executables for Windows and Linux. On a processor without BMI2 and ADX the program says so and stops;
  started by a double click on Windows, it says how to open a terminal.
- Twelve recipes and three campaigns: the "BLM 0.2 BTC" picture puzzle, "Securing Wealth in Poetry", and phrases of
  low entropy.
