# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). A version that changes the names of the units of a search, and so what a
journal keeps, says so here.

## [Unreleased]

## [1.1.0] - 2026-12-23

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
- `subsequence` has a new rule on the places, `span W`: all the words of the phrase lie within W words of the text
  that follow each other. It is for a key nobody knows on a text as long as a note; counted exactly, like the others.
- "Securing Wealth in Poetry", sixth version of the model: twelve words of one paragraph or within 60, 90 and 120
  words in a row, the rule of the coordinates with another step, the addresses of the coins split from Bitcoin, the
  two keys crossed; BIP39 takes weight from Electrum. Every unit of the fifth version keeps its name.
- "BLM 0.2 BTC": a second reading in rules of their own. The sets others published, in every order, on the three
  addresses; the numbers of the picture as numbers of words; the hidden words as passphrases where the places are
  fixed; short phrases with any checksum; a phrase of fifteen words; the bare master key. Every unit keeps its name.
- Fixed: the tuning failed for a model in any list but the English one; a model with Electrum 1.x seeds had another
  plan at every start (the time of such a seed is now measured by the tuning and kept, 10 ms without one); a tuning
  needed a folder it could write in.
- Fixed: `check` and `where` wrote lines wider than the screen for a long passphrase and could cut a character in
  two; `-h` after an option was taken as a call for help (`--pass -h` is a passphrase); the native build on Windows
  missed the flag that keeps AVX-512 moves safe there.
- A model that is wrong is told more plainly: a missing `end` names the block and the line where it began; a number
  must be a number (`words 12abc` is refused); a text in quotes must be closed; a file saved as UTF-16 is named as
  such; a phrase with a word that is not of the list names the word and its place. `--units` takes `A`, `A-B` and
  `A-` and refuses the rest.
- A share too small for its column is written `3.21e-07`, not `0.0000`. Memory that cannot be had ends the program
  with a line that says so. The guides say how the command is typed in PowerShell.
- Faster where a plan has millions of units: the names of the units are hashed with the SHA instructions of the
  processor where it has them (checked against the portable code before the first use, and by `selftest`), a journal
  is read through a buffer of its own, `status` expands every unit once. Listing the units of the BLM plan takes a
  third less time; the names are the same.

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
