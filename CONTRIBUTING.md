# Contributing to seedhunt

Bug reports, measurements from your hardware, new recipes and campaigns, documentation fixes and patches are welcome.
For anything larger than a small fix, open an issue first so we can agree on the approach.

* `seedhunt selftest` and `make test` must pass, and new behaviour needs a test. A new fast path (a kernel, a vector
  routine) needs a check at start-up against the reference route, like the ones `selftest` runs.
* A change to the model language keeps the names of the units: `seedhunt ids` on the campaigns before and after must
  give the same ids, or the change must say why not. Journals of long searches depend on it.
* `make asan` builds the program with the address and undefined-behaviour sanitizers; run the suite with it too
  (`ASAN_OPTIONS=detect_leaks=0 python3 tests/test_seedhunt.py ./seedhunt_asan`).
* A guide says what the program does: `tests/test_docs.py` loads every model written in the guides and checks every
  option they name. A change to a command or to the language changes its guide in the same patch.
* One topic per pull request, in the style of the surrounding code (C11, no library needed at build time).
* Never put a found phrase, a private key or a journal of your own search in an issue or a pull request; a security
  problem goes to the private form described in [SECURITY.md](SECURITY.md).
* Do not copy code you cannot license under the terms below.

## Layout

| path | what is in it |
|---|---|
| `src/main.c` | the commands and their options |
| `src/model.c` | reading a model file: lines, blocks, the tree of groups and rules, the defaults |
| `src/pattern.c` | rules made of patterns (`phrase`, `subsequence`, `layers`, `generator`, `require`, `table`) |
| `src/plan.c` | the units: their probability, cost and id, the order of the plan, `where` |
| `src/enumerate.c` | the phrases of a unit, from a given rank on |
| `src/run.c` | the search: workers, journal, checkpoints, the FOUND file |
| `src/core.c` | from a phrase to its addresses: checksums, seeds, BIP32; the reference route and the fast ones |
| `src/sha512.c`, `src/hash16.c`, `src/ecmul8.c` | the vector routines: PBKDF2 on 4 and 8 lanes, hash160 on 16, k*G on 8 |
| `src/gpu.c`, `kernels/` | graphics cards through OpenCL and CUDA, and the kernel they run (`make kernels` embeds it) |
| `src/weakgen.c`, `src/unicode.c`, `src/ui.c` | weak generators, the normal forms of a passphrase, the report of a run |
| `src/crypto/` | secp256k1 (field, points, k*G), SHA-256, RIPEMD-160, Base58 and bech32 addresses |
| `tests/` | `test_seedhunt.py` compares every command with independent implementations, `test_examples.py` plants phrases in the recipes and campaigns, `test_robustness.py` feeds the program wrong input, `test_docs.py` checks the guides; `reference.py` is the independent route they share |
| `tools/` | the scripts that write generated sources (word lists, Unicode tables, kernels), and `outline.py` |
| `docs/`, `examples/`, `campaigns/` | the guides, the recipes, the complete searches |

## License of contributions

seedhunt is released under `AGPL-3.0-or-later` and is also offered under a paid commercial license (see the README). So
that both are possible, by opening a pull request or sending a patch you confirm that you wrote the contribution, or
have the right to submit it, and you agree that:

1. it is licensed under `AGPL-3.0-or-later`, like the rest of the project; and
2. the maintainer may also license it under other terms, including proprietary ones.
