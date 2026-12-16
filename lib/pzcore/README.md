# pzcore (subset)

The secp256k1, SHA-256, RIPEMD-160 and address-encoding core of
[pzsolve](https://github.com/boulayo/bitcoin-puzzle-solver) (`lib/pzcore` there, version 1.23.4), by the same author
and under the same license. Only the files seedhunt needs are here, and they are the original ones, with one exception:

* `pzcore/fe.h`: `pz_fe_inv_batch` multiplies in two chains (the elements of even and of odd index), so that the pace
  is the throughput of the multiplier and not its latency; and the assembly versions of `pz_fe_add` / `pz_fe_sub` are
  used on every x86-64 build.

Headers are in `pzcore/` (included as `<pzcore/...>`), sources next to this file. The functions of the original that
seedhunt does not call are left in: the files stay easy to compare with it.
