# Phrases of low entropy

A seed phrase should come from 128 random bits. Some do not: a person typed a pattern, a test vector was reused, a
program drew its "random" bytes from a generator seeded with the time. This campaign is a collection of such
families, each one closed and counted.

"Low entropy" has no boundary, so what is in no family is not searched. And programs watch the obvious families and
empty any address on them within minutes: for coins that have stayed put for years the first families are close to
excluded. The share of the whole collection is an estimate (`--group-share`).

| family | phrases | what it holds |
|---|---:|---|
| `known` | 22 | the test vectors of BIP39, and entropies written by hand: 00 01 02 ..., and the like |
| `repeated-entropy` | 16,843,024 | the same hex digit, byte, two or three bytes all along the entropy |
| `one-word` | 5,505,024 | one word repeated, but for one place or for a second run of another word |
| `small-number` | 8,657,305,600 | the entropy is a number below 2^32, at either end, or just below the largest |
| `two-bytes`, `three-bytes` | 9,377,153,024 | two or three bytes of any value, all the others 00 or ff |
| `first-words` | 2,097,152 | only the first four words of the list, or the last four |
| `two-words`, `three-words-cycle`, `runs` | 1,101,791,104 | two words in any arrangement, three words repeated, words at a constant step in the list |
| `repeated-32-bits` | 4,294,967,296 | four bytes repeated |
| `milk-sad`, `mersenne-twister`, `python-random`, `java-msvc` | 38,654,705,664 | the output of a weak generator for every seed of 32 bits |
| `hash-of-number` | 4,000,000,000 | a hash of a number below a thousand million, written in digits |

Sixty-six thousand million phrases: 106 hours at 173,000 seeds a second.

## Running it

[`low-entropy.model`](low-entropy.model) is written by a script; as shipped it looks for the addresses of the
[`blm`](../blm/) puzzle. For addresses of yours:

```bash
python make_low_entropy.py --target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT --out mine
```

```bash
seedhunt run mine/low-entropy.model
```

| option | meaning |
|---|---|
| `--list` | print the families with their sizes and times, and stop |
| `--only a,b`, `--skip a,b` | choose families |
| `--share name=0.2` | the weight of a family among the families |
| `--group-share 0.001` | the weight of the whole collection, when it is part of a larger model |
| `--words 12,18,24` | phrase lengths |
| `--target ADDRESS`, `--plan "paths"`, `--pass TEXT` | what is looked for, on which paths, with which passphrases besides none |
| `--full` | also the families that write list files: progressions of bytes, a text as entropy, hashes of texts |
| `--wordlist FILE` | texts of your own for those families, one per line |
| `--plugin FILE.py` | families of your own: [`plugin_example.py`](plugin_example.py) shows three |
| `--out DIR` | where to write |

[`low-entropy.inc`](low-entropy.inc) is the same collection as a group for another model: a model with a plan called
`core` takes it in with `include "../low-entropy/low-entropy.inc"`, as `blm.model` does.
