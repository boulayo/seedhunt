# Recipes

Twelve complete models, one for each common case. Each of them finds this phrase, the one the guides use,

```text
army van defense carry jealous true garbage claim echo media make crunch
```

(its Italian or Electrum counterpart in two of them, a phrase of the generator in `weak-generator`), so that a recipe
can be run as it is:

```bash
seedhunt run one-word-missing --journal none
```

`--journal none` keeps no journal, which suits a trial; the first run measures the machine, once, before it
searches. To use a recipe, copy it, put your words and your address in it, and ask `seedhunt plan` what it costs
before running it.

| recipe | what is known | what it shows |
|---|---|---|
| [`one-word-missing`](one-word-missing.model) | eleven words in their places | the defaults: an address and one `phrase` line are a model |
| [`doubtful-words`](doubtful-words.model) | the order; some words are in doubt | a list of look-alikes, a typing mistake (`~word`), a beginning (`ec*`), any word (`?`) |
| [`known-words-unknown-order`](known-words-unknown-order.model) | the twelve words, not their order | `pick all from`; three kinds of address at once |
| [`known-words-some-places`](known-words-some-places.model) | the words, and something about their places | `pin` and `chain`: beliefs about the order, the likeliest orders first |
| [`belief-for-every-place`](belief-for-every-place.model) | a belief about each place | `table` and `place`: phrases from the most probable down |
| [`words-in-a-text`](words-in-a-text.model) | the words stand in a text, in order | `subsequence`, and a rule on the places (`gap`) |
| [`italian-phrase`](italian-phrase.model) | a phrase in Italian, one word missing somewhere | `wordlist` |
| [`electrum-seed`](electrum-seed.model) | an Electrum seed with two words that cannot be read | `plan` and `schemes`: how a phrase becomes an address |
| [`passphrase-from-a-file`](passphrase-from-a-file.model) | the phrase; the passphrase is one of a list | `passes`: `file`, `variants`, `unknown` |
| [`passphrase-by-shape`](passphrase-by-shape.model) | the phrase; the shape of the passphrase | `mask` and `combine` |
| [`many-addresses`](many-addresses.model) | the phrase but for a word; the wallet is one of many | `target-file`, addresses of several coins |
| [`weak-generator`](weak-generator.model) | a program with a weak random generator made the phrase | `generator` |

`addresses.txt`, `passphrases.txt` and `story.txt` are the files three of the recipes read.

Each recipe explains itself in its first lines. [The language](../docs/LANGUAGE.md) describes every line a model
can hold, and [`campaigns/`](../campaigns/) has models of real searches.
