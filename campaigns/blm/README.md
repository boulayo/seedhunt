# The "BLM 0.2 BTC" picture puzzle

On 8 October 2020 the Reddit user u/stsh_n published a collage of 1600 x 1200 pixels and wrote that it hides the
seed phrase of a wallet with 0.2 BTC:
[the post](https://www.reddit.com/user/stsh_n/comments/j79zvj/bitcoin_puzzle_2000/),
[the picture](https://i.redd.it/n1x7g8ceaur51.png). The prize is on `1KfZGvwZxsvSmemoCmEV75uqcNzYBHjkHZ` and was
unspent when this was written. The picture is not copied here: look at it while reading the model.

The collage shows scenes of 2020 (protests, masks, a vote) around a dial with three hands, a seal, a tower and a
statue, with words written everywhere: slogans, the text of the 13th Amendment, a watermark that says "find seed
phrase this picture", and lines in an invented alphabet. Many of those words are BIP39 words.

## What the model reads

[`blm.model`](blm.model) is a tree of hypotheses, each with a share that is argued where it is written:

- **which words**: six words that carry a mark each, the words of the author's own sentences, the marked words of
  the texts he copied, the objects that are drawn, the mottos, the ciphered lines;
- **the dial**: every hand lies between two numbers, and the sums (3, 13, 21) may be places; `moon`, the thirteenth,
  may be the passphrase. Every family of rules is a pair: with `moon` among the words, and with `moon` as the
  passphrase;
- **the order**: place devices as switches with a belief, directions of reading (the lists come from the places of
  the words in the picture, in [`word_locations.tsv`](word_locations.tsv)), the author's sentences as runs of
  words, the dated scenes as layers of a chronology, the dial as twelve sectors;
- **other kinds of wallet**: a word that stands twice, a phrase of 3, 6 or 9 words, one word nobody has named, a
  brain wallet, unusual paths, Electrum seeds, and the families of [`low-entropy`](../low-entropy/).
- **a second reading** (December 2026): the sets others published, in every order and on the three addresses; the
  numbers of the picture as numbers of words in the list; the hidden words as passphrases where the places are
  fixed; a phrase of fifteen words, which is what the most used page of 2020 made unless told otherwise.

The model looks for the prize and for two addresses that the same wallet funded on 10 May 2020. A seventh of the
whole is given to "outside every standard scheme" and a tenth to a phrase longer than twelve words in an order nobody
knows: no program can search either.

## Running it

```bash
seedhunt plan blm
```

```text
10828138 units hold 3.0656% of the probability, 61.3% of what the readings hold
(the readings hold 4.9978% of everything: the rest cannot be searched at all)
time for these units: 120.0 d at 75000 seeds/s on 4 threads; the rest is beyond the horizon (--horizon)

probability covered as time goes by (units in the order they run):
  1 hour      0.56143%   (131650 units finished)
  1 day       1.21028%   (719843 units finished)
  1 week      1.93064%   (2014060 units finished)
  1 month     2.49282%   (4781769 units finished)
```

The figures say what the model is: a long list of cheap bets. After a day almost a quarter of what the readings hold
is behind; the rest costs months, and most of the probability lies where no search reaches.

```bash
seedhunt where blm "subject real tower food moon this pyramid eye camera black clock vote"
```

```bash
seedhunt run blm
```

`where` names the units that hold a phrase and the time the plan needs to reach them. `plan` takes about twenty
seconds, because it counts eleven million units. `seedhunt plan blm --done 50` shows what a search that covered half
of the plan without a hit has behind it, rule by rule.

[`blm-electrum1.model`](blm-electrum1.model) reads the picture as a seed of Electrum 1.x (twelve words of another
list, no checksum, a hundred thousand hashes a phrase). It writes to the same journal:

```bash
seedhunt run blm/blm-electrum1
```

## Files

| file | what it is |
|---|---|
| `blm.model` | the campaign |
| `blm-electrum1.model` | its companion for Electrum 1.x seeds |
| `word_locations.tsv` | where each located word stands in the picture, in pixels |
| `make_lists.py` | writes the reading orders (`list geo_...`) of the model from those places; `--check` compares them |
