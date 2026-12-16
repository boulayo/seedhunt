# "Securing Wealth in Poetry"

An article published on 11 February 2019 by an author who signs as Trithemius, in the Coinmonks publication on
Medium. It teaches a way to keep a seed phrase in plain sight: write a story that holds the words of the phrase in
their order, among other words of the BIP39 list, and remember a key that gives their places. It shows two keys:

- **two phone numbers**: the places written one after the other and read back by taking each time the fewest digits
  that give a larger number (`digits 24` in the model);
- **the coordinates of a landmark**, "every digit read increases by ten": the first word is in the first ten words,
  the second in the next ten, and so on (`step 10`).

It ends: "If you've read this far, you've read every word required to access a wallet with .03 BTC", without the key
of that wallet. The address is `1K4ezpLybootYF23TM4a8Y4NyP7auysnRo`.

## What the model reads

[`wealth-in-poetry.model`](wealth-in-poetry.model) holds twelve groups of readings: the two worked examples and
their stories, the rule of the coordinates on the whole article, the story of the grandfather sentence by sentence,
the densest paragraph, phrases of more than twelve words, a count that starts at the title, a word of the article
as the passphrase, less usual paths, one word that is not in the text at all, and the words the page sets apart.
Each is argued in the header of the model.

The article is not copied here. [`texts/`](texts/) holds its **outlines**: the words of the BIP39 list in their
order, `_7` for seven other words in between, `.` at the end of a sentence. That is all a `subsequence` rule needs,
and [`tools/outline.py`](../../tools/outline.py) makes one from any text. `texts/vocabulary.txt` is the list of the
different words of the article, in alphabetical order: the passphrases of one reading.

## Running it

```bash
seedhunt plan wealth-in-poetry
```

```text
4897 units hold 9.8436% of the probability, 96.9% of what the readings hold
(the readings hold 10.1569% of everything: the rest cannot be searched at all)
time for these units: 51.9 d at 75000 seeds/s on 4 threads; the rest is beyond the horizon (--horizon)

probability covered as time goes by (units in the order they run):
  1 hour      3.20336%   (4520 units finished)
  1 day       6.47952%   (4701 units finished)
  1 week      9.23785%   (4808 units finished)
```

Nine tenths of the model's belief are on "not found by counting words": nothing says that the phrase can be derived
from the article at all. What can be counted is cheap: two thirds of it are covered in a day.

```bash
seedhunt run wealth-in-poetry
```

The second worked example of the article gives a valid phrase with no funds. `where` shows which readings hold it,
and after how long:

```bash
seedhunt where wealth-in-poetry "asset trial load escape symbol story bomb picnic river aerobic mystery honey"
```
