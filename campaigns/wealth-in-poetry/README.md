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

[`wealth-in-poetry.model`](wealth-in-poetry.model) holds twenty-one groups of readings: the two worked examples and
their stories, the rule of the coordinates on the whole article, the story of the grandfather sentence by sentence,
the densest paragraph, phrases of more than twelve words, a count that starts at the title, a word of the article
as the passphrase, less usual paths, one word that is not in the text at all, the words the page sets apart, one
word a paragraph, words read by their first four letters, words of a few themes, words the pictures show, the
letter's phrase shifted along the list, twelve words of one paragraph or within a stretch as long as a note, the rule
of the coordinates with another step, the addresses of the coins split from Bitcoin, and the two keys crossed. The header of the model lists them; each is argued again just before the lines
that search it.

The article is not copied here. [`texts/`](texts/) holds its **outlines**: the words of the BIP39 list in their
order, `_7` for seven other words in between, `.` at the end of a sentence (at the end of a paragraph in the
outlines named `paragraphs-*` and `opening-*`). That is all a `subsequence` rule needs, and
[`tools/outline.py`](../../tools/outline.py) makes one from any text. `texts/vocabulary.txt` is the list of the
different words of the article, in alphabetical order: the passphrases of one reading.

## Running it

```bash
seedhunt plan wealth-in-poetry
```

```text
5216 units hold 11.7269% of the probability, 93.6% of what the readings hold
(the readings hold 12.5258% of everything: the rest cannot be searched at all)
time for these units: 33.0 d at 75000 seeds/s on 4 threads; the rest is beyond the horizon (--horizon)

probability covered as time goes by (units in the order they run):
  1 hour      3.96872%   (4752 units finished)
  1 day       7.43415%   (5004 units finished)
  1 week     10.94802%   (5155 units finished)
```

Eight tenths of the model's belief are on "not found by counting words": nothing says that the phrase can be derived
from the article at all. What can be counted is cheap: two thirds of it are covered in a day.

```bash
seedhunt run wealth-in-poetry
```

The second worked example of the article gives a valid phrase with no funds. `where` shows which readings hold it,
and after how long:

```bash
seedhunt where wealth-in-poetry "asset trial load escape symbol story bomb picnic river aerobic mystery honey"
```
