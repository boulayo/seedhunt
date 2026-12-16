# Campaigns

A campaign is a complete search: a model with every reading of a puzzle that is worth the time, the files it reads,
and the notes that explain it. The three here are real, and they are examples to copy from.

| campaign | the search | run it with |
|---|---|---|
| [`blm`](blm/) | the "BLM 0.2 BTC" picture puzzle (2020): a phrase hidden in a collage | `seedhunt run blm` |
| [`wealth-in-poetry`](wealth-in-poetry/) | "Securing Wealth in Poetry" (2019): a phrase hidden in an article | `seedhunt run wealth-in-poetry` |
| [`low-entropy`](low-entropy/) | phrases a person types or a weak generator makes, for any address | `seedhunt run low-entropy` |

A model in this folder is named without its path: `blm` is `campaigns/blm/blm.model`, and a second model of a
campaign is `blm/blm-electrum1`. The journal of a search is named after the first target of its model, so the models
of one puzzle share their progress and those of different puzzles never mix.

Both puzzles were unsolved when this was written. Their models are judgements, not solutions: every share is an
estimate, and `seedhunt plan` says how much of the whole each model can reach at all.

## A campaign of your own

1. Copy [`template.model`](template.model), a commented skeleton, into a folder of its own here, and put your
   addresses in it.
2. Write one rule for each reading, with the share you would bet on it. Keep a share for what cannot be searched:
   the percentages of `plan` are honest only then.
3. `seedhunt plan NAME` shows what the model costs and covers; `seedhunt where NAME "a phrase"` checks that a
   phrase you expect is in it; `seedhunt overlap NAME` shows work that two rules would do twice.
4. Change the model as the search goes on: a unit is known by what it tries, not by its place in the file, so
   what the journal holds stays valid ([the rules](../docs/LANGUAGE.md#changing-a-model-without-losing-the-journal)).

For a text that cannot be redistributed, `tools/outline.py` writes its outline: the words of the list in their
order, with the number of other words between them. A `subsequence` rule reads an outline as it reads the text.
