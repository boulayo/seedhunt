# The model language

A model is a text file that tells seedhunt three things:

1. **what** is looked for: the addresses the phrase must lead to;
2. **how** a phrase becomes an address: word list, kind of wallet, passphrase, derivation paths;
3. **which** phrases are worth trying, and how much each idea is believed: a tree of groups and rules with shares.

Only the first and the last are needed. This is a complete model: eleven words known in order, one unreadable.

```model
target bc1qg0azlj4w2lrq8jssrrz6eprt2fe7f7edm4vpd5

rule mine
  phrase 1 army van defense carry jealous true ? claim echo media make crunch
end
```

What it leaves out has a default: a BIP39 phrase in English, no passphrase, the first five addresses of the usual path
of each kind of address among the targets. `seedhunt plan FILE` shows what a model costs and covers before anything
runs, and `seedhunt where FILE "phrase"` whether a given phrase is in it.

Every example below marked as a model is loaded by the test suite (`tests/test_docs.py`).
[`campaigns/template.model`](../campaigns/template.model) is a commented starting point, [`examples/`](../examples)
has one recipe per file.

- [Writing a file](#writing-a-file)
- [What: targets](#what-targets)
- [How: word list, paths, schemes, passphrases](#how-word-list-paths-schemes-passphrases)
- [Which: the tree](#which-the-tree)
- [Rules made of sets of words](#rules-made-of-sets-of-words)
- [Orders](#orders)
- [Rules made of patterns](#rules-made-of-patterns)
- [The size of the plan](#the-size-of-the-plan)
- [How the numbers are worked out](#how-the-numbers-are-worked-out)
- [Changing a model without losing the journal](#changing-a-model-without-losing-the-journal)
- [Limits, and what is not supported](#limits-and-what-is-not-supported)
- [Index of the statements](#index-of-the-statements)

## Writing a file

One statement per line; `#` starts a comment; indentation is free. A block (`passes`, `schemes`, `orders`, `group`,
`rule`, `table`) runs to its `end`; a `define` runs to `end define`, because the lines it keeps may hold an `end` of
their own. A file may be UTF-8 with or without a byte order mark (UTF-16, which Windows PowerShell 5 writes with `>`,
is refused: save the file as UTF-8).

**Words.** Wherever words are listed, a token can stand for several words of the list:

| token | the words it stands for |
|---|---|
| `army` | the word itself |
| `@name` | the words of a `list` |
| `s*`  `*ing`  `b?t*`  `?????` | the words of that form: `*` any letters, `?` one letter |
| `*` or `?` alone | every word |
| `~crunh`, `~~crunh` | the words one typing mistake away (a letter changed, missing or added), or two; two letters swapped are two mistakes |
| `-word`  `-@name`  `-s*` | takes words away from what the line has gathered so far |

These forms are understood where a set of words is listed: `list`, `pick ... from`, the tiers of a `table` and the
places of a `phrase` (all but the `-` forms there). Elsewhere a word is written in full: a `pin`, a `chain` and a
`template` take single words (the `?` of a template is an open place); `layers` takes words and `@lists`, and `seq`,
`follow` and `together` take `@lists` only, so a form that is wanted there goes into a `list` first.

**Lists.** `list NAME tokens...` names a set of words; several lines with the same name add up, and all of them must
come before the first line that uses the list.

**Numbers.** A share, a weight or a belief is a number (`0.25`, `3`, `1e-4`). `let` names one, and `$name` uses it;
a `let` may work it out with `+ - * /`, strictly from left to right (`1 + 2 * 3` is 9).

**Shared lines.** `define NAME ... end define` keeps lines under a name and `insert NAME` writes them where it stands;
`include "file"` does the same with another file. A file named in a model is looked up next to the model.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list sure   army van defense carry
list seen   jealous true garbage claim echo media make crunch
list rest   * -@sure -@seen

let doubt 0.2
let trust 1 - $doubt

define common
  pick all from @sure
end define

rule eight-seen $trust
  insert common
  pick all from @seen
end
rule a-stranger $doubt
  insert common
  pick 7 from @seen
  pick 1 from @rest
end
```

`plan` names what a file defines and never uses: most often a name written in two ways.

## What: targets

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
target-file "addresses.txt"

rule mine
  phrase 1 army van defense carry jealous true ? claim echo media make crunch
end
```

Any number of targets is compared at once, at no cost in speed: a derived key is looked up in a hash table.
`target-file` reads one target per line; empty lines and lines that start with `#` are skipped, and what follows
the target on its line is ignored.

| a target | is |
|---|---|
| `1...`, `3...`, `bc1q...` | a Bitcoin address: legacy, P2SH (segwit inside it, or a multisig), segwit |
| `bc1p...` | a Taproot address made as BIP 86 says |
| `L...` `M...` `ltc1...`, `D...` `A...` `9...`, `m...` `n...` `2...` `tb1...` | Litecoin, Dogecoin, Bitcoin testnet |
| `0x...` | an Ethereum address (its capitals are checked when it has any) |
| 66 or 130 hex digits | a public key |
| `xpub...`, `ypub...`, `zpub...`, `tpub...` | an extended public key: the key of the node it was exported from |

An address of another coin is the same key hash in another dress, so only the paths change (`m/44'/2'/0'/0/i` for
Litecoin, `m/44'/60'/0'/0/i` for Ethereum).

`multisig M XPUB [XPUB...]` says that the phrase is one key of an M-of-N wallet whose other keys are those extended
public keys: an address `.../change/index` of the plan is then built with their keys at `/change/index`, sorted as
BIP 67 says, and compared as P2SH, P2WSH and P2WSH inside P2SH.

The first `target` line also names the journal of the search, so the models of one puzzle share their progress.

## How: word list, paths, schemes, passphrases

All four are optional.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
wordlist english

plan main  m/44'/0'/0'/0/0-9
plan old   m/0'/0/0-4 m/0/0-4

schemes how
  bip39 main 0.80
  bip39 old 0.10
  electrum2 old 0.05
  other 0.05
end

passes maybe
  none 0.6
  "hunter2" 0.1
  file "passphrases.txt" 0.1
  variants "moon" 0.05 case append 0-99
  mask "?u?l?l?l?d?d" 0.05
  combine 0.05 "passphrases.txt" "passphrases.txt" sep "-"
  unknown 0.05
end

use schemes how
use passes maybe

rule mine
  phrase 1 army van defense carry jealous true ? claim echo media make crunch
end
```

**`wordlist LANGUAGE`** comes before any word: `english` (default), `spanish`, `french`, `italian`, `czech`,
`portuguese`, `korean`, `chinese_simplified`, `chinese_traditional`, or `electrum1` (the 1626 words of Electrum 1.x).

**`plan NAME PATHS`** names derivation paths. A range is allowed in the last element only (`0-9`); `m` alone is the
master key. Exactly these paths are derived, each compared with every target; every path costs every seed about a
microsecond, so give deep ranges a plan of their own and a scheme line with a small share.

**`schemes NAME`** lists the kinds of wallet, each with the plan it uses and a share:

| line | the phrase is |
|---|---|
| `bip39 PLAN w` | a BIP39 phrase with a valid checksum, of 12 to 24 words (3, 6 and 9 are accepted too) |
| `raw PLAN w` | hashed as BIP39 does, but its checksum is **not** valid (a wallet that does not check); below twelve words, every phrase |
| `electrum2 PLAN w` | an Electrum "standard" seed (addresses `1...` at `m/0/i`); English list |
| `electrum2-segwit PLAN w` | an Electrum "segwit" seed (addresses `bc1q...` at `m/0'/0/i`); English list |
| `electrum1 PLAN w` | a seed of Electrum 1.x: 12 words of `wordlist electrum1`, paths `m/0/i` and `m/1/i`, no passphrase; a hundred thousand hashes a phrase, on the processor |
| `brain w` | a brain wallet: the SHA-256 of the phrase is the private key; no plan, no passphrase. `brain w rounds N` applies the hash N times |
| `other w` | anything else: takes its share and is not searched |

**`passes NAME`** lists what the passphrase may be:

| line | the passphrases |
|---|---|
| `none w` | no passphrase |
| `"text" w` | this text. `\"`, `\\` and `\xHH` (a byte by its two hexadecimal digits, never `00`) are understood |
| `file "list.txt" w` | one per line of the file, sharing the weight; empty lines are skipped, and `#` is a character like any other |
| `variants "moon" w [case] [append A-B] [prepend A-B] [leet]` | the text and its variants: `case` adds moon, MOON, Moon; `append`/`prepend` a number of the range; `leet` writes a e i o s t also as 4 3 1 0 5 7 |
| `mask "?u?l?d" w` | every text of that shape, in one unit: `?l` a-z, `?u` A-Z, `?d` 0-9, `?s` signs, `?a` all of them, `?h` `?H` hex digits, `[abc]` a set, `??` a question mark |
| `combine w "a.txt" "b.txt" [sep "-"]` | every line of the first file followed by every line of the second (up to four files), in one unit |
| `unknown w` | a passphrase nobody can list: takes its share and is not searched |

A passphrase may be written in any alphabet and in any Unicode form: it is hashed in the form the wallet would use
(NFKD for BIP39; lower case without accents, as Electrum does, for Electrum seeds). Entries of a block that a wallet
hashes alike, such as `"Moon"` and `"moon"` for Electrum, are searched once, with their weights added. A passphrase
of a model is at most 127 bytes long.

`electrum1` and `brain` take no passphrase: they are searched, with their whole share, in the rules whose `passes`
block has a `none` line, and left out of the others.

**Defaults.** Without `schemes`: `bip39` on a plan with the first five addresses of the usual path of each kind of
target (`m/44'/0'/0'/0/0-4` for `1...`, `m/49'...` for `3...`, `m/84'...` for `bc1q...`, `m/86'...` for `bc1p...`).
That plan is called `default`, and a `schemes` block may name it. Without `passes`: no passphrase. `use schemes NAME`,
`use passes NAME` and `use orders NAME` set the block for the rules that follow (inside a group: for its children); a
line `schemes NAME`, `passes NAME` or `orders NAME` inside a rule sets it for that rule.

## Which: the tree

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list seen  army van defense carry jealous true garbage claim echo media make crunch

group written-down 3
  rule in-order 2
    phrase 1 army van defense carry jealous true garbage claim echo media make ?
  end
  rule shuffled 1
    pick all from @seen
  end
end
void lost-for-good 1
```

The number after a name is its **share among its siblings**; left out, it is 1. Here `written-down` holds 3/4 of
everything and `in-order` 2/3 of that, so half of all the belief. A `group` holds rules and other groups; a `rule` is
one way the phrase may have been made; a `void` is an idea that cannot be searched and only takes its share. Shares
need not add up to 1: they are compared with each other.

Give every idea a rule and a share, and what cannot be searched a `void`: the plan then runs the cheapest belief first
and its percentages mean what they say.

## Rules made of sets of words

For words that are known, or suspected, in an order that is not.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list sure   army van defense carry
list seen   jealous true garbage claim echo media make crunch zoo zone

rule from-the-picture
  words 12
  pick all from @sure
  pick 6-8 odds 3 from @seen
  pick 0-2 odds 0.05 from any
  pick 0 from abandon
  require sum < 14000
end
```

| line | meaning |
|---|---|
| `words N` | the length of the phrase (default 12) |
| `pick all from WORDS` | all of these are in the phrase |
| `pick N from WORDS`, `pick A-B from WORDS` | exactly N of them, or from A to B |
| `... odds X ...` | how much likelier each of these words is to be in the phrase than an ordinary one: the weight of a set is the product of the odds of its words |
| `from any` | every word of the list that no other pick line of the rule names |
| `pick 0 from WORDS` | keeps words out, also out of `any` |
| `... repeat N` | every word the line picks stands N times in the phrase (2 to 24) |
| `... short N` | a set that takes fewer words from this line than it could is tried only where N positions are pinned |
| `require EXPRESSION` | keeps the phrases for which the expression holds; several lines must all hold |

The counts of the pick lines must be able to add up to `words`. Every way to share the phrase among the lines (so
many words from this line, so many from that) is a **shell**, and its sets of words are searched together.

**Conditions.** In a `require` line: `n1`...`n24` is the number of the word at that position in the list (1 to 2048),
`i1`...`i24` its index (0 to 2047), `sum` and `sumi` the same added up over the phrase, `increasing` and `decreasing`
are 1 or 0. Operators, from the loosest: `or`, `and`, `not`, `== != < <= > >=`, `+ -`, `* / %`, unary `-`, `abs( )`,
parentheses. Example: `require sum == 60 and n1 < n2`.

`repeat` and `short` are also BIP39 words: they are the option only when a number follows them at the end of the line.

## Orders

Twelve words have 479 million orders. An `orders` block says what is known about the places of the words that the
pick lines of a rule chose; each option has a weight.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list seen   army van defense carry jealous true garbage claim echo media make crunch
list line   jealous true garbage

orders clues
  free 0.5
    pin 0.8 army@1
    pin 0.5 make@11 crunch@12
  chain 0.2 army>van>defense
  seq 0.1 @seen rot rev
  follow 0.1 @line
  skip 0.1
end

rule mine
  pick all from @seen
  orders clues
end
```

| option | the orders it holds |
|---|---|
| `free w` | any order; its `pin` lines are clues about places |
| `pin p word@N ...` | under a `free`: with probability p (above 0, below 1) the clue is real and the word stands at place N. Several pins on one line are one clue. A pin acts only on words the rule is sure to hold |
| `minpins N` | under a `free`: only the orders with at least N pinned places are searched; the rest is counted as not searched |
| `case w` | under a `free`: a hidden alternative with its own pins (see below) |
| `chain w a>b>c` | these words in this order, anywhere in the phrase; several chains may stand on one line |
| `seq w @list [rot] [rev]` | the order of a list; `rot` adds every rotation, `rev` the same backwards |
| `follow w @list ...` | the words of the phrase that are in one of these lists keep its order; the others are free |
| `together w @list ...` | the same, and they stand next to each other |
| `template w a b ? d ...` | the phrase itself, word by word, `?` where a word is open |
| `skip w` | orders that are left out: the weight is counted, nothing is searched |

Without an `orders` block every order is tried.

The pins of a `free` option are independent switches, and the orders are split by the clues they agree with: the
order where every clue holds is tried first, then those where one fails, and so on; no order is tried twice. The
other options are short cuts through the same orders: a `chain` is tried early because it is small, and the `free`
option still covers every order, so nothing is lost by listing a chain that turns out to be wrong.

**Clues that hold or fail together.** When several pins come from one idea ("the clock gives the places"), write the
idea as a `case`, and its absence as another:

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list seen    army van defense carry jealous true garbage claim echo media make crunch
list reread  army van defense carry jealous true garbage claim echo media make zoo

orders clock
  free 1
    case 0.3
      pin 0.9 army@1
      pin 0.9 van@2
    case 0.7
      pin 0.05 army@1
      pin 0.05 van@2
end
orders clock-believed like clock
  cases 0.8 0.2
end

rule as-seen 1
  pick all from @seen
  orders clock
end
rule read-again 1
  pick all from @reread
  orders clock-believed
end
```

`orders NEW like OLD` copies a block; the lines up to its `end` change the copy: `cases` gives other weights to its
cases, `minpins` another threshold, any option line is added. With other weights alone the copy gives a rule the
units of the original, with other probabilities.

A passphrase line may end with `pins N` (`"moon" 0.01 pins 2`): that passphrase is tried only on the orders of a
`free` option with at least N pinned places (so never in a rule made of patterns).

## Rules made of patterns

For what sets cannot describe. A rule has pick lines or pattern lines, not both, and a rule of patterns takes no
`orders`. The number after the keyword is the weight of the line among the lines of its rule; a phrase of another
length than twelve words needs `words N` before the patterns.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list colours  black blue brown green orange pink silver yellow gold

rule patterns
  phrase 1 army van ? carry @colours ~crunh b* i* t* c* o* n*
  phrase 1 * =1 =1 =1 =1 =1 =1 =1 =1 =1 =1 *
  phrase 1 * +1 +1 +1 +1 +1 +1 +1 +1 +1 +1 +1
  entropy 1 000000000000000000000000????????
  entropy 1 GHGHGHGHGHGHGHGHGHGHGHGHGHGHGHGH
  generator 1 mt19937-high 0-99999
  subsequence 1 "story.txt"
  layers 1 army van / defense carry jealous true / garbage claim echo media make crunch zoo
end
```

| line | the phrases |
|---|---|
| `phrase w SLOT ...` | one slot a word: a word, `@list`, a form (`s*`), `~typo`, `?` or `*` for any word, `=N` the word of slot N, `+K` or `-K` the word K places after or before the word of the slot before it in the list |
| `entropy w HEX` | the phrases BIP39 makes of these entropies: hex digits, `?` any digit, a letter `G`-`Z` any digit, the same wherever the letter stands. 32 digits are twelve words |
| `phrases w "file"` | one phrase per line of a file |
| `entropies w "file"` | one entropy per line, in hex |
| `generator w NAME A-B` | the phrases a weak random generator makes of the numbers A to B (`seedhunt generators` lists them: MT19937 as in the "Milk Sad" flaw, Python's `random`, `java.util.Random`, Microsoft's `rand()`, the hash of a number) |
| `subsequence w [options] TEXT` | the phrases whose words stand, in order, among the words of a text |
| `layers w [must @list] LAYER / LAYER ...` | words taken from groups that follow each other, in any order inside a group |

A `phrase` line is filtered like any candidate (`bip39` keeps the phrases with a valid checksum, `raw` the others).
An `entropy`, `entropies` or `generator` line always gives valid phrases. Files of phrases are read into memory, 24
bytes a phrase.

### Words hidden in a text

`subsequence` is for a phrase hidden in a poem, a letter, a story: its words are words of the text, in the order of
the text, with other words between them. The text is cut at white space, punctuation at the ends of a word is
dropped, and every choice of N of its words of the list is a candidate. Fifty such words give 1.2e11 phrases of
twelve, of which one in sixteen has a valid checksum.

The text is a file, or its **outline** written on the line: the words of the list, `_` for a word that is not of the
list (`_7` for seven of them) and `.` where a sentence ends. `python tools/outline.py TEXT` writes the outline of a
text, so a model can be shared without the text.

One rule on the places may be written before the text; the choices that follow it are counted exactly, so `plan`
knows the cost:

| rule | the places it keeps |
|---|---|
| `step B` | the i-th word of the phrase lies in the i-th run of B words of the text, the runs starting at any word (B from 2 to 32) |
| `gap G` | two words that follow each other in the phrase are at most G words apart in the text |
| `span W` | all the words of the phrase lie within W words of the text that follow each other: a key nobody knows, on a text as long as a note or a page |
| `digits D` | the places, written one after the other, make D digits that can be read back in one way only: a key written as a string of digits |
| `sentences K` | each word comes from one of the K + 1 sentences after the sentence of the word before it (0: one word a sentence) |
| `with K of P P ...` | at least K of the listed places are taken: a key that is almost right |

and, with a rule or alone:

| option | meaning |
|---|---|
| `from P` | the places are counted from the P-th word of the text; the words before it are left out |
| `any 1` | one word of the phrase may be any word of the list, at any place (not with `digits`) |
| `backwards` | the text is read from its last word to its first |

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT

rule in-the-story
  subsequence 3 step 6 "story.txt"
  subsequence 1 any 1 gap 8 such asset _5 trial . _2 load army _ van defense _3 carry jealous . true garbage claim echo media make crunch
end
```

### Groups whose order is known

`layers` is for an order known only by classes: events dated by period, a picture read region by region. What stands
between two `/` is a layer, written as words, `@lists` or both. Every word the phrase takes from a layer stands before
every word it takes from the next; inside a layer the order is free, and a layer may give no word. `must @list` names
words that every phrase holds. A word may stand in one layer only.

### A belief for every place

`table` is for knowledge of the kind "the first word is probably army, the last one make or media, the others
anything":

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
list colours  black blue brown green orange pink silver yellow gold

rule by-place
  table top 5000
    place 1 army 0.7 / van defense 0.2 / rest 0.1
    place 2 van 0.9
    place 3 @colours 0.5 / b* 0.2
    place 4 carry 0.9
    place 5 jealous 0.9
    place 6 true 0.9
    place 7 garbage garage 0.8
    place 8 claim 0.9
    place 9 echo 0.9
    place 10 media 0.9
    place 11 make 0.9
    place 12 make media 0.8
  end
end
```

A place has tiers, separated by `/`: words that share one belief. What a place leaves to 1 goes to `rest`, every word
it does not name; a place without a line is `rest 1`. The places are independent, so a word may stand twice. The
probability of a phrase is the product of the beliefs of its words, and the phrases are tried from the most probable
down: each choice of one tier a place is one line of work, and the `top K` most probable lines are made (default
20000). What the other lines hold is counted as not searched. Here 463 lines fit in the plan and hold 90% of the
belief, 70% of it within the first hour.

If every place keeps a `rest`, the table covers every phrase in principle; in practice it covers the lines that fit
in the plan. A tier of `rest` multiplies a line by two thousand words, so a table pays when most places name theirs;
one whose every line is too large to search is refused. The `passes` and `schemes` lines of the rule come before the
table.

## The size of the plan

`horizon 120d` (or `h`, `y`; days without a letter) is the work the plan may hold: units are taken in order of
probability per second until that much work is planned, and the rest is counted as not searched. The option
`--horizon`, in years, overrides it; without either, half a year.

`earlier PLAN PATHS` says that a plan was searched before with wider paths: units finished then count as done now.

```model
target 1BoatSLRHtKNngkdXEeobR76b53LETtpyT
horizon 30d
plan main m/44'/0'/0'/0/0-2
earlier main m/44'/0'/0'/0/0-9
schemes how
  bip39 main 1
end
use schemes how

rule mine
  phrase 1 army van defense carry jealous true ? claim echo media make ?
end
```

## How the numbers are worked out

- A **unit** is one piece of work: a shell of a rule (or a pattern line), an order option, a passphrase and a scheme.
  Its probability is the product of the shares along the tree, of the shell among the shells of its rule, of the order
  option, of the passphrase and of the scheme. Its time is the candidates it lists plus the seeds it derives.
- Units run by decreasing **probability per second**. That order covers the most probability in any span of time, so
  there is no special plan for a deadline: `plan` says what an hour, a day, a year covers.
- What cannot be searched is never hidden: a `void`, `other`, `unknown`, `skip`, a `minpins`, the lines of a table
  beyond `top`, the units beyond the horizon all keep their share, and `plan` reports the readings, the plan and the
  rest separately.
- Different rules may hold the same phrase; it is then tried once for each. `seedhunt overlap MODEL` measures how
  much of a plan is such double work, and between which rules.
- The share of candidates a `require` line lets through is estimated on a sample: it sizes the units, it does not
  decide what is searched.

## Changing a model without losing the journal

The journal names a unit by a hash of what the unit holds and checks: targets, paths, scheme, passphrase, words,
shell, order. **Not** by its probability. So:

- changing shares, weights, odds, the belief of a pin or the horizon only changes the order of the units: those done
  stay done;
- a new rule, passphrase, scheme or order option (a `chain`, a second `free` with its pins) adds units and keeps the
  others;
- changing a target, a path of a plan, a pick line of a rule, a list it uses or a `require` line gives that rule new
  units, and so does adding, removing or moving a `pin` for the units of its `free` option: the pins of an option
  split its orders together.

So put a new idea in a rule of its own instead of editing an old one, and a new clue about places in a new option of
the `orders` block instead of a new `pin` line under an old `free`.
`seedhunt ids MODEL` prints the id of every unit: compare its output before and after a change (`ids old > a`,
`ids new > b`, then count the common lines) to see what the journal keeps.

## Limits, and what is not supported

A phrase has at most 24 words, a name 47 characters, a passphrase 127 bytes. An `orders` block has at most 16
options, a `free` option 16 `pin` lines of up to 8 pins each and 4 cases, a `schemes` block 12 lines, a rule 24 pick
lines, a place of a table 7 tiers. A model beyond a limit is refused with a message that names it.

Not supported: SLIP-39 shares, LND's aezeed, Electrum's two-factor seeds, brain wallets stretched with scrypt, the
Japanese BIP39 list, Monero and other curves, a range in the middle of a path (write the paths one by one).

## Index of the statements

| statement | where | section |
|---|---|---|
| `target`, `target-file`, `multisig` | top | [What](#what-targets) |
| `wordlist`, `plan`, `schemes`, `passes` | top | [How](#how-word-list-paths-schemes-passphrases) |
| `list`, `let`, `define`, `insert`, `include` | top (`let`, `insert`, `include` anywhere) | [Writing a file](#writing-a-file) |
| `use orders\|passes\|schemes` | top, group | [How](#how-word-list-paths-schemes-passphrases) |
| `group`, `rule`, `void` | top, group | [Which](#which-the-tree) |
| `words`, `pick`, `require` | rule | [Sets of words](#rules-made-of-sets-of-words) |
| `orders`, `free`, `pin`, `case`, `minpins`, `chain`, `seq`, `follow`, `together`, `template`, `skip`, `like`, `cases` | top; `orders NAME` in a rule | [Orders](#orders) |
| `phrase`, `entropy`, `phrases`, `entropies`, `generator`, `subsequence`, `layers`, `table`, `place` | rule | [Patterns](#rules-made-of-patterns) |
| `horizon`, `earlier` | top | [The size of the plan](#the-size-of-the-plan) |
