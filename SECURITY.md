# Security

## Reporting a vulnerability

Report it privately, not in a public issue: open **Report a vulnerability** on the
[Security tab](https://github.com/boulayo/seedhunt/security/advisories/new) of this repository. Say what you ran and
what happened; a model or a file that shows the problem helps most. The fix is published with a new release, and the
report is credited unless you ask otherwise.

What counts:

- a model, list, journal or tuning file that makes seedhunt crash, read or write out of bounds, or run code;
- anything that sends a seed phrase, a passphrase or a key anywhere but the terminal and the FOUND file;
- a fast path (processor or graphics card) that gives a wrong address without the self-test noticing: a search would
  pass over the phrase it looks for.

Only the latest release is fixed.

## What seedhunt keeps, and where

- It never uses the network.
- A hit is shown in the terminal and appended to `FOUND.txt` (or the file `--found` names). Nothing else written to
  disk holds a phrase, a passphrase or a key: a journal holds the ids of the units (hashes), how far a unit got and the
  totals of the runs; the tuning file holds measurements of the machine.
- A model of your own may hold words you remember, a passphrase you believe in, your addresses: keep it as private as
  the wallet.

Never put a seed phrase, a private key, a passphrase, a journal of your own search or a model with your own words in an
issue, a pull request or a report. To show a problem, use the example phrase of the recipes or words made up for it.
