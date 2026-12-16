#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
"""The geometric reading orders of blm.model, from the places of the words in the picture (word_locations.tsv).

    python make_lists.py            print the `list geo_...` lines
    python make_lists.py --check    compare them with the ones in blm.model

Each list holds the located words in one order of reading: left to right, top to bottom, along a diagonal, in rows
or columns, in rows read to and fro, around the hub of the dial like its hours, by distance from the hub, around the
seal and around the centre of the picture."""
import math
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
WIDTH, HEIGHT = 1600, 1200                   # the picture, in pixels
HUB, SEAL, CENTRE = (472.4, 939.4), (648, 946), (800, 600)
TWELVE = -163.3                              # the direction of the 12 seen from the hub, in degrees on the screen

loc = {}
for line in (HERE / "word_locations.tsv").read_text(encoding="utf-8").splitlines():
    if line.strip() and not line.startswith("#"):
        word, x, y = line.split("\t")[:3]
        loc[word] = (float(x), float(y))


def row(w, rows): return int(loc[w][1] / (HEIGHT / rows))
def column(w, columns): return int(loc[w][0] / (WIDTH / columns))
def angle(w, centre, start=0.0): return (math.degrees(math.atan2(loc[w][1] - centre[1], loc[w][0] - centre[0])) - start) % 360


ORDERS = {
    "geo_dial": lambda w: angle(w, HUB, TWELVE),
    "geo_x": lambda w: loc[w][0],
    "geo_y": lambda w: loc[w][1],
    "geo_diag": lambda w: loc[w][0] + loc[w][1],
    "geo_anti": lambda w: loc[w][0] - loc[w][1],
    "geo_rows3": lambda w: (row(w, 3), loc[w][0]),
    "geo_rows4": lambda w: (row(w, 4), loc[w][0]),
    "geo_rows6": lambda w: (row(w, 6), loc[w][0]),
    "geo_cols4": lambda w: (column(w, 4), loc[w][1]),
    "geo_snake4": lambda w: (row(w, 4), loc[w][0] * (1 if row(w, 4) % 2 == 0 else -1)),
    "geo_hub": lambda w: math.hypot(loc[w][0] - HUB[0], loc[w][1] - HUB[1]),
    "geo_seal": lambda w: angle(w, SEAL),
    "geo_centre": lambda w: angle(w, CENTRE),
}
lines = [f"list {name} {' '.join(sorted(sorted(loc), key=key))}" for name, key in ORDERS.items()]
if "--check" in sys.argv[1:]:
    model = (HERE / "blm.model").read_text(encoding="utf-8").splitlines()
    wrong = [ln.split()[1] for ln in lines if ln not in model]
    sys.exit(f"not as in blm.model: {', '.join(wrong)}" if wrong else print(f"{len(lines)} lists, as in blm.model"))
print("\n".join(lines))
