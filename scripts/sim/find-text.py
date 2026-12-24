#!/usr/bin/env python3
"""Is WORD on a text console in this screenshot? Usage: find-text.py [--anywhere] WORD SHOT.ppm

Needs no font: it looks for a run of 8x16 cells that are equal exactly where
the letters of WORD are ("passphrase": 1st = 5th, 2nd = 8th, 3rd = 4th = 9th).
Only useful for words that repeat letters. With --anywhere the text need not be
on a console's grid, but must be in the top quarter.
"""
import re, sys

anywhere = sys.argv[1] == '--anywhere'
word, path = sys.argv[1 + anywhere:]
data = open(path, 'rb').read()
m = re.match(rb'P6\s+(\d+)\s+(\d+)\s+255\s', data)
w, h = int(m[1]), int(m[2])
px = data[m.end():]
want = [word.index(c) for c in word]
if anywhere:
    first = next((i, j) for j in range(len(word)) for i in range(j) if word[i] == word[j] != ' ')
    for y in range(h // 4):
        rows = [px[(y + i) * w * 3:(y + i + 1) * w * 3] for i in range(16)]
        for x in range(w - 8 * len(word)):
            cell = lambda i: b''.join(r[(x + i * 8) * 3:(x + i * 8 + 8) * 3] for r in rows)
            a, b = first
            r = rows[8]
            if r[(x + a * 8) * 3:(x + a * 8 + 8) * 3] != r[(x + b * 8) * 3:(x + b * 8 + 8) * 3]: continue
            run = [cell(i) for i in range(len(word))]
            if [run.index(c) for c in run] == want and all(len(set(c)) > 1 or l == ' ' for c, l in zip(run, word)):
                print(f'FOUND {word} at {x},{y}')
                sys.exit(0)
    print(f'{word} is not on the screen')
    sys.exit(1)
for y in range(0, h - 15, 16):
    row = [px[(y + i) * w * 3:(y + i + 1) * w * 3] for i in range(16)]
    cells = [b''.join(r[x * 24:x * 24 + 24] for r in row) for x in range(w // 8)]
    for x in range(len(cells) - len(word)):
        run = cells[x:x + len(word)]
        if [run.index(c) for c in run] == want and all(len(set(c)) > 1 for c in run):
            print(f'FOUND {word} at column {x}, line {y // 16}')
            sys.exit(0)
print(f'{word} is not on the screen')
sys.exit(1)
