# BYPASS CTF 2026-27 Quals - [Cryptography] The Broken Compass

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-26 14:48 KST |

### Description

> Beyond the quarantine zone, a missing survivor left behind three intercepted transmissions, a shattered stencil, and two compasses that disagree.
>
> His journal is all that remains. Somewhere between the damaged fragments and the distorted signals lies his final message.
>
> Not every direction leads to the truth.

<br>

### Analysis

The attachment is a single HTML file. It holds a journal, 7 stencil pieces and 3 letter grids of 20x20.

![The survivor's journal](img/01.png)

It is a turning grille cipher, where a sheet with holes is turned by 90 degrees four times and the letters showing through the holes are read.

Each piece has marks such as `K7` and `P8` on its edges. Marks that touch must all be the same, and `F` only touches the border.

Instead of fitting them by hand, I pulled the JSON out of the page and ran a backtracking search that places the pieces one at a time from the first empty cell.

```python
def fits(board, r, c, cell):
    s, e, rivet = cell
    if (r, c) in board or bool(rivet) != ((r, c) == (0, 0)): return False
    for d, (dr, dc) in enumerate(DIRS):
        nr, nc = r + dr, c + dc
        if not (0 <= nr < 20 and 0 <= nc < 20):
            if e[d] != 'F': return False         # only F touches the border
        elif e[d] == 'F' or (nr, nc) in board and board[nr, nc][1][(d + 2) % 4] != e[d]: return False
    return True

def assemble(board, left, log):
    if not left: return board, log
    r, c = next((r, c) for r in range(20) for c in range(20) if (r, c) not in board)
    for p in left:
        shape = p['h'], p['w'], {(a['r'], a['c']): (a['s'], a['e'], a.get('mark')) for a in p['cells']}
        for k in range(4):
            h, w, cells = shape
            if r + h <= 20 and c + w <= 20 and all(fits(board, r + i, c + j, v) for (i, j), v in cells.items()):
                got = assemble({**board, **{(r + i, c + j): v for (i, j), v in cells.items()}}, [q for q in left if q is not p], log + [(p['id'], r + 1, c + 1, k * 90)])
                if got: return got
            shape = turn(*shape)
```

The 25 damaged cells are settled by the rules in the journal. Over the four turns every cell has to open exactly once, so if one of the other three cells in the same group is a hole the cell is blocked, and if not it is a hole.

```python
def repair(board):                               # over four turns every cell opens exactly once
    g = {p: v[0] for p, v in board.items()}
    for p in [p for p in g if g[p] == '?']:
        g[p] = 'X' if any(g[rot(*p, k)] == 'O' for k in (1, 2, 3)) else 'O'
    holes = [p for p in g if g[p] == 'O']
    assert len({rot(*p, k) for p in holes for k in range(4)}) == 400 == 4 * len(holes)
    return holes
```

I put the positions I got into the original page, and all 7 pieces fit and the holes came to exactly 100.

![The restored stencil](img/02.png)

<br>

### Rabbit Hole

There are two dials and one of them is false. Reading with MOTH, which goes counterclockwise from the west, shows words, but the chunks are out of order.

It has to be read with WREN, which goes clockwise from the east, for it to start with `CHECK/EMBER-27/` as written in the journal.

![WREN at the top, MOTH at the bottom](img/03.png)

<br>

### Exploit

The first transmission tells how to read the second, and the second tells how to read the third.

```python
# HOLES: the 100 restored holes, path: the order for scanning the grid, rot: where a cell lands after k clockwise turns of 90 degrees
def read(leaf, scan, lifts):
    out = ''
    for k in lifts:
        open_ = {rot(*p, k) for p in HOLES}
        out += ''.join(D['grids'][leaf][r][c] for r, c in path(scan) if (r, c) in open_)
    return out.replace('·', ' ')

print(read(0, 'row-snake-nw', [1, 2, 3, 0]))   # clockwise from the east, horizontal zigzag
print(read(1, 'col-snake-se', [3, 0, 1, 2]))   # start half a turn further, vertical zigzag from the easternmost column
print(read(2, 'spiral-nw', [2, 1, 0, 3]))      # start 90 degrees back and go counterclockwise, spiral from the outside
```

![The second and third transmissions](img/04.png)

`GATE`, `RADIO` and `TUNNEL` are described as false, so drop them and join the other four in north, east, south, west order.

flag is

***BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}***
