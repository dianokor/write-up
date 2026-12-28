# BYPASS CTF 2026-27 Quals - [Cryptography] The Broken Compass

| 분야 | 점수 | 풀이 |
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

첨부는 HTML 하나다. 일지, 스텐실 조각 7개, 20x20 글자판 3장이 들어있다.

![생존자의 일지](img/01.png)

구멍 뚫린 판을 90도씩 네 번 돌려가며 구멍에 보이는 글자를 읽는 turning grille 암호다.

조각마다 변에 `K7`, `P8`같은 표시가 있다. 맞닿는 표시가 전부 같아야 하고 `F`는 테두리에만 닿는다.

손으로 맞추는 대신 페이지 속 JSON을 꺼내서 빈칸부터 조각을 하나씩 넣어보는 백트래킹을 돌렸다.

```python
def fits(board, r, c, cell):
    s, e, rivet = cell
    if (r, c) in board or bool(rivet) != ((r, c) == (0, 0)): return False
    for d, (dr, dc) in enumerate(DIRS):
        nr, nc = r + dr, c + dc
        if not (0 <= nr < 20 and 0 <= nc < 20):
            if e[d] != 'F': return False         # 테두리에는 F만 닿는다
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

망가진 칸 25개는 일지의 규칙으로 정해진다. 네 번 돌리는 동안 모든 칸이 정확히 한번씩 열려야 하니, 같은 묶음의 다른 세 칸에 구멍이 있으면 막힌 칸이고 없으면 구멍이다.

```python
def repair(board):                               # 네 번 돌리면 모든 칸이 정확히 한 번씩 열린다
    g = {p: v[0] for p, v in board.items()}
    for p in [p for p in g if g[p] == '?']:
        g[p] = 'X' if any(g[rot(*p, k)] == 'O' for k in (1, 2, 3)) else 'O'
    holes = [p for p in g if g[p] == 'O']
    assert len({rot(*p, k) for p in holes for k in range(4)}) == 400 == 4 * len(holes)
    return holes
```

구한 자리를 원래 페이지에 넣어보니 조각 7개가 모두 맞고 구멍도 100개로 떨어진다.

![복원한 스텐실](img/02.png)

<br>

### 삽질

다이얼이 두 개인데 하나는 거짓이다. 서쪽부터 반시계로 도는 MOTH로 읽으면 단어는 보이는데 토막의 순서가 어긋난다.

동쪽부터 시계로 도는 WREN으로 읽어야 일지에 적힌 `CHECK/EMBER-27/`로 시작한다.

![위가 WREN, 아래가 MOTH](img/03.png)

<br>

### Exploit

첫 전문이 둘째 전문을 읽는 법을, 둘째 전문이 셋째 전문을 읽는 법을 알려준다.

```python
# HOLES: 복원한 구멍 100개, path: 글자판을 훑는 순서, rot: 칸을 시계 방향으로 90도씩 k번 돌린 자리
def read(leaf, scan, lifts):
    out = ''
    for k in lifts:
        open_ = {rot(*p, k) for p in HOLES}
        out += ''.join(D['grids'][leaf][r][c] for r, c in path(scan) if (r, c) in open_)
    return out.replace('·', ' ')

print(read(0, 'row-snake-nw', [1, 2, 3, 0]))   # 동쪽부터 시계 방향, 가로 지그재그
print(read(1, 'col-snake-se', [3, 0, 1, 2]))   # 반 바퀴 더 돌려 시작, 동쪽 끝 열부터 세로 지그재그
print(read(2, 'spiral-nw', [2, 1, 0, 3]))      # 90도 되돌려 시작하고 반시계 방향, 바깥부터 나선
```

![둘째, 셋째 전문](img/04.png)

`GATE`, `RADIO`, `TUNNEL`은 가짜라고 적혀있으니 버리고, 나머지 네 개를 북동남서 순서로 이으면 된다.

flag is

***BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}***
