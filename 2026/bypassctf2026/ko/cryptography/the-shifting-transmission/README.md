# BYPASS CTF 2026-27 Quals - [Cryptography] The Shifting Transmission

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-27 06:09 KST |

### Description

> After the outbreak, the relay operators abandoned their last communication station.
>
> Ten damaged transmission exposures remain in a recovered recording. Their order has been lost, some orientations are uncertain, and most of their symbols are missing.
>
> The archive preserves one final encrypted transmission. Reassemble the relay's changing key and recover what the survivors were trying to say.
>
> Everything you need is inside the video.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

`The_Shifting_Transmission.avi`에서 780프레임을 뽑아 같은것끼리 묶어보니 서로 다른 화면은 16장뿐이다.

그중 4장에 푸는 규칙과 암호문이 글로 적혀있다.

![규칙과 암호문](img/01.png)

글자가 대부분 지워진 5x5 판은 10장이다.

![판 10장](img/02.png)

글자는 똑바로 서있지만 호박색 점이 왼쪽 아래에 있는 판이 있다.

이 점이 원래 왼쪽 위이므로 칸의 위치만 돌아간것을 알 수 있었다.

점이 없는 판은 네 방향을 모두 넣어봐야한다.

행은 첫 행이 4번, 새 첫 행이 3번 내려가므로 상태는 `12345`부터 `34521`까지 8개로 정해진다.

<br>

### Exploit

10장 중 2장이 손상된 판이므로 45쌍을 하나씩 빼보고, 남은 8장을 상태 8개에 배정했다.

한 글자가 두 자리에 놓이거나 한자리에 두 글자가 오면 버린다.

```python
# P: 화면에서 읽은 판, CT: 암호문
# orients(): 점이 왼쪽 위로 오는 회전만(점이 없으면 4방향) 돌려준다
O = {n: orients(n) for n in P}
order = [0, 1, 2, 3, 4]; STATES = [order[:]]
for n in (4, 3):
    for i in range(n):
        order[i], order[i+1] = order[i+1], order[i]; STATES.append(order[:])

def merge(m, used, st, cells):
    m2, u2 = dict(m), dict(used)
    for ch, (r, c) in cells.items():
        p = (STATES[st][r], c)
        if m2.get(ch, p) != p or u2.get(p, ch) != ch: return None
        m2[ch] = p; u2[p] = ch
    return m2, u2

def search(names, m, used, free, asg):
    if not names:
        yield m, dict(asg); return
    for deg, cells in O[names[0]]:
        for st in free:
            x = merge(m, used, st, cells)
            if x: yield from search(names[1:], *x, free - {st}, asg + [(names[0], (st + 1, deg))])

# 암호화가 아래 1칸, 오른쪽 1칸이므로 반대로 간다. 5글자마다 다음 상태
def decrypt(m):
    inv = {p: ch for ch, p in m.items()}; out = ''
    for i, ch in enumerate(CT):
        o = STATES[i // 5 % 8]
        if ch not in m: out += '?'; continue
        r, c = m[ch]; r = o.index(r)
        out += inv.get((o[(r - 1) % 5], (c - 1) % 5), '?')
    return out
# ...
for bad in combinations(P, 2):
    good = [n for n in P if n not in bad]
    good.sort(key=lambda n: len(O[n]))
    found = list(search(good, {}, {}, frozenset(range(8)), []))
    print('corrupted', bad, '-> solutions', len(found))
    sols += [(bad, *f) for f in found]
# ...
```

![해가 하나 나온 실행](img/03.png)

해가 하나만 나왔고 25글자가 모두 채워졌다.

찾은 판에 10장을 다시대보니 `Q3`와 `B7`만 어느 자리에서도 두 글자가 어긋난다.

![손상된 판 확인](img/04.png)

평문을 `WORD LENGTHS: 5-8-5-8-7-3-4`대로 끊고 소문자로 바꿔 `_`로 이었다.

flag is

***BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}***
