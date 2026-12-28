# BYPASS CTF 2026-27 Quals - [OSINT] Aster Meridian

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 250 | 2026-12-27 02:20 KST |

### Description

> A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

첨부는 `Aster_Meridian.png` 한 장이다.

![문제 그림](img/Aster_Meridian.png)

왼쪽 지도는 96x96칸이고 칸마다 배경색과 글자가 하나씩 있다. 오른쪽에는 11x11칸 판 A~F와 거리표 `SURVEY R2 - 1 BAD`, 맨아래에 `DISPATCH B32 / A-F`가 보인다.

판의 색 무늬를 지도에서 찾고, 번호 순서대로 글자를 읽어 base32로 풀면 될것 같다.

PIL로 열어 `im.info`를 찍어보니 `field-record`라는 글 조각에 격자 좌표와 거리표가 그대로 들어있다. 칸을 자르는 좌표는 이 값을 썼다.

판을 돌리고 뒤집으면서 지도 전체와 비교해보았다. 어느 판이나 121칸 중 118칸이 맞는 자리가 정확히 3곳씩 나왔다. 음?

무늬만으로는 고를 수 없으니 거리표를 써야한다. 여섯 판의 자리 조합 729개마다 좌표 차이의 제곱합을 거리표와 비교했다.

```python
import itertools, json
from collections import Counter
import numpy as np
from PIL import Image

im = Image.open('Aster_Meridian.png')
R = json.loads(im.info['field-record'])
a = np.array(im.convert('RGB'))

def bg(x, y, s, r, c):          # 글자색과 번호표 색을 뺀 칸의 배경색
    k = Counter(map(tuple, a[y+r*s:y+r*s+s, x+c*s:x+c*s+s].reshape(-1, 3).tolist()))
    for t in ((22, 35, 40), (251, 248, 235)):
        k.pop(t, None)
    return next(iter(k))

x, y, s, n = R['atlas']
A = np.array([[bg(x, y, s, r, c) for c in range(n)] for r in range(n)])

cand = []
for x, y, s, m in R['plates']:
    P = np.array([[bg(x, y, s, r, c) for c in range(m)] for r in range(m)])
    cand.append([(r, c) for f in (P, P[:, ::-1]) for k in range(4)
                 for T in [np.rot90(f, k)]
                 for r in range(n-m+1) for c in range(n-m+1)
                 if (A[r:r+m, c:c+m] == T).all(2).sum() >= 100])

def bad(p):
    d = lambda i, j: (p[i][0]-p[j][0])**2 + (p[i][1]-p[j][1])**2
    return [('ABCDEF'[i]+'ABCDEF'[j], v, d(i, j)) for i, j, v in R['range2'] if d(i, j) != v]

best = sorted(itertools.product(*cand), key=lambda p: len(bad(p)))
print(best[0], bad(best[0]))
print(len(bad(best[1])))
```

```text
((16, 2), (58, 44), (72, 44), (72, 2), (30, 58), (58, 72)) [('CD', 1901, 1764)]
4
```

하나만 틀리는 조합은 이것뿐이고 그다음 조합은 4개가 틀린다. 일부러 틀리게 적은 값은 `CD 01901`이고 실제 값은 1764이다.

![빨간 상자가 진짜 자리, 회색 상자가 무늬만 같은 가짜 자리](img/w_01_positions.png)

글자는 모양이 같은 칸끼리 묶으니 딱 32종이 나와서 종류마다 이름을 붙였다. A부터 F까지 번호순서로 읽으면 92글자이다.

```text
IREVGUCBKRBUQLJQGE3DEOKDIMYEGRJQGAYUCNJXHFCDKNJUII4EIRRQGE4EMNKCGVCEIMCGGVDEIOJZG4YDKQKDIFCA
-> DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD
```

<br>

### 삽질

깨끗하게 풀렸지만 플래그 형식이 아니다. 이대로 괄호만 씌워 제출하면 되는지, 단계가 더 남은 것인지 어떻게 봐야하는가..

단색 칸뿐인 그림인데 파일이 754KB나 되는 것도 이상했다. PNG 조각을 처음부터 끝까지 나열해보았다.

```python
import struct
b = open('Aster_Meridian.png', 'rb').read()
o, REC = 8, {}
while o < len(b):
    size, t = struct.unpack('>I4s', b[o:o+8])
    d = b[o+8:o+8+size]
    o += 12 + size
    if t == b'tEXt':
        print(d.decode())
    if t == b'aSTr':
        REC[int.from_bytes(d[:4], 'big')] = d[4:]
print(len(REC))
```

그림 데이터 뒤에 `archive-record`라는 글 조각이 하나 더 있고 `aSTr`이라는 처음 보는 조각이 61개 붙어있다. 처음에 `im.info`에 안 보인 것은 그림 데이터를 읽기 전에 찍었기 때문이다.

```text
"transport":"PNG ancillary aSTr payload: sequence:u32be | ciphertext; inflated UTF-8 HTML. Observations in application/json blocks."
"stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib"
"domain":"AM"
"initial":"recovered dispatch"
"previous":"canonical record answers in printed order, joined by LF, no trailing LF"
"terminal":"UTF-8 flag"
```

앞 기록의 답이 다음 기록의 열쇠가 되는 사슬이다. 첫 열쇠가 방금 얻은 DISPATCH 문자열이고 61번이 플래그이다.

<br>

### Exploit

설명대로 여는함수를 만들었다.

```python
import hashlib, html, json, re, zlib

def rec(n, prev):
    key = hashlib.shake_256(b'AM' + n.to_bytes(4, 'big') + '\n'.join(prev).encode()).digest(len(REC[n]))
    return zlib.decompress(bytes(p ^ q for p, q in zip(REC[n], key))).decode()

def files(h):                   # 기록 안의 퍼즐별 자료
    return [{f['name']: f.get('json', f) for f in json.loads(j)}
            for j in re.findall(r'<script type="application/json">(.*?)</script>', h, re.S)]

h = rec(1, ['DISPATCH-01629CC0CE001A579D554B8DF018F5B5DD0F5FD99705ACAD'])
print(re.findall('<h2>(.*?)</h2>', h))
```

```text
['Interference Spectrum', 'State Bus']
```

기록마다 퍼즐이 두개씩 들어있다. 답이 하나라도 틀리면 다음 기록에서 zlib 오류가 나므로 맞았는지는 바로 알수 있다.

1번의 `State Bus`는 상태, 입력, 출력, 다음 상태가 적힌 표를 보고 출력에서 입력을 되짚는 문제이다.

```python
o = files(h)[1]['observations.json']
T = {(s, out): (inp, nxt) for s, inp, out, nxt in o['probes']}
s, r = 0, ''
for out in o['target']:
    inp, s = T[s, out]
    r += str(inp)
print(hashlib.sha256(r.encode()).hexdigest() == o['answer_sha256'])
```

4번의 `Fragmented Seating`에서는 한 번 막혔다. 열 명을 줄 세우는 문제인데 조건 `before`에 `value: 0`이 붙어 있어서 거짓이라는 뜻으로 읽었더니 5번이 열리지 않았다.

문제 글을 다시 보니 before는 "a strictly earlier than b"라고만 되어있다. value를 무시하고 다시 풀었더니 열렸다.

```python
def seating(S):
    for p in itertools.permutations(range(10)):
        q = dict(zip(S['names'], p))
        ok = {'distance': lambda d, v: abs(d) == v,
              'before':   lambda d, v: d < 0,          # value는 쓰지 않는다
              'parity':   lambda d, v: abs(d) % 2 == v,
              'gap':      lambda d, v: abs(d) >= v}
        if all(ok[c['kind']](q[c['a']] - q[c['b']], c['value']) for c in S['constraints']):
            return ','.join(sorted(q, key=q.get))
```

14번의 `Last Logbook`은 반으로 갈라진 글 조각들을 이어붙이는 문제이다. 시계 차이로 후보를 줄이고 SHA-256이 맞는 짝만 남긴 다음 마지막 기록부터 거꾸로 따라갔다.

```python
def logbook(f):
    H, half, V = f['headers.json'], {}, {}
    for m in ('amber', 'obsidian'):
        off = Counter(c['raw'] - c['trusted'] for c in H['clock_calibration']
                      if c['medium'] == m).most_common(1)[0][0]
        half[m] = [(x['raw_time'] - off, x['fragment']) for x in f[m + '.json']['fragments']]
    for h in H['headers']:
        near = [{x for t, x in half[m] if abs(t - h['time']) <= 2} for m in half]
        for p in map(''.join, itertools.product(*near)):
            s = f"{h['id']}|{h['sequence']}|{h['time']}|{p}|{h['parent']}"
            if hashlib.sha256(s.encode()).hexdigest() == h['digest']:
                V[h['digest']] = (h, p)
    chain, cur = [], H['terminal']
    while cur != H['genesis']:
        chain.append(V[cur])
        cur = V[cur][0]['parent']
    chain.reverse()
    return ','.join(h['id'] for h, _ in chain) + '|' + \
           hashlib.sha256(''.join(p for _, p in chain).encode()).hexdigest()
```

나머지도 같은 식으로 하나씩 풀어 나갔다. 36번까지 풀고 나니 37번부터는 이미 나온 퍼즐이 자료만 바뀌어 다시 나왔다. 앞에서 만든 풀이에 새자료를 넣어 60번까지 돌렸다.

60번의 답 두 개로 61번을 열면 플래그가 나온다.

```python
print(rec(61, answers[60]))     # answers[60]은 60번 기록의 답 두 개
```

지도의 상자는 위치를 보이려고 따로 그렸다.

flag is

***BYPASS_CTF{aster\_meridian\_4736c9080580fed527069271c3a36b3f}***
