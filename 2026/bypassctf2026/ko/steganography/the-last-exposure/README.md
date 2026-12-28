# BYPASS CTF 2026-27 Quals - [Steganography] The Last Exposure

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 100 | 2026-12-26 15:26 KST |

### Description

> Long after the infected breached the quarantine zone, Camera 07 was still recording.
>
> Forty seconds of footage survived the collapse. An empty corridor, flickering lights, and a silence broken only by the failing recorder.
>
> The archived transmission is fragmented, corrupted, and contaminated with false records. Somewhere within the footage, the original message remains intact.
>
> **The camera never blinked. But something between its memories changed.**
>
> Recover the authentic transmission.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

압축을 풀면 `footage.avi`가 나온다. 무압축 흑백 영상이고 960프레임이다.

영상의 앞뒤에 안내 화면이 한 장씩 있다.

![앞뒤 안내 화면](img/01.png)

`SAME CAP-ID = SAME EXPOSURE`라는 문구가 보인다.

자막의 CAP 번호를 확인해보니 순서대로 늘어나다가 가끔 앞의 번호가 다시 나온다.

![CAP 번호가 같은 두 프레임](img/02.png)

이런 쌍이 20개 있고, 두 장을 빼보니 밝기가 4만큼 다른 픽셀만 남는다.

![20쌍의 차이](img/03.png)

차이가 글자로 나온다. 조각마다 순번과 앞뒤 태그가 붙어있다.

<br>

### 삽질

`PREV`와 `NEXT`가 맞는 조각을 이어보니 `BYPASS_CTF{`로 시작해 `}`로 끝나는 문장이 3개나 나왔다.

셋 다 태그 계산까지 맞아서 이것만으로는 고를수 없다.

<br>

### Exploit

마지막 화면의 `EXPECTED END TAG: 61c61436`으로 끝나는 사슬만 남기면 될 것 같다.

```python
# 1) 같은 CAP 번호 프레임의 차이를 그림으로 뽑는다  2) 그림에서 읽은 조각을 태그 사슬로 검증한다
import collections, hashlib, sys
import numpy as np
from PIL import Image
d = np.fromfile(sys.argv[1], np.uint8)
f = np.stack([d[0x4e8 + i*129608:][:129600].reshape(270, 480)[::-1] for i in range(960)])
g = collections.defaultdict(list)
for i in range(72, 900):                      # 앞뒤 안내 화면은 뺀다
    g[f[i][242:268, 60:190].tobytes()].append(i)
pairs = sorted(v for v in g.values() if len(v) == 2)
print('같은 CAP 번호를 쓰는 프레임', len(pairs), '쌍')
im = [((f[a][24:200, :430] != f[b][24:200, :430])*255).astype('uint8') for a, b in pairs]
Image.fromarray(np.vstack([np.hstack(im[j:j+4]) for j in range(0, 20, 4)])).save('work/diff.png')

# diff.png 에서 읽은 값: 순번 PREV NEXT DATA
rec = [r.split() for r in '''03 616aaf03 f939324b n0_s1gn4l_
03 84437af6 8238ab5a n3v3r_
# ...
05 92f3b4e7 a769b943 }'''.splitlines()]
tag = lambda p, n, s: hashlib.sha256(f'{p}|{n}|{s}'.encode()).hexdigest()[:8]
for n, p, x, s in rec:
    print(n, p, x, s.ljust(12), 'ok' if tag(p, n, s) == x else 'BAD ' + tag(p, n, s))
def walk(t, k, s):
    if k == 6:
        print('끝 태그', t, '일치' if t == '61c61436' else '불일치', s)
    for n, p, x, y in rec:
        if int(n) == k and p == t and tag(p, n, y) == x: walk(x, k + 1, s + y)
walk('9f07be62', 1, '')
```

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}***
