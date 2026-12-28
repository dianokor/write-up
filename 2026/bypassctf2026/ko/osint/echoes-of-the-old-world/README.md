# BYPASS CTF 2026-27 Quals - [OSINT] Echoes of the Old World

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 250 | 2026-12-27 02:13 KST |

### Description

> *Some places survive the end of the world. Their names rarely do.*
>
> Buried beneath the debris of an abandoned quarantine zone, a weathered photograph was recovered from a survivor's journal. On its reverse, a few words remained legible.
>
> > “I remember the evenings before the sirens, the warmth of those windows, and the quiet familiarity of that street.
> >
> > We never shared a wall, though we shared a neighbour.
> >
> > When they ordered us to evacuate, I left the keys beneath the counter. I thought I'd be back by morning.
> >
> > Years later, someone passing through told me the old sign was gone. A different name now hangs where mine once stood.
> >
> > I never learned what it was.”
>
> The journal ends there. The street, however, still has a story to tell.
>
> **Discover the name that replaced the one left behind.**
>
> **Flag Format:** `BYPASS_CTF{...}`

<br>

### Analysis

첨부는 `somewhere.png` 한 장이다. 전봇대에 붙은 종이에 QR이 있고 그 위는 모자이크로 덮여있다. 뒤에는 `JUBILER` 간판을 단 가게가 보인다. 폴란드어로 보석상이다.

QR은 OpenCV로 바로 읽히지 않았다. 종이가 기둥에 감겨 휘어있어서 세 모서리 네모와 작은 네모의 좌표로 2차식을 맞춰 편 다음 다시 읽어보았다.

```python
import cv2, numpy as np
from PIL import Image

im = Image.open('somewhere.png').convert('L')
g = np.array(im.crop((180,345,300,467)).resize((1200,1220), Image.LANCZOS))

# (QR 칸 좌표, 확대한 그림의 픽셀)
C = [((0,0),(80,97)),((7,0),(290,107)),((0,7),(90,314)),((7,7),(292,318)),
     ((26,0),(893,93)),((33,0),(1090,73)),((26,7),(900,303)),((33,7),(1092,284)),
     ((0,26),(103,900)),((7,26),(303,915)),((0,33),(112,1112)),((7,33),(305,1125)),
     ((26.5,26.5),(917,908)),((3.5,3.5),(187,208)),((29.5,3.5),(995,190)),((3.5,29.5),(204,1012))]

def B(u, v):
    u, v = np.asarray(u,float)/33, np.asarray(v,float)/33
    return np.stack([np.ones_like(u), u, v, u*v, u*u, v*v], -1)

P, Q = np.array([c[0] for c in C]), np.array([c[1] for c in C])
M = np.linalg.lstsq(B(P[:,0], P[:,1]), Q, rcond=None)[0]

t = np.arange(33) + .5
m = (B(*np.meshgrid(t, t)) @ M).astype(np.float32)
s = cv2.remap(cv2.blur(g, (15,15)), m[...,0], m[...,1], cv2.INTER_LINEAR)
q = np.kron(np.pad(s >= 120, 4, constant_values=True), np.ones((10,10))).astype(np.uint8) * 255
print(cv2.QRCodeDetector().detectAndDecode(q)[0])
```

```text
http://845145127.com/316744223127.jpg
```

2012년 Cicada 3301 수수께끼에 쓰인 주소다. [공개 위키](https://github.com/bibanon/bibanon/wiki/Cicada-3301-wiki)에 이 파일이 `Warsaw`로 걸려 있고 포스터좌표 `52.216802, 21.018334`와 주소 `Oleandrów 6`도 적혀 있다.

바르샤바 포스터 사진을 찾아보니 [Cicada 3301을 다룬 글](https://mfadt.parsons.edu/darkdata/2023/pages/articles/joseph.html)에 모자이크가 없는 원본이 있었다. 가려진것은 매미 그림이다.

![첨부 사진](img/w_01_photo.jpg)

구글 거리뷰로 Oleandrów를 열고 날짜를 2011년 7월로 돌려보니 6번지 맞은편 5번지에 같은 보석상이 있다.

![2011년 7월의 Oleandrów 5](img/w_02_2011.jpg)

이제 쪽지를 다시 보았다. 벽은 맞대지 않았는데 이웃은 같다고 한다. 보석상에서 한 집 건너에 있는 가게를 말하는것 같다.

보석상 왼쪽은 가게가 아니라 건물 대문이다. 오른쪽은 무료 청력 검사를 하는 가게이고 그 다음이 남색 틀을 단 건물 맨끝 칸이다.

끝 칸을 연도별로 확인해보니 2020년과 2022년에는 `COASTAL`이었다.

![2022년 7월의 끝 칸](img/w_03_2022.jpg)

2026년 7월에는 창틀이 겨자색으로 바뀌었다. 확대해보니 유리에 다른 이름이 적혀있다.

![2026년 7월의 끝 칸](img/w_04_2026.jpg)

![유리에 적힌 이름](img/w_05_zoom.jpg)

[가게 사이트](https://johnandmary.pl/butiki/)에 나온 주소도 `ul. Oleandrów 5`이다. 지금 걸린 이름은 `JOHN & MARY`가 맞다.

<br>

### 삽질

보석상 칸도 후보로 보았다. `JUBILER` 간판은 없어졌고 지금은 `Rojewscy`이다. 그런데 2020년 유리에는 두 이름이 같이 적혀 있어서 같은 가게로 보이고, 벽과 이웃 이야기와도 맞지 않아 제외했다.

문제에는 표기 규칙이 없다. 간판, 사이트, 구글 지도가 모두 대문자라서 빈칸만 밑줄로 바꿔 제출했는데 오답이었다. 음?

```text
BYPASS_CTF{JOHN_&_MARY}
```

<br>

### Exploit

이름은 확실하니 대소문자가 문제일것 같았다. 첫 글자만 대문자로 두고 다시 제출하니 정답이었다.

거리뷰 화면은 필요한부분만 잘랐고 빨간 상자는 따로 그렸다. 포스터 사진은 전단의 전화번호가 나오지 않게 윗부분을 잘랐다.

flag is

***BYPASS_CTF{John\_&\_Mary}***
