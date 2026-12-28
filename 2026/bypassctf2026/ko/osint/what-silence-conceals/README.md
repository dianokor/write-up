# BYPASS CTF 2026-27 Quals - [OSINT] What Silence Conceals

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 100 | 2026-12-26 20:48 KST |

### Description

> Silent streets where shadows remain,  
> The world has forgotten every name.  
> Echoes linger where daylight died,  
> Guarded secrets sleep inside.  
> Hollow walls have tales to tell,  
> In frames where fallen memories dwell.  
> Deeper than what meets the eye,  
> Even the dead have truths to hide.
>
> When hope collapsed and none could thrive,  
> Only one word was left — “SURVIVE”.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

압축을 풀면 `unknown_img.jpeg` 한 장이 나온다. 243x304 크기의 조각상 사진이고 EXIF에 촬영자나 날짜는 없다.

시 여덟 줄의 첫 글자를 이어보니 `STEGHIDE`가 된다. 그러면 마지막 낱말 `SURVIVE`는 암호일것 같다.

![steghide로 꺼낸 숨은 글](img/02.png)

플래그가 아니라 질문이 나왔다. 사진을 찍은 사람, 연도, 나라의 약자를 찾아야한다.

사진 속 유물은 미국 브루클린 미술관의 `Head of a Guardian`이다.

Google Lens와 Yandex로 역검색을 해보니 같은 유물을 찍은 다른 사진만 나오고, TinEye는 0건이다.

구글 지도의 방문자 사진에는 올린 사람과 날짜가 같이 나온다. 브루클린 미술관의 사진 목록을 내리면서 한 장씩 첨부와 유사도를 재보았다.

318번째 사진이 0.99이고 그 다음은 0.66이다.

![왼쪽이 첨부, 오른쪽이 지도 사진](img/03.png)

같은 사진이 맞다. 올린 사람과 날짜도 보인다.

![구글 지도의 표기](img/04.png)

<br>

### 삽질

화면에 나온 이름과 연도에 `USA`를 붙여서 제출했는데 오답이었다. 음?

사진은 확실하니 표기가 문제라고 보고 나라 약자, 대소문자, 이름 붙여쓰기를 바꿔보았다.

```text
BYPASS_CTF{이름_성_2023_USA}
BYPASS_CTF{이름_성_2023_US}
BYPASS_CTF{이름_성_2023_Usa}
BYPASS_CTF{이름성_2023_USA}
BYPASS_CTF{이름성_2023_Usa}
BYPASS_CTF{이름 성_2023_USA}
BYPASS_CTF{이름성_2023_US}
```

전부 오답이다. 연도는 지도에 `Dec 2023`이라고 적혀있어서 일곱 개 모두 그대로 두었다.

<br>

### Exploit

남은 단서는 첨부의 크기였다. 243x304는 어디서 나온 크기인가..

지도 사진의 주소 끝을 `=w243-h304-n-k-no`로 바꿔서 받아보니 첨부와 크기가 같고, 아래 `ncc`로 잰 상관이 0.99973이다.

```python
import numpy as np
# ...
def gray(im): return np.asarray(im.convert('L'),float)
def ncc(a,b):
    a=a-a.mean();b=b-b.mean();return float((a*b).sum()/np.sqrt((a*a).sum()*(b*b).sum()))
```

지도 화면은 `w203-h270`이나 `w224-h298` 같은 다른 크기를 쓴다. 243x304를 쓰는 화면은 구글 검색에 있었다.

`Brooklyn Museum`을 검색해서 사진 창을 열고 `Head of a Guardian` 묶음을 누르면, 격자에 같은 사진이 `w243-h304-n-k-no-nu`로 들어있다.

![구글 검색의 사진 창](img/05.png)

출제자가 이 창에서 사진을 저장한것 같다. 여기서 사진을 누르면 `Dec 2023`은 없고 `2 years ago`만 나온다.

![사진 창의 날짜 표기](img/06.png)

이 창만 보고 연도를 적었다면 2026에서 2를 뺀 2024일 것이다. 나라는 가장 흔한 세 글자 `USA`로 두고 연도만 바꿔서 제출하니 정답이었다.

사진을 올린 사람의 이름과 프로필 사진, 관람객의 머리는 가렸다.

flag is

***BYPASS_CTF{이름_성_2024_USA}***
