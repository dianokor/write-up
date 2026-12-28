# BYPASS CTF 2026-27 Quals - [OSINT] Quarantine Zone Perimeter

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 100 | 2026-12-26 21:30 KST |

### Description

> The picture was taken from outside the wall. Nothing on it says whose wall it is, and the sign that would have told you was cut out of the frame. But the survivors never marked their camps; they marked what stood beside them. Look past the wall, and find the one place nearby that everyone in this city could name.
>
> Flag format: `BYPASS_CTF{CODE}`

<br>

### Analysis

![첨부 사진](img/02.png)

바닥에 `© 2026 Google` 워터마크가 희미하게 보인다. 거리뷰를 캡처한 사진이다.

인도 푸네 Alandi Road의 2026년 3월 거리뷰에서 똑같은 장면을 찾았다.

사람과 오토바이의 위치까지 같다.

시점을 왼쪽으로 돌리니 사진에서 잘린 간판이 나온다. Army Institute of Technology(AIT) 정문이다.

![왼쪽으로 돌린 거리뷰](img/03.png)

<br>

### 삽질

장소는 찾았는데 `CODE`가 무엇인지 알수 없었다.

설명에 담 너머의 누구나 아는 곳이라고 되어 있어 학교가 아니라 그 옆을 찾아야한다고 생각했다.

먼저 푸네 공항 코드 `PNQ`와 `VAPO`를 넣어보았지만 둘 다 오답이었다.

그런데 사진의 방위를 재보니 담 너머로 공항이 들어와서 공항을 쉽게 버리지 못했다.

이웃 시설의 약칭 `CME`, `DRDO`, `VSNL`, 우편번호 `411015`, 역 코드 `PUNE`, 학교 약칭 `AIT`도 전부 오답이었다.

사실 정문 좌표의 Plus Code는 처음 조사할 때 이미 계산해두었다.

그런데 도시 사람 누구나 아는 곳과 맞지 않는다고 보고 Plus Code를 종류째 빼버렸다.

나중에 공항의 Plus Code `HWH5+PH`는 넣어보았지만 오답이었고, 학교는 담 주인이라는 이유로 빼둔 채라 학교 것은 넣어볼 생각을 못했다.

설명을 해석한 것만으로 후보를 지운것이 실수였다.

<br>

### Exploit

운영진에게 받은 답은 이랬다.

> find the exact image then look around you will find the main spot then just put the code of that place

둘러보면 나오는 곳은 정문의 학교다.

구글 지도에서 학교를 열어보니 장소 카드에 코드가 하나 적혀있다. Plus Code다.

![장소 카드의 Plus Code](img/04.png)

정문 좌표로 계산해둔 값은 `JV4F+R9`였는데, 지도 핀은 학교 건물위에 있어 `JV4G+Q2`로 다르다.

도시 이름을 뺀 `JV4G+Q2`가 정답이었고, 제출은 다른 팀원이 했다.

flag is

***BYPASS_CTF{JV4G+Q2}***
