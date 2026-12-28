# BYPASS CTF 2026-27 Quals - [OSINT] The Forgotten Supply Cache

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 150 | 2026-12-26 15:14 KST |

### Description

> Before the city fell, a group of survivors marked a supply cache hidden inside a storefront.
>
> The only surviving record is this surveillance frame. Unfortunately, the name of the reference store has been obscured.
>
> The supplies weren't hidden there, but directly across the street.
>
> Identify the store facing the obscured storefront.
>
> **Flag format:** `BYPASS_CTF{store_name}`
>
> Use lowercase letters and replace spaces with underscores.

<br>

### Analysis

첨부는 거리뷰 화면 한 장이고 상점 간판 하나가 모자이크로 가려져있다.

![문제 첨부 사진](img/01.png)

NYPD 차량이 있으니 뉴욕이고 가려진 상점 왼쪽으로 PRET 매장과 지하철 입구가 보인다.

가려진 상점의 길 건너 맞은편 상점을 찾아야한다.

<br>

### 삽질

사진 메타데이터에는 Canva 제작 정보만 있고 위치는 없었다.

PRET는 체인이라 뉴욕 매장 주소 목록을 놓고 거리뷰로 하나씩 대조해보았다.

60 Broad St, 1200 6th Ave, 319 Broadway 등 9곳은 매장 앞까지 봤는데 사진과 달랐다.

나머지는 근처 화면만 봤거나 열어보지 못했고, 26일에는 위치를 못찾고 끝났다.

<br>

### Exploit

위치는 다른 팀원이 찾았다.

마찬가지로 PRET 매장을 거리뷰로 대조했는데, 100 Church St 매장이 금속 기둥, 흰 패널, 창 배열까지 사진과 같았다고 한다.

모퉁이를 돌아 Park Place로 들어가니 경찰차 번호 4015와 `TWO WAY TRAFFIC AHEAD` 표지판까지 같은 화면이 나왔다고 한다.

받은 좌표 `40.7134096,-74.0095804`를 열어보니 44 Park Place이고 가려진 간판은 SALAD BOX였다.

![가려진 간판은 SALAD BOX](img/02.jpg)

같은 자리에서 뒤로 돌면 맞은편에 The UPS Store, 간판 없는 설비문, 7-Eleven이 차례로 있다.

![같은 자리에서 본 맞은편](img/03.jpg)

음? 화면 가운데가 설비문이라 눈으로는 어느쪽이 맞은편인지 애매하다.

팀원이 거리뷰 두 지점의 각도로 어림해보니 SALAD BOX 출입문은 카메라에서 동쪽 3.2m이고 7-Eleven 간판은 동쪽 1.3m부터 이어져 출입문과 마주본다.

UPS Store는 서쪽 5.4m에서 끝나 SALAD BOX와 겹치지 않는다.

남은 것은 표기다.

규칙에는 소문자로 쓰고 공백을 밑줄로 바꾸라는 말만 있고 하이픈 이야기는 없다.

먼저 낸 세 번은 오답이었고(무엇을 냈는지는 기록에 없다), 하이픈 자리도 밑줄로 바꾼 소문자 `7_eleven`이 정답이었다.

flag is

***BYPASS_CTF{7_eleven}***
