# BYPASS CTF 2026-27 Quals - [OSINT] Left Behind

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 250 | 2026-12-26 19:33 KST |

### Description

> You are standing on the wrong road. The name on that board is a doorway, not a destination, and the door is shut. But doors open for those who know which last letter to change.
>
> Where the new name leads, travellers once knew the place by another name, short and rustic, spoken by grandfathers who never saw the new sign. Someone with a stamp and a signature decided it should no longer be called that and changed
>
> Flag format: BYPASS_CTF{oldname_DDMMYYYY}
>
> Don't forget the state where the organising club is based.

<br>

### Analysis

![문제 사진](img/01.png)

간판 이야기가 나오는데 사진에는 간판이 없다. 음?

구글 지도에 올라온 사진과 대조해보니 인도 푸네의 Dighi Hills였다. 주최 동아리 ISDF가 있는 학교의 주소도 Dighi Hills다.

문제에서 마지막 글자를 바꾸라고 했으니 `Dighi`는 `Digha`가 된다.

Digha라는 지명은 인도 여러 주에 있는데, 동아리가 있는 주를 잊지 말라고 했으니 마하라슈트라의 Digha로 좁혀진다.

이곳에 Digha Gaon 역이 있고 옛 이름이 `Dighe`다.

<br>

### 삽질

이름은 금방 나왔는데 날짜 후보가 여러개였다.

뉴스에는 주정부가 2023년 8월 31일에 새 이름을 승인했다고 나온다. `dighe_31082023`을 넣어보았으나 오답이었다.

공문에서 찾은 2024년 1월 8일로 `dighe_08012024`를 넣어도 오답이라 이름부터 다시 의심했다.

작년 같은 대회의 정답이 대문자로 시작했던 것을 보고 `Dighe_31082023`도 넣어보았지만 역시 오답이었다.

<br>

### Exploit

8월 31일은 승인이고, 이름을 실제로 바꾼 문서는 따로 있다.

중앙철도 공문(ARN No. 2 of 2024)을 보면 마하라슈트라 주정부의 고시가 역 이름을 바꿨다고 적혀있다.

![중앙철도 공문](img/02-masked.png)

공문 뒤에 붙은 고시 원문에는 날짜 `08 January, 2024`와 옛 이름 `DIGHE`, 담당자의 서명이 있다. 문제에서 말한 서명이 이것인것 같다. 그림에서는 이름과 서명을 가렸다.

![주정부 고시 원문](img/03-masked.png)

첫 글자를 대문자로 바꾸고 이 날짜를 넣으니 정답이었다.

flag is

***BYPASS_CTF{Dighe_08012024}***
