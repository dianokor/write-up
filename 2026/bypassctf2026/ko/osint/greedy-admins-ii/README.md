# BYPASS CTF 2026-27 Quals - [OSINT] Greedy Admins? II

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 500 | 2026-12-27 23:39 KST |

### Description

> The admins accept help at the QR below. Giving is optional and non-refundable, and those who help are helped in return.🥹
>
> The admins are in debt, and this time they have stopped pretending otherwise. The year did not pay what it promised, the till came up short, and the ledger bleeds a little more with every page they turn.😝
>
> Help them recover what they lost. A hand that helps is never turned away, whatever that hand happens to carry. Do this, and the keepers of the ledger will not forget it: when the books are balanced, they will help you reach the flag.
>
> The pen-holder wears many faces, and one remembers last year.
>
> Part one gave you something to carry. Do not leave it at the gate.
>
> Flag format: BYPASS_CTF{...}
>
> Jack Sparrow- First Part was just a DEMO , this is the whole movie    : )

<br>

### Analysis

첨부를 열어보니 1편과 같은 QR 그림이고, 파일 이름만 바뀌었다. 송금 주소와 QR 일부는 가렸다.

![첨부 그림](img/01.jpeg)

이번에도 돈은 보내지않고 설명부터 읽어보았다.

펜을 쥔 사람은 얼굴이 여럿이고 그중 하나가 작년을 기억한다고 한다.

끝줄에는 `Jack Sparrow`라는 서명이 있다.

작년 대회 OSINT 문제의 답이 바로 이 출제자의 이름이었다.

공식 인스타의 팔로잉 목록에서 출제자 계정을 찾았고, 같은 사람의 공개 계정 하나가 더 있었다. 계정 이름은 가렸다.

공개 계정의 하이라이트 첫 장은 작년 결선 운영진 명찰 사진이다.

![작년 결선 명찰 사진](img/02.png)

작년을 기억하는 얼굴은 이 계정인것 같다.

그런데 PC 웹에서 몇번을 봐도 코드나 QR이 없어서 그냥 닫았다.

<br>

### 삽질

1편 값을 암호로 넣어 QR 그림에 숨긴 자료가 있는지 찾아보았으나 없었다.

1편 값을 들고오라는 말 같아서 출제자에게 DM으로 건네보았는데 거절당했다.

출제자 이름과 계정 이름에 `@fam`을 붙인 것, 1편에서 뺀 성을 되돌린 것까지 세개를 비롯해 여러번 제출했으나 모두 오답이었다.

결국 유료 힌트를 열어보니 플래그는 출제자의 SNS 안에 숨겨져있다고 한다.

LinkedIn은 댓글까지 모두 펴보았지만 없었고, TryHackMe 소개글에는 `NO FLAG HEREEE !!`라고 적혀있다. 음?

출제자의 다른 계정에 있는 하이라이트 157장도 영상까지 0.5초 간격으로 보았으나 플래그는 없었다.

<br>

### Exploit

휴대폰 인스타 앱으로 아까 그 명찰 사진을 다시 열어보았다.

사진 아래에 작성자 본인이 단 댓글이 있다.

![같은 화면 아래쪽의 작성자 댓글](img/03.png)

PC 웹에는 스토리 댓글이 나오지 않아서 같은 사진을 여러번 보고도 몰랐다.

flag is

***BYPASS_CTF{JA4K_S6A6R0W}***
