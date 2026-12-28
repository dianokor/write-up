# BYPASS CTF 2026-27 Quals - [Miscellaneous] Free Bonussssss

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 09:09 KST |

### Description

> FOLLOW FOR FLAG
>
> Don't just follow us. Explore us too !

<br>

### Analysis

첨부도 접속 주소도 없고 처음에는 `FOLLOW FOR FLAG` 한 줄뿐이었다.

둘째 줄은 대회 중에 덧붙었다.

팔로우만 하지 말고 둘러보라고 하니 공식 인스타그램 어딘가에 플래그가 있을것 같다.

<br>

### 삽질

스토리는 열면 상대에게 조회 기록이 남아서 기록이 안 남는 곳부터 훑었다.

공식 계정은 게시물 31개의 대체 글을 보고, 올해 글 5개는 본문과 화면에 보이는 댓글까지 읽었다.

동아리 계정의 소개글과 최근 게시물 목록, linktr.ee, Unstop 대회 페이지도 봤다.

대회 사이트 첫 화면과 `/team`, `/user`의 HTML까지 뒤졌지만 플래그 모양 글자는 없었다.

어떻게 접근해야 하는가..

<br>

### Exploit

남은것은 스토리라서 결국 공식 계정의 스토리를 열었다.

다섯번째 스토리가 대회 사이트를 찍은 56.8초짜리 영상이고 구석에 `Don't Skipppp`라고 적혀있다.

38초에 이 문제를 누르고 47초부터 50초까지 입력칸에 플래그가 그대로 나온다.

글자가 작아서 50초 장면을 확대했다.

![50초 장면의 입력칸을 확대한 화면](img/05_flag_crop.jpg)

숫자 0인지 영문 O인지 헷갈려서 바로 위 `FOLLOW FOR FLAG`의 O와 비교했다.

플래그 쪽이 두 자리 모두 폭이 좁으므로 숫자 0이고, `u`만 소문자이다.

53초에는 그 플래그가 정답 처리되는 장면까지 나온다.

![53초 장면](img/04_story_accepted.png)

읽은 그대로 제출하니 정답이었다.

![제출 결과](img/03_accepted.jpg)

flag is

***BYPASS_CTF{F0LL0W_GuYS}***
