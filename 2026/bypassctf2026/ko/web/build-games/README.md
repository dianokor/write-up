# BYPASS CTF 2026-27 Quals - [Web] Build Games

| 분야 | 점수 | 풀이 |
|---|---|---|
| Web | 100 | 2026-12-27 23:02 KST |

### Description

> 🎮 **Build Games** is our brand-new browser arcade — sign in, climb the leaderboard, and play.
>
> Demo account: `priya` / `priya123`

<br>

### Analysis

문제에서 준 계정으로 로그인해보니 게임 목록과 점수 입력칸, 순위표가 보인다.

순위표의 이름에는 `/player/번호`로 가는 링크가 걸려 있는데 `BuildGamesStaff`만 링크가 없고 `private`이라고 적혀있다.

```html
BuildGamesStaff <span class="pill">private</span></td>
<a href="/player/8">priya</a> <span class="pill">you</span></td>
```

나머지 15명의 번호는 2부터 16까지이고 1번만 빠져 있다.

내 카드인 `/player/8`을 열어보니 맨아래에 `Private vault` 칸이 있다.

링크만 숨긴 것이라면 1번 카드도 주소로 바로 열 수 있을것 같다.

<br>

### Exploit

priya로 로그인한 채 주소의 번호를 1로 바꿔보았다.

```
http://<server>:8081/player/1
```

서버가 카드 주인을 확인하지 않아서 스태프의 vault가 그대로 열렸다.

![priya 세션으로 연 1번 카드](img/02.png)

flag is

***BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}***
