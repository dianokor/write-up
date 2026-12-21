# Sherlock'd 2026 Quals - [Web Exploitation] The Game is A Foot !

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Web Exploitation | 50 | 2026-12-20 22:06 KST |

### Description

> The Yard's new Casebook Portal was thrown together in a hurry, and it shows. Four officers each hold a quarter of the passphrase to the evidence vault, and every one of them has been careless with their share.
>
> Poke around the site. Recover all four pieces and assemble the vault passphrase.

<br>

### Analysis

`/game/` 아래의 간단한 Casebook 포털이다. 경찰관 넷이 흘린 암호 조각을 모으라는 문제라서 웹 기초 취약점 네 개를 하나씩 찾는 구성인 듯.

<br>

### Solve

1. `/game/`에 들어가면 `casebook_ref` 쿠키가 붙는다. base64를 풀면 첫 조각 `th3_g4m3`.
2. `robots.txt`가 `/game/field-notes/mycroft-memo.txt`를 숨기고 있었다. 두 번째 조각 `1s_4f00t`.
3. `/game/portal` 로그인 폼이 SQLi에 뚫린다. 세 번째 조각 `4t_b4k3r`.

```
username=admin' OR '1'='1' --
```

4. 사건 문서가 `/game/case/<id>`로 열리는데 권한 검사가 없다(IDOR). 봉인된 `/game/case/3` 문서 여백 메모에 네 번째 조각 `str33t`가 있었다.

금고 엔드포인트를 찾으려고 `vault`, `flag`, `unlock` 같은 경로를 두드려 봤지만 전부 404였다. 조각 넷을 이은 passphrase가 곧 플래그였다.

<br>

### Flag

```
sherlockdgdg{th3_g4m3_1s_4f00t_4t_b4k3r_str33t}
```
