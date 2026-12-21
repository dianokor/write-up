# Sherlock'd 2026 Quals - [OSINT] sanity check

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 100 | 2026-12-20 17:52 KST |

### Description

> Flag format: sherlockd{...}gdg

<br>

### Analysis

설명이 사실상 없는 몸풀기 문제다. Insanity Check 단서를 찾느라 대회 공개 페이지(`/`, `/rules`, `/login`, `/register`, `robots.txt` 등)의 HTML을 하나씩 열어 봤다.

<br>

### Solve

`/rules` 페이지 소스의 `hidden` div 안에 div 7개가 중첩돼 있고, 가장 안쪽에 HTML 주석으로 플래그가 들어 있었다. 화면에는 아무것도 안 보이고 소스 보기로만 보인다.

처음엔 이 값을 [Insanity Check](../insanity-check/)의 답으로 생각하고 넣었다가 틀렸다. 같은 시각에 새로 올라온 이 문제에 넣으니 정답이었다.

<br>

### Flag

```
sherlockd{rules_source_sanity_check}gdg
```
