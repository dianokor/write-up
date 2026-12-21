# Sherlock'd 2026 Quals - [Computer Vision] The Visual Labyrinth

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Computer Vision | 100 | 2026-12-20 22:09 KST |

### Description

> Moriarty's vault conceals its evidence in images. Recover the gateway key, then pick the genuine records out of a shifting archive of decoys.
>
> Open the Visual Labyrinth terminal (https://sherlockd.gdgrvce.club/visual-labyrinth/). Download the evidence from your session and work on it locally. The terminal reveals the flag to submit on CTFd when you unlock the vault.

<br>

### Analysis

웹 터미널에서 증거 이미지를 내려받아 로컬에서 분석하는 문제다. 두 단계로 돼 있다. 이미지에서 관문 키를 복원하는 단계와, 계속 바뀌는 미끼 아카이브에서 진짜 기록을 골라내는 단계다.

이 문제는 풀이 기록이 거의 남지 않아서 아는 만큼만 적는다.

<br>

### Solve

1. 터미널에서 받은 증거 이미지에서 관문 키를 복원해 터미널에 넣었다.
2. 설명대로 바뀌는 미끼 아카이브에서 진짜 기록을 골라 vault를 열었다. 이미지 내용을 대조해 고른 듯.
3. vault를 열면 터미널이 `sherlockdgdg{...}` 꼴의 내부 답도 보여 준다. 이건 CTFd 플래그가 아니었다. 같은 화면의 CTFd 제출용 플래그 요소에 `sherlockd{...}gdg` 형식의 값이 따로 있었고, 그게 정답이었다.

<br>

### Flag

```
sherlockd{v1su4l_l4byr1nth_cf0ee8c13633649cee02}gdg
```
