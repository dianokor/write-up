# Sherlock'd 2026 Quals - [Reverse Engineering] Deleted But Not Gone

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Reverse Engineering | 50 | 2026-12-20 14:11 KST |

### Description

> Watson built a little casebook for the Baker Street Irregulars and swears there's nothing to hide. "I checked every file myself," he says.
> Every file, yes. He never was one for history.
> https://github.com/jacklachan/baker-street-casebook

<br>

### Analysis

제목과 "history"에서 git 히스토리 문제라는 게 보였다. 시도 횟수가 2번으로 제한돼 있어서 미끼를 확실히 걸러야 했다.

저장소를 mirror로 클론했다. ref는 main 하나, 객체 46개가 전부 도달 가능했고 태그, PR, 포크는 없었다. 숨은 ref나 고아 객체를 찾는 문제는 아니었다.

```bash
git clone --mirror https://github.com/jacklachan/baker-street-casebook
```

<br>

### Solve

현재 파일과 히스토리에 플래그 모양 문자열이 여러 개 있었다. 전부 미끼였다.

- flag.txt: `st0p_gr3pp1ng_st4rt_d1gg1ng` ("You really thought...")
- notes/clues.md: `h1dd3n_1n_pl41n_s1ght` ("Probably nonsense")
- 테스트 코드: `4lw4ys_ch3ck_th3_t3sts` ("NOT the flag")
- routes 주석: `th3_bu7l3r_d1d_1t`
- README 주석: `w3lc0m3_t0_th3_c4s3b00k`

진짜는 커밋 diff에 있었다. Watson이 올린 efdbbd8 "debug: add temp token" 커밋이 config/debug.py에 DEBUG_TOKEN을 추가했고, 그 값이 플래그였다. 바로 다음 커밋 74c065b에서 파일이 지워졌다. 제목과도, flag.txt 미끼가 흘린 "committing things he later regrets"와도 맞는다.

<br>

### Flag

```
sherlockdgdg{d3l3t3d_bu7_n0t_g0n3}
```
