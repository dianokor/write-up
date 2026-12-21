# Sherlock'd 2026 Quals - [Forensics] The Photograph at 221 B

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Forensics | 50 | 2026-12-20 14:15 KST |

### Description

> A stranger arrives at 221B Baker Street [...] they set a single photograph on the table, ask that a meeting place be found from it, and vanish into the London fog [...]
>
> Watson, ever the note-taker, insists there is more to the photograph than meets the eye [...]

<br>

### Analysis

JPEG 사진 한 장이다. EXIF부터 봤다.

```
ImageDescription : For those who look closer.
GPS              : 51°31'57.79"N 0°7'37.21"W
```

GPS가 런던 St Pancras 역을 가리킨다. "더 가까이 보라"는 말대로 파일 끝을 보니 JPEG 뒤에 ZIP이 붙어 있었다(오프셋 986302, `watson_note.txt`, ZipCrypto).

<br>

### Solve

ZIP을 잘라내 john과 rockyou로 돌렸다. 비밀번호는 역 이름을 붙여 쓴 `STPANCRAS`였다.

`watson_note.txt`에는 만날 곳이 Eurostar 터미널이고 승강장 번호는 "두 손의 손가락 수"라고 적혀 있었다. 플래그 형식도 `sherlockdgdg{STATION_PLATFORM}`으로 주어졌다. 역 이름은 ZIP 비밀번호 표기와 같게 `STPANCRAS`, 승강장은 10이다.

<br>

### Flag

```
sherlockdgdg{STPANCRAS_10}
```
