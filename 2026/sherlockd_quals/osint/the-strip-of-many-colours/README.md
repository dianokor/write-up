# Sherlock'd 2026 Quals - [OSINT] The Strip of Many Colours

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 50 | 2026-12-20 18:30 KST |

### Description

> A parcel arrives at Baker Street holding a single strip of coloured lines and no note. "Each stripe is one moment of a film, squeezed into one line of colour," says Holmes. [...]
>
> Identify the movie. Flag format: sherlockdgdg{full_movie_title}, all lowercase, with underscores instead of spaces

<br>

### Analysis

`movie.png`는 6530x500 무비 바코드다. 세로 500줄이 모두 같아서 실제 데이터는 RGB 6530개짜리 1차원 배열이다. 숨은 텍스트, 꼬리 데이터, 비트평면은 다 비어 있었다.

pHYs 값과 IDAT가 정확히 4096바이트씩 끊긴 모양이 ffmpeg PNG 인코더의 흔적이다. 역이미지 검색으로는 같은 그림이 나오지 않았다. 출제자가 영화에서 직접 뽑은 듯.

1열을 1초로 보면 길이 6530초, 약 108.8분이다. 구간 특징도 정리했다.

- 0~25열 로고와 암전, 159~160열 흰 화면 번쩍임
- 전체 색감은 채도 낮은 올리브, 황갈색, 청회색
- 6000~6070열 붉은 줄무늬 구간 뒤 밝은 마지막 장면, 6112열 근처에서 본편 끝
- 이후 검은 화면, 밝은 덩어리(타이틀 카드인 듯), 약 250열 길이의 엔딩 크레디트

<br>

### Solve

상영시간 약 109분 영화로 후보를 좁히고, 흰 화면 전환과 끝부분 붉은 구간 위치를 대조했다. The Art of Racing in the Rain(2019)이 상영시간 1초 차이로 맞았고, 흰 화면 전환과 붉은 에필로그 시점까지 바코드와 겹쳤다.

#### 삽질

셜록 홈즈 관련 영화, Children of Men, The Name of the Rose 등을 바코드나 스틸 색과 비교했지만 맞지 않았다. `civil_war`, `alien_resurrection`은 오답이었다.

<br>

### Flag

```
sherlockdgdg{the_art_of_racing_in_the_rain}
```
