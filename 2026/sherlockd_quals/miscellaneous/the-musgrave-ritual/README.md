# Sherlock'd 2026 Quals - [Miscellaneous] The Musgrave Ritual

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Miscellaneous | 150 | 2026-12-20 18:37 KST |

### Description

> A colour ledger survives from the Musgrave estate. [...] He says to copy the little stamp from the finished picture, dashes and all, and lay its impression over the marks on the slip. Where the two impressions agreed, the ink vanished.
>
> `1b 3c 20 2e 26 61 24 20 49 55 17 58 4d 02 61 38 3c 75 66 33 21`
>
> Submit the ward as `sherlockd{...}gdg`.

<br>

### Analysis

첨부 `the-musgrave-ritual.xlsx`는 시트 하나에 3000열 x 4000행, 칸마다 `base64("#RRGGBB")`가 들어 있다. 칸을 그대로 픽셀로 찍으면 그림이 된다. 포스터 제목이 "A CASE IN THREE PARTS"라서 단계가 셋인 듯.

<br>

### Solve

#### 1부: 색 장부와 도장

복원한 포스터 오른쪽 아래 도장이 `MUSGRAVE-1919-PALETTE`(21자)다. slip과 XOR하면 Reddit 짧은 주소가 나온다.

```python
slip = bytes.fromhex("1b3c202e26612420495517584d0261383c75663321")
print(bytes(a ^ b for a, b in zip(slip, b"MUSGRAVE-1919-PALETTE")))   # b'Visit redd.it/1yp02gd'
```

#### 2부: 댓글과 춤추는 사람

게시물 작성자 댓글에 A/B 5글자 묶음 79개가 있었다("plain strokes and crossed ones, set down in fives"). A=0, B=1로 5비트씩 읽어 base32로 풀면 `https://sherlockd.gdgrvce.club/archive/rite/plate`다.

이 숨은 페이지에는 사진 한 장, 춤추는 사람 띠, 그리고 "춤추는 사람들의 문장은 답이 아니라 열쇠"라는 수수께끼가 있었다. 띠를 읽으면 `sherlockd{d4nc3_0f_th3_musgr4v3_1919}gdg`가 되는데, 이 전체 문자열이 사진의 steghide 암호였다. 나온 `beneath.txt`에는 gatehouse 주소와 질문("바늘은 있는데 실이 없고, 얼굴은 있는데 목소리가 없다. 북쪽을 알려 준다")이 들어 있었다. 답은 compass.

#### 3부: gatehouse와 desk

archive에서 카드를 발급받고 gatehouse에 `compass`를 내니 Google Drive 폴더 주소와 gatekeeper seal(`MR-<redacted>`)을 줬다. 폴더에는 1x5 조각 845개(case), 5x1 조각 845개(scraps), `shelves.txt`("한 선반에 13개, 벽 하나에 선반 65개")가 있었다.

scraps를 13개씩 한 줄로 놓고 65줄을 쌓으면 65x65 QR이 되고, 내용은 `/archive/present/desk`였다. desk에 seal을 내면 "main ledger에 이름이 있는 사람만 받는다"며 CTFd 로그인을 요구했다. 대회 사이트에 로그인한 브라우저에서 다시 내니 docket에 플래그가 찍혔다.

#### 삽질

case 조각으로 만든 QR은 릭롤 링크였다. 폴더의 `000.exe`(.NET)에는 평문 플래그 `sherlockd{th3_c0l0ur_w4s_th3_w1tn3ss}gdg`가 박혀 있었는데 오답이었다. 둘 다 미끼다.

<br>

### Flag

```
sherlockd{mvsgr4v3_r1tu4l_catechism_cd_b173eae288b984cbaff725f6}gdg
```
