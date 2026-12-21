# Sherlock'd 2026 Quals - [Steganography] The Seventh Bearing

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Steganography | 100 | 2026-12-20 18:04 KST |

### Description

> Plate I is the reference. The second conservator swears his glass was never moved, but the Yard's catalog records that its bearing changed before Plate II was taken. The sleeve has a single VII written in the margin.
> "Neither plate holds the truth on its own, Watson," Holmes says. "It's in where they disagree."

<br>

### Analysis

1224x1224 PNG 두 장(Plate I, Plate II)이다. 청크는 IHDR, IDAT, IEND뿐이고 메타데이터나 꼬리 데이터는 없었다.

둘 다 45x45 격자이고 셀 안쪽은 22x22px, 셀 (r,c)의 원점은 (73+24r, 73+24c)다. 격자선과 라벨은 두 장이 똑같고 셀 안의 grain만 전부 다르다. 45x45는 QR version 7 크기라서 VII와 맞아떨어졌다.

셀 단위로 회전, 뒤집기 8종을 맞춰 봤는데 상관계수가 0.17을 넘지 않았다. 단순 복사는 아니었다.

<br>

### Solve

탐색 범위를 넓혀 셀마다 ±6px 창을 다 맞춰 봤다. Plate II 셀 (r,c)의 grain은 Plate I의 거울 셀 (44-c, 44-r)을 anti-transpose한 것이었다. 소스 창이 열 방향으로 정확히 +2px 또는 -2px 어긋나 있었다(dy는 항상 0). 2025셀이 +2는 993개, -2는 1032개로 갈려서 셀당 1비트가 나온다.

이 비트 격자를 그대로 QR로 읽으면 기능 패턴 일치율이 57%뿐이다. 그런데 한 열이 몇 칸 굴린 타이밍 패턴과 정확히 일치했다. 열마다 원형 회전량을 추정해 보니 7칸씩 누적되는 등차였다. VII가 QR 버전이면서 열당 회전량이었던 것이다.

```python
# 간략화
M = np.zeros((45, 45), np.uint8)
for (r, c), (s, dy, dx) in res.items():
    M[r, c] = 1 if dx == 2 else 0
X = 1 - M
Q = np.zeros((45, 45), np.uint8)
for j in range(45):
    s = (-7 * (44 - j)) % 45
    Q[44 - j] = np.roll(X[:, j], -s)
```

비트를 뒤집고, 열 j를 QR 행 44-j로 놓고, 회전을 되돌린 이미지를 zxing-cpp, pyzbar, OpenCV 세 디코더에 넣었다. 셋 다 같은 문자열을 냈다.

#### 삽질

셀 grain 자기상관, 이미지 전체 anti-transpose, 비트 격자 8방향 QR 디코드, ASCII 해석은 모두 실패했다. 열별 회전을 찾기 전까지는 구조가 반쯤만 보였다.

<br>

### Flag

```
sherlockdgdg{tw0_pl4t3s_0n3_s1gn4l_7c91}
```
