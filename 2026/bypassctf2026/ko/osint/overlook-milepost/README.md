# BYPASS CTF 2026-27 Quals - [OSINT] Overlook Milepost

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 100 | 2026-12-27 22:11 KST |

### Description

> A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

<br>

### Analysis

그림은 148x37짜리 작은 PNG인데 파일은 171KB나 된다. 음?

chunk를 나눠보니 `tEXt`가 대부분이고 그안에 규격이 JSON으로 적혀있다.

![tEXt에 적힌 규격](img/01.png)

그림은 37x37 지도 네 장이고, 지도마다 좌표가 mod 37 아핀 변환으로 섞여있다.

관측 하나는 표지 6개까지의 거리 제곱인데 그중 정확히 하나가 틀린 값이다.

목표 칸 28개의 좌표와 지형 번호를 모아 SHA256을 구하면 첫 열쇠가 되고, 쪽지 20장은 앞 답이 다음 열쇠가 되는 구조다.

<br>

### Exploit

표지 색은 지도마다 한 칸씩만 있어서 그 위치로 변환 계수를 찾았다.

네 장 모두 답이 하나였다.

목표 칸은 6개 중 5개만 맞는 칸을 전부 찾아보는 식으로 구했고, 역시 28개 모두 한 칸으로 정해졌다.

```python
# L: 표지의 논리 좌표, pos: 표지 색이 있는 픽셀, o: 거리 제곱 6개, g: 픽셀 색
rows = [[(a, b, t) for a in range(37) for b in range(37) for t in range(37)
         if all((a*x + b*y + t - p[ax]) % 37 == 0 for (x, y), p in zip(L, pos))]
        for ax in (0, 1)]
(a, b, e), (d, f, h) = rows[0][0], rows[1][0]

s = [(x, y) for x in range(37) for y in range(37) if [x, y] not in L and
     sum((x-u)**2 + (y-v)**2 != r for (u, v), r in zip(L, o)) == 1]
x, y = s[0]
out.append([chart, x, y, legend.index(g[(a*x + b*y + e) % 37, (d*x + f*y + h) % 37])])
# ...
token = hashlib.sha256(json.dumps(out, separators=(',', ':')).encode()).hexdigest()
```

![첫 열쇠가 나온 실행](img/02.png)

쪽지는 규격에 적힌 그대로 열었다.

```python
def open_page(ct, n, prev):
    key = hashlib.sha256(prev.encode() + salt).digest()
    ks = b''.join(hmac.new(key, struct.pack('>HI', n, c), 'sha256').digest()
                  for c in range(len(ct) // 32 + 1))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

1번부터 19번까지는 퍼즐이 하나씩 들어있다.

회전된 타일 49개로 벽화 맞추기, 화물 15개를 용기에 나눠담기, 두 수열의 최소 비용 정렬 같은 것들이다.

같은 대회의 다른 문제를 풀면서 모아둔 유형별 풀이 함수로 차례로 풀었다.

새로 만든 함수는 없다.

쪽마다 평문의 SHA256이 적혀있어서 앞 답이 맞았는지 바로 확인할 수 있었다.

20번째 쪽지가 플래그였다.

![구해둔 답으로 쪽지 20장을 다시 연 실행](img/03.png)

flag is

***BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}***
