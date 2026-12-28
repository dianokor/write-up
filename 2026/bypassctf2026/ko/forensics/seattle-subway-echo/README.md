# BYPASS CTF 2026-27 Quals - [Forensics] Seattle Subway Echo

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-27 22:10 KST |

### Description

> The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. (중략) The message itself remains buried in the recording, waiting for someone to recover its original form.

<br>

### Analysis

WAV의 청크를 나열해보니 `data` 뒤에 `bCFG`, `bDAT`라는 처음 보는 청크가 붙어있다.

`bCFG`는 JSON이고 녹음을 읽는 법이 그대로 적혀있다.

![bCFG에 적힌 규격](img/01.png)

소스 2개가 마이크 2개에 메아리와 함께 섞여 들어간 2x2 채널이다.

구간은 14개이고 구간마다 채널이 다르다.

설명에 나온 isolated sounds는 구간마다 앞에 들어있는 임펄스 두 개였다.

크기가 100이므로 뒤따르는 14 프레임을 100으로 나누면 그대로 채널 `H`가 된다.

<br>

### Exploit

`H`를 알면 앞에서부터 메아리를 빼고 `H[0]`의 역행렬을 곱해서 원래 소리를 구할수 있다.

```python
# s: bCFG에 적힌 구간 하나, Y: 그 구간의 녹음 (112 프레임, 마이크 2개)
H = np.stack([Y[t:t+14] / a for t, _, a in s['calibration_impulses']], 2)
inv = np.linalg.inv(H[0]); X = np.zeros_like(Y)
for t in range(len(Y)):
    echo = sum((H[k] @ X[t-k] for k in range(1, 14) if t >= k), np.zeros(2))
    X[t] = np.round(inv @ (Y[t] - echo))
v = X[s['readout_start'] + s['symbol_stride'] * np.arange(s['symbol_pairs'])]
out += [int(a * 16 + b) for a, b in v / 70 + 8]     # 니블 두 개가 한 바이트
```

읽는 자리의 값이 전부 70의 배수로 떨어졌다.

이어 붙인 hex가 token이고, `SHA256(token)`을 열쇠로 `bDAT`를 풀어보니 해시도 일치했다.

안에서 WAV가 하나 더 나왔다.

이번에는 `ecOR`에 규격이 있다.

![두 번째 WAV의 규격](img/03.png)

384 샘플마다 음이 두 개씩 울리고 그 조합이 Base32 한 글자이다.

처음 32 블록이 `A`부터 `7`까지의 견본이라 FFT로 견본표를 만들고 나머지를 읽었다.

```python
# x: 두 번째 WAV의 샘플
F = abs(np.fft.rfft(x.reshape(-1, 384), axis=1))
s = F[:, 12:20].argmax(1) * 8 + F[:, 32:40].argmax(1)
M = dict(zip(s[:32], 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'))
t = ''.join(M[c] for c in s[32:])
key = base64.b32decode(t + '=' * (-len(t) % 8))
```

`DISPATCH-056C3A5B...`가 나왔고 CRC도 맞았다.

이 값이 `ecAR`에 든 기록 19개의 첫 열쇠다.

그 뒤로는 앞 기록의 답이 다음 기록의 열쇠가 된다.

```python
# i: 기록 번호, prev: 앞 기록의 답, ct: 암호문
s = hashlib.shake_256(b'EC' + i.to_bytes(4, 'big') + prev).digest(len(ct))
x = zlib.decompress(bytes(a ^ b for a, b in zip(ct, s)))
```

기록마다 퍼즐이 2개씩 있는데, 같은 대회의 다른 문제를 풀며 모아둔 풀이 함수로 36개를 차례로 풀었다.

답이 틀리면 다음 기록의 zlib이 안 풀리므로 바로 확인이 된다.

19번째 기록이 플래그다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}***
