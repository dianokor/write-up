# Sherlock'd 2026 Quals - [Morrow Street] After the Tone

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Morrow Street | 75 | 2026-12-20 23:37 KST |

### Description

> Ruth had worked the night desk at Morrow Street for eleven years. [...] found a reel in a biscuit tin, along with a page torn from a book. "Without contraries is no progression." [...] They play the same announcement in both ears all day. Mine runs back towards the beginning.
>
> Management says she left before the last call. I want her night receipt.

<br>

### Analysis

`line.wav`는 53초짜리 16bit 스테레오 WAV(24kHz)다. L 채널 스펙트로그램에 글자가 그대로 보였다.

```
PUBLIC DESK / LEFT CHANNEL / LOW BIT / FORWARD
FRAME 84 / EVERY FRAME / AES-128-GCM
KEY / ASCII / SERVICE-DESK-467 / OFFICE COPY
```

그런데 이건 "public desk"용 연습본이다. 지문의 "contraries"(반대)와 "내 것은 처음 쪽으로 거꾸로 돈다"를 따라 L-R 차신호를 시간 반전해 스펙트로그램을 다시 그렸더니 진짜 지시가 나왔다.

```
BACK OFFICE / RIGHT CHANNEL / LOW BIT / FORWARD
FRAME 8642 / EVERY FRAME / AES-128-GCM
KEY / ASCII / RIVER-GLASS-8642 / KEEP THIS REEL
```

<br>

### Solve

R 채널 LSB를 frame 8642부터 매 프레임 모아 MSB-first로 바이트를 만들면 `[len 2바이트][nonce 12][ct][tag 16]` 구조다. AAD 없이 AES-128-GCM으로 열었다.

```python
lsb = d[8642:, 1].astype(np.int32) & 1
raw = np.packbits(lsb[:len(lsb) // 8 * 8].astype(np.uint8)).tobytes()
n = int.from_bytes(raw[:2], 'big')
body = raw[2:2 + n]
nonce, ct, tag = body[:12], body[12:-16], body[-16:]
pt = AES.new(b'RIVER-GLASS-8642', AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
```

"NIGHT / SIGNED R. VALE" 영수증이 나왔고 그 안에 Receipt 값이 있었다. 같은 방법으로 L 채널(frame 84, SERVICE-DESK-467)을 열면 플래그 없는 연습본이다.

#### 삽질

처음 공개본(v1)의 영수증 값은 `CTF{STILL_HERE_6V4PK}`였고 오답이었다. 운영진이 문제를 내렸다가 23시 30분쯤 v2를 다시 올렸다. v1과 비교하면 두 seal 구간 안의 LSB만 바뀌었고 음성과 스펙트로그램은 그대로다. 같은 키와 프레임으로 v2를 여니 대회 형식 플래그가 나왔다(접두사 철자가 `sherlocked`다).

<br>

### Flag

```
sherlocked{STILL_HERE_6V4PK}gdg
```
