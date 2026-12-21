# Sherlock'd 2026 Quals - [Cryptography] Deadletter

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-20 19:57 KST |

### Description

> You've been brought in by Sherlock to run Operation DEADLETTER: reconstruct what the intruder, known only as The Cipher, did, undo their obfuscation, and expose the trail before it goes cold.
> Every lead is real. Every dead end is intentional.

<br>

### Analysis

처음 열렸을 땐 첨부도 접속 정보도 없었고, 조금 뒤 `id_badge.png`(730x756)와 `safehouse.png`(1024x509)가 올라왔다. 사원증에는 RIDGEWAY LABS, 펜으로 지운 이름 A. CIPHER, 사번 RGL-04471, 유효기간 12/26, 바코드 아래 RGL04471이 찍혀 있다. 은신처 사진은 검은 콘크리트 집이고 문패가 15A다.

PNG 청크나 IEND 뒤에는 남는 데이터가 없었다. 0번 비트 평면을 그려 보니 두 이미지 모두 맨 위 몇 줄에만 뭔가 몰려 있다. RGB 최하위 비트를 행 우선, 픽셀마다 R, G, B 순으로 모아 MSB부터 묶으면 `[4바이트 big-endian 길이][JSON]`이 나온다.

```python
# extract.py (간략화)
a = np.array(Image.open(path).convert("RGB"))
by = np.packbits((a & 1).reshape(-1)).tobytes()
n = struct.unpack(">I", by[:4])[0]
payload = by[4:4 + n]
```

사원증에서는 `{"n_a", "e": 65537, "c"}`, 은신처에서는 `{"n_b", "alphabet"}`이 나왔다. alphabet은 대소문자와 숫자, `_`를 섞어 놓은 63글자다.

<br>

### Solve

#### 1. RSA와 base-63

n_a(1024비트)와 n_b(1023비트)의 gcd가 512비트 소수였다. n_a를 인수분해해 c를 풀면 ASCII 39글자(`qme8yh...`)가 나온다. 표준 순서 알파벳과 단순 치환해 보고 alphabet 안에서 카이사르도 돌려 봤는데 읽히는 게 없었다. 결국 alphabet 기준 base-63 수(앞자리가 큰 자리)로 읽어 바이트로 바꾸니 Discord 초대 링크가 나왔다.

```python
n = 0
for ch in ct:
    n = n * 63 + alpha.index(ch)
n.to_bytes((n.bit_length() + 7) // 8, "big")   # b'https://discord.gg/<redacted>'
```

#### 2. The Handler

서버 "Cipher's Laboratory"에는 글을 쓸 수 없는 #general 하나와 The Handler라는 봇이 있었다. DM으로 hello, yes를 보내면 과제를 준다.

```text
The Cipher shattered the composite key into three structural components (n = p * q * r):
1. The first prime is exposed in the clear: 3347447927
2. The second prime is sealed behind AES-ECB. The encryption seal reads: 9e8efa6f413a04872c550a16e9b16164ad6f03affd64b1975ff62d2913689f9a
3. The third component... you should already hold from a prior physical artifact.
The public modulo clue to verify your final composite is: 391052 (n mod 1000003)
```

"이전 물리적 유물"은 사원증이었다. 사번의 4471을 보내니 r로 확인됐고, p까지 보내자 "Two fragments verified. Nearly there."가 왔다. help는 "A second is sealed, requiring a derived key to unlock."만 반복한다. 숫자가 아니면 "Unrecognized input", 틀린 숫자는 크다 작다 없이 "Negative."뿐이라 봇은 검증기 역할만 하는 듯.

p와 r을 알면 n mod 1000003에서 q ≡ 824405 (mod 1000003)가 나온다. 봉인을 풀어 나온 값이 진짜 q인지 오프라인에서 가리는 데 이 식을 썼다.

#### 3. 봉인 키

키 만드는 규칙이 어디에도 없었다. 보이는 값으로 키를 수천만 개 만들어 봤지만 다 실패했고(삽질 참고), 그동안 이 문제를 푼 팀은 0이었다. 19:27에 Hint 1(50점)이 올라왔다.

> The seal on the second prime was forged from two things: the prime he showed you, and a pinch of salt. The salt is only four bytes long, but each byte can be anything from 0 to 255, not just printable characters.

n mod 1000003을 준 이유가 salt 2^32개 전수의 판정용인 것 같았고, 그렇다면 KDF는 해시 한 번 정도로 쌀 듯했다. 봉인이 32바이트(블록 2개)라 평문은 16~31바이트, 즉 16자리 이상 10진 문자열이거나 128비트 바이너리일 것 같았음.

OpenMP C로 sha256, sha1, md5에 str(p)와 salt를 앞뒤로 붙이는 형태들을 넣고 2^32를 돌렸다. 마지막 블록을 먼저 풀어 PKCS7이 맞을 때만 첫 블록까지 풀고, 본문이 숫자열인지와 mod 1000003 값을 본다. 심어 둔 salt 8개로 자체 시험을 먼저 통과시켰다. 빌린 170스레드 머신에서 한 바퀴에 18초쯤 걸렸다.

```c
/* dlc.c (간략화: 적중한 형태만) */
memcpy(m, "3347447927", 10); memcpy(m + 10, s, 4);   /* str(p) || salt */
sha256(m, 14, key);                                   /* AES-256 키 */
aes_dec(key, SEAL + 16, pt + 16);                     /* 마지막 블록 먼저 */
pb = pt[31]; if (pb < 1 || pb > 16) return;          /* PKCS7 거르기 */
for (i = 32 - pb; i < 32; i++) if (pt[i] != pb) return;
aes_dec(key, SEAL, pt);
if (!isdig(pt, 32 - pb)) return;                      /* 10진 숫자열만 */
/* 이후 본문 mod 1000003 == 824405 이면 HIT */
```

`sha256(str(p) + salt)`를 그대로 AES-256 키로 쓴 첫 형태에서 걸렸다(salt `e39a....`). 평문은 20자리 숫자 뒤에 `0x0c` 12개, q는 `1312249118...`이다. q는 소수였고 p * q * r의 mod 1000003이 391052로 봇 값과 같았다. openssl로 따로 복호해서 한 번 더 확인했다.

#### 4. 두 번째 시퀀스와 pcap

이 n을 보냈더니 "verification window has closed"가 왔다. 제한 시간이 있었던 듯. hello, yes로 새 값(p=3495144551, 새 봉인, n mod 1000003 = 81923)을 받아 같은 방식으로 다시 풀었다. 범위를 두 머신에 나눠 16초쯤 걸렸고(salt `34b3....`), 새 n을 내자 ACCESS GRANTED와 함께 `capture.pcap`이 왔다.

pcap에는 DH 교환이 있었고 p-1이 smooth해서 Pohlig-Hellman으로 이산로그가 풀렸다. 공유값 s로 만든 sha256(str(s))를 키로 AES-256-CBC를 복호하니 플래그가 나왔다. 이 단계는 노트에 결과만 남아 있어서 DH 파라미터 값은 적지 않는다.

플래그에 gdg 접미사가 없었는데 그대로 정답 처리됐다.

#### 삽질

- 힌트 전에는 사원증 글자, 은신처, 봇 대사, RSA 중간값을 해시, PBKDF2, HMAC 등으로 돌려 키를 4천만 개 넘게 시험했다. 유효한 PKCS7 평문은 0건이었다. 합동식과 소수 판정을 우연히 통과한 7건은 구조 없는 바이트라 버렸다.
- 바코드는 막대 폭이 Code128 규격과 안 맞고 로고도 "RIDGEWAY LARS"로 깨져 있다. 생성 이미지의 장식인 듯.
- q가 p처럼 32비트라면 합동식을 만족하는 소수는 199개뿐이었다. 그래도 봇에 무차별로 넣는 건 하지 않았다.

<br>

### Flag

```
sherlockd{c1ph3rs_l4st_h4ndsh4k3_3xp0s3d}
```
