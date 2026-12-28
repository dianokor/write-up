# BYPASS CTF 2026-27 Quals - [Cryptography] Cordyceps Transmission

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-26 22:31 KST |

### Description

> A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report.

<br>

### Analysis

파일을 열어보니 `SPC9` 뒤에 길이 4바이트와 JSON이 그대로 보인다.

![파일 머리](img/05.png)

JSON에는 오류정정부호 레코드 11개와 규격이 적혀있고 나머지 84260바이트는 암호문이다.

레코드를 고쳐 나온 바이트를 hex로 이어붙인것이 token이고, token의 SHA256이 암호문의 키가 된다.

해밍, BCH, Golay처럼 메시지가 짧은 부호는 모든 메시지를 부호화해두고 가장 가까운 단어를 골랐다.

```python
def linear(r, enc):
    k = r['message_bits']; book = [enc(m) for m in range(1 << k)]
    out = ''; errs = []
    for w in r['words']:
        d = sorted((bin(c ^ w).count('1'), m) for m, c in enumerate(book))[:2]
        assert d[0][0] <= r['max_errors'] and d[0][0] < d[1][0], (r['mode'], w, d)
        out += format(d[0][1], f'0{k}b'); errs.append(d[0][0])
    # ... 끝의 pad_bits를 떼고 바이트로 묶는다
```

![1층 복원](img/02.png)

sha256은 맞는데 플래그가 아니라 또 JSON이 나왔다. 음?

이번에는 암호문이 20개이고 앞 묶음의 답이 다음 묶음의 키로 들어간다.

묶음마다 문제가 2개씩 있고 20번이 플래그이다.

첫 키는 F257 위의 다항식 표에서 복원한다.

표마다 값 5개가 틀려있어 Berlekamp-Welch로 풀었다.

`P`는 257이다.

```python
def bw(rows, K, E):
    nq = K + E; nc = nq + E
    M = [[pow(x, i, P) for i in range(nq)] + [-y*pow(x, i, P) % P for i in range(E)] + [y*pow(x, E, P) % P] for x, y in rows]
    # ... 가우스 소거로 Q와 오류 위치 다항식 L을 구하고 Q를 L로 나눈다
```

뒤 묶음에도 가짜 값이 섞인 다항식이 여러번 나와서 이 함수를 계속 썼다.

<br>

### 삽질

6번 묶음의 Textile Codec은 BWT, MTF, run 순서로 압축한 조각 16개를 되돌리는 문제이다.

run은 `count,index` 두 바이트이다.

같은 글자가 count번 나온다고 보고 풀었더니 4조각만 CRC가 맞았다.

글자가 아니라 MTF index가 반복되는 것이라 매번 MTF를 다시 적용해야한다.

```python
for c, i in zip(s[::2], s[1::2]):
    if c == 0 or i >= len(t): ok = False; break
    for _ in range(c): v = t.pop(i); t.insert(0, v); L.append(v)
```

![두 해석 비교](img/03.png)

<br>

### Exploit

묶음을 여는 코드는 다음과 같다.

`prev`는 앞 묶음의 답들을 줄바꿈으로 이은 것이다.

```python
def openrec(j, i, prev):          # i는 1부터
    ct = base64.b64decode(j['archive'][i-1])
    ks = hashlib.shake_256(j['configuration']['domain'].encode() + struct.pack('>I', i) + prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

문제마다 규격을 읽고 풀이 함수를 하나씩 만들었다.

답이 하나라도 틀리면 다음 묶음의 zlib이 풀리지 않으므로 맞았는지는 바로 알수 있다.

19번 묶음까지 처음부터 다시 돌리니 마지막 41바이트가 열렸다.

![플래그가 나온 실행](img/06.png)

flag is

***BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}***
