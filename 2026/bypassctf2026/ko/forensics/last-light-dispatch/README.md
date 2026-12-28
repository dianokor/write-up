# BYPASS CTF 2026-27 Quals - [Forensics] Last Light Dispatch

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 200 | 2026-12-27 22:08 KST |

### Description

> The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.

<br>

### Analysis

pcap을 열어보니 패킷 4104개가 전부 `192.0.2.11`에서 `198.51.100.31`로 가는 IPv4이고, 거의 다 두 조각으로 나뉘어있다.

IP ID별로 조각을 offset 순서로 붙이니 UDP 안에 `LDA3`, `LDP3`, `LDC3`, `FILL` 네 종류가 보인다.

`LDC3`는 하나뿐인데 규격이 그대로 적혀있다.

![LDC3에 적힌 규격](img/02.png)

기록 55개가 `SHAKE256("LL" || 번호 || 앞 답)`으로 XOR 되어있고 앞 기록의 답을 알아야 다음 기록이 열린다.

<br>

### 삽질

규격을 읽기 전에 길이 뒤 4바이트를 CRC로 보고 검사했더니 2008개가 전부 틀렸다.

![CRC 자리를 잘못 봤다](img/01.png)

규격을 보니 CRC는 맨끝에 있고 앞의 바이트 전체로 계산한다.

<br>

### Exploit

CRC가 틀린 `LDA3` 사본은 버렸다.

정상 사본이 전부 남아있어서 빠지는 조각은 없었다.

`LDP3`는 1번과 3번 조각이 두 개씩 있어서, 이어붙인 값의 SHA256이 `anchor_sha256`과 같은 조합을 골랐다.

![첫 열쇠와 기록 1](img/03.png)

zlib을 풀면 첫 열쇠 `DISPATCH-D8CB...`가 나오고 기록 1이 열린다.

```python
# parts: LDP3 조각 후보, anchor: 규격의 anchor_sha256, A: 번호별로 조립한 LDA3 암호문
for c in itertools.product(*[parts[k] for k in sorted(parts)]):
    z = b''.join(x[1] for x in c)
    if hashlib.sha256(z).hexdigest() == anchor:
        disp = zlib.decompress(z).decode()

def openrec(seq, prev):
    c = A[seq]
    ks = hashlib.shake_256(b'LL' + struct.pack('>I', seq) + prev.encode()).digest(len(c))
    return zlib.decompress((int.from_bytes(c, 'big') ^ int.from_bytes(ks, 'big')).to_bytes(len(c), 'big'))
```

기록 1부터 54까지는 퍼즐이 두 개씩 들어있다.

Latent Channel은 최소 비용 경로 DP, Masked Parity Volume은 XOR 패리티 복원 같은 식이다.

같은 대회의 다른 문제를 풀면서 모아둔 유형별 풀이 함수로 차례로 풀었고 두 답을 LF로 이어 다음 열쇠로 넣었다.

새로 만든 함수는 없다.

답이 틀리면 다음 기록의 zlib이 깨지므로 맞았는지 바로 알수 있었다.

55번 기록이 플래그였다.

![구한 답으로 기록 55개를 연 실행](img/04.png)

flag is

***BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}***
