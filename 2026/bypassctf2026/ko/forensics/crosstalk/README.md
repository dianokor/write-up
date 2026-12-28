# BYPASS CTF 2026-27 Quals - [Forensics] crosstalk

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 200 | 2026-12-27 02:43 KST |

### Description

> An endpoint was beaconing out while an encrypted blob sat on disk. We captured the traffic and grabbed the blob. Work out what actually left the network, then open it. Files: capture.pcap and dump.bin.
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

`capture.pcap`에는 응답 없는 DNS 질의 16개만 들어있다.

질의 이름은 16개 모두 `6e6f745f7468655f7265616c5f6368616e6e656c.example.com`으로 같다.

hex를 풀어보니 `not_the_real_channel`이 나왔다.

이름은 미끼이고 다른 필드에 값을 실어 보낸것 같다.

패킷끼리 비교해보니 IP ID와 출발 포트는 1씩 늘어나기만 한다.

그런데 DNS 트랜잭션 ID는 `0x5532`, `0x5385`, `0x45e6`처럼 규칙없이 바뀐다.

상위 바이트와 하위 바이트를 따로 모아보았다.

```python
import struct, hashlib

raw = open("capture.pcap", "rb").read()
blob = open("dump.bin", "rb").read()

# 이더넷 14 + IP 20 + UDP 8 = 42번째부터 2바이트가 트랜잭션 ID
ids, p = [], 24
while p < len(raw):
    n = struct.unpack("<I", raw[p + 8:p + 12])[0]
    ids.append(raw[p + 16 + 42:p + 16 + 44])
    p += 16 + n

print(bytes(i[0] for i in ids).decode())
key = bytes(i[1] for i in ids)
print(key.hex())
```

```
USE_THE_LOW_IDS!
3285e642a1affbbb46ffa9749cebe34a
```

상위 바이트에 하위 바이트를 쓰라는 문구가 보인다.

하위 바이트를 모은 값은 딱 16바이트이므로 `dump.bin`의 키일 것 같다.

<br>

### 삽질

키로 보이는 값은 찾았으나 암호 방식을 알 수 없었다.

`dump.bin`은 헤더 없는 512바이트이고 설명에도 방식은 적혀있지 않다.

키를 그대로 또는 해시로 바꿔가며 AES 각 모드, XTS, ChaCha, Salsa, RC4, 해시 카운터 키스트림을 약 44만 건 돌려보았으나 플래그가 나오지 않았다.

PBKDF2나 scrypt를 거친 키, 암호를 두번 겹친 경우도 시험해보았지만 모두 실패했다.

어떻게 접근해야 하는가..

<br>

### 바뀐 Description

02:43쯤 문제 설명이 바뀌었다.

처음 설명에는 없던 다음 내용이 추가되었다.

> 16-byte key
>
> dump.bin is a raw keystream XOR (no header)
>
> block_i = SHA-256(key + b"CTR" + i.to_bytes(4, "big"))

키와 블록 번호 사이에 `CTR` 세 글자가 들어간다.

앞에서 돌려본 해시 카운터에는 이 글자가 빠져있었다.

<br>

### Exploit

키는 처음에 찾은 하위 바이트 16개를 그대로 쓰면 된다.

SHA-256 결과가 32바이트이므로 512바이트를 풀려면 블록 16개가 필요하다.

위 코드에 이어서 키스트림을 만들고 XOR하였다.

```python
ks = b"".join(hashlib.sha256(key + b"CTR" + i.to_bytes(4, "big")).digest() for i in range(16))
pt = bytes(a ^ b for a, b in zip(blob, ks))

s = pt.find(b"BYPASS_CTF{")
print(s, pt[s:pt.find(b"}", s) + 1].decode())
```

![키스트림으로 dump.bin을 푼 결과](img/01.png)

풀린 512바이트는 대부분 무작위 값이고 오프셋 288에 플래그가 끼어있다.

flag is

***BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}***
