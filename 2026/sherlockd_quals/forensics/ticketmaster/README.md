# Sherlock'd 2026 Quals - [Forensics] Ticketmaster

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Forensics | 50 | 2026-12-20 15:08 KST |

### Description

> Mycroft's people have tapped the uplink of [...] a workstation running one of Moriarty's implants. It talks to vault.example over TLS 1.3, but it's built so its operators can still read its traffic. [...]
>
> Recover the file the vault actually accepted.

<br>

### Analysis

감염 호스트(.60)의 업링크 pcap이다. HTTP, NTP, ICMP 등은 랜덤 채움이었고 .60이 하는 일은 두 가지뿐이었다.

- vault(.10:443)와 TLS 1.3. 포트 50001은 캡처가 연결 중간부터라 핸드셰이크가 없고, 50010~50050의 11개 흐름은 PSK 재개 + 0-RTT다.
- DNS 쿼리 35개(응답 없음). `<62hex>.<seq>-<group>.t.cdn-metrics-edge.example` 꼴로 31바이트씩, 5개 묶음마다 하나가 빠져 있고 `p0..p6` 패리티 청크가 따로 있다.

<br>

### Solve

1. DNS 유출 복원. 묶음마다 패리티와 XOR해 빠진 청크를 채우고 이으니 `78da`로 시작하는 zlib이었다.

```python
for g in sorted(parity):
    idx = range(g * 5, g * 5 + 5)
    miss = [i for i in idx if i not in data]
    if len(miss) == 1:
        data[miss[0]] = reduce(xor, [data[i] for i in idx if i in data], parity[g])
plain = zlib.decompress(b''.join(data[i] for i in range(n)))   # 간략화
```

2. 내용은 "SEALED ESCROW"였다. RSW96 타임록 `y = 2^(2^t) mod n`(t=3221225472)이고, `sha256(y)[:16]`이 AES-128-GCM 키다. n은 ECM, P-1, Fermat, FactorDB 어디로도 안 깨져서 그냥 순차 제곱을 돌렸다. GMP `mpz_powm`으로 2^24번씩 끊어 체크포인트를 남겼고, 중간부터는 그 체크포인트를 이어받아 OpenSSL Montgomery 제곱으로 마저 돌렸다.
3. 열린 escrow는 50001용 keylog(`CLIENT/SERVER_TRAFFIC_SECRET_0`, `RESUMPTION_MASTER_SECRET`)였다. 중간부터 잡힌 연결이라 레코드 시퀀스 번호를 맞춰 가며 복호하고 KeyUpdate를 따라갔다. 클라이언트는 `GET /upload/vault.bin/session`으로 `"mode":"0rtt-chunks"`를 받았고, NewSessionTicket 3개가 50010, 50040, 50050의 PSK가 됐다.
4. 0-RTT로 보내는 PUT마다 `X-Escrow-KS` 헤더가 있었다. 이 값이 다음 DHE 흐름의 클라이언트 x25519 개인키였다(공개키가 다음 key_share와 일치). 이걸로 11개 흐름이 전부 풀렸고 Finished MAC도 모두 맞았다.
5. vault가 실제로 받아들인 청크만 골랐다. 응답 코드를 보면 50030은 409, 50012의 0-RTT는 `425 Too Early`(1-RTT 재전송이 201), 50014의 두 번째 PUT이 50011의 꼬리를 덮어쓴다. 50040~50042는 TLS 단에서 0-RTT가 거절된 다른 업로드(총 3110바이트)였다.

받아들여진 조합은 50010(0-538), 50015(539-916), 50013(917-1512), 50014 첫 PUT(1513-1957), 50012 1-RTT 재전송(1958-2599), 50014 두 번째 PUT(2600-3111)이다. 이 조합만 gzip CRC가 맞았고, tar 안 `vault/flag.txt`에 플래그가 있었다.

플래그 뒤쪽 hex 24자는 [Four Way Split](../four-way-split/) 답의 네 토막(2f0c7d, 4a9e23, 6c5f2e, 02de77)을 이은 것과 같다. 두 문제 값은 같은 생성기 `random.Random(20261109)`에서 나왔고, Four Way Split에서는 이 점을 써서 게스트 PSK를 재현했다.

#### 삽질

거절된 업로드도 gzip이 정상으로 풀리고 다른 플래그(`...e018fef1347e365ff9d62951`)가 나온다. 425 버전 청크로 조립하면 CRC가 어긋난다. 둘 다 미끼다.

<br>

### Flag

```
sherlockd{t1ck3tm4st3r_2f0c7d4a9e236c5f2e02de77}gdg
```
