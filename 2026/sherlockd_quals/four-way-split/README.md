# Sherlock'd 2026 Quals - [Forensics] Four Way Split

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Forensics | 344 | 2026-12-20 20:35 KST |

### Description

> Lestrade's men have been listening at Hartwell House, a firm with two wireless networks. The marker is in four pieces, split across both networks and several encryption keys.
> CorpNet-Guest.22000 is the guest handshake, already extracted for cracking.

<br>

### Analysis

유선 캡처에서 RADIUS shared secret이 새고, 그걸로 MS-MPPE 키를 풀면 CorpNet-Ent 단말의 PMK가 나온다. 엔터프라이즈 프레임에서 조각 두 개와 게스트 키 마스크 `corp-[a-z]{8}-26`을 얻었다. 마스크는 우리 GPU로 100시간쯤 걸려서, 출제자의 파이썬 생성기를 재현해 게스트 패스프레이즈를 구하고 나머지 두 조각을 꺼냈다.

받은 파일은 `wired.pcap`, `air.pcap`, `CorpNet-Guest.22000`이다. `wired.pcap`에는 TFTP 전송 3건(`edge-01-config.txt`, `aaa-secret.part1`, `aaa-secret.part2`)과 RADIUS 인증 3쌍이 있고, 설정 백업에 `secret = base64d(part1) XOR base64d(part2)`라고 적혀 있다.

`air.pcap`은 앞 49프레임이 시나리오, 나머지 6,000프레임은 미끼 SSID 잡음이다. BSSID `:01`이 802.1X인 CorpNet-Ent(단말 3대), `:02`와 `:03`은 둘 다 WPA2-PSK인 CorpNet-Guest다. EAPOL Key Info가 전부 descriptor version 0(`0x0108` 등)이라 메시지는 방향과 nonce로 구분했다. 받은 `.22000`은 `:02` 핸드셰이크이고, `:03` 핸드셰이크와 게스트 그룹키는 `air.pcap`에만 있다.

<br>

### Solve

#### 1. CorpNet-Ent

두 파트를 XOR한 RADIUS secret(`<redacted>`)과 Access-Request의 Request Authenticator로 Access-Accept의 MS-MPPE-Recv-Key를 RFC 2548대로 풀었다. 앞 32바이트가 단말 PMK이고, 세 개 모두 M2 MIC로 검증됐다.

데이터 프레임은 8바이트 태그 CCMP다. 처음엔 태그가 계속 안 맞았는데 AAD를 잘못 만든 탓이었다. 평문에 LLC 헤더는 없다.

```python
# 간략화
h = f[24:32]; pn = bytes([h[7], h[6], h[5], h[4], h[1], h[0]])
nonce = b"\x00" + f[10:16] + pn                   # 00 | A2 | PN
aad = b"\x08\x02" + f[4:22] + b"\x00\x00"        # FC(Protected 비트 제거) | A1 A2 A3 | SC=0
pt = AESCCM(k, tag_length=8).decrypt(nonce, f[32:], aad)
```

```text
preliminary marker: sherlockd{2f0c7d_4a9e23_tr0ll}gdg
ENT_U token = 2f0c7d
the last two blanks live on SSID CorpNet-Guest (WPA2-PSK). key mask: corp-[a-z]{8}-26 . crack the guest handshake (hashcat -m 22000).
guest group epoch to trust = 2
#21 :01 broadcast PN=9 key=GTK#19 [epoch 1] MIC OK
ENT_G token = 4a9e23
```

preliminary marker는 제출해 봤는데 오답이었다. 여기까지 `sherlockd{2f0c7d_4a9e23_<?>_<?>}gdg`.

#### 2. 게스트 핸드셰이크

`hashcat -m 22000`은 `Salt-value exception`으로 멈춘다. `module_22000.c`가 `key_information & 3`이 1~3이 아니면 거부하는데 파일 값이 `0x0108`이다. EAPOL 바이트는 그대로 두고 keyver만 2로 쓴 mode 2500 hccapx로 GPU는 돌렸지만, 26^8개 마스크는 530~570 kH/s로 101~109시간이었다.

#### 3. 생성기 재현

돌파구는 [Ticketmaster](../ticketmaster/) 플래그였다. 그 hex 24자리 `2f0c7d4a9e236c5f2e02de77`를 6자씩 자르면 앞 두 개가 ENT_U, ENT_G와 똑같다. 12 hex가 우연히 맞을 리는 없으니 두 문제가 같은 생성기에서 나온 듯.

생성기는 Python `random.Random(20261109)`였다. `getrandbits(8)` 스트림으로 보면 0~11번이 이 문제의 네 조각, 60~155번이 Ent PMK 3개, 300번 근처와 535번 근처가 nonce들이다. 526번부터 `rng.choice(string.ascii_lowercase)`를 8번 부르면 `corp-<redacted>-26`이 나오고, PBKDF2한 PMK가 `:02`(#25)와 `:03`(#30) M2 MIC에 모두 맞았다. 크랙은 필요 없었다. 다만 마지막 두 조각의 순서는 몰라서 게스트 트래픽도 풀었다.

#### 4. 게스트 epoch

`:03` AP는 핸드셰이크 뒤 그룹 메시지 6개를 보낸다. MIC가 맞고, 키가 unwrap되고, replay counter가 마지막으로 받은 값보다 클 때만 새 epoch로 셌다.

```python
# 간략화
fresh = rc > last_rc
if kdl:
    try: gtk = aes_key_unwrap(kek, bytes(e[99:99 + kdl]))
    except Exception: gtk = None
    if fresh and good and gtk: ep += 1
if fresh and good: last_rc = rc
```

```text
   group msg #36 replay=12 mic=ok  -> epoch 2
   group msg #39 replay=12 mic=ok  -> REPLAY/STALE (replay counter 12 <= 12) - not a new epoch
GST_U token = 6c5f2e
append the last two tokens as GST_U then GST_G.
#38 :03 broadcast PN=32 key=GTK#36 [epoch 2] MIC OK
GST_G token = 02de77
```

#39는 #36을 바이트 그대로 재전송한 프레임이라 epoch가 아니다. 브로드캐스트 평문에 epoch 번호가 적혀 있어 헷갈릴 일은 없었다. ENT_U, ENT_G, GST_U, epoch 2의 GST_G 순으로 붙이면 3단계의 hex와 같다.

#### 삽질

8글자는 사전 단어, rockyou의 `^[a-z]{8}$`, 홈즈 소설 단어, 두 단어 조합까지 돌렸지만 없었다. Python `random` 시드도 0~8,000,000까지 훑었는데 진짜 시드 20,261,109는 범위 밖이었다. 키 없이 게스트 평문을 얻는 길과 채움 트래픽 속 숨은 데이터도 허탕이었다.

<br>

### Flag

```
sherlockd{2f0c7d_4a9e23_6c5f2e_02de77}gdg
```
