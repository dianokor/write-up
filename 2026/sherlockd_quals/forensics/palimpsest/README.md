# Sherlock'd 2026 Quals - [Forensics] Palimpsest

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Forensics | 100 | 2026-12-20 14:29 KST |

### Description

> The night Substation 7 failed, four of Holmes's people shared one incident note in a web editor. By morning someone had tidied it. "Trust only the server's own checkpoint," says Holmes.
> All that's left are packet captures from the four laptops, and each one drops packets. Recover what the vault line said at the checkpoint.

<br>

### Analysis

노트북 네 대(alice, bob, carol, dave)의 pcap 4개다. 각자 난독화된 클라이언트 JS를 받은 뒤 WebSocket `/doc/incident-note`에 붙는다(permessage-deflate). 클라이언트가 보내는 건 join 하나뿐이고 나머지는 서버가 보낸 편집 스트림이다.

네 캡처의 서버→클라이언트 바이트 스트림은 hello 프레임 이후 완전히 같았다. 겹치는 구간 차이가 0이라 오프셋을 맞춰 합치면 서로 빠진 패킷을 메울 수 있다.

메시지 종류는 셋이다. type1은 편집 op(insert, delete, toggle)이고 글자는 암호화돼 있다. type2는 snap(32바이트 sha256과 라벨), type3은 presence다. 중간에 텍스트 'codec' 메시지가 와서 복호 함수를 통째로 바꾼다. 키스트림은 SHA256(현재 render() || lam)으로 체인이 걸려 있어서 op를 처음부터 순서대로 다 적용해야만 풀린다.

<br>

### Solve

복호를 다시 짜는 대신 실제 클라이언트 JS를 node vm에서 돌리고 가짜 WebSocket으로 병합 스트림을 먹였다. codec v2 전환은 render 2111이고 op는 4000개였다.

마지막 snap 'checkpoint: saved by alice'의 해시는 render 3121 상태의 sha256과 정확히 일치했다. 일치하는 상태는 이것 하나다. 최종 상태에는 vault 섹션이 아예 없었다.

체크포인트 시점 vault에는 이런 메모가 있다.

```text
[vault memo] sealed = aes-128-gcm(nonce = first 12 bytes); key = sha256(the passphrase erased last)[:16]
sealed: OqHr3m2k...
```

passphrase 줄은 이미 지워진 상태다. 히스토리에서 passphrase와 sealed 값을 모두 모아 서로 맞춰 봤다.

```python
for s, si in seals.items():
    blob = base64.b64decode(s)
    for p in passes:
        key = hashlib.sha256(p.encode()).digest()[:16]
        try:
            pt = AESGCM(key).decrypt(blob[:12], blob[12:], None)
            print('OK', si, p, pt, 'AT CHECKPOINT' if s in R[CP]['s'] else '')
        except Exception:
            pass
```

sealed 3개가 각자 다른 passphrase로 열리고 셋 다 플래그 모양이다. 체크포인트(3121)에 있던 sealed를 연 것은 체크포인트 직전(3117)에 지워진 passphrase(`<redacted>`)였고, 이게 정답이다. 나머지 둘은 체크포인트 앞과 뒤의 미끼였다.

<br>

### Flag

```
sherlockd{p4l1mps3st_7d64313d0c2ff3302f051967}gdg
```
