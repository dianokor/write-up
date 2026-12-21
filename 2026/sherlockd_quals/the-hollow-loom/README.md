# Sherlock'd 2026 Quals - [Miscellaneous] The Hollow Loom

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Miscellaneous | 392 | 2026-12-21 00:14 KST (first blood) |

### Description

> Spitalfields, 1898. A silk weaver is dead, and four woven leaves lie on his loom. Only one is real.
> "Every weaver signs his cloth somewhere, Watson. We need only learn how this one counted his threads."

<br>

### Analysis

핸드아웃은 41비트 seed를 64워드 상태로 펼치는 "loom" 검증기, trace 후보 4개, receipt, 봉인된 플래그다. 바이너리에서 상태 함수를 다시 만들고 보정용 seed를 Unix ms 타임스탬프로 읽었다. 2026년 구간에 없어서 GPU로 전 구간을 돌렸고, seed `0x17DCB18DBE0`이 나오자 나머지는 저절로 풀렸다. 퍼스트 블러드였다.

`handout.zip`에는 검증기(`loom-linux`, `loom-win64.exe`), 56바이트 trace 4개, `receipt.bin`, `stimulus.bin`, `flag.seal`, 그리고 답까지 들어 있는 보정 세트(`calibration.*`)가 있다. README는 스펙을 수수께끼로 써 둔 것이었다. "The seed's written word is wider than its live teeth"는 16hex 필드에 41비트만 유효하다는 뜻이고, `1952`는 CRC-32, `FIPS 180-4`는 SHA-256, "split"과 "shuffle"은 SplitMix64, `Durstenfeld`는 셔플이다. `calibrated.flag`의 플래그는 미끼다.

검증 로직은 거의 `sub_405940` 한 함수에 있고, 에러 문자열이 seed 범위, trace 바인딩, fabric, route, seal 순이라 그대로 체크리스트였다. trace(`HLM2`)에는 nonce와 digest 8워드가, receipt(`HLR1`)에는 salt와 trace, stimulus 해시, 커밋이 들어 있다. 4개 trace 중 receipt에 묶인 건 `weave.trace` 하나다.

```text
$ sha256sum weave.trace | cut -c1-16
c144eabfac76dcbd
$ od -A d -t x1 -j 16 -N 8 receipt.bin
0000016 c1 44 ea bf ac 76 dc bd
```

route는 seed와 salt로 다시 계산되니 미지수는 seed 하나다. 보정 seed `0x17C5A91D3E2`를 Unix ms로 읽으면 2021-10-07 11:44:38.882 UTC라서 진짜 seed도 ms 타임스탬프인 것 같았음.

<br>

### Solve

#### 1. fabric 재구현

상태는 u32 64레인이다. epoch 52번 동안 손 A, B, C가 차례로 `i ≡ k (mod 3)` 레인을 이웃 셋과 손별 키 `v91`로 다시 쓴다. digest는 epoch 26(fold) 뒤의 레인 0, 7, 23, 41과 epoch 52(hem) 뒤의 레인 58, 63, 29, 11이다. README의 "A hand sees fresh work left by its predecessor. The old-state copy is a different cloth"는 한 손 안에서는 시작 시점 상태를 읽고, 다음 손은 앞 손이 쓴 값을 읽는다는 뜻이었다.

```python
# 간략화 (scripts/loom.py)
OFFS = [(1, 7, 13), (3, 11, 23), (5, 17, 29)]
ROT = [5, 11, 17]

def hand(st, seed, nonce, r, k):
    slo, shi = seed & M, (seed >> 32) & M
    nlo = nonce & M
    v84 = r - 1; v81 = 3 * (r - 1); v85 = v81 + 7 * k
    old, new = st, list(st)
    v91 = lb(slo ^ ((0x9E3779B9 * r) & M) ^ ((0x85EBCA6B * (k + 1)) & M)
             ^ ror(shi, ((v84 + k) % 31) ^ 31))
    a, b, c = OFFS[k]
    for i in range(k, 64, 3):
        r1 = ror(v91 ^ old[(i + a) & 63], ((v85 + i) % 31) ^ 31)
        B = (old[(b + i) & 63] - 1028477387 * (i + 1)) & M
        r2 = ror(old[(i + c) & 63] ^ ((222755087 * v81) & M) ^ nlo,
                 ((v84 + 11 * k + 3 * i) % 31) ^ 31)
        inner = ((((old[i] + r1) & M) ^ (B & r2)) + v91 + 374761393 * i) & M
        new[i] = ((v91 >> (8 * (i & 3))) ^ rol(inner, ROT[k])) & M
    return new
```

route는 `salt ^ seed ^ 0x484C4D2D524F5554`("HLM-ROUT")로 시드한 SplitMix64로 0..63을 Durstenfeld 셔플한 것이다. 보정 seed를 넣으면 fabric, route, 출력 커밋이 모두 맞았다.

#### 2. 탐색

2^41개를 CPU로 돌리면 몇 주라 OpenCL 스캐너를 짰다. epoch 26까지만 돌려 fold 4워드(128비트)만 비교하고, 맞은 후보만 파이썬에서 8워드 전부 다시 본다. 보정 seed를 찾는 것과, 범위 양끝을 포함해 digest를 심어 둔 seed 10개를 모두 찾는 것까지 확인했다. 로컬 카드로 약 157 Mseed/s, 전체가 3.9시간쯤이다.

문제를 만들 때 seed를 뽑았을 것 같아 2026년 구간부터 봤지만 없었다. 그래서 2^40을 기준으로 로컬 카드와 빌린 GPU 서버로 전체를 나눠 쓸었다.

```text
done FC00000000..10000000000 in 109.1s (157.46 Mseed/s) hits=0
done F800000000..FC00000000 in 109.0s (157.64 Mseed/s) hits=0
```

빌린 서버가 5분 안에 `0x17DCB18DBE0`(2021-12-18 01:12:23.776 UTC)을 찾았다.

#### 3. 봉인 풀기

마지막 상태 256바이트, route, seed, salt로 SHA-256 키를 만들고, 키스트림은 SHA-256 카운터 모드다. 도메인 문자열 끝의 NUL까지 넣어야 맞는다.

```python
# 간략화 (work_b/decrypt.py)
key = sha(b"HLM/flag-key/v1\0" + struct.pack('<QQ', seed, salt) + bytes(r) + stb)
pt = bytearray(); ctr = 0
while len(pt) < n:
    ks = sha(b"HLM/flag-stream/v1\0" + key + struct.pack('<I', ctr))
    for x in ks:
        if len(pt) < n: pt.append(x ^ ct[len(pt)])
    ctr += 1
print("tag ok:", sha(b"HLM/flag-tag/v1\0" + key + pt) == seal[8 + n:8 + n + 32])
```

```text
digest match: True
tag ok: True
commit ok: True
PT: b'sherlockd{ordered_phases_leave_no_shadow_7d9a5}gdg'
```

이 seed와 route로 만든 `real.circuit`을 `./loom-linux --check`에 넣자 `accepted:`와 플래그가 나왔다.

#### 삽질

보정 seed를 다른 보정 입력의 해시에서 끌어내려던 시도와 `stimulus.bin`을 SplitMix64 출력으로 보고 역산한 시도는 둘 다 빈손이었다. zip 날짜와 PE 타임스탬프 근처도 없었다. 대회 날짜가 아니라 보정 seed 근처부터 봤어야 했다. 진짜 seed는 보정 seed에서 약 71.6일 뒤로, 로컬 속도로 40초면 닿는 거리였다.

<br>

### Flag

```
sherlockd{ordered_phases_leave_no_shadow_7d9a5}gdg
```
