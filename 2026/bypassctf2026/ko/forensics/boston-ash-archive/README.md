# BYPASS CTF 2026-27 Quals - [Forensics] Boston Ash Archive

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-27 18:15 KST |

### Description

> A fire destroyed a FEDRA administrative wing in Boston, leaving behind a storage archive that appeared beyond recovery. Its remaining data contains damaged fragments, competing revisions and references to records that no longer seem to exist. Someone preserved a final account of the incident before the building burned, and the surviving pieces may be enough to reconstruct that account.

<br>

### Analysis

주어진 SQLite를 열어보니 `volume` 테이블에 복원 규격이 JSON으로 적혀있었다.

![volume 규격](img/01.png)

규격대로 주소, 필드, 버스 보정값을 다수결로 구하고 8개 lane을 GF(256) 다항식으로 복원했다.

`stripe_hash`와 맞는 조합만 고르니 stripe 234개가 모두 살아났고 안에서 또 SQLite가 나왔다.

![1단계 복원](img/02.png)

두번째 SQLite의 journal을 `page_map`의 digest까지 재생하니 세 번째 SQLite가 나왔다.

세번째에는 손상 방식이 서로 다른 객체 32개가 `RBL7` 블록의 다음 객체 ID로 이어져있다.

32개의 share를 XOR한 토큰으로 `sealed_evidence`가 풀렸다.

![블록 32개와 봉인 해제](img/03.png)

마지막 SQLite에는 묶음 20개가 있고 앞 묶음의 문제를 풀어야 다음 묶음의 키가 나온다.

<br>

### 삽질

3번과 4번 문제의 해가 하나뿐인데도 묶음 3이 열리지 않았다.

키에 이전 답을 전부 넣었는데, 확인해보니 직전 묶음의 답만 넣어야했다.

![키 범위 비교](img/04.png)

36번 Textile Codec은 run을 같은 글자의 반복으로 풀어서 16블록 중 4개만 CRC를 통과했다.

run을 MTF index의 반복으로 고치니 16블록이 모두 나왔다.

<br>

### Exploit

묶음을 여는 부분이다.

`dispatch`는 마지막 SQLite의 journal을 이어서 얻은 첫 키이고, `A[last:used]`는 직전 묶음의 답이다.

```python
prev = dispatch if i == 1 else '\n'.join(A[last:used]).encode()
ks = hashlib.shake_256(b'BI' + struct.pack('>I', i) + prev).digest(len(ct))
r = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
```

36번에서 고친부분이고, `r`은 (count, index) 바이트열, `t`는 MTF 표, `L`은 복원한 BWT 마지막 열이다.

```python
for i in range(0, len(r), 2):
    for _ in range(r[i]):
        v = t.pop(r[i+1])
        t.insert(0, v)
        L.append(v)
```

38문제를 풀고 묶음 20을 여니 문제 대신 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}***
