# BYPASS CTF 2026-27 Quals - [Forensics] FEDRA Blackout Logs

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-27 14:13 KST |

### Description

> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve.

<br>

### Analysis

이미지를 열어보니 맨앞에 `BLKCAP7`과 JSON 규격이 그대로 적혀있다.

뒤로는 `BSEC` 섹터 1383개가 순서 없이 놓여있고 섹터 번호는 비트 순서를 섞은 뒤 XOR한 값이다.

규격에 있는 `calibration`에서 0과 2의 거듭제곱만 보면 배선을 바로 알 수 있었다.

```python
c=dict(calibration)  # 논리 번호 -> 물리 번호
X=c[0]; P=[c[1<<i]^X for i in range(16)]
def phys(l):
    r=X
    for i in range(16):
        if l>>i&1: r^=P[i]
    return r
```

root에서 SHA256이 맞는 색인만 따라가니 extent 205개가 나왔다.

하나씩 빠진 데이터 섹터는 XOR 패리티로 되살렸다.

![빠진 섹터를 채우고 전체 SHA256이 맞았다](img/01.png)

풀린 파일은 `BLKT2`라는 또다른 이미지였다.

같은 순번의 `HIX2`가 5개씩 있어 헤더에 있는 마지막 해시부터 거꾸로 따라갔다.

조각 A와 B는 SHA256이 맞는 짝만 골랐다.

![D 조각 3개를 이어 풀었다](img/02.png)

<br>

### 삽질

`DISPATCH-...`가 나왔는데 플래그 형식이 아니다. 음?

남은 섹터를 다시 보니 1339번에 `PLV4`라는 규격이 하나 더 있었다.

![DISPATCH는 다음 층의 열쇠였다](img/03.png)

기록 17개가 사슬로 묶여있고 앞 답이 다음 기록의 열쇠다.

기록 2까지 풀고 앞 답을 전부 이어 넣어보니 기록 3이 열리지 않았다.

바로 앞 기록의 답만 넣어야했다.

![열쇠에 들어가는 답의 범위](img/04.png)

<br>

### Exploit

`S`는 CRC가 맞는 `PLX4` 조각을 기록 번호별로 모은 것이고 `prev`는 바로앞 기록의 답을 줄바꿈으로 이은 문자열이다.

```python
def openrec(q,prev):
    n,ps=[(k[1],v) for k,v in S.items() if k[0]==q][0]
    c=b''.join(ps[i][0] for i in range(n))
    k=hashlib.shake_256(b'BA'+struct.pack('>I',q)+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

기록 1부터 16까지는 문제가 두개씩 들어있다.

작업 배치, BWT 복원, 타일 맞추기, 원형 DNA 조립, F257 다항식 복구 같은 것들이고 풀이 규칙은 기록마다 적혀있다.

zlib이 풀리면 앞 답이 맞은 것이라 하나씩 확인하며 넘어갈수 있었다.

기록 8은 모든 시점에 점이 있는 궤적이 19개나 나와서 자료에 적힌 시작점 `anchored_position`으로 골랐다.

16번 답으로 마지막 기록을 여니 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{7h3_c17y_n3v3r_w0k3}***
