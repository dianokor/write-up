# BYPASS CTF 2026-27 Quals - [Forensics] Firefly Darkroom

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-27 18:13 KST |

### Description

> A hidden Firefly laboratory yielded two sets of photographic exposures from shortly before its evacuation. Both appear to depict the same scenes, yet the images differ in orientation, color and certain unexpectedly small details. Someone may have used the second exposure to preserve information that could not safely be written down. The surviving photographs hold enough evidence to investigate what was changed.

<br>

### Analysis

BMP 헤더에는 크기가 39798바이트로 적혀있는데 실제 파일은 641826바이트다.

그림이 끝난 자리를 열어보니 `SNTRAIL1` 뒤에 JSON이 보인다.

![BMP 뒤에 붙은 꼬리](img/01.png)

JSON에 규격이 전부 적혀 있다.

23x23 패널 12쌍이 있고, 두번째 노출은 회전/반사, 순환 이동, 채널 순서, 채널별 덧셈값이 바뀌어 있다.

같이 적힌 anchor 좌표에 맞는 변환은 패널마다 하나뿐이었다.

정렬한 뒤 지정된 좌표에서 채널값 차이가 +1이면 1, -1이면 0으로 읽었다.

읽은 비트를 이어서 hex로 바꾼 것이 토큰이고, 토큰의 SHA256이 뒤에 붙은 암호문의 키다.

![토큰 복원과 sha256 확인](img/02.png)

<br>

### Exploit

나온 것은 또 BMP였고 맨끝에 `BMF3` 꼬리가 또 있다. 음?

![2단계 BMP의 꼬리](img/03.png)

이번에는 파란 채널이 바뀐 자리를 읽어 `DISPATCH-...`문자열을 얻었다.

꼬리에 적힌 CRC32와 일치했다.

뒤에는 패킷이 19개 있다.

첫 패킷의 키는 이 문자열이고 그다음부터는 앞 레코드의 답을 줄바꿈으로 이은 것이 키가 된다.

```python
def dec(i, prev):   # pk = 패킷 목록, prev = 첫 키 또는 앞 레코드의 답
    ks = hashlib.shake_256(b'SN' + i.to_bytes(4, 'big') + prev).digest(len(pk[i-1]))
    return zlib.decompress(bytes(x ^ y for x, y in zip(pk[i-1], ks)))
```

레코드 18개에 퍼즐이 두개씩, 모두 36개가 들어있다.

답이 하나라도 틀리면 zlib이 풀리지 않으므로 다음 패킷이 열리면 맞은것이다.

틀린 관측이나 미끼가 섞인 문제가 절반을 넘어서, 표본을 뽑아 식을 풀고 나머지와 맞는 개수를 세는 방법을 여러번 사용했다.

아래는 2번 레코드의 F257 affine 복원이다.

```python
# P: (입력, 출력) 30쌍, modsolve: 법 p 가우스 소거로 유일해를 구한다
for k in range(6):
    while True:
        S = random.sample(P, 7)
        v = modsolve([x + [1, y[k]] for x, y in S], p)
        if v is None: continue
        good = sum((sum(a*b for a, b in zip(v, x + [1])) - y[k]) % p == 0 for x, y in P)
        if good >= 25: rows.append(v); break
```

나머지는 퍼즐에 맞춰 풀었다.

격자 복원은 정수계획법, 타일 49장과 폴리오미노는 백트래킹, 서열 정렬과 삼각분할은 DP, 배치는 분기한정을 사용했다.

18번까지 답을 넣으니 19번 패킷에서 플래그가 나왔다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS\_CTF{wh47\_7h3\_l19h7\_l3f7\_83h1nd}***
