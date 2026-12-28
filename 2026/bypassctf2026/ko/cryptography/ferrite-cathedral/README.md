# BYPASS CTF 2026-27 Quals - [Cryptography] Ferrite Cathedral

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 250 | 2026-12-27 22:11 KST |

### Description

> Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.

<br>

### Analysis

json을 열어보니 값마다 형식이 글로 적혀있다.

`bench`는 `a,b,c,(ab+c) mod p`, `streams`는 9차 다항식의 표본, `archive`는 암호문 61개다.

`archive.control`에는 여는 식까지 그대로 있다.

앞 기록의 답이 다음 기록의 열쇠이고, 첫 열쇠는 `recovered dispatch`라고 한다.

그러면 앞쪽 값들로 dispatch를 먼저 복원해야한다.

<br>

### 삽질

`ab+c`에서 넷째 값을 빼면 전부 p의 배수일 테니 18줄의 gcd를 구해보았다.

1이 나온다. 음?

![gcd가 1이다](img/01.png)

일부러 깨뜨린 줄이 섞여있을것 같아 두 줄씩 짝지어 gcd를 구해보니 `65539`가 105번 나왔다.

18줄 중 3줄이 깨져있었다.

![두 줄씩 구한 gcd와 archive 규격](img/02.png)

<br>

### Exploit

calibration도 몇 줄이 깨져있어서, 두 점으로 만든 직선 중 가장 많이 나온 것을 골랐다.

`tag`는 x의 일차식, `export`는 y의 일차식이다.

samples에는 다항식 두 개의 값이 합과 곱으로만 들어있다.

이차방정식을 풀면 두 값은 나오지만 어느 쪽이 어느 다항식 것인지는 알 수 없다.

그래서 10줄을 뽑고 근을 아무거나 하나씩 골라 9차식을 맞춘 뒤, 나머지 줄과도 맞는지 보는 것을 반복했다.

```python
# rows: (x, (근1, 근2)), interp: mod p 라그랑주 보간, ev: 다항식 값
for it in range(200000):
    c = interp([(x, rr[random.randrange(2)]) for x, rr in random.sample(rows, 10)])
    ok = sum(ev(c, x) in rr for x, rr in rows)
    if ok >= 20: F[tuple(c)] = ok
    if len(F) == 2: break
```

스트림마다 두 개씩 나왔고, 44줄 중 근이 없는 4줄을 뺀 40줄에서 식마다 37줄씩 맞는다.

네 식의 순서는 적혀있지 않아서 계수를 u16be로 이어붙이는 순서를 전부 바꿔보며 CRC32가 맞는 것을 골랐다.

![첫 열쇠](img/03.png)

```python
# E: archive.entries의 암호문 목록, prev: 앞 기록의 답(처음엔 dispatch)
def openrec(seq, prev):
    c = E[seq-1]
    ks = hashlib.shake_256(b'FC' + struct.pack('>I', seq) + prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a ^ b for a, b in zip(c, ks)))
```

기록 1부터 60까지는 퍼즐이 두 개씩 들어있다.

같은 대회의 다른 문제를 풀면서 모아둔 유형별 풀이 함수로 차례로 풀었고, 두 답을 LF로 이어 다음 열쇠로 넣었다.

답이 틀리면 다음 기록의 zlib이 깨지므로 맞았는지 바로 알 수 있었다.

61번 기록이 플래그였다.

![구해둔 답으로 기록 61개를 다시 연 실행](img/04.png)

flag is

***BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}***
