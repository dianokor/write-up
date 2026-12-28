# BYPASS CTF 2026-27 Quals - [Cryptography] number station

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 22:06 KST |

### Description

> An old transmitter still broadcasts on a dead frequency. Every cycle it repeats the same three numbers and a burst of static: a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of.
>
> Find the private value behind the public one. The static decodes with it.

<br>

### Analysis

첨부 `beacon.json`에는 `p`(525비트 소수), `g = 2`, `A`, 그리고 48바이트 `flag_ciphertext`가 들어있다.

"what it was made of"라는 문구로 보아 `p-1`이 잘게 쪼개질것 같다.

2^24까지 나눠보니 2 하나만 나왔고 나머지는 작은 인수가 없는 합성수였다.

중간 크기 소수의 곱일 수 있어서 sympy의 ECM으로 돌려보았다.

![p-1 인수분해](img/03.png)

`p-1 = 2 × (34비트 이하 소수 16개)`였다.

가장 큰 인수가 약 2^34라서 Pohlig-Hellman으로 이산로그를 풀 수 있다.

<br>

### 삽질

`a`를 구한 다음 `sha256(str(a))`, `sha256(a 바이트)`, md5, sha1을 키로 놓고 AES ECB, CBC(앞 16바이트를 IV로), 반복 XOR를 해보았지만 평문이 나오지 않았다.

암호 방식이 적혀있지 않으니 표현 방식과 모드를 더 넓게 대조해야한다.

<br>

### Exploit

소인수마다 BSGS로 `a mod q`를 구하고 CRT로 합쳤다.

`ord(g) = p-1`이라 `a`는 하나로 정해진다.

```python
fs = [2, 904898101, 2455863073, 3786465197, 3914599631, 4609161301, 5689296659, 7174665863, 8354868023,
      8579525827, 8712499427, 10288003463, 12819100267, 14484115433, 15109127641, 15815676271, 17070904247]
def bsgs(h, gg, q):
    m = isqrt(q) + 1; tbl = {}; e = 1
    for j in range(m): tbl.setdefault(e, j); e = e*gg % p
    f = pow(gg, -m, p); y = h
    for i in range(m):
        if y in tbl: return i*m + tbl[y]
        y = y*f % p
rs = []
for q in fs:
    gg = pow(g, (p-1)//q, p); h = pow(A, (p-1)//q, p); rs.append(bsgs(h, gg, q))
a = int(crt(fs, rs)[0]); assert pow(g, a, p) == A

key = hashlib.sha256(a.to_bytes((a.bit_length()+7)//8, 'big')).digest()[:16]
print(AES.new(key, AES.MODE_CTR, nonce=bytes(8)).decrypt(ct))
```

![비밀값 복원](img/01.png)

키 파생 방식과 모드를 함께 대조해보니 `sha256(a의 big-endian 바이트)[:16]`과 AES-128-CTR(nonce 0)에서만 48바이트 전체가 평문으로 나왔다.

![플래그가 나온 실행](img/02.png)

flag is

***BYPASS\_CTF{sm00th\_ord3rs\_sp1ll\_th3\_wh0le\_s3cr3t}***
