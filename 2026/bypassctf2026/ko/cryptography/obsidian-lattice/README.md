# BYPASS CTF 2026-27 Quals - [Cryptography] Obsidian Lattice

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 200 | 2026-12-27 18:36 KST |

### Description

> The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.

<br>

### Analysis

첨부는 `Obsidian_Lattice.json` 하나이고 `bench`, `streams`, `archive`가 들어 있다.

`bench`는 `a,b,c,(ab+c) mod p` 꼴로 18행이 있는데 `p`가 빠져있다.

행마다 `ab+c`에서 결과를 빼고 gcd를 구해보니 1이 나왔다.

그래서 `p` 후보를 하나씩 대입해보니 18행 중 15행만 맞는 소수가 하나 나온다.

![소수 후보가 하나만 남은 실행](img/01.png)

`streams`의 `calibration`을 맞춰보니 tag는 x를, export는 y를 affine으로 바꾼 값이었다.

`samples`에는 다항식 두개의 값이 합과 곱으로만 적혀 있어서 export를 되돌리고 이차식의 근으로 두 값을 구했다.

어느 근이 어느 다항식의 값인지 알수 없어서 10개를 뽑아 근을 하나씩 찍고 9차로 보간하기를 반복했다.

```python
for si,s in enumerate(d['streams']):
    # ... rows = 샘플마다 (x, 두 근). 근이 없으면 None
    good=[r for r in rows if r[1]]
    random.seed(1); found={}
    for it in range(20000):
        sub=random.sample(good,10)
        pts=[(x,rr[random.randrange(2)]) for x,rr in sub]
        c=interp(pts)                            # interp = 라그랑주 보간
        ok=sum(ev(c,x) in rr for x,rr in good)   # ev = 다항식 값
        if ok>=20:
            found[tuple(c)]=ok
```

스트림마다 44개 중 37개가 맞는 다항식이 두 개씩 나온다.

`packing`에 적힌 대로 계수를 u16be로 이어 붙이니 순서 하나에서만 CRC32가 맞고 dispatch가 나온다.

![CRC32가 맞은 순서와 dispatch](img/02.png)

<br>

### Exploit

`archive`의 folio 55개는 앞 folio의 답이 다음 folio의 키가 되는 체인이고 첫 키는 dispatch다.

```python
def dec(i,prev):   # i는 1부터, 첫 prev는 dispatch
    ct=bytes.fromhex(E[i-1])
    ks=hashlib.shake_256(b'OL'+i.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(a^b for a,b in zip(ct,ks))).decode()
```

첫 folio를 열어보니 퍼즐이 두 개 들어있다.

퍼즐 이름마다 solver를 만들어 풀고 답 두 개를 LF로 이어 다음 folio를 열었다.

![첫 folio의 답 두 개](img/03.png)

이런 folio가 54개, 퍼즐은 108개(종류는 94가지)다.

<br>

### 삽질

답이 틀리면 다음 folio의 zlib이 깨지는데 두번 깨졌다.

folio 5의 Reversible Loom은 규칙과 회전 수를 `193,2`로 적었더니 6번이 열리지 않았다.

좌우와 회전 방향을 바꿔가며 네가지를 대입해 보니 회전 방향을 반대로 본 것이었고 `193,45`로 열렸다.

folio 45의 Fragmented Seating은 열 사람을 조건 32개에 맞게 앉히는 퍼즐이다.

`before` 조건 15개는 `value`가 전부 0이라서 a가 앞이 아니라는 뜻으로 읽었다.

배치는 딱 하나로 나왔는데 46번이 열리지 않는다. 음?

```python
def fragmented_seating(rec):
    # ...
    def ok(c,pos):   # c = (a, b, 종류, value), pos = 사람마다 앉은 자리
        a,b,k,v=c; pa,pb=pos[a],pos[b]; d=abs(pa-pb)
        if k=='distance': return d==v
        if k=='parity': return d%2==v
        if k=='gap': return d>=v
        # BEFORE_MODE 0 = value를 참거짓으로 읽음, 1 = value 무시
        if k=='before': return (pa<pb)==bool(v) if BEFORE_MODE==0 else pa<pb
```

`value`를 무시하고 a가 앞이라고만 두니 정확히 거꾸로 앉은 배치가 나왔고 46번이 열렸다.

48번부터는 앞에서 나온 퍼즐만 나와서 만들어둔 solver로 그대로 통과했다.

54번 답으로 55번을 여니 퍼즐 대신 플래그가 들어 있다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}***
