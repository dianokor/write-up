# BYPASS CTF 2026-27 Quals - [Miscellaneous] Silver Lake Supply Run

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 150 | 2026-12-27 18:16 KST |

### Description

> A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

txt를 열어보니 한 줄짜리 JSON이고 읽는 방법이 `register`에 다 적혀있다.

![장부의 구조](img/01.png)

평문으로 보이는 문제는 W01 하나뿐이고 나머지 43쪽은 암호화되어있다.

앞 문제 답의 SHA256이 다음 쪽의 키다.

쪽마다 평문의 `digest`가 있어서 답이 틀리면 바로 알수 있다.

<br>

### Exploit

복호화 코드는 쪽마다 같다.

```python
def canon(r): return json.dumps(r,separators=(',',':'),ensure_ascii=True).encode()
def dec(rec,res):   # res = 앞 문제의 답
    k=hashlib.sha256(canon(res)).digest();n=bytes.fromhex(rec['nonce']);c=bytes.fromhex(rec['ciphertext'])
    s=b''.join(hashlib.blake2s(n+i.to_bytes(4,'big'),key=k,digest_size=32).digest() for i in range(len(c)//32+1))
    p=bytes(a^b for a,b in zip(c,s))
    return p if hashlib.sha256(p).hexdigest()==rec['digest'] else None
```

문제는 최단 경로, 배낭, 구간 분할 DP 같은 알고리즘 43개다.

W01은 두 사람을 같은 걸음 수로 움직이는 DP로 풀었다.

```python
# cur[(a,b)] = (최대 보상, 경로 수), a와 b는 두 사람의 행. R행 C열, T=R+C-2
for t in range(1,T+1):
    nx={}
    for (a,b),(v,c) in cur.items():
        for na in (a,a+1):
            for nb in (b,b+1):
                ca,cb=t-na,t-nb
                if na>=R or nb>=R or ca>=C or cb>=C: continue
                if g[na][ca] is None or g[nb][cb] is None or (na==nb and t<T): continue
                w=v+g[na][ca]+(g[nb][cb] if na!=nb else 0)
                o=nx.get((na,nb),(-1,0))
                if w>o[0]: nx[na,nb]=(w,c)
                elif w==o[0]: nx[na,nb]=(w,o[1]+c)
    cur=nx
```

W43까지 풀면 마지막 쪽에서 토큰이 나오고 이 토큰으로 `sealed_archive`가 열린다.

![1층의 끝](img/02.png)

그런데 안에 든것도 장부다. 음?

![두 번째 장부](img/03.png)

이번에는 기록이 19개이고 마지막 기록이 플래그라고 적혀 있다.

첫 줄의 배차 문제를 DP로 풀어 층마다 글자를 읽으면 `DISPATCH-...`가 나오는데 이것이 첫 키다.

```python
def dec(line,prev):   # prev = 앞 기록의 답들을 줄바꿈으로 이은 것
    n,c=line.split('|',1);c=base64.b85decode(c)
    s=hashlib.shake_256(b'WS'+int(n).to_bytes(4,'big')+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,s)))
```

기록마다 문제가 두 개씩이고 가상 언어 해독, 노노그램, VM 역산처럼 종류가 전부 다르다.

일부러 틀리게 넣은 관측값이 섞인 문제가 여럿인데, 틀린 개수나 CRC 같은 검사값이 적혀있어서 그것과 맞는 해만 남겼다.

예를 들어 10번의 점화식은 trace마다 값이 하나씩 틀려있어서, 11개를 무작위로 뽑아 풀고 모든 trace에서 정확히 하나만 어긋나는지 확인했다.

```python
# T = traces, n = 11, run(co,s,k) = 계수 co로 시드 s에서 k개를 이어 계산
# solve_mod = mod p 가우스 소거
eq=[t[:n][::-1]+[t[n]] for t in T]
for _ in range(2000):
    co=solve_mod(rnd.sample(eq,n),p)
    if co and all(sum(x!=y for x,y in zip(run(co,t[:n],len(t)-n),t[n:]))==1 for t in T): break
```

18번까지 풀어 마지막 기록을 여니 플래그가 나왔다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}***
