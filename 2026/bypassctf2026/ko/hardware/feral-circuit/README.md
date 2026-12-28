# BYPASS CTF 2026-27 Quals - [Hardware] Feral Circuit

| 분야 | 점수 | 풀이 |
|---|---|---|
| Hardware | 200 | 2026-12-26 18:31 KST |

### Description

> A salvaged electronic recorder captured the final moments of an underground laboratory. Its last activity remains unexplained.

<br>

### Analysis

VCD 파일 하나만 주어진다. UART나 SPI 같은 버스가 있을것 같아 신호 목록부터 확인해보았다.

![VCD 신호 목록](img/06.png)

버스는 아니었고 주석에 자체 형식이 그대로 적혀있다.

`MODE 0`은 원래 바이트와 버스 바이트의 짝이라 비트마다 맞춰보면 비트 치환과 XOR을 알수 있다. 오류 비트 11개는 다수결로 걸렀다.

아래에서 `m0`, `m1`, `m2`는 `MODE`별로 모은 (MODE, REF, BUS, ARCHIVE) 표본이다.

```python
mp={}
for p in range(8):
    for l in range(8):
        a=sum(((r[2]>>p)^(r[1]>>l))&1 for r in m0)
        if a<20 or a>len(m0)-20: mp[p]=(l,int(a>len(m0)//2));print('phys',p,'log',l,'xor',int(a>len(m0)//2),'errors',min(a,len(m0)-a))
def dec(b): return sum((((b>>p)&1)^x)<<l for p,(l,x) in mp.items())
raw=bytes(r[2] for r in m1); d=bytes(dec(b) for b in raw)
print(d,zlib.crc32(d))
```

같은 치환으로 `MODE 1`을 되돌리니 `DISPATCH-...` 문자열이 나오고 CRC32도 일치했다.

![DISPATCH 복원](img/02.png)

`MODE 2`의 `ARCHIVE`를 이어붙이면 암호화된 레코드 55개가 나온다.

```python
arc=b''.join(r[3].to_bytes(32,'big') for r in m2);print(len(arc));arc=arc[:1575824]
recs=[];o=0
while o<len(arc):
    n=struct.unpack('>I',arc[o:o+4])[0];recs.append(arc[o+4:o+4+n]);o+=4+n
```

n번 레코드의 열쇠는 앞 레코드의 답이다. 첫 열쇠로 `DISPATCH` 문자열을 넣어보았다.

```python
def openrec(n,prev,domain=b'FC'):
    c=recs[n-1]
    ks=hashlib.shake_256(domain+struct.pack('>I',n)+prev).digest(len(c))
    p=bytes(a^b for a,b in zip(c,ks))
    d=zlib.decompressobj(); r=d.decompress(p,200_000_000)
    return r
```

![첫 레코드](img/03.png)

레코드 안에는 계산 문제가 두 개씩 들어있다. 음? 54번까지 다 풀어야 마지막 레코드가 열린다.

<br>

### 삽질

5번의 자리 배치 문제에서 `before` 제약의 value가 전부 0이라 거짓으로 읽었다.

답이 하나로 나와서 맞는줄 알았으나 6번 레코드가 열리지 않았다.

![열리지 않는 6번](img/04.png)

value는 자리만 채운 값이었고, a가 b보다 앞이라고 읽으니 열렸다.

```python
idx={x:i for i,x in enumerate(N)}
F={'distance':lambda p,q:abs(p-q),'before':lambda p,q:int(p<q),'parity':lambda p,q:abs(p-q)%2}
def chk(c,p,q):
    if c['kind']=='before':return p<q
    if c['kind']=='gap':return abs(p-q)>=c['value']
    return F[c['kind']](p,q)==int(c['value'])
by=[[] for _ in N]
for c in C:a,b=idx[c['a']],idx[c['b']];by[max(a,b)].append((c,a,b))
S=[]
def go(i,pos):
    if i==len(N):S.append(pos[:]);return
    for s in range(10):
        if s in pos:continue
        pos.append(s)
        if all(chk(c,pos[a],pos[b]) for c,a,b in by[i]):go(i+1,pos)
        pos.pop()
go(0,[]);print(len(S));p=S[0];A=','.join(N[p.index(s)] for s in range(10))
```

<br>

### Exploit

답이 틀리면 다음 레코드의 zlib가 깨지므로 한단계씩 맞았는지 확인할 수 있다.

오류가 섞인 문제는 표본을 무작위로 골라 푼뒤 어긋난 개수를 세었다.

1번 레코드의 선형 점화식은 기록마다 값이 정확히 하나씩 틀려있으므로 그 조건에 맞는 계수를 찾았다.

```python
def solve(A,b,p):
    n=len(A[0]);M=[r[:]+[y] for r,y in zip(A,b)]
    for c in range(n):
        q=next((r for r in range(c,len(M)) if M[r][c]%p),None)
        if q is None:return None
        M[c],M[q]=M[q],M[c];iv=pow(M[c][c],-1,p);M[c]=[v*iv%p for v in M[c]]
        for r in range(len(M)):
            if r!=c and M[r][c]: f=M[r][c];M[r]=[(x-f*y)%p for x,y in zip(M[r],M[c])]
    return [M[i][n] for i in range(n)]
def rec(d):
    p=d['modulus'];n=d['order'];T=d['traces'];rnd=random.Random(1)
    def run(c,s,k):
        s=list(s)
        for _ in range(k): s.append(sum(x*y for x,y in zip(c,s[::-1]))%p)
        return s[n:]
    for it in range(5000):
        t=rnd.sample(T,n);c=solve([x[:n][::-1] for x in t],[x[n] for x in t],p)
        if c and all(sum(a!=b for a,b in zip(run(c,x[:n],7),x[n:]))==1 for x in T):
            return ','.join(map(str,c))+'|'+','.join(map(str,run(c,d['terminal_seed'],d['forecast_count'])))
```

최적화 문제는 DP와 가지치기로 풀었다.

같은 1번의 배치 문제는 남은 기구마다 가장 싼 자리를 더한 값이 지금 최소보다 크면 버린다.

```python
def qap(d):
    P=d['placement'];I=d['interaction'];X=d['distance'];n=11
    S=d['sites'];assert all(X[a][b]==abs(S[a][0]-S[b][0])+abs(S[a][1]-S[b][1]) for a in range(n) for b in range(n))
    order=sorted(range(n),key=lambda i:sum(v is not None for v in P[i]))
    INF=10**12;best=[INF,[]]
    def rec(k,used,cost,asg,inc):
        # inc[i][s]: 남은 기구 i를 자리 s에 둘 때의 고정비 + 이미 둔 기구와의 비용
        if cost>best[0]: return
        if k==n:
            if cost<best[0]: best[0]=cost;best[1]=[]
            best[1].append(dict(asg));return
        lb=cost
        for i in order[k:]:
            m=min(inc[i][s] for s in range(n) if not used>>s&1)
            lb+=m
        if lb>best[0]: return
        i=order[k]
        for s in sorted((s for s in range(n) if not used>>s&1 and inc[i][s]<INF),key=lambda s:inc[i][s]):
            ni={j:[inc[j][t]+I[i][j]*X[s][t] for t in range(n)] for j in order[k+1:]}
            asg[i]=s;rec(k+1,used|1<<s,cost+inc[i][s],asg,ni);del asg[i]
    rec(0,0,0,{},{i:[INF if v is None else v for v in P[i]] for i in range(n)})
    assert len(best[1])==1,best
    a=best[1][0];return ','.join(str(a[i]) for i in range(n))+'|'+str(best[0])
```

8번의 예산 문제는 쓴 비용 세 개를 상태로 둔 DP이다. `D(8,3)`은 8번 레코드의 두번째 문제 데이터이고 `J`는 쉼표로 잇는 함수이다.

```python
e=D(8,3);G=e['budgets'];S={(0,0,0):(0,())}
for it in sorted(e['items'],key=lambda i:i['id'])[::-1]:
    N=dict(S)
    for k,(v,l) in S.items():
        q=tuple(a+b for a,b in zip(k,it['costs']))
        if all(a<=b for a,b in zip(q,G)):
            n=(-(v+it['value']),(it['id'],)+l);o=N.get(q)
            if o is None or n<(-o[0],o[1]):N[q]=(-n[0],n[1])
    S=N
v,l=min((-v,l) for v,l in S.values());B=f'{-v}|'+J(l);print(len(S))
```

레코드마다 답을 저장해두고, 1번부터 55번까지 이어서 열었다. `parse`는 `FWR3` 뒤의 SPEC과 DATA를 나누는 함수이다.

```python
prev=open('work/dispatch.bin','rb').read()
for n in range(1,56):
    r=openrec(n,prev)
    if n==55:print(f'record {n:02d} terminal {len(r)} bytes');print(r.decode());break
    g=parse(r);t=[x.decode().split('\n')[0] for k,x in g if k=='SPEC'];prev=open(f'work/a{n:02d}.txt','rb').read()
    print(f'record {n:02d} FWR3 ok, {len(r)} bytes: '+' / '.join(t))
```

54번의 답을 넣으니 마지막 레코드에서 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}***
