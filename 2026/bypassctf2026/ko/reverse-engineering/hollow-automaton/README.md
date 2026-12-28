# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Hollow Automaton

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 200 | 2026-12-26 18:31 KST |

### Description

> An abandoned FEDRA controller still holds the remnants of its final operation. Its operator disappeared before the system could be shut down.

<br>

### Analysis

`Hollow_Automaton.cvm`을 열어보니 4글자 태그와 길이로 나뉜 구역 7개가 보인다.

HEAD에 VM 명세가 그대로 적혀있다.

ASMB의 명령 쌍을 비교해보니 물리 명령은 `opcode,a,b`를 뒤집고 고정값으로 XOR한 것이었다.

48쌍 중 5쌍은 값이 하나씩 틀려있어서 다수결로 정했다.

![구역과 ASMB 표](img/01.png)

opcode 번호는 7! 가지를 전부 TRCE에 넣어 확인했고, 한 가지만 100건이 모두 맞았다.

```python
K=(0x9f,0xa3,0x5c);T=D['TRCE'];p=0;R=[]
dec=lambda ph:[(ph[i+2]^K[2],ph[i+1]^K[1],ph[i]^K[0]) for i in range(0,len(ph),3)]
while p<len(T):
    c=T[p];R.append((T[p+1:p+81],dec(T[p+81:p+81+3*c]),T[p+81+3*c:p+161+3*c]));p+=161+3*c
M=[]
for i in range(80):
    M.append(max((lambda x:(x[1],j,x[0]))(Counter(e[i]^b[j] for b,_,e in R).most_common(1)[0]) for j in range(80)))
# ...
rol=lambda x,n:((x<<(n&7))|(x>>(8-(n&7))))&255
N=['XOR','ADD','ROL','SWAP','MIX','MUL','XORMIX']
def step(s,n,a,b,inv=False):
    if n=='XOR': s[a]^=b
    elif n=='ADD': s[a]=(s[a]+(-b if inv else b))&255
    elif n=='ROL': s[a]=rol(s[a],(-b if inv else b)&7)
    elif n=='SWAP': s[a],s[b]=s[b],s[a]
    elif n=='MIX': s[a]=(s[a]+(-s[b] if inv else s[b]))&255
    elif n=='MUL': s[a]=s[a]*(pow(2*b+1,-1,256) if inv else 2*b+1)&255
    elif n=='XORMIX': s[a]^=s[b]
res=[]
for pm in itertools.permutations(N):
    ok=0
    for b,I,e in R:
        s=list(b)
        for o,x,y in I: step(s,pm[o],x,y)
        ok+=all(s[j]^k==e[i] for i,(_,j,k) in enumerate(M))
    res.append((ok,pm))
res.sort(reverse=True);print(res[:3]);pm=res[0][1]
```

TERM에서 PROG 6500개를 거꾸로 실행하니 `DISPATCH-...`가 나왔고 crc32도 맞았다.

```python
P=dec(D['PROG'])
# ...
s=[0]*80
for i,(_,j,k) in enumerate(M): s[j]=D['TERM'][i]^k
for o,a,b in reversed(P): step(s,pm[o],a,b,True)
s=bytes(s);print(s)
n=s[2];data=s[3:3+n];print(data,'crc',s[3+n:7+n].hex(),'%08x'%zlib.crc32(data))
```

![PROG 역실행](img/02.png)

이 값이 ARCV 첫 레코드의 키다.

`arcv()`는 ARCV를 길이대로 잘라 레코드 55개를 돌려준다.

```python
def opn(seq,prev):
    c=arcv()[seq-1];k=hashlib.shake_256(b'HA'+struct.pack('>I',seq)+prev.encode()).digest(len(c))
    x=bytes(a^b for a,b in zip(c,k))
    if seq==55: return x
    try: return zlib.decompress(x)
    except zlib.error: return None
```

풀어보니 이번에는 노노그램이 나온다. 음?

레코드는 55개이고, 1~54번에는 퍼즐이 2개씩 들어있다.

두 답을 이어붙인 값이 다음 레코드의 키라서 건너뛸수 없다.

<br>

### 삽질

9번 레코드의 `count,index`를 같은 글자 반복으로 보고 풀었더니 16조각 중 3개만 CRC가 맞았다.

![잘못 읽은 run](img/03.png)

```python
t=list(T);o=[];ok=True
for c,i in zip(r[::2],r[1::2]):
    if c==0 or i>=len(t): ok=False;break
    x=t.pop(i);t.insert(0,x);o+=[x]*c
# ...
```

글자가 아니라 move-to-front 연산을 count번 반복해야했다.

```python
t=list(T);o=[];ok=True
for c,i in zip(r[::2],r[1::2]):
    if c==0 or i>=len(t): ok=False;break
    for _ in range(c): x=t.pop(i);t.insert(0,x);o.append(x)
# ...
```

![고친 run](img/04.png)

44번에서는 `before`의 `value: 0`을 거짓으로 읽어서 45번이 열리지 않았다.

의미 없이 자리만 채운 값이었다.

`put`은 답을 파일로 저장하는 함수이다.

```python
def ok(c,x,y):
    k,v=c[2:];d=abs(x-y)
    return {'distance':d==v,'before':x<y,'parity':d%2==v,'gap':v is not None and d>=v}[k]
by=[[] for _ in range(n)]
for c in C: by[max(c[0],c[1])].append(c)
sol=[]
def rec(p):
    i=len(p)
    if i==n: sol.append(p);return
    for s in range(n):
        if s in p: continue
        q=p+[s]
        if all(ok(c,q[c[0]],q[c[1]]) for c in by[i]): rec(q)
rec([]);print(len(sol));p=sol[0];put(44,0,','.join(N[p.index(s)] for s in range(n)))
```

<br>

### Exploit

퍼즐마다 풀이를 짜서 하나씩 열었다.

1번의 노노그램은 줄마다 가능한 모양을 전부 만들고, 가로와 세로를 번갈아 걸러냈다. 더 안 줄면 한 칸을 정해보고 다시 거른다.

```python
def comps(k,t):
    if k==0:
        if t==0: yield ()
        return
    for x in range(1,t-k+2):
        for r in comps(k-1,t-x): yield (x,)+r
def pats(runs):
    out=[]
    def rec(i,pos,m):
        if i==len(runs): out.append(m);return
        rest=sum(runs[i:])+len(runs)-i-1
        for s in range(pos,N-rest+1): rec(i+1,s+runs[i]+1,m|(((1<<runs[i])-1)<<s))
    rec(0,0,0);return out
def cands(l):
    r=l['runs'];k=r.count(None);t=l['total']-sum(x for x in r if x);S=set()
    for c in comps(k,t):
        it=iter(c);q=[x if x else next(it) for x in r]
        if sum(q)+len(q)-1<=N: S.update(pats(q))
    a=np.array(sorted(S),dtype=np.int64);return ((a[:,None]>>np.arange(N))&1).astype(np.int8)
R=[cands(l) for l in D['rows']];C=[cands(l) for l in D['columns']]
# ...
q=D['quadrants'];dg=D['diagonals'];sol=[]
def prop(g,R,C):
    ch=True
    while ch:
        ch=False
        for L,ax in ((R,0),(C,1)):
            for i in range(N):
                ln=g[i] if ax==0 else g[:,i]
                kn=ln>=0;c=L[i]
                if kn.any():
                    c=c[(c[:,kn]==ln[kn]).all(1)]
                    L[i]=c
                if not len(c): return False
                s=c.sum(0);new=np.where(s==len(c),1,np.where(s==0,0,-1))
                if (new!=ln).any():
                    ch=True
                    if ax==0:g[i]=new
                    else:g[:,i]=new
    h=N//2
    parts=[g[:h,:h],g[:h,h:],g[h:,:h],g[h:,h:],np.diag(g),np.diag(g[:,::-1])]
    return all((p==1).sum()<=t<=(p!=0).sum() for p,t in zip(parts,q+dg))
def dfs(g,R,C):
    if not prop(g,R,C): return
    if (g>=0).all(): sol.append(''.join(map(str,g.flatten())));return
    best=min([(len(R[i]),0,i) for i in range(N) if len(R[i])>1]+[(len(C[i]),1,i) for i in range(N) if len(C[i])>1])
    _,ax,i=best;ln=g[i] if ax==0 else g[:,i];j=int(np.where(ln<0)[0][0])
    for v in (0,1):
        h=g.copy()
        if ax==0:h[i,j]=v
        else:h[j,i]=v
        dfs(h,list(R),list(C))
dfs(np.full((N,N),-1,dtype=np.int8),R,C);print('해',len(sol));put(1,0,sol[0])
```

8번에는 틀린 채널이 5개 섞여있다. 채널마다 기울기와 절편을 맞춰 되돌린뒤, 5개를 빼고 CRT로 합쳐 해시가 맞는 조합을 찾았다.

```python
for c in C['channels']:
    p=c['modulus'];V=c['test_vectors'];S=set()
    for (x,y),(u,v) in itertools.combinations(V,2):
        if (x-u)%p==0: continue
        g=(y-v)*pow(x-u,-1,p)%p;b=(y-g*x)%p
        if g and sum((g*s+b-t)%p==0 for s,t in V)>=len(V)-C['faults_per_channel']: S.add((g,b))
    assert len(S)==1;g,b=S.pop();q.append((c['channel'],p,(cap[c['channel']]-b)*pow(g,-1,p)%p))
print(len(q));n=len(q)
for bad in itertools.combinations(range(n),5):
    x=0;M=1
    for i in range(n):
        if i in bad: continue
        _,p,r=q[i];x+=M*((r-x)*pow(M,-1,p)%p);M*=p
    if x<1<<150 and hashlib.sha256(x.to_bytes(19,'big')).hexdigest()==D['captures.json']['sha256']:
        put(8,1,f'{x}|'+','.join(sorted(q[i][0] for i in bad)));break
```

답이 틀리면 다음 레코드의 zlib이 풀리지 않으므로 바로 알수 있었다.

48번부터는 앞에 나온 유형이 다시나와서 풀이를 재사용했다.

마지막으로 저장한 답만 가지고 처음부터 이어서 열어보았다. `tlv`는 태그와 길이로 구역을 나눈다.

```python
for n in range(1,56):
    c=arcv()[n-1];k=hashlib.shake_256(b'HA'+struct.pack('>I',n)+prev.encode()).digest(len(c))
    d=zlib.decompress(bytes(a^b for a,b in zip(c,k)))
    # ...
    if n==55: print('레코드 55 (terminal):',d.decode());break
    t=[b.decode().split('\n')[0] for x,b in tlv(d) if x=='SPEC'];print(f'레코드 {n:02d} 열림',len(d),'|',' + '.join(t))
    prev='\n'.join(open(f'{W}/ans/{n:02d}_{i}.txt',newline='').read() for i in range(len(t)))
```

![플래그가 나온 실행](img/06.png)

flag is

***BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}***
