# BYPASS CTF 2026-27 Quals - [Miscellaneous] Firefly Infected Trials

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 150 | 2026-12-26 15:55 KST |

### Description

> Beneath the abandoned Firefly hospital, researchers left a notebook documenting a succession of experiments involving an unfamiliar device. (...) The notebook appears to follow a deliberate progression, with the outcome of one experiment necessary to understand another.

<br>

### Analysis

JSON을 열어보니 실험은 첫번째 것만 평문이고 나머지 33쪽은 암호문이다.

![register 절](img/01.png)

앞 답의 `SHA256`이 다음 쪽의 key이다. digest도 있으니 답이 맞는지 바로 확인할수 있다.

```python
def canon(r): return json.dumps(r,separators=(',',':'),ensure_ascii=True).encode()
def dec(s,key):
    n=bytes.fromhex(s['nonce']);c=bytes.fromhex(s['ciphertext']);o=b'';i=0
    while len(o)<len(c):
        o+=hashlib.sha3_256(key+n+i.to_bytes(4,'big')).digest();i+=1
    p=bytes(a^b for a,b in zip(c,o))
    return p if hashlib.sha256(p).hexdigest()==s['digest'] else None
def openpage(num,result):
    s=[x for x in D['sealed_experiments'] if x['number']==num][0]
    return dec(s,hashlib.sha256(canon(result)).digest())
```

L01은 게이트마다 연산 6개를 넣어보고 기록과 틀린 행이 가장 적은 것을 골랐다.

```python
G={'AND':lambda a,b:a&b,'OR':lambda a,b:a|b,'XOR':lambda a,b:a^b,'NAND':lambda a,b:1-(a&b),'NOR':lambda a,b:1-(a|b),'XNOR':lambda a,b:1-(a^b)}
def solve():
    d=D['first_experiment']['data'];T=d['trace'];W=d['wires'];opts=[]
    for i,(a,b) in enumerate(W):
        s=sorted((sum(f(r[a],r[b])!=r[9+i] for r in T),n) for n,f in G.items());opts.append(s)
    def ok(gs):
        bad=0
        for r in T:
            v=r[:9]
            for g,(a,b) in zip(gs,W): v.append(G[g](v[a],v[b]))
            k=sum(x!=y for x,y in zip(v,r))
            if k>1:return False
            bad+=k
        return bad==13
    c=[[n for m,n in s if m<=13] for s in opts]
    return opts,[list(g) for g in product(*c) if ok(g)]
```

나머지도 논리 회로, SAT, 오류가 섞인 선형식 같은 작은 문제라 쪽마다 스크립트를 하나씩 짰다.

L33까지 풀면 token이 나오고 `sealed_archive`가 풀린다.

`tok`이 token이고 `D`는 처음의 JSON이다.

```python
A=D['sealed_archive'];ds=A['descriptor'];c=base64.b64decode(A['data']);k=hashlib.sha256(tok).digest();nn=bytes.fromhex(ds['nonce'])
s=b''.join(hmac.new(k,nn+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(c)//32+1))
p=zlib.decompress(bytes(a^b for a,b in zip(c,s)))
```

음? 안에 두번째 묶음 20개가 또 들어있다.

<br>

### 삽질

S08 좌석 문제에서 `before`의 `value`가 전부 0이길래 거짓으로 읽었다.

배치가 하나로 정해져서 맞는 줄 알았으나 다음 쪽이 열리지 않았다.

![before 해석 비교](img/03.png)

`value`는 무시하고 설명대로 a가 b보다 앞이라고 읽어야한다.

`K`는 (a, b, 종류, value)로 바꾼 제약이고 `S`에 배치가 모인다.

```python
def ok(pos,i):
    for a,b,k,v in K:
        if max(a,b)!=i:continue
        x=pos[a]-pos[b];z=abs(x)
        if not {'distance':z==v,'before':x<0,'parity':z%2==v,'gap':v is None or z>=v}[k]:return False
    return True
def go(pos):
    if len(pos)==len(N):S.append(pos);return
    for s in range(len(N)):
        if s not in pos and ok(pos+[s],len(pos)):go(pos+[s])
go([]);print(len(S))
```

<br>

### Exploit

두번째 묶음은 64비트 패리티 식을 풀어 나온 `DISPATCH-...`가 첫 key이고, 그 뒤로는 앞 쪽의 답들을 LF로 이어 붙인 값이 key이다.

```python
def solve_block(obs):
    rows={}
    for r,p in obs:
        v=int(I['mask_rows'][r],16)|p<<64
        for b in sorted(rows,reverse=True):
            if v>>b&1: v^=rows[b]
        low=v&(2**64-1)
        if not low:
            if v: return None
            continue
        b=low.bit_length()-1
        for k in rows:
            if rows[k]>>b&1: rows[k]^=v
        rows[b]=v
    return rows
def opens(seq,prev):
    ct=bytes.fromhex(I['archive'][seq-1])
    ks=hashlib.shake_256(CF['domain'].encode()+seq.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    try:return zlib.decompress(bytes(a^b for a,b in zip(ct,ks)))
    except zlib.error:return None
# ...
if __name__=='__main__':
    out=b''
    for o in I['observations']:
        r=solve_block(o);print(len(o),r and len(r))
        out+=sum(1<<b for b,v in r.items() if v>>64&1).to_bytes(8,'little')
    out=out[:CF['dispatch_bytes']];print(out,zlib.crc32(out)==CF['dispatch_crc'])
    # ...
```

`I`는 풀린 묶음, `CF`는 그 안의 설정이고 `domain`은 `IL`이다.

VM 문제는 opcode 배치 5040개를 전부 넣어 trace와 맞는 것을 찾고 프로그램을 거꾸로 돌렸다.

`T`는 trace이고 `pg`는 거꾸로 돌릴 프로그램이다.

```python
NM=['XOR','ADD','ROL','SWAP','MIX','MUL','XORMIX']
rl=lambda x,k:((x<<k)|(x>>(8-k)))&255
def step(r,o,a,b):
    if o=='XOR':r[a]^=b
    elif o=='ADD':r[a]=(r[a]+b)&255
    elif o=='ROL':r[a]=rl(r[a],b%8)
    elif o=='SWAP':r[a],r[b]=r[b],r[a]
    elif o=='MIX':r[a]=(r[a]+r[b])&255
    elif o=='MUL':r[a]=r[a]*(b|1)&255
    else:r[a]^=r[b]
def back(r,o,a,b):
    if o=='XOR':r[a]^=b
    elif o=='ADD':r[a]=(r[a]-b)&255
    elif o=='ROL':r[a]=rl(r[a],-b%8)
    elif o=='SWAP':r[a],r[b]=r[b],r[a]
    elif o=='MIX':r[a]=(r[a]-r[b])&255
    elif o=='MUL':r[a]=r[a]*pow(b|1,-1,256)&255
    else:r[a]^=r[b]
T=[(bytes.fromhex(t['before']),t['instructions'],bytes.fromhex(t['exported_after'])) for t in cal['compound_traces']]
sol=[]
for q in permutations(NM):
    m=dict(zip(ops,q));cand=[set(range(n)) for _ in range(n)]
    try:
        for b,I_,e in T:
            r=list(b)
            for o,x,y in I_: step(r,m[o],x,y)
            if sorted(r)!=sorted(e):break
            for i in range(n): cand[i]={j for j in cand[i] if r[j]==e[i]}
        else: sol.append((m,cand))
    except IndexError: pass
print(len(sol),sol)
m,cand=sol[0];perm=[min(x) for x in cand];assert all(len(x)==1 for x in cand)
e=bytes.fromhex(pg['exported_terminal']);r=[0]*n
for i,j in enumerate(perm): r[j]=e[i]
for o,x,y in pg['instructions'][::-1]: back(r,m[o],x,y)
```

오류가 섞인 선형식은 식을 무작위로 뽑아 풀고, 틀린 개수가 조건에 맞는 해를 골랐다.

`p`는 1000003이고 `perm`은 앞에서 맞춘 채널 순서이다.

```python
X=[t['probe'] for t in d['probe_tests']];Y=[t['measured'] for t in d['probe_tests']]
def solve(rows,ch):
    M=[[v%p for v in X[r]]+[Y[r][ch]%p] for r in rows]
    for k in range(n):
        q=next((i for i in range(k,n) if M[i][k]),None)
        if q is None:return None
        M[k],M[q]=M[q],M[k];iv=pow(M[k][k],-1,p);M[k]=[v*iv%p for v in M[k]]
        for i in range(n):
            if i!=k and M[i][k]:
                f=M[i][k];M[i]=[(a-f*b)%p for a,b in zip(M[i],M[k])]
    return [m[-1] for m in M]
A=[None]*n
for ch in range(n):
    for t in range(3000):
        s=solve(random.sample(range(len(X)),n),ch)
        if s and all(v in(0,1) for v in s):
            e=sum(sum(a*b for a,b in zip(s,x))!=y[ch] for x,y in zip(X,Y))
            if e<=d['max_corrupt_per_channel']:A[perm[ch]]=s;break
    else: raise SystemExit(f'fail {ch}')
```

19쪽의 답을 넣으니 마지막 기록이 열렸다.

![19쪽을 푼 실행](img/08.png)

처음부터 다시 이어서 연 코드이다. `ans0.txt`는 `DISPATCH-...`이고, 나머지는 쪽마다 저장해둔 답이다.

```python
for n in range(1,34):
    r=json.load(open(f'{ROOT}/work/results/{n}.json'));p=openpage(n+1,r)
    print(f'L{n:02d} -> {n+1}쪽 SHA256',p is not None,json.loads(p)['record'] if n<33 else 'token '+p.decode()); assert p
A=D['sealed_archive'];c=base64.b64decode(A['data']);k=hashlib.sha256(p).digest();nn=bytes.fromhex(A['descriptor']['nonce'])
s=b''.join(hmac.new(k,nn+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(c)//32+1))
q=zlib.decompress(bytes(a^b for a,b in zip(c,s)));assert hashlib.sha256(q).hexdigest()==A['descriptor']['sha256']
I=json.loads(q);print('봉인 보관본 sha256 True',len(q),I['configuration']['edition'],I['configuration']['count'])
for n in range(1,21):
    prev=open(f'{ROOT}/work/s2/ans{n-1}.txt','rb').read();ct=bytes.fromhex(I['archive'][n-1])
    t=zlib.decompress(bytes(a^b for a,b in zip(ct,hashlib.shake_256(b'IL'+n.to_bytes(4,'big')+prev).digest(len(ct)))))
    print(f'S{n:02d}',' / '.join(x['record'] for x in json.loads(t)['cases']) if n<20 else t.decode())
```

![처음부터 이어서 연 실행](img/07.png)

flag is

***BYPASS_CTF{7h3\_1mp05518l3\_m4ch1n3\_dr34m3d}***
