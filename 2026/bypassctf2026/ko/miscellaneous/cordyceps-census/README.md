# BYPASS CTF 2026-27 Quals - [Miscellaneous] Cordyceps Census

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 200 | 2026-12-26 18:31 KST |

### Description

> A handwritten quarantine register was transcribed shortly before its keeper disappeared. The final entries point to an account that was deliberately buried.

<br>

### Analysis

명부라고 해서 열어보니 사람 이름은 하나도 없고 `control, grid, glyph, archive` 네 종류의 줄만 보인다.

![CSV 줄 종류와 control 줄](img/01.png)

`grid`는 스도쿠이고, 푼 숫자로 `glyph`마다 글자를 하나씩 고르면 첫 열쇠가 나올것 같다.

`archive`는 55단계 암호문인데, 앞 단계의 답이 다음 단계의 열쇠로 들어간다.

스도쿠를 풀어보니 해가 하나뿐이었고 `DISPATCH-...` 문자열로 1단계가 풀렸다.

```python
def sudoku(g):
    out=[]
    def rec(b):
        if len(out)>200: return
        best=None
        for i in range(81):
            if b[i]==0:
                r,c=divmod(i,9)
                u={b[r*9+k] for k in range(9)}|{b[k*9+c] for k in range(9)}|{b[(r//3*3+x)*9+c//3*3+y] for x in range(3) for y in range(3)}
                o=[d for d in range(1,10) if d not in u]
                if best is None or len(o)<len(best[1]): best=(i,o)
                if not o: return
        if best is None: out.append(b[:]);return
        for d in best[1]: b[best[0]]=d;rec(b);b[best[0]]=0
    rec(g[:]);return out
def dispatches(rows):
    g=[int(c) for r in rows if r[0]=='grid' for c in r[2]]
    gl=[json.loads(r[2]) for r in sorted((r for r in rows if r[0]=='glyph'),key=lambda r:int(r[1]))]
    return [''.join(s[b[r*9+c]-1] for r,c,s in gl) for b in sudoku(g)]
def archive(rows):
    a=C.defaultdict(dict)
    for r in rows:
        if r[0]=='archive':
            q,p,n=map(int,r[1].split(':'));a[q][p]=r[2]
    return {q:base64.b64decode(''.join(v[k] for k in sorted(v))) for q,v in a.items()}
def dec(ct,q,prev,domain=b'CC'):
    ks=hashlib.shake_256(domain+q.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    x=(int.from_bytes(ct,'big')^int.from_bytes(ks,'big')).to_bytes(len(ct),'big')
    return zlib.decompress(x)
```

![dispatch와 1단계 복호](img/02.png)

<br>

### 삽질

처음에는 명부에서 순서나 날짜가 어긋난 줄을 찾으려했으나 그런 줄 자체가 없었다.

17단계에서는 구문 트리의 잎 숫자가 기호인지 위치인지 설명만으로 알수 없었다.

둘 다 넣어보고 다음 단계의 zlib이 풀리는 쪽을 골랐다. 기호 쪽이 맞았다.

```python
def cyk(o,leaf):
    t=o['terminals'];n=len(t);S=o['symbols'];F={}
    for i in range(n):
        for s in S: F[i,i+1,s]=(o['leaf_costs'][s][t[i]],f'{s}({leaf(i,t[i])})')
    for d in range(2,n+1):
        for i in range(n-d+1):
            j=i+d
            for p,l,r,c in o['rules']:
                for k in range(i+1,j):
                    a=F.get((i,k,l));b=F.get((k,j,r))
                    if a and b:
                        q=a[0]+b[0]+c;cur=F.get((i,j,p))
                        if cur is None or q<=cur[0]:
                            v=(q,f'{p}({a[1]},{b[1]})')
                            if cur is None or v<cur: F[i,j,p]=v
    return '%d|%s'%F[0,n,o['root']]
# ...
def solve(R):
    o=R[0]['f']['parse.json'];return [[cyk(o,lambda i,t:t),cyk(o,lambda i,t:i)],stab(R[1]['f']['preferences.json'])]
```

`stab`은 같은 단계의 다른 퍼즐이다. 후보가 둘이면 아래처럼 전부 넣어본다.

```python
for combo in itertools.islice(itertools.product(*c),5000):
    try: p=dec(A[n+1],n+1,'\n'.join(combo))
    except zlib.error: continue
    # ...
```

![17단계의 두 표기](img/03.png)

<br>

### Exploit

1~54단계에는 퍼즐이 두개씩 들어있다. 노노그램, 최단 경로, 확산 신호, 별자리 맞추기 등 종류가 계속 바뀐다.

거짓 값이 섞인 문제는 일부만 뽑아 식을 세우고, 틀린 개수가 설명과 같은 답을 골랐다.

답이 하나라도 틀리면 다음 단계가 안 풀리므로 단계마다 바로 확인할수 있었다.

32단계의 다항식은 관측값 5개가 거짓이다. 9개를 뽑아 풀고, 틀린 것이 딱 5개면 답이다. `msolve`는 mod p의 연립식을 풀고, `H`는 답의 해시를 확인한다.

```python
def msolve(A,b,p):
    """A x=b mod p; 해 하나와 핵 기저. 불능이면 None"""
    n=len(A[0]);M=[[x%p for x in r]+[y%p] for r,y in zip(A,b)];piv=[];r=0
    for c in range(n):
        k=next((i for i in range(r,len(M)) if M[i][c]),None)
        if k is None: continue
        M[r],M[k]=M[k],M[r];iv=pow(M[r][c],-1,p);M[r]=[x*iv%p for x in M[r]]
        for i in range(len(M)):
            if i!=r and M[i][c]:
                f=M[i][c];M[i]=[(x-f*y)%p for x,y in zip(M[i],M[r])]
        piv.append(c);r+=1
        if r==len(M): break
    if any(row[n] and not any(row[:n]) for row in M): return None
    x=[0]*n
    for i,c in enumerate(piv): x[c]=M[i][n]
    ker=[]
    for f in range(n):
        if f not in piv:
            v=[0]*n;v[f]=1
            for i,c in enumerate(piv): v[c]=-M[i][f]%p
            ker.append(v)
    return x,ker
```

```python
def spl(f):
    o=f['observations.json'];p=o['p'];O=o['observations'];random.seed(1);n=9
    for it in range(100000):
        s=random.sample(O,n);z=msolve([[pow(x,k,p) for k in range(n)] for x,_ in s],[y-pow(x,n,p) for x,y in s],p)
        if not z or z[1]: continue
        g=lambda x:(sum(a*pow(x,k,p) for k,a in enumerate(z[0]))+pow(x,n,p))%p
        if sum(g(x)==y for x,y in O)==len(O)-5:
            a=','.join(str(x) for x in range(p) if g(x)==0);print(it,H(a,o));return a
```

8단계의 정렬 문제는 뒤에서부터 채우는 DP이다.

```python
def align(o):
    a,b,S,D,I=o['first'],o['second'],o['substitution'],o['deletion'],o['insertion'];n,m=len(a),len(b)
    F=[[None]*(m+1) for _ in range(n+1)]
    for i in range(n,-1,-1):
        for j in range(m,-1,-1):
            c=[]
            if i==n and j==m: F[i][j]=(0,'');continue
            if i<n: c.append((F[i+1][j][0]+D[a[i]],'D'+F[i+1][j][1]))
            if j<m: c.append((F[i][j+1][0]+I[b[j]],'I'+F[i][j+1][1]))
            if i<n and j<m: c.append((F[i+1][j+1][0]+S[a[i]][b[j]],'M'+F[i+1][j+1][1]))
            F[i][j]=min(c)
    return '%d|%s'%F[0][0]
```

12단계의 미로는 열쇠, 문, 스위치, 시각까지 상태에 넣고 다익스트라를 돌렸다.

```python
def maze(o):
    R=o['rows'];pos={ch:(r,c) for r,l in enumerate(R) for c,ch in enumerate(l) if ch in'SX'}
    mv=[('D',1,0),('L',0,-1),('R',0,1),('U',-1,0)]
    def nxt(s):
        r,c,k,d,sw,t=s
        for m,dr,dc in mv:
            y,x=r+dr,c+dc;ch=R[y][x]
            if ch=='#': continue
            w=3 if ch=='~' else 1;T=(t+w)%5;K,Dd,S=k,d,sw
            if ch in'abc': K|=1<<'abc'.index(ch)
            elif ch in'ABC':
                b=1<<'ABC'.index(ch)
                if not d&b:
                    if not k&b: continue
                    Dd|=b
            elif ch in'1234': S^=1<<(int(ch)-1)
            elif ch=='!' and sw!=15: continue
            elif ch=='%' and sw&5!=5: continue
            elif ch=='?' and T not in(0,1): continue
            elif ch=='X' and not(k==7 and d==7 and sw==15): continue
            yield m,w,(y,x,K,Dd,S,T)
        yield 'W',1,(r,c,k,d,sw,(t+1)%5)
    s0=(*pos['S'],0,0,0,0);seen={s0};st=[s0];rev=C.defaultdict(list);g=[]
    while st:
        s=st.pop()
        if (s[0],s[1])==pos['X']: g.append(s);continue
        for m,w,n in nxt(s):
            rev[n].append((w,s))
            if n not in seen: seen.add(n);st.append(n)
    dist={x:0 for x in g};q=[(0,x) for x in g]
    while q:
        d,s=heapq.heappop(q)
        if d>dist[s]: continue
        for w,p in rev[s]:
            if d+w<dist.get(p,1e9): dist[p]=d+w;heapq.heappush(q,(d+w,p))
    s=s0;out='';tot=dist[s0]
    while dist[s]:
        for m,w,n in nxt(s):
            if dist.get(n,1e9)+w==dist[s]: out+=m;s=n;break
    print(len(seen),tot,o['time_limit']);return f'{tot}|{out}'
```

전체를 이어 돌리는 코드이다. `load`는 CSV를 읽고 `parse`는 한 단계를 퍼즐별로 나눈다. `s01x`부터 `s54x`가 단계별 풀이이다.

```python
def check(a):
    n,b,ans=a;t=time.time();R=parse(b);m=importlib.import_module(f's{n:02d}x')
    with contextlib.redirect_stdout(io.StringIO()): z=[f(x['f']) for f,x in zip(m.parts,R)] if hasattr(m,'parts') else m.solve(R)
    c=[[x] if isinstance(x,str) else list(x) for x in z];return n,[r['name'] for r in R],len(c)==len(ans) and all(q in p for p,q in zip(c,ans)),[len(p) for p in c],time.time()-t
if __name__=='__main__':
    raw=open(sys.argv[1],'rb').read();print('원본 sha256',hashlib.sha256(raw).hexdigest());rows=load(sys.argv[1]);d=dispatches(rows);print('스도쿠 해 수',len(d),'dispatch',d[0]);A=archive(rows);ans=json.load(open(W+'/answers.json',encoding='utf-8'));prev=d[0];J=[]
    for n in range(1,56):
        p=dec(A[n],n,prev)
        if n<55: J.append((n,p,ans[str(n)]));prev='\n'.join(ans[str(n)])
    print('사슬 55단계 zlib 해제 모두 성공');good=0
    with ProcessPoolExecutor(6) as ex:
        for n,nm,ok,k,t in ex.map(check,J): good+=ok;print(f'S{n:02d}','일치' if ok else '불일치','후보 수',k,'%.1fs'%t,' / '.join(nm),flush=True)
    print('다시 푼 답이 일치한 단계',good,'/ 54')
    if good==54: print('55단계 복호 결과:',p.decode('utf-8'))
    else: sys.exit(1)
```

원본에서 54단계를 전부 다시 풀어 같은 답이 나오는 것을 확인했고, 55단계에서 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}***
