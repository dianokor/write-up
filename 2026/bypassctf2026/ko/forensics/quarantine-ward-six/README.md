# BYPASS CTF 2026-27 Quals - [Forensics] Quarantine Ward Six

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 100 | 2026-12-26 15:07 KST |

### Description

> FEDRA personnel abandoned a records terminal when Ward Six was sealed. Some versions of the medical register contradict each other, and a few entries appear to have been rewritten during the evacuation. The last committed record may explain what happened to the patients before the doors were permanently closed.

<br>

### Analysis

SQLite 파일이고 테이블은 `note`, `patient`, `commits`, `sealed_notes` 4개다.

`sealed_notes`에는 잠긴 노트 22장과 푸는 규칙이 들어있다. 앞 노트의 답이 다음 노트의 키이고, 첫 키는 `native token`이라고만 적혀있다.

토큰은 환자 기록에서 나와야할 것 같다.

`patient`는 589줄인데 환자는 31명이다. 한 명을 세대순으로 보니 같은 세대에 서로 다른 기록이 여러개 있다.

CRC로 거르면 403줄이 남는데, `["add",0,100000]`처럼 CRC까지 맞는 가짜가 섞여있었다.

![환자 한 명의 세대별 기록](img/02.png)

`commits`에는 환자마다 마지막 해시가 들어있다. 여기서 `before`를 거꾸로 따라가면 한 갈래만 처음까지 이어진다.

이렇게 구한 31명의 마지막 상태를 JSON으로 만들어 SHA256을 하니 노트 1이 열렸다.

<br>

### Exploit

토큰을 구하고 노트를 여는 코드다.

```python
c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro&immutable=1",uri=True)
J=lambda o:json.dumps(o,separators=(",",":"),ensure_ascii=True)
H=lambda s:hashlib.sha256(s.encode()).hexdigest()
rows=c.execute("select id,generation,before,after,patch,crc from patient").fetchall()
good=[r for r in rows if zlib.crc32(r[4].encode())==r[5]]
print("CRC 정상",len(good),"/",len(rows))
by=collections.defaultdict(list)
for r in good: by[r[0],r[3]].append(r)
def paths(i,h):                      # 확정된 끝에서 0 해시까지 거꾸로
    if h=="0"*64: yield []; return
    for r in by[i,h]:
        for p in paths(i,r[2]): yield p+[r]
final=[]
for i,t in c.execute("select id,terminal from commits order by id"):
    ok=[]
    for p in paths(i,t):
        cells=None; valid=True
        for r in p:
            o=json.loads(r[4])
            if o[0]=="base": cells=list(o[1])
            else: cells[o[1]]+=o[2]
            valid&=H(J(cells))==r[3]
        if valid: ok.append((len(p),cells))
    assert len({J(x[1]) for x in ok})==1,(i,len(ok),"경로가 하나로 정해지지 않음")
    final.append([i,ok[0][1]])
print("복원",len(final),"명, 예:",final[0])
token=H(J(sorted(final)))
d=json.loads(c.execute("select body from sealed_notes").fetchone()[0]); salt=bytes.fromhex(d["salt"])
def openpage(p,prev):
    n=p["number"]; b=base64.b64decode(p["body"]); k=hashlib.sha256(prev.encode()+salt).digest(); s=b""; i=0
    while len(s)<len(b): s+=hmac.new(k,struct.pack(">HI",n,i),hashlib.sha256).digest(); i+=1
    t=zlib.decompress(bytes(x^y for x,y in zip(b,s)))
    want=p.get("sha256") or p.get("sha") or p.get("digest")
    print("노트",n,"해시",("일치" if hashlib.sha256(t).hexdigest()==want else "불일치") if want else f"필드 {list(p)}")
    return t.decode()
```

노트는 전부 다른문제였다. 결제 대조, BWT 복원, 작업 순서 최적화 같은 것이 21개 나온다.

다음 노트의 SHA256이 맞는지로 답을 확인할수 있어서, 문제마다 함수를 하나씩 만들어 순서대로 돌렸다. 다 옮기면 길어서 노트 5(사건 순서 복원)와 노트 7(작업 배치)만 넣는다.

```python
# 노트 5
def solve(t):
    j=json.loads(t)["evidence"][0]["json"]; G=[]
    for g in j["groups"]:
        m=sorted(g["members"]); G.append([dict(zip(m,p)) for p in itertools.permutations(range(24),4) if sum(p)==g["slot_sum"] and sum((k+1)*x for k,x in enumerate(p))==g["weighted"]])
    prec=[tuple(p) for p in j["precedence"]]; res=[]
    ok=lambda P:all(P[a]<P[b] for a,b in prec if a in P and b in P)
    G=[[c for c in g if ok(c)] for g in G]; print("묶음별 후보",[len(g) for g in G])
    def go(k,P,used):
        if k==len(G):
            o=",".join(sorted(P,key=P.get)); res.append(o) if zlib.crc32(o.encode())==j["order_crc32"] else None; return
        for c in G[k]:
            if used.isdisjoint(c.values()):
                Q={**P,**c}
                if ok(Q): go(k+1,Q,used|set(c.values()))
# 노트 7
def n7(t):
    from functools import lru_cache
    j=json.loads(t)['evidence'][0]['json'];Q=j['jobs'];sys.setrecursionlimit(10000)
    def step(st,i):
        pr,jr,mr=st;m,d=Q[i][pr[i]];e=max(jr[i],mr[m])+d;u=lambda a,k,v:a[:k]+(v,)+a[k+1:]
        return u(pr,i,pr[i]+1),u(jr,i,e),u(mr,m,e)
    @lru_cache(None)
    def f(st):
        o=[f(step(st,i)) for i in range(len(Q)) if st[0][i]<len(Q[i])];return min(o) if o else max(st[1])
    st=((0,)*len(Q),(0,)*len(Q),(0,)*j['machines']);best=f(st);o=[]
    while len(o)<sum(map(len,Q)):
        i=next(i for i in range(len(Q)) if st[0][i]<len(Q[i]) and f(step(st,i))==best);o.append(i);st=step(st,i)
    return f"{best}|{','.join(map(str,o))}"
# ...
if __name__=='__main__':
    prev=s.token;print('토큰',prev);last=None
    for p in s.d['pages']:
        n=int(p['number']);b=io.StringIO()
        with contextlib.redirect_stdout(b):t=s.openpage(p,prev)
        assert '불일치' not in b.getvalue()
        if n==len(s.d['pages']):print(n,'terminal:',t);break
        if n not in F:last=t;print('== 새 노트',n);break
        with contextlib.redirect_stdout(b):prev=F[n](t)
        print(f"{n:2} 해시 일치, 답: {prev[:70]}{'...' if len(prev)>70 else ''}",flush=True)

```

마지막 22번 노트를 열면 플래그만 적혀있다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}***
