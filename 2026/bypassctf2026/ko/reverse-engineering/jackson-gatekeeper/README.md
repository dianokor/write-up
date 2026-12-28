# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Jackson Gatekeeper

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 100 | 2026-12-26 22:27 KST |

### Description

> The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.

<br>

### Analysis

파일을 열어보니 `JGATE4` 뒤로 JSON이 그대로 보이고 맨끝에 프로그램 7200바이트가 붙어있다.

스택 머신인데 모듈 5개가 opcode 번호를 제각각 섞어 쓴다.

대신 모듈마다 실행 전후 상태를 적은 진단 기록이 80개씩 들어있다.

기록마다 명령 16개를 다 넣어보고 결과가 맞는 것만 남기면 될것 같다.

`step`은 명령 하나를 실행하는 함수이다.

```python
for x in m['calibration']:
    w,a=x['word'];ok={op for op in o['possible_operations'] if step(op,a,*x['before'])==x['after']}
    c[w]=c.get(w,set(o['possible_operations']))&ok
```

다섯 모듈 모두 대응이 하나로 정해졌다.

JSON에는 잠긴 노트가 21쪽 있다.

앞쪽의 답이 다음쪽의 열쇠이고 마지막 쪽이 플래그라고 적혀있다.

첫 열쇠는 프로그램 20개를 돌린 최종 상태의 SHA256이다.

```python
def openpage(nb,n,prev):
    pg=nb['pages'][n-1];body=base64.b64decode(pg['body'])
    k=hashlib.sha256(prev.encode()+bytes.fromhex(nb['salt'])).digest()
    ks=b'';c=0
    while len(ks)<len(body):
        ks+=hmac.new(k,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest();c+=1
    return zlib.decompress(bytes(x^y for x,y in zip(body,ks)))
```

1쪽이 열리고 `sha256`도 일치했으나 안에는 또 다른 VM 문제가 들어있다.

이런 식으로 20쪽까지 쪽마다 퍼즐이 하나씩 나오는데 두개만 적는다.

14쪽은 opcode 7개의 뜻이 섞인 VM이다.

대응을 전부 넣어보고 기록과 어긋나지 않는 것을 고른 뒤, 최종 상태에서 거꾸로 돌렸다.

`f`는 명령 하나를 실행하고 끝의 `-1`은 역연산이다.

```python
for pm in itertools.permutations(OPS):
    mp=dict(zip(ops,pm));bad=0
    for be,ins,af in e['probes']:
        r=list(be)
        for o,a,b in ins: f(mp[o],r,a,b)
        bad+=r!=af
    R.append((bad,pm))
R.sort();print('n14',R[:2],ops);mp=dict(zip(ops,R[0][1]));r=list(e['terminal'])
for o,a,b in reversed(e['program']): f(mp[o],r,a,b,-1)
```

17쪽은 센서 A의 48줄 중 25줄이 가짜이고, 많이 맞는 모형을 믿지말라고 적혀있다.

9줄씩 무작위로 뽑아 연립방정식을 풀어보니 모형이 두 개 남았다.

`gauss`는 소수 `Q`에 대한 가우스 소거이다.

```python
for t in range(20000):
    g=gauss([x+[y] for x,y,_ in random.sample(X,9)],9)
    if not g: continue
    g=tuple((v+Q//2)%Q-Q//2 for v in g)
    if max(map(abs,g))>27 or g in models: continue
    models[g]=[i for x,y,i in X if sum(a*b for a,b in zip(x,g))!=y]
```

23줄이 어긋나는 쪽이 더 잘 맞아 보이지만 문제에 적힌 25줄과 맞는 것은 다른 쪽이다.

센서 B에 넣어보니 여기서도 적힌 대로 37줄이 어긋났다.

![17쪽 풀이](img/03.png)

<br>

### 삽질

18쪽은 행을 왼쪽으로 몇 칸 돌렸는지 답해야하는데, 세는 기준이 두 가지로 읽혔다.

비트 0을 맨앞에 둔 목록으로 보면 45칸인데 이 값으로는 다음 쪽이 열리지 않았다.

정수를 왼쪽으로 돌린 것으로 보면 `47-45=2`칸이고 이 값으로 열렸다.

![18쪽에서 막힌 답과 열린 답](img/04.png)

<br>

### Exploit

쪽마다 만든 풀이 함수를 이어 붙여 첨부 파일부터 한 번에 돌렸다.

처음의 `a`는 첫 열쇠이고, 답의 후보가 여럿이면 `sha256`이 맞는 것을 쓴다.

```python
cand=[a]
for n in range(1,len(nb['pages'])+1):
    for a in cand:
        try: pt=openpage(nb,n,a)
        except zlib.error: continue
        if hashlib.sha256(pt).hexdigest()==nb['pages'][n-1]['sha256']: break
    else: sys.exit(f'{n}쪽 안 열림')
    print(f'[{n}쪽 열림, sha256 일치] 열쇠 {a[:70]}',flush=True)
    if n==len(nb['pages']): print('마지막 쪽:',pt.decode());break
    r=importlib.import_module(f'n{n}').solve(pt);cand=r if isinstance(r,list) else [r]
```

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}***
