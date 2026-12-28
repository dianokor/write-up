# BYPASS CTF 2026-27 Quals - [Forensics] Mercy's Last Resonance

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-26 22:28 KST |

### Description

> In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

<br>

### Analysis

2채널 24000Hz WAV 하나가 주어진다.

청크를 나열해보니 `fmt `와 `data` 사이에 `MRCY`라는 처음보는 청크가 있고, 안에 JSON으로 복조 규격이 적혀있었다.

```text
    "symbol_frames": 96,
    "symbols_per_page": 35,
    "page_count": 980,
...
    "waveform": "z[n]=A exp(i*phi[n]); phi[n+1]-phi[n]=2*pi*(700+320*a+250*b*n/96)/24000. Symbol=17*a+b, a in 0..15, b in 0..16, symbol <= 256. Unknown initial phase; quadrature wiring may invert orientation for a whole page.",
...
    "repair": "Observations are evaluations of a degree-at-most-23 polynomial over F_257. No more than four evaluations in each page were altered. x runs from 1 to 32, coefficients in ascending powers.",
...
    "capture_offset_frames": 3292800
```

좌우 채널을 실수부와 허수부로 보고 심볼 257개의 파형과 상관을 구하면 심볼이 나온다.

페이지마다 32개 값 중 최대 4개가 틀려있으므로 Berlekamp-Welch로 고쳤다.

`solve`는 F_257에서 연립식을 푸는 함수이다.

```python
P=257
# ...
def bw(y,k=24,e=4):
    X=range(1,33)
    A=[[pow(v,j,P) for j in range(k+e)]+[-yy*pow(v,j,P)%P for j in range(e)] for v,yy in zip(X,map(int,y))]
    s=solve(A,[yy*pow(v,e,P)%P for v,yy in zip(X,map(int,y))])
    if s is None: return None
    Q=s[:k+e];E=s[k+e:]+[1];q=[0]*k
    for i in range(k-1,-1,-1):
        q[i]=Q[i+e]
        for j in range(e+1): Q[i+j]=(Q[i+j]-q[i]*E[j])%P
    if any(Q): return None
    return q,sum(sum(c*pow(v,j,P) for j,c in enumerate(q))%P!=yy for v,yy in zip(X,map(int,y)))
```

![복조와 오류 정정](img/01.png)

zlib을 풀었더니 플래그가 아니라 다음 규격이 나왔다.

봉투는 전부 세겹이다.

<br>

### 삽질

두번째 단계에서 가능한 경로를 전부 들고가는 방식은 끝나지 않았다.

경로가 약 7.2억 개다.

12뱅크씩 반으로 나눠 가운데서 만나게 하니 34560개와 41472개로 줄었다.

<br>

### Exploit

3292800프레임 뒤는 수신기 녹음 240개(24뱅크 x 10수신기)이고, 신호 8개가 3탭 합성곱으로 섞여있다.

동기 신호로 지연과 배선을 맞추고, 임펄스 응답 3벌의 다수결로 혼합 행렬을 구했다.

지워진 수신기를 빼도 `M0`가 항상 rank 8이라 프레임마다 원본을 정수로 바로 풀 수 있었다.

![혼합 행렬의 rank](img/05.png)

`A`가 혼합 행렬, `lv`가 살아있는 수신기 표시이다.

```python
for i in range(N):
    k=lv[i].tobytes(); q=lv[i]
    if k not in inv: inv[k]=np.linalg.pinv(A[q][:,:,0])
    rhs=(y[i]-A[:,:,1]@S[i+1]-A[:,:,2]@S[i])[q]
    s=inv[k]@rhs; t=s.round(); worst=max(worst,abs(s-t).max()); S[i+2]=t
    assert (A[q][:,:,0]@t==rhs).all(),(b,i)
```

복원한 신호의 위상을 최소제곱으로 맞추면 주파수 다항식의 정수 계수가 나온다.

두 다항식의 차가 `g*(16u-r1)*(16u-r2)..` 꼴인 짝이 뱅크마다 정확히 4개 있었고, 체크섬 두개를 통과하는 경로는 하나뿐이었다.

아래에서 `e[5]`와 `e[6]`은 짝의 시작 노드와 끝 노드이다.

```python
def wt(e): return e[9],(e[0]+1)*(e[9]+19*e[7]+7*e[8]+11*e[5]+13*e[6])
def half(bs,st):  # (끝 노드, 합1, 합2) -> 경로 목록
    cur={(st0,st0,0,0):[()] for st0 in st}
    for b in bs:
        nx={}
        for (s0,at,a,c),ps in cur.items():
            for i,e in enumerate(edges[b]):
                if e[5]==at: 
                    w=wt(e); nx.setdefault((s0,e[6],(a+w[0])%m1,(c+w[1])%m2),[]).extend(p+(i,) for p in ps)
        cur=nx
    return cur
H1=half(range(12),[rt['start']]);H2=half(range(12,24),range(4))
```

통과한 경로를 JSON으로 적고 SHA-256을 구하면 봉투의 키가 된다.

열어보니 이번에는 뱅크마다 식을 하나씩 골라 불일치 가중치를 최소로 만들라고 한다.

바로 옆과 그 다음 뱅크끼리만 엮여있어 DP로 풀었다.

`g(a,b)`는 두 뱅크에서 고른 식의 불일치 가중치 표이다.

```python
st={(i,j):(g(0,1)[i][j],(i,j)) for i in range(8) for j in range(8)}
for b in range(2,24):
    st={(j,k):min((st[i,j][0]+g(b-2,b)[i][k]+g(b-1,b)[j][k],st[i,j][1]+(k,)) for i in range(8)) for j in range(8) for k in range(8)}
best=min(st.values()); print('min weighted disagreement',best[0],'expected',J['minimum_weighted_disagreement'],'choice',best[1])
```

![최소 불일치 48](img/03.png)

마지막은 192비트 수 56개의 부분집합 합이다.

밀도가 0.29 정도라 LLL로 될것 같았다.

```python
from flint import fmpz_mat
def lll(m): R=fmpz_mat(m).lll(delta=0.999,eta=0.501); return [[int(v) for v in r] for r in R.tolist()]
# ...
ent=[e for b in range(24) for e in sorted(edges[b])[:3 if b<8 else 2]]; n=len(ent); assert n==56
w=[int.from_bytes(hashlib.sha256(json.dumps(e,separators=(',',':')).encode()).digest()[:24],'big') for e in ent]; T=int(L['checksum_decimal'])
def attempt(seed):
    rnd=random.Random(seed); o=list(range(n)); rnd.shuffle(o); K=1<<40
    m=[[2*(i==j) for j in range(n)]+[0,K*w[o[i]]] for i in range(n)]+[[1]*n+[1,K*T]]
    R=lll(m)
    for i in range(n+1):
        r=R[i]
        if r[-1]==0 and all(abs(v)==1 for v in r[:-1]):
            s=r[n]; b=[0]*n
            for j in range(n): b[o[j]]=int(r[j]==-s)
            for c in (b,[1-v for v in b]):
                if sum(p*q for p,q in zip(c,w))==T: return c
```

한번에 나왔다.

비트가 1인 항목의 짝 순서를 뒤집고 같은 방법으로 봉투를 열었다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}***
