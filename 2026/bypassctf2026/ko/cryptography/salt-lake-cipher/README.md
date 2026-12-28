# BYPASS CTF 2026-27 Quals - [Cryptography] Salt Lake Cipher

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-26 22:32 KST |

### Description

> In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind.

<br>

### Analysis

JSON을 열어보니 평문은 첫 실험 A01 하나뿐이고 나머지 44쪽은 `nonce, ciphertext, digest`만 있다.

`register`에 규칙이 적혀있다.

앞 실험의 답을 공백 없는 JSON으로 만들어 SHA256한 값이 다음 쪽의 열쇠이다.

```python
def canon(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True)
def stream(key,nonce,n):
    o=b'';c=0
    while len(o)<n: o+=hmac.new(key,nonce+c.to_bytes(4,'big'),hashlib.sha256).digest();c+=1
    return o[:n]
# ...
    pt=xor(ct,stream(hashlib.sha256(canon(ans).encode()).digest(),bytes.fromhex(e['nonce']),len(ct)))
    return pt if hashlib.sha256(pt).hexdigest()==e['digest'] else None
```

A01은 행렬 7쌍 중 5쌍만 `B=S*A*S⁻¹`를 만족한다고 한다.

두 쌍씩 골라 1차식 `B*S=S*A`를 풀고 정확히 5쌍이 맞는 S만 남겼다.

이 답으로 2쪽을 열어보니 digest가 맞았다.

![A01의 답으로 2쪽이 열렸다](img/01.png)

<br>

### 삽질

24쪽은 답을 `[k, eight A coefficients, eight B coefficients]`로 달라고 한다.

한 줄 배열로 넣어보니 digest가 틀렸다. 음?

A와 B를 각각 배열로 묶으니 열렸다.

값이 맞아도 JSON 모양이 다르면 열쇠가 달라진다.

![같은 값, 다른 배열 모양](img/02.png)

<br>

### Exploit

틀린 값이 섞인 다항식 문제가 여러번 나와서 Berlekamp-Welch를 함수로 만들어두고 썼다.

`solve`는 연립방정식, `pdivmod`는 다항식 나눗셈이다.

```python
def rs_decode(pts,k,e,p):
    """차수<k, 오류 e개까지 (Berlekamp-Welch)"""
    M=[];b=[]
    for x,y in pts:
        M.append([pow(x,i,p) for i in range(k+e)]+[-y*pow(x,i,p)%p for i in range(e)]);b.append(y*pow(x,e,p)%p)
    s=solve(M,b,p)
    if s is None:return None
    q,r=pdivmod(s[:k+e],s[k+e:]+[1],p)
    return None if r else q
```

44쪽까지 풀어 45쪽을 열어보니 토큰 하나만 들어있다.

이 토큰으로 `sealed_archive`를 풀어보니 플래그가 아니라 JSON이 하나 더 나왔다.

안에는 `FC9`라는 장치의 측정값과 암호문 19개가 있고 첫 암호문의 열쇠는 `recovered dispatch`라고 한다.

`a*b+c-결과`를 가장 많이 나누는 소수를 찾아보니 p는 65539였고 `tag`와 `export`는 각각 x와 y를 1차식으로 바꾼 값이었다.

스트림마다 표본 44개 중 7개가 틀려있어 `rs_decode`로 걸러내고 두 다항식의 합 S(9차)와 곱 T(18차)를 복원했다.

`S²-4T`가 완전제곱이므로 제곱근을 구해 두 다항식으로 나눌수 있었다.

```python
def split(S,T):
    D_=padd(pmul(S,S,p),[-4*t%p for t in T],p)
    # D = E^2, 최고차부터 제곱근
    n=(len(D_)-1)//2;e=[0]*(n+1);e[n]=int(sqrt_mod(D_[-1],p));iv=pow(2*e[n],-1,p)
    for k in range(1,n+1):
        s=sum(e[n-i]*e[n-k+i] for i in range(1,k));e[n-k]=(D_[2*n-k]-s)*iv%p
    # ...
    h=pow(2,-1,p);f=lambda q:[x*h%p for x in q]
    A=f(padd(S,e,p));B=f(padd(S,[-x%p for x in e],p));assert pmul(A,B,p)==T
    return A,B
```

계수를 2바이트씩 이어 붙이니 CRC32가 맞는 `DISPATCH-...` 문자열이 나왔다.

![CRC32가 맞는 dispatch](img/03.png)

이후는 앞 항목의 답들을 줄바꿈으로 이어 다음 항목을 여는 구조이다.

`AR`은 암호문 19개이다.

```python
def acopen(n,prev):
    ct=bytes.fromhex(AR[n-1]);k=hashlib.shake_256(b'AC'+n.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    try:return zlib.decompress(xor(ct,k))
    except zlib.error:return None
```

문제가 2개씩 든 항목을 18번까지 풀고 19번을 열어보니 플래그가 나왔다.

아래는 구해둔 답으로 두 사슬을 처음부터 다시 열어본것이다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}***
