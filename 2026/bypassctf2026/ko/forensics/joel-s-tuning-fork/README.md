# BYPASS CTF 2026-27 Quals - [Forensics] Joel's Tuning Fork

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 100 | 2026-12-27 06:14 KST |

### Description

> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

소리는 0.8초뿐인데 파일은 397KB이다.

RIFF 청크를 나열해보니 `data` 뒤에 표준에 없는 `qCFG` 청크가 붙어있다.

![RIFF 청크 목록](img/01.png)

안에는 버스트 6개의 변조 규격과 암호화된 노트 19쪽이 JSON으로 들어있다.

각 쪽의 키는 바로 앞 쪽의 답과 salt로 만들고, 1쪽에는 소리에서 복조한 토큰을 넣는다.

마지막 쪽 평문이 플래그라고 적혀있다.

맨앞 32프레임의 임펄스 응답에서 필터 `[4,0,-1,0,2]`를 읽을수 있었다.

버스트마다 역필터를 걸고 규격의 파형 16개와 비교하면 심벌 번호가 나온다.

번호는 `(a*x+b)%16`으로 한번 섞여있는데 앞 심벌 3개가 1, 4, 10이라고 적혀있어 `a`, `b`를 구할 수 있었다.

```python
# D = WAV 파일, C = qCFG의 JSON, y = 소리 샘플, tmpl(변조 방식, 번호, 길이) = 규격에 적힌 파형
y=np.frombuffer(D[44:44+26208],'<i2').astype(float);h=y[:5]/100;out=b''
# ...
for b in C['bursts']:
    s=y[b['frame_start']:][:b['frame_count']];x=np.zeros(len(s));N=b['symbol_samples']
    for t in range(len(s)): x[t]=(s[t]-sum(h[d]*x[t-d] for d in range(1,5) if t>=d))/h[0]
    ks=[];w=0;g=1e9
    for i in range(0,len(x),N):
        e=[np.sqrt(np.mean((x[i:i+N]-tmpl(b['mode'],k,N))**2)) for k in range(16)]
        o=np.argsort(e);ks.append(int(o[0]));w=max(w,e[o[0]]);g=min(g,e[o[1]])
    S=[(a,c) for a in range(1,16,2) for c in range(16) if all((a*q+c)%16==k for q,k in zip(b['known_prefix'],ks))]
    assert len(S)==1,(ks,S)
    a,c=S[0];n=[pow(a,-1,16)*(k-c)%16 for k in ks][3:]
    r=bytes(n[i]<<4|n[i+1] for i in range(0,len(n),2));out+=r
```

![토큰 복조](img/02.png)

토큰을 넣으니 1쪽의 SHA256이 맞았다.

<br>

### 삽질

14쪽은 글자 32개를 chirp 기울기로 바꾼 신호이다.

pilot 파형을 그대로 본으로 써서 상관을 비교했더니 해시가 틀렸다.

![14쪽 1차 시도](img/03.png)

첫 구간을 피팅해보니 초기 위상이 pilot은 약 -17도, recording은 약 -169도로 서로달랐다.

심벌마다 초기위상이 달라서 위상을 버리고 복소 상관의 크기만 비교하니 해시가 맞았다.

```python
# x = pilot 또는 recording, K = -16부터 16까지의 기울기, N = 89
t=np.arange(N)/N;W=np.array([np.exp(-2j*np.pi*(14*t+k*t*t/2)) for k in K])
X=x.reshape(-1,N);C=X@W.T;Q=abs(C)/np.linalg.norm(X,axis=1,keepdims=True)*np.sqrt(2/N);s=np.sort(Q,1);b=Q.argmax(1)
```

<br>

### Exploit

나머지 쪽도 문제와 검사값이 같이 들어있어서 한쪽씩 풀고 다음 쪽을 여는 식으로 진행했다.

확산 대역, 듀얼톤, Hamming, 길쌈 부호, F257 아핀 변환, Huffman, 다항식 부호 같은 것이 차례로 나온다.

쪽을 여는 부분은 이렇다.

```python
def page(n,ans):
    q=C['notebook'];r=q['pages'][n-1];assert r['number']==n
    key=hashlib.sha256(ans.encode()+bytes.fromhex(q['salt'])).digest();b=base64.b64decode(r['body'])
    ks=b''.join(hmac.digest(key,struct.pack('>HI',n,i),'sha256') for i in range(len(b)//32+1))
    p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    assert hashlib.sha256(p).hexdigest()==r['sha256']
# ...

# m.solve = 쪽마다 따로 만든 풀이 함수. 처음의 a는 토큰이다
while n<=19:
    p=page(n,a)
    # ...
    if n==19: print('FINAL',p.decode());break
    # ...
    a=m.solve(json.loads(p),print if n==V else (lambda *k:0));assert a,n
    # ...
```

18쪽의 답으로 19쪽을 여니 플래그가 나왔다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{qu137_57r1n95_571ll_51n9}***
