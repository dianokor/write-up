# BYPASS CTF 2026-27 Quals - [Cryptography] Marlene's Ledger

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-27 06:10 KST |

### Description

> A Firefly researcher left Marlene a notebook filled with field measurements and partially damaged mathematical records. Some observations are consistent while others seem to have been deliberately obscured. The last note was protected by the results of the earlier experiments, leaving its contents hidden after the laboratory was abandoned.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

첨부는 `Marlenes_Ledger.json` 하나이다.

열어보니 `calibration` 문제 4개와 암호화된 `pages` 24개가 있고, 푸는 규칙이 `rule`에 글로 적혀있다.

쪽마다 `SHA256(앞 노트의 답 + salt)`가 열쇠이고, 앞 답이 없는 1쪽에는 calibration 답 4개를 JSON 배열로 묶어 SHA256한 token을 넣는다.

calibration은 F257 행렬 복구, 5개가 틀린 다항식, CRT, 부분집합 모멘트이다.

넷을 풀어 token을 만드니 1쪽이 열렸다.

![token으로 1쪽을 연 실행](img/01.png)

쪽마다 평문의 sha256이 있어 앞 답이 맞았는지 바로 알수 있다.

<br>

### Exploit

여는 함수는 규칙 그대로이다.

```python
def openrec(n,prev,body,sha):
    key=hashlib.sha256(prev.encode()+bytes.fromhex(D['notebook']['salt'])).digest()
    b=base64.b64decode(body);ks=b''.join(hmac.new(key,n.to_bytes(2,'big')+i.to_bytes(4,'big'),'sha256').digest() for i in range(len(b)//32+1))
    pt=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    assert hashlib.sha256(pt).hexdigest()==sha,'sha mismatch'
    return pt
```

일부 값이 일부러 틀리게 적힌 선형식이 여러번 나온다.

대부분 틀린 개수가 문제에 적혀있으므로, 필요한만큼만 뽑아 풀고 틀린 줄 수가 그 개수에 맞는 해만 받아들였다.

노트 1은 채널 순열을 다수결로 정한 뒤 mod 31 affine 사상을 이렇게 구했다.

```python
# p = 31, c = 노트 1의 보정 자료(sample_faults = 9), un = 순열을 되돌리는 함수
# solve_mod = mod p 가우스 소거, mv = 행렬 곱하기 벡터
S=[(s['id'],s['stimulus'],un(s['exported'])) for s in c['samples']]
while 1:
    t=random.sample(S,7)
    try:
        X=[a[1]+[1] for a in t];R=[solve_mod(X,[a[2][j] for a in t],p) for j in range(6)]
    except ValueError: continue
    bad=[a[0] for a in S if mv(R,a[1]+[1],p)!=a[2]]
    if len(bad)==c['sample_faults']:break
```

나머지는 모양에 맞춰 풀었다.

노트 5는 두 간선 경로의 다수결, 노트 6은 틀린 채널 5개를 빼고 하는 CRT, 노트 9는 반씩 나눠 맞추는 meet in the middle이다.

노트 17은 사전 없이 글자 3개를 이어붙인 예시만준다.

글자마다 후보 집합을 두고 예시끼리 모순되는 후보를 지워나가니 32글자가 모두 하나로 정해졌다.

```python
# E = 예시, D = 글자마다 남은 후보. 부호 하나는 2~4글자이다
ch=1
while ch:
    ch=0
    for x in E:
        g,t=x['gloss'],x['encoded'];ok=[set(),set(),set()]
        for a in(2,3,4):
            for b in(2,3,4):
                w=(t[:a],t[a:a+b],t[a+b:])
                if 2<=len(w[2])<=4 and all(D[s] is None or v in D[s] for s,v in zip(g,w)) and all(w[i]==w[j] for i in range(3) for j in range(i) if g[i]==g[j]):
                    for o,v in zip(ok,w):o.add(v)
        for s,o in zip(g,ok):
            n=o if D[s] is None else D[s]&o
            if n!=D[s]:D[s]=n;ch=1
```

노트 23은 출력 비트마다 GF(2) 선형식을 세워 풀었고, 그 답으로 마지막 24쪽이 열렸다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}***
