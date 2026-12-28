# BYPASS CTF 2026-27 Quals - [Steganography] The Brick Tax

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 150 | 2026-12-27 02:15 KST |

### Description

> A battered Firefly meme survived two faulty print passes in an abandoned supply depot. Only two registration marks survived the transfer. The group insists a single brick can solve every problem, but this copy preserves a meticulous wall survey.
>
> **Flag format:** `BYPASS_CTF{...}`
>
> fyi, these images are ai generated, we ran out of memes xD

<br>

### Analysis

흑백 그림처럼 보이는데 픽셀의 R, G, B 값이 조금씩 다르다.

`(G-R)/2`와 `(G-B)/2`를 구해보니 둘 다 0부터 3까지 고르게 나왔다.

6x6 화소마다 값이 같으니 353x353짜리 2비트 층이 두 장 숨어있는 셈이다.

층마다 값이 `-1`, `-2`인 블록이 하나씩 있다.

설명에 나온 `two faulty print passes`와 `two registration marks`인것 같다.

표식 두 쌍이 겹치도록 돌리고 늘려서 맞춰보았으나 빼도, 더해도, XOR해도 0부터 3까지 고르게만 나왔다.

이번에는 mod 353 아핀 변환으로 넓혀보았다.

표식 두 쌍을 맞추면 미지수가 두 개만 남는다.

표식의 짝을 바꾼 경우까지 2x353x353가지를 전부 넣고 두 층이 얼마나 맞물리는지 카이제곱으로 재보았다.

하나만 `1884`이고 나머지는 58 아래였다.

![아핀 변환 탐색](img/01.png)

이 변환으로 두 층을 맞춰 XOR했다.

```python
r=(G-R)//2;b=(G-B)//2
r=r[::6,::6];b=b[::6,::6]
Y,X=np.mgrid[:P,:P]    # P=353
U=(238*(X-5)+19*(Y-68)+73)%P;V=(266*(X-5)+303*(Y-68)+301)%P
h=(r&3)^(b[V,U]&3)
```

![두 층을 XOR한 그림](img/02.png)

위쪽은 명세이고 아래쪽은 24x24 타일을 10x10으로 붙인 벽이다.

명세대로면 타일은 저마다 잉크 순서와 방향이 섞여있고 테두리 점은 이음매 번호, 안쪽은 일련번호와 비용 4개, 영수증 조각 54바이트이다.

<br>

### 삽질

모서리 점으로 잉크와 방향을 되돌리고 이음매 번호가 같은 타일끼리 붙여보니 벽이 8개나 나왔다.

영수증 조각을 벽 순서대로 이어보니 JSON이 나왔다.

벽 100칸을 도미노로 덮으라고 한다.

세로는 24개이고, 나머지 합 조건 두 개(mod 11, mod 7)를 지키면서 비용이 가장 작아야한다.

그런데 최소 비용이 334623이나 335799로 나와 영수증에 적힌 340037과 맞지 않았다. 음?

확인해보니 조각이 뒤바뀐 벽도 JSON으로는 읽혀서 엉뚱한 벽을 쓰고 있었다.

영수증의 `wall_sha256`과 맞는 벽은 8개 중 하나뿐이다.

맞는 벽에서도 `seam_id`에 코드북 값(3, 5, ..., 17)을 넣으니 338319가 나왔고 코드북 순번(1~8)을 넣으니 340037이 나왔다.

<br>

### Exploit

도미노 덮기는 칸을 하나씩 채워가는 DP로 풀었다.

`h`, `v`는 그 칸에 가로나 세로 도미노를 놓을 때의 (비용, mod 11 값, mod 7 값)이고 `INF`는 갈수 없는 상태이다.

`R`과 `W`에는 10, `K`에는 24를 넣고 결과의 `[24,7,3]` 자리를 읽으면 된다.

```python
def dp(R,W,h,v,K):
    """칸 단위 윤곽선 DP. 상태 (덮인 칸 마스크, 세로 수, mod11, mod7) -> 최소 비용, 최소해 개수, 선택"""
    D=np.full((1<<W,K+1,11,7),INF,np.int32);N=np.zeros(D.shape,np.int64);D[0,0,0,0]=0;N[0,0,0,0]=1;ch=[]
    m=np.arange(1<<W);A=m[m&1==1];Ah=m[(m&3)==0];Av=m[m&1==0]
    for p in range(R*W):
        rc=divmod(p,W);D2=np.full_like(D,INF);N2=np.zeros_like(N);X=np.zeros(D.shape,np.uint8)
        def relax(t,d,n,k):
            d=np.where(d>=INF,INF,d);o=D2[t];lt=d<o;eq=(d==o)&(d<INF)
            N2[t]=np.where(lt,n,N2[t]+np.where(eq,n,0));X[t]=np.where(lt,k,X[t]);D2[t]=np.where(lt,d,o)
        relax(A>>1,D[A],N[A],1)
        if rc in h:
            q,a,b=h[rc];f=lambda z:np.roll(z,(a,b),(2,3));relax((Ah>>1)|1,f(D[Ah])+q,f(N[Ah]),2)
        if rc in v:
            q,a,b=v[rc]
            def f(z,fill):
                z=np.roll(z,(a,b),(2,3));return np.concatenate([np.full_like(z[:,:1],fill),z[:,:-1]],1)
            relax((Av>>1)|(1<<(W-1)),f(D[Av],INF)+q,f(N[Av],0),3)
        D,N=D2,N2;ch.append(X)
    return D[0],N[0],ch
```

최소해는 하나였고 이 덮기를 공백 없는 JSON으로 만들어 SHA256한 값이 봉인의 열쇠이다.

`mat`은 그 JSON, `box`는 영수증의 `sealed`, `sha`는 SHA256을 16진수로 내는 함수이다.

```python
def unseal(mat,box,name):
    key=hashlib.sha256(mat).digest();ct=bytes.fromhex(box['ciphertext'])
    ks=b''.join(hmac.new(key,struct.pack('>I',i),hashlib.sha256).digest() for i in range(len(ct)//32+1))
    pt=bytes(a^b for a,b in zip(ct,ks))
    ok=sha(pt)==box['sha256']
    print(name,'평문 SHA256',sha(pt),'일치' if ok else '불일치')
    assert ok
    return pt
```

zlib을 풀어보니 문제가 하나 더 들어있다.

도미노 50개에 비트를 하나씩 매기는 문제이다.

1은 25개, `sum((i+1)*bit_i) mod 17`은 7이고, 관측 136개와 어긋나는 가중치 합이 가장 작아야 한다.

이것도 DP로 풀어보니 최소 125인 답이 하나 나왔고 이 비트 배열로 두 번째 봉인을 열어보니 플래그가 나왔다.

![플래그가 나온 실행](img/03.png)

flag is

***BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}***
