# BYPASS CTF 2026-27 Quals - [Forensics] A Photograph for Sarah

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 100 | 2026-12-27 06:15 KST |

### Description

> Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

BMP 헤더를 보니 312x19에 크기가 17838바이트라고 적혀있는데 실제 파일은 715774바이트다.

그 뒤를 열어보니 `PHOT4`로 시작하는 JSON이 붙어있다.

![BMP 끝에 붙은 JSON](img/01.png)

JSON에는 사진 8쌍을 읽는 방법과 암호화된 노트 21개가 들어있다.

노트의 키는 바로 앞 노트의 답과 salt로 만들고, 마지막 노트의 평문이 플래그라고 적혀있다.

<br>

### Exploit

사진 한 쌍은 원본과 음화다.

음화는 좌표가 mod 19, 밝기가 mod 251로 아핀 변환되어있다.

calibration 픽셀로 두 변환의 계수를 전부 대입해보니 패널마다 해가 하나씩만 나왔다.

변환을 되돌린 값이 원본보다 1 크면 비트 1, 1 작으면 비트 0이다.

```python
# px = BMP 픽셀값, bx = 패널의 시작 x좌표
ref=lambda x,y:px(bx+x,y)
neg=lambda x,y:px(bx+20+x,y)
cal=p['calibration']
def solve(i):
    return [(a,b,c) for a,b,c in itertools.product(range(19),repeat=3) if all((a*q[0]+b*q[1]+c-q[i])%19==0 for q in cal)]
A,B=solve(2),solve(3); assert len(A)==len(B)==1,(A,B)
A,B=A[0],B[0]
ex=[(s,o) for s in range(1,251) for o in range(251) if all((s*ref(q[0],q[1])+o-neg(q[2],q[3]))%251==0 for q in cal)]
assert len(ex)==1,ex
s,o=ex[0]; inv=pow(s,-1,251); bits=''
for x,y in p['readout']:
    v=(neg((A[0]*x+A[1]*y+A[2])%19,(B[0]*x+B[1]*y+B[2])%19)-o)*inv%251
    d=(v-ref(x,y))%251; assert d in(1,250),d
    bits+='1' if d==1 else '0'
tok+=int(bits,2).to_bytes(len(bits)//8,'big')
```

![토큰 복원](img/02.png)

이 토큰으로 노트 1이 열렸다.

노트를 여는 코드는 21개가 모두 같다.

```python
# nb = JSON의 notebook, pg = n번째 노트, prev = 앞 노트의 답
key=hashlib.sha256(prev.encode()+bytes.fromhex(nb['salt'])).digest()
b=base64.b64decode(pg['body']); ks=bytearray(); c=0
while len(ks)<len(b):
    ks+=hmac.new(key,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest(); c+=1
p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
assert hashlib.sha256(p).hexdigest()==pg['sha256'],'sha256'
```

노트마다 퍼즐이 하나씩 있고, 가짜나 손상된 자료가 섞인것이 많다.

답이 틀리면 다음 노트가 안 열리므로 하나씩 확인하면서 갈수 있다.

노트 1은 CRC가 맞는 조각이 네 개라서 전체 CRC로 진짜 세 개를 골라야한다.

![노트 1](img/03.png)

나머지도 별자리 맞추기, GF(2) 아핀 역변환, 오류 섞인 다항식 복원, 폴리오미노 채우기처럼 노트에 적힌 조건대로 풀면된다.

노트 8은 측정값 7개가 바뀐 격자를 정수 계획법으로 찾았는데, 다른 해가 없다는 것은 시간 안에 확인하지 못했다.

이 답으로 노트 9의 SHA256이 맞아 그대로 넘어갔다.

노트 20의 답을 넣으니 마지막 노트가 열렸다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}***
