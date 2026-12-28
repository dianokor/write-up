# BYPASS CTF 2026-27 Quals - [OSINT] Jackson's Lost Patrol

| 분야 | 점수 | 풀이 |
|---|---|---|
| OSINT | 150 | 2026-12-27 06:14 KST |

### Description

> A Jackson patrol disappeared while searching the abandoned highway, and the settlement has received no word since. Ellie recovered a folded survey map and a collection of uncertain sightings from their last shelter. The landmarks are familiar, but the observations do not align with the map as expected. Somewhere in those scattered records lies the route they actually followed.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

첨부는 186x31짜리 작은 그림 한장인데 열어보면 그냥 잡음처럼 보인다.

PNG 청크를 보니 `tEXt`에 푸는 규격이 JSON으로 적혀있고, `caPT`라는 청크에 암호문이 들어있다.

그림은 31x31 지도 6장이고 장마다 좌표가 mod 31 아핀 변환으로 섞여있다.

섞인 지도를 되돌려 5x5 목격 54개의 중심 좌표를 찾고, 그 좌표를 JSON으로 묶어 SHA256한 token으로 열쇠를 만들어야한다.

<br>

### Exploit

색이 정해진 앵커의 위치로 변환을 구해 지도를 되돌렸다.

목격은 돌아가거나 뒤집혀 있고 2칸까지 틀릴수 있으므로 8방향을 모든 자리에 대봤다.

```python
# pos = 앵커 5개의 화면 좌표, M = 31, t = 색을 지형 번호로 바꾼 판, L = 되돌린 판
q=np.array([a[:2] for a in pos]);b=q[0];B=np.stack([q[1]-b,q[2]-b],1)%M
# ...
for x in range(M):
    for y in range(M):
        X,Y=(B@np.array([x,y])+b)%M;L[y,x]=-1 if (x,y) in AN else t[Y,X]
# ...
# s = 5x5 목격 하나
s=np.array(s);O=[np.rot90(f,k) for f in (s,s.T) for k in range(4)]
r=sorted((min(int((L[y-2:y+3,x-2:x+3]!=o).sum()) for o in O),x,y) for x in range(2,29) for y in range(2,29))
```

목격마다 2칸만 틀린 자리가 하나씩 나왔고 그다음 자리는 전부 12칸 이상 틀렸다.

이 좌표로 `caPT`를 푸니 그림이 하나 더 나왔다.

![두 번째 그림](img/01.png)

왼쪽 글자 격자에서 PLATE A~F의 색 무늬와 맞는자리를 찾아보니 판마다 세 군데씩 나온다.

아래의 거리 제곱 15개 중 1개가 틀렸다고 하므로 14개가 맞는 조합을 골랐다.

판에 적힌 번호 순서대로 글자를 읽어 Base32로 푸니 `DISPATCH-`로 시작하는 문자열이 나왔고, 이것이 첫 기록의 열쇠이다.

기록은 두 번째 그림의 `aSTr` 청크 17개이고, 기록마다 퍼즐 두 개의 답을 줄바꿈으로 이은 것이 다음 기록의 열쇠이다.

```python
# C = aSTr 청크, seq = 기록 번호, prev = 앞 기록의 답
def dec(seq,prev):
    c=C[seq];k=hashlib.shake_256(b'BT'+struct.pack('>I',seq)+prev.encode()).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k))).decode()
```

퍼즐은 폴리오미노 채우기, 노노그램, 배낭 문제 같은 것이고 답이 틀리면 zlib이 풀리지 않아 바로 알수 있다.

<br>

### 삽질

기록 11은 거리 기록 35개로 등대 위치를 찾고 손상된 기록의 번호까지 적는 문제이다.

17개는 진짜 등대, 15개는 가짜 등대를 가리키고 3개는 값이 변조되었다고 적혀있다.

변조된 3개만 적었더니 다음 기록이 안열렸다. 음?

가짜 등대를 가리키는 15개도 손상된 기록으로 보고 18개를 전부 적으니 열렸다.

```python
# S = 거리 기록 35개(전역 좌표로 바꾼 값), t = 진짜 등대, f = 가짜 등대
# alt = 변조된 3개, non = 진짜 등대와 안 맞는 18개
# bad = 틀린 좌표 짝의 번호, r = 두 번째 퍼즐의 답, finish = 이 답으로 다음 기록을 여는 함수
ok=lambda r:{i for i,g,d in S if sum((u-v)**2 for u,v in zip(g,r))==d}
alt=sorted(i for i,_,_ in S if i not in ok(t)|(ok(f[0]) if f else set()))
non=sorted(i for i,_,_ in S if i not in ok(t));print(alt,len(non))
# ...
for c in (alt,non):
    try: finish(11,[','.join(map(str,t))+'|'+','.join(bad)+'|'+','.join(c),';'.join(r)]);break
    except Exception as e: print('no',e)
```

기록 16까지 풀고 마지막 기록 17을 여니 퍼즐 대신 플래그가 들어있었다.

```text
rec 16 ok 5227
rec 17 ok 36
TERMINAL BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}
```

flag is

***BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}***
