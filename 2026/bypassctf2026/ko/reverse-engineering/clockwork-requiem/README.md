# BYPASS CTF 2026-27 Quals - [Reverse Engineering] Clockwork Requiem

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 250 | 2026-12-27 18:21 KST |

### Description

> A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

파일을 열어보니 `CVM3` 뒤에 VM 설명이 그대로 적혀있다.

![파일 머리에 적힌 VM 설명](img/01.png)

섹션은 `HEAD ASMB TRCE PROG TERM ARCI ARCV` 7개다.

ASMB의 예제 48개를 비교해보니 `op=p[1]^0x9e, a=p[0]^0x75, b=p[2]^3`으로 디코딩되고 5개는 한 바이트씩 깨져 있다.

TRCE의 export는 실행 결과와 같지 않았다.

셀 자리를 섞고 자리마다 고정값을 XOR한 것이라 trace 100개로 표를 복원할수 있었다.

<br>

### 삽질

opcode를 설명에 나온 순서(0=XOR, 1=ADD ...)로 보고 TERM에서 PROG를 거꾸로 돌려보았다.

`CV`로 시작해야하는데 쓰레기 값이 나왔고 CRC도 맞지 않는다.

![번호를 순서대로 본 결과](img/02.png)

<br>

### Exploit

opcode 매핑 5040가지를 trace 100개에 전부 대입해보니 하나만 100개가 다 맞는다.

```python
# S = (실행 전 셀, 명령들, export를 되돌린 실행 후 셀), step = 명령 하나 실행
def ok(pm,t):
    c=bytearray(t[0])
    for op,a,b in t[1]:step(c,pm[op],a,b)
    return bytes(c)==t[2]
res=sorted(((sum(ok(pm,t) for t in S),pm) for pm in itertools.permutations(range(7))),reverse=True)[:4]
print('match/100, physical op -> operation',res);pm=res[0][1]
# ...
c=unexp(A['TERM'])                   # unexp = export 되돌리기
for x in reversed(tri(A['PROG'])):   # tri = 3바이트씩 자르기, dec = 위의 op/a/b 해독식
    op,a,b=dec(x);step(c,pm[op],a,b,inv=True)
```

이 매핑으로 거꾸로 돌리니 dispatch가 나오고 CRC도 맞는다.

![되찾은 dispatch](img/03.png)

ARCI에는 ARCV를 여는 방법이 적혀 있다.

앞 기록의 답이 다음 기록의 키가 되는 체인이고 첫 키는 dispatch다.

```python
def opn(ct,seq,prev):   # seq는 1부터, 첫 prev는 dispatch
    k=hashlib.shake_256(b'CR'+struct.pack('>I',seq)+prev.encode()).digest(len(ct))
    return zlib.decompress(bytes(x^y for x,y in zip(ct,k)))
```

첫 기록을 열어보니 작은 문제가 두개 들어 있다. 음?

![첫 기록의 문제 두 개](img/04.png)

이런 기록이 60개, 문제는 120개(종류는 79가지)다.

Interaction Ghost는 샘플 44개중 14개가 거짓인 식 복원 문제다.

미지수가 8개라 8개씩 뽑아 식을 풀고, 틀린 샘플이 딱 14개일 때 멈췄다.

```python
# R = 샘플 44개, rows = 곱해지는 변수 짝 15가지마다 만든 계수 행렬
# solve = 연립방정식(계수가 범위를 넘으면 None), D['corrupt_rows'] = 14
for t in range(4000):
    I=random.sample(range(len(R)),8)
    for p,X in rows.items():
        s=solve([X[i] for i in I],[y[i] for i in I])
        if s and (p,tuple(s)) not in seen:
            seen.add((p,tuple(s)))
            bad=[R[i]['id'] for i in range(len(R)) if sum(a*b for a,b in zip(X[i],s))!=y[i]]
            best.append((len(bad),p,s,bad));best.sort();
    if best and best[0][0]==D['corrupt_rows']:break
```

Exponent Ledger는 3의 거듭제곱 표로 지수 8개를 찾고 그 역원으로 글자를 되돌렸다.

답이 틀리면 다음 기록의 zlib이 깨지는데 38번에서 한번 깨졌다.

37번의 Reversible Loom은 규칙 256개와 회전 47가지를 전부 대입하니 `(212, 13)` 하나만 남았다.

```python
def loom(d):   # W = 47, sh(x,r) = r칸 회전, F(x,R) = 규칙 R을 한 줄에 적용한 값
    # ...
    for R in range(256):
        rs=set(range(W))
        for c in d['calibration']:
            a,b=c['initial']
            for _ in range(c['steps']):a,b=b,a^F(b,R)
            rs={r for r in rs if [sh(a,r),sh(b,r)]==c['exported']}
            if not rs:break
        sol+=[(R,r) for r in rs]
    # ...
    return '%d,%d,%d,%d'%(R,(W-r)%W,a,b)  # 회전 수는 정수 기준 왼쪽 회전(37번에서 확인)
```

회전 수를 13으로 적은 탓이었고, 정수 기준 왼쪽 회전인 `47-13=34`로 바꾸니 열렸다.

41번부터는 앞에서 나온 문제가 값만 바뀌어 나와서 제목으로 앞의 풀이를 찾아 자동으로 돌렸다.

60번 답으로 61번을 여니 문제 대신 플래그가 들어있다.

![플래그가 나온 실행](img/05.png)

flag is

***BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}***
