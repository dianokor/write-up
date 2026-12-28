# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Reservoir Crossing

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 14:07 KST |

### Description

> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination.

<br>

### Analysis

첨부를 열어보니 JSON 한 줄이다.

`register`에 과제 세 개, `notebook`에 암호화된 노트 21쪽이 있다.

노트를 여는 규칙은 `rule`에 그대로 적혀있다.

열쇠는 `SHA256(앞 답 || salt)`이고 HMAC-SHA256 흐름과 XOR한 뒤 zlib을 푼다.

쪽마다 SHA256이 있어서 답이 맞는지 바로 확인할수 있다.

첫 답은 과제 세개(연료 제한 경로, 작업 선택, 배정)의 결과를 공백없는 JSON으로 적고 SHA256한 값이다.

풀어서 넣어보니 1쪽이 열렸다.

![등록부 과제로 1쪽을 연 실행](img/01.png)

<br>

### 삽질

19쪽은 점들 속에서 등가속도 궤적을 찾는 문제다.

시작점을 따로 정하지 않고 모든 점에서 찾아보았더니 11개 tick에 전부 맞는 궤적이 14개나 나왔다. 음?

자료를 다시 보니 `anchored_position`이 `(-884,-603)`으로 주어져있다.

여기서 출발하는 것만 남기니 하나로 정해졌다.

![시작점을 고정하지 않은 실행](img/04.png)

<br>

### Exploit

쪽을 여는 함수는 다음과 같다.

```python
def opn(n, prev):
    p = NB['pages'][n-1]
    b = base64.b64decode(p['body'])
    k = hashlib.sha256(prev.encode() + SALT).digest()
    s = b''.join(hmac.new(k, n.to_bytes(2,'big') + c.to_bytes(4,'big'), hashlib.sha256).digest()
                 for c in range(len(b)//32 + 1))
    t = zlib.decompress(bytes(x ^ y for x, y in zip(b, s)))
    assert hashlib.sha256(t).hexdigest() == p['sha256']
    return t.decode()
```

나머지는 쪽마다 풀이를 하나씩 짜서 넘어갔다.

노노그램, 최소 비용 유량, 배낭, 삼각분할, job shop 같은 최적화와 복원 문제들이다.

17쪽은 opcode 7개의 뜻과 레지스터 순열을 모르는 VM이다.

대응은 `7! = 5040`가지뿐이다.

본 프로그램에서 20 이상의 값을 받는 opcode 3개는 레지스터끼리의 연산이 될수 없으니 그런 대응은 먼저 빼고, 남은 것을 calibration 120개와 맞춰보았다.

```python
for pm in itertools.permutations(N):          # N = 연산 이름 7개
    M = dict(zip(ops, pm))
    if any(M[o] in ('SWAP','MIX','XORMIX') for o in big): continue   # big = 20 이상의 값을 받는 opcode
    c = [set(range(20)) for _ in range(20)]   # 출력 자리마다 가능한 레지스터
    for t in T:
        r = list(bytes.fromhex(t['before'])); x = bytes.fromhex(t['exported_after'])
        # ... 레지스터 연산인데 b가 20 이상이거나 a == b면 이 대응은 버린다
        for o, a, b in t['instructions']: step(r, M[o], a, b)   # 명령 하나 실행
        c = [{i for i in s if r[i] == x[j]} for j, s in enumerate(c)]
        if not all(c): break
    else: res.append((M, c))
# ... 하나 남은 대응으로 본 프로그램 2600개 명령을 거꾸로 실행
```

![opcode 대응이 하나로 정해진 실행](img/03.png)

20쪽 답을 넣으니 21쪽에서 플래그가 나왔다.

![플래그가 나온 실행](img/02.png)

flag is

***BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}***
