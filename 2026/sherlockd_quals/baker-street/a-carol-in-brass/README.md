# Sherlock'd 2026 Quals - [Baker Street] A Carol in Brass

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Baker Street | 100 | 2026-12-20 23:40 KST |

### Description

> In the belfry, twenty-four brass singers hold the halves of a Christmas message. The organ builder has a photograph of the choir after the carol. Holmes wants to know what the singers held before the first note.

<br>

### Analysis

[The Silent Porter](../the-silent-porter/)의 후속편이라 앞 문제에서 찾은 경로 `RWRGRRGGWGGRGW`를 그대로 쓴다. 창 6개가 마지막에 `BELFRY`를 가리켰으니 이번 무대는 종탑.

핸드아웃은 `READ_ME.txt`와 `carol.jar`이고, jar 안에 `Carol.class`, `score.bin`(1,792바이트)이 들어 있다. README에서 쓸 만한 내용은 이 정도다.

- `java -jar carol.jar ROUTE`에 Case I의 색 14개를 넣는다. 모델은 마지막 사진이 놓인 상태에서 같은 악보를 다시 연주하고, 사진과 마지막 시계 값만 보여 준다.
- sexton은 "the treble finished before the bass began"이라 했고 Holmes는 "Then he did not hear it."이라고 받는다.
- 가수 24명이 카드 반쪽 두 개씩 든다. 6x6 Polybius 표에서 위 반쪽이 행, 아래 반쪽이 열이다. 답은 24자이고 끝 8자는 workshop number다.

일단 jar부터 돌렸다.

```text
$ java -jar carol.jar RWRGRRGGWGGRGW
St Anne's / Christmas morning / last photograph
Upper and lower marks, in seat order:
[3, 0, 5, 1, 1, 2, 4, 5, 1, 5, 0, 3, ... , 1, 3, 1, 1, 0, 0]
Clock readings: 334 334
Hands: 1 1
```

48개 숫자가 사진이다. 그대로 표에 넣으면 `S5I3LDI6QYOQUBH6IBXY5JHA`라 의미가 없다. jar는 연주 전에 자리를 출력하니 어떤 경로를 넣어도 보이는 건 이 사진뿐이다. 원래 배치는 직접 거꾸로 돌려야 한다.

`javap -c -p`로 `Carol.class`를 열었다. 상태는 바렐별 `head`, `hand`, `tick`과 48칸 `wheel`, 14칸 `stops`, `day`, `rows`가 전부다.

- route는 `[RGW]{14}` 검사 뒤 `"WRG".indexOf()`로 stop 번호가 된다. W=0, R=1, G=2.
- `score.bin`은 u16 스텝 수(221), 바렐별 u16 head, hand, tick, u16 행 수(96), 행마다 u16 9개, 끝 48바이트 사진 순서다. 2 + 12 + 2 + 96 × 18 + 48 = 1,792로 딱 맞는다. 바렐 0은 (9098, 4, 0), 바렐 1은 (48667, 17, 2)에서 출발한다.
- `turn(a, b)`는 `wheel[a]`와 `wheel[b]`를 바꾸기만 한다.

어느 바렐이 칠지는 `main`이 정한다. 두 `tick`을 비교해 `tick[0] > tick[1]`이면 1, 아니면 0을 `play()`에 넘긴다. 시계가 뒤처진 쪽이 치고, 칠 때마다 시계가 1~5 늘어난다. 두 바렐이 처음부터 끝까지 번갈아 끼어든다는 뜻이다. 한쪽이 끝난 뒤 다른 쪽이 시작했다는 sexton 말은 틀렸고, Holmes 대사가 이걸 가리키는 듯.

<br>

### Solve

#### 1. 음 하나

`play(b)`를 그대로 옮겼다. 경로 색은 `stops[(day + hand[b] + 3b) % 14]`로 고르고, 자리 x, y를 구해 칸 번호 `p = 2x + b`, `q = 2y + 1 - b`를 만든다. 바렐 0은 위 칸에서, 바렐 1은 아래 칸에서 출발한다. treble과 bass가 이 둘인 것 같음.

교환 방식은 행의 op(0~4)가 정한다. 0은 p와 q 교환, 1은 교환 두 번, 2는 같은 줄 여러 칸 회전, 3은 네 쌍 교환, 4는 카드 두 장의 위아래 맞바꿈(`p^1`, `q^1`)이다. 다음 head는 행의 next key 세 개 중 하나로 정해지고, 96행의 next key는 전부 실제로 있었다.

#### 2. 카드 값을 읽지 않는다

`play()`는 `wheel`의 값을 한 번도 읽지 않는다. 바꿀 칸은 악보, 경로, hand, tick, day만으로 정해진다. 그러니 경로가 같으면 카드에 뭐가 적혀 있든 같은 교환이 같은 순서로 일어나고, 캐럴 전체가 48칸짜리 순열 하나다. 그래서 카드 대신 칸 번호 `0..47`을 굴려 순열을 구하고, 사진에 거꾸로 적용했다.

```python
# work_b/solve52.py (간략화)
w = list(range(48))  # 각 칸에 원래 몇 번 칸이 와 있는지
def turn(a, c): w[a], w[c] = w[c], w[a]
for day in range(N):
    b = 1 if tick[0] > tick[1] else 0
    row = rows[head[b]]
    s = stops[(day + hand[b] + 3 * b) % 14]
    x = (row[2] + hand[b] + s) % 24
    y = (row[3] + hand[1 - b] + day) % 24
    p, q = 2 * x + b, 2 * y + 1 - b
    op = row[1]
    if op == 0: turn(p, q)
    elif op == 1: turn(p, q); turn(q, (p + 2) % 48)
    elif op == 2:
        for j in range(1, 2 + row[4] % 9): turn(p, (p + 2 * j) % 48)
    elif op == 3:
        for j in range(4): turn((p + 2 * j) % 48, (q + 48 - 2 * j) % 48)
    elif op == 4: turn(p, p ^ 1); turn(q, q ^ 1)
    head[b] = row[5 + (hand[1 - b] + s + row[4] + tick[b]) % 3]
    hand[b] = (hand[b] + row[4] + s + 1) % 24
    tick[b] += 1 + row[8] % 5
for i in range(48): init[w[i]] = photo[i]   # 사진 -> 원래 배치
```

```text
$ python solve52.py jar RWRGRRGGWGGRGW
N 221 rows 96 trailing 0
ticks [334, 334] hands [1, 1]
decoded init : THEANGELISHOLLOWR8NJ6W4C
decoded photo: S5I3LDI6QYOQUBH6IBXY5JHA
```

`THE ANGEL IS HOLLOW` 16자 뒤에 workshop number `R8NJ6W4C` 8자가 붙어 정확히 24자다.

#### 3. 검산

시뮬레이션이 끝났을 때 시계 `[334, 334]`, hand `[1, 1]`이 jar 출력과 같았다. 221번의 갱신이 다 쌓인 값이라 `play()`를 잘못 옮겼다면 여기서 어긋났을 것 같음.

병행해서 짠 다른 풀이(`scripts/sim.py`, `solve.py`)는 교환 767개를 목록으로 모아 사진에서 역순으로 되돌리고, 다시 정방향으로 돌려 사진이 나오는지 `assert`로 확인했다. 결과는 같은 24자였고 한 번에 정답 처리됐다.

#### 삽질

막힌 곳은 거의 없었다. jar를 오라클로 쓰려 해도 경로에 따라 달라지는 건 시계와 hand뿐이라 검산용으로만 썼다. 사진을 그대로 읽은 값도 뜻 없는 문자열이었다.

<br>

### Flag

```
sherlocked{THEANGELISHOLLOWR8NJ6W4C}gdg
```
