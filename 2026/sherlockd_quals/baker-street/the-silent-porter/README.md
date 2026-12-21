# Sherlock'd 2026 Quals - [Baker Street] The Silent Porter

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Baker Street | 100 | 2026-12-20 23:39 KST |

### Description

> The night porter swears that his machine remembers every delivery. For each stroke it has two tickets to show us. Only one went through. Holmes wants the fourteen colours in order, and Watson is the only man in the building with a watch that keeps time.

<br>

### Analysis

핸드아웃은 `READ_ME.txt`, 기계 시뮬레이터 `porter.py`, `tickets.csv`, `dials.txt`, `night-return.png`다.

- 기계는 자리 1~6에 `Y F R E B L`, 포인터 3에서 시작한다. 스트로크마다 포인터를 그 시각의 분만큼 돌린 뒤 색(R, W, G)에 따라 타일을 바꾸고 brass, ivory 카운터를 더한다.
- `tickets.csv`는 티켓 14장이다. 다이얼 이름, 그 다이얼 시각, 제시된 두 색(`GW` 등)이 있고 시간순이 아니다.
- `dials.txt`의 최종 상태는 창 `B E L F R Y`, 포인터 3, brass 3, ivory 4다.
- Watson 시계 23:30에 다이얼은 HALL 23:33, YARD 23:26, DESK 23:31이었다. 마지막 스트로크는 자정 이후다.

README가 "Each stroke needs the true minute of the hour, not the local dial."이라고 하니 다이얼 오차부터 잡아야 한다.

<br>

### Solve

오차는 HALL +3, YARD -4, DESK +1분이다. 보정해 정렬하고 자정을 넘긴 티켓은 맨 뒤로 보냈다. 그러면 751(23:38)에서 시작해 749(00:02)로 끝난다.

```python
off = {'HALL': 3, 'YARD': -4, 'DESK': 1}
for r in rows:
    h, m = map(int, r['reading'].split(':'))
    t = (h * 60 + m - off[r['dial']]) % 1440
    r['t'] = t + (1440 if t < 12 * 60 else 0)  # 자정 이후는 맨 뒤
rows.sort(key=lambda r: r['t'])
mins = [r['t'] % 60 for r in rows]
```

경우의 수는 2^14 = 16,384다. 전부 돌려 최종 상태와 비교했다. `porter.py`의 `stroke()`와 README대로 따로 짠 구현을 둘 다 썼고, 둘 다 제조사 테스트(`BEYRFL / 2 / 0 / 1`)를 통과했다.

```python
target = ('BELFRY', 3, 3, 4)
for name, f in (('porter', porter.stroke), ('mine', mine)):
    hits = [''.join(ch) for ch in itertools.product(*[r['offered'] for r in rows])
            if run(f, ch, mins) == target]
    print(name, len(hits), hits)
```

```text
porter 1 ['RWRGRRGGWGGRGW']
mine 1 ['RWRGRRGGWGGRGW']
```

맞는 경로는 하나뿐이다. 창의 BELFRY는 다음 문제 [A Carol in Brass](../a-carol-in-brass/)의 무대이고, 이 경로는 거기서 입력으로 쓴다.

<br>

### Flag

```
sherlocked{RWRGRRGGWGGRGW}gdg
```
