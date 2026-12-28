# BYPASS CTF 2026-27 Quals - [Reverse Engineering] The Machine That Never Ran

| 분야 | 점수 | 풀이 |
|---|---|---|
| Reverse Engineering | 250 | 2026-12-27 22:04 KST |

### Description

> A crate of papers came with a mechanical computer: a 5×6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone — but someone rebuilt it in software.
>
> The attached program **is** the machine. Run it: it shows a tray that was set up and never wound, and asks for the tray after the spring is wound and allowed to run down. Feed it the correct resting tray and it prints the flag.
>
> **Figure out how the machine steps.**

<br>

### Analysis

실행해보니 시작 트레이가 나오고 (2,0)을 7번 친 뒤의 트레이를 입력하라고 한다.

![첫 실행](img/01.png)

열어보니 `main`이 스텝 함수 `0x1003780`을 7번 부르고 그 결과를 입력과 비교한다.

부품은 `B`, `L`, `F`, `X` 네 종류이고 종류마다 맞물리는 면이 다르다.

맞물리면 한 칸 돌고, 돌기 전의 면을 따라 이웃으로 전달된다.

그런데 자기를 친 쪽 말고 이미 돈 이웃이 있거나 같은 턴에 두번째로 맞으면 세 칸을 돈다.

그래서 누가 먼저 돌았는지에 따라 결과가 달라진다.

![세 칸 도는 곳](img/02.png)

<br>

### 삽질

규칙을 파이썬으로 옮겨 넣어보았으나 `incorrect`가 나왔다.

부품 문자열을 저장된 순서대로 행에 놓은것이 문제였다.

포인터 표를 보니 `XLXXF.`가 셋째 행이다.

<br>

### Exploit

행 순서를 고친 시뮬레이터이다.

```python
import subprocess, sys
KIND = ["XLBBXX", "XBLLBX", "XLXXF.", "FXBBFL", "XFFX.B"]  # 0x10003b0 포인터 표 순서
rot = [[int(ch) if ch != '.' else 0 for ch in r] for r in
       ["000231", "223222", "12032.", "223123", "3033.0"]]
PORT = {'B': (0, 1), 'L': (0, 2), 'F': (3, 0, 1), 'X': (0, 1, 2, 3)}
DR, DC = (-1, 0, 1, 0), (0, 1, 0, -1)          # N E S W

def strike(r, c, face, src, cnt):
    if not (0 <= r < 5 and 0 <= c < 6) or KIND[r][c] == '.':
        return
    ports = {(p + rot[r][c]) % 4 for p in PORT[KIND[r][c]]}
    if face not in ports or cnt[r][c] > 1:      # 맞물리지 않음 / 한 턴에 두 번까지
        return
    near = [(r + DR[d], c + DC[d]) for d in range(4)]
    jam = any(0 <= a < 5 and 0 <= b < 6 and cnt[a][b] > 0 and (a, b) != src for a, b in near)
    extra = cnt[r][c] == 1 or jam               # 이미 돈 이웃이 있거나 두 번째면 세 칸
    cnt[r][c] += 1
    rot[r][c] = (rot[r][c] + (3 if extra else 1)) % 4
    for k in (1, 2, 3):                         # 돌기 전 포트로, 깊이 우선 전달
        d = (face + k) % 4
        if d in ports:
            strike(r + DR[d], c + DC[d], (d + 2) % 4, (r, c), cnt)

for turn in range(7):
    strike(2, 0, 3, None, [[0] * 6 for _ in range(5)])
tray = "\n".join("".join('.' if KIND[r][c] == '.' else str(rot[r][c]) for c in range(6)) for r in range(5))
print("simulated resting tray:\n" + tray, flush=True)
out = subprocess.run([sys.argv[1]], input=tray + "\n", capture_output=True, text=True, timeout=10).stdout
print("--- the-machine output ---\n" + out)
```

비교 직전에 브레이크 포인트를 걸고 바이너리가 계산한 트레이를 미리 읽어두었다.

![바이너리가 계산한 트레이](img/03.png)

시뮬레이터 결과가 이것과 같았고 그대로 입력하니 플래그가 나왔다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}***
