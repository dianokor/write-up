# BYPASS CTF 2026-27 Quals - [Reverse Engineering] The Machine That Never Ran

| Category | Points | Solved |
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

I ran it, and it shows the starting tray and asks for the tray after (2,0) has been struck 7 times.

![First run](img/01.png)

I opened it up. `main` calls the step function `0x1003780` 7 times and compares the result with the input.

There are four kinds of parts, `B`, `L`, `F` and `X`, and each kind meshes on different faces.

When a part meshes it turns one step, and the strike is passed to its neighbors along the faces it had before turning.

But if a neighbor other than the one that struck it has already turned, or if it is struck a second time in the same turn, it turns three steps.

So the result depends on who turned first.

![Where a part turns three steps](img/02.png)

<br>

### Rabbit Hole

I ported the rules to Python and entered the result, but got `incorrect`.

The problem was that I had put the part strings into rows in the order they are stored.

The pointer table shows that `XLXXF.` is the third row.

<br>

### Exploit

This is the simulator with the row order fixed.

```python
import subprocess, sys
KIND = ["XLBBXX", "XBLLBX", "XLXXF.", "FXBBFL", "XFFX.B"]  # order of the pointer table at 0x10003b0
rot = [[int(ch) if ch != '.' else 0 for ch in r] for r in
       ["000231", "223222", "12032.", "223123", "3033.0"]]
PORT = {'B': (0, 1), 'L': (0, 2), 'F': (3, 0, 1), 'X': (0, 1, 2, 3)}
DR, DC = (-1, 0, 1, 0), (0, 1, 0, -1)          # N E S W

def strike(r, c, face, src, cnt):
    if not (0 <= r < 5 and 0 <= c < 6) or KIND[r][c] == '.':
        return
    ports = {(p + rot[r][c]) % 4 for p in PORT[KIND[r][c]]}
    if face not in ports or cnt[r][c] > 1:      # does not mesh / at most twice per turn
        return
    near = [(r + DR[d], c + DC[d]) for d in range(4)]
    jam = any(0 <= a < 5 and 0 <= b < 6 and cnt[a][b] > 0 and (a, b) != src for a, b in near)
    extra = cnt[r][c] == 1 or jam               # three steps if a neighbor already turned or this is the second time
    cnt[r][c] += 1
    rot[r][c] = (rot[r][c] + (3 if extra else 1)) % 4
    for k in (1, 2, 3):                         # pass on through the ports from before turning, depth first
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

Beforehand, I had set a breakpoint right before the comparison and read out the tray the binary computed.

![The tray computed by the binary](img/03.png)

The simulator gave the same tray, and entering it as is printed the flag.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}***
