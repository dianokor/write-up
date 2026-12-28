# BYPASS CTF 2026-27 Quals - [Cryptography] PALIMPSEST

| Category | Points | Solved |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:37 KST |

### Description

> An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that described how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key.

<br>

### Analysis

I unpacked the attachment and found the wiring of a machine with 10 wheels (`machine.json`), three kinds of records, and `flag.enc` locked with AES-GCM.

`short_records.json` shows every window at each keypress, and the wheels that moved in one keypress always formed a single connected path in the tree.

I assumed that after a wheel moves, it goes to the parent if the window is in engage, otherwise to a child not yet visited, and stops when there is nowhere to go. This explained all 21 keypresses.

![Fitting the short records with the propagation rule](img/01.png)

What was left was which wheel moves first, the direction (+1/-1), and how to choose when there are two children.

`samples.json` only has the windows at word ends, so I left the starting wheel open, kept only the branches where the next ciphertext letter matched, and restored the windows for each keypress.

The direction is a hidden state per wheel. All start at +1, and from the second wheel in the path on, it flips when the new window is smaller than the new window of the wheel before it.

For the child, a direction of +1 after any flip goes to the lower number and -1 to the higher one. If the chosen child was already visited, it stops there instead of moving on to the other child.

With only the starting wheel left open, all 14 short records and 7 messages passed. In total, 329 of the 359 keypresses were settled down to a single starting wheel.

<br>

### Rabbit Hole

I thought the starting wheel would be decided by the windows, so I tried a linear formula of the windows, a sum of values assigned to each wheel's window, and a ranking that scores the wheels and picks the top one, but all of them led to contradictions.

Walking down from the root by window and direction gave conflict counts no different from randomly shuffled starting wheels.

Adding history to the linear formula, such as the start and end of the previous path and the number of flips, did not fit either.

I collected the 22 keypresses where only wheel 6 moved and counted the difference to the next starting wheel. It was `[3, 2, 1, 3, 6, 2, 1, 1, 1, 2]`, so every value from 0 to 9 came up. Hm?

Only one window had changed by one step, so it seemed that some other input that changes on every keypress was involved. I paired up information from the previous keypress and the current letter two at a time and counted the conflicts.

<br>

### Exploit

Only the pair (current plaintext `P`, present window `w[pe]` of the wheel where the previous keypress stopped) had 0 conflicts.

![Conflict counts for pairs of features](img/03.png)

It is `start = (P + w[pe]) % 10`, with no mod 26 when adding.

The linear formula with history from before only had the number of the wheel that stopped last, and I had never picked out that wheel's window and put it in.

The only reference wheel that fit all 17 first keypresses with a single known starting wheel was 7.

![306 matches and the reference wheel of the first keypress](img/04.png)

To decrypt, solve the letter first to get `P`, then turn the wheels.

In the code, `E`, `PAR` and `CH` are engage, parent and children from machine.json. `A` turns letters into 0~25 and `S` does the reverse.

`F` is final.json, and `nonce`, `ct` and `tag` are the base64-decoded values from flag.enc.

```python
class Machine:
    def __init__(s,start):
        s.w=list(start);s.d=[1]*10;s.last=7          # hidden directions all +1, the first reference wheel is 7
    def step(s,p):
        x=(p+s.w[s.last])%10                         # starting wheel = (plaintext + window of the wheel that stopped last) % 10
        path=[];prev=None
        while True:
            s.w[x]=(s.w[x]+s.d[x])%26;path.append(x)
            if prev is not None and s.w[x]<s.w[prev]: s.d[x]=-s.d[x]   # flip the direction if smaller than the previous wheel's new window
            if s.w[x] in E[x]: n=PAR[x]                                   # to the parent if engage
            elif CH[x]: n=CH[x][0] if s.d[x]>0 else CH[x][-1]           # otherwise the first/last child by direction
            else: n=-1
            if n<0 or n in path: break
            prev=x;x=n
        s.last=path[-1];return path
    def decrypt(s,c):
        p=dec(c,s.w);s.step(p);return p             # dec: go backwards through letter_path with wiring_inverse

m=Machine(F['start_windows']);pt=S(m.decrypt(c) for c in A(F['ciphertext']));endw=','.join(map(str,m.w))
key=hashlib.sha256(b'PALIMPSEST-v1|'+pt.encode()+b'|'+endw.encode()).digest()
flag=AES.new(key,AES.MODE_GCM,nonce=nonce).decrypt_and_verify(ct,tag)
```

![All records reproduced, and the flag](img/05.png)

flag is

***BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}***

