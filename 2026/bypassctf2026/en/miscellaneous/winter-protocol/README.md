# BYPASS CTF 2026-27 Quals - [Miscellaneous] Winter Protocol

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 14:21 KST |

### Description

> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.

<br>

### Analysis

A single text file is given.

The first line is JSON, and the rest is 55 lines of ciphertext in the form `number|base85`.

![First line of the attachment](img/01.png)

The rules for solving it are written right in the JSON.

The first key is the answer to a path puzzle with 57 layers. After that, the answer to each record is the key to the next.

The 55th is the flag.

I solved the path puzzle with DP, using the remaining budget as the state.

![The dispatch DP](img/02.png)

Opening number 1 with this value gave two puzzles.

Each record has its rules and answer format written out in text.

![The maze puzzle in record 26](img/03.png)

<br>

### Rabbit Hole

For Factory Interlock in number 3, I recursed through every order, and it had not finished after more than 2 minutes.

I changed it to remember the states (progress of each job, and the times when jobs and machines become free), and it finished in 3 seconds.

<br>

### Exploit

Up to number 4 I wrote a separate script for each record.

There are 108 puzzles in total, so from number 5 I made a framework that finds the solving function by title and runs it.

I brought over solutions made for other challenges by the same author, and when a type I did not have came up, it stopped and showed me the rules.

If there was an `answer_sha256`, I checked the answer with that. If not, I checked whether the zlib of the next record decompressed.

The code below is shortened.

```python
def dec(seq, prev):
    c = C[seq]                      # ciphertext after decoding base85
    k = hashlib.shake_256(b'WP' + struct.pack('>I', seq) + prev).digest(len(c))
    return zlib.decompress(bytes(a ^ b for a, b in zip(c, k)))

prev = dispatch()                   # answer to the path DP
for seq in range(1, 56):
    p = dec(seq, prev)
    if seq == 55:
        print(p.decode()); break
    cases = json.loads(p)['cases']  # two puzzles
    prev = '\n'.join(S[r['record']](r) for r in cases).encode()  # S: solving functions by title. If there are several candidate answers, the one that opens the next record is used
```

Of the new ones I wrote, the maze used position, keys, doors, switches and time mod 5 as the state and was searched in order of time.

For puzzles with false observations mixed in, I drew only a few, solved the equations, and chose the solution that matched the number of false ones stated in the rules.

Running it again from the start opens everything to the end in just 26 seconds.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}***
