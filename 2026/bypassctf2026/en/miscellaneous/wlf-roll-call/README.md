# BYPASS CTF 2026-27 Quals - [Miscellaneous] WLF Roll Call

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 150 | 2026-12-27 22:13 KST |

### Description

> The remains of a WLF settlement contain a fragmented roll call that was never completed. (omitted) Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed.

<br>

### Analysis

I opened the CSV, and the specification is written out in the `register` row.

Only page 1, `district`, is plaintext, and the 35 `sealed` pages are ciphertext.

The previous page's answer is written as JSON, and its SHA256 becomes the key to the next page.

Each page also has the SHA256 of its plaintext as `digest`, so whether an answer is right can be checked on the spot.

The very last page is the token, and it opens the `archive_data` attached at the end.

![The row with the specification](img/01.png)

<br>

### Exploit

Page 1 is a 6x6 skyscraper visibility puzzle.

I solved it and put the answer in, and page 2 opened and its digest matched too.

```python
def canon(x): return json.dumps(x, separators=(',', ':'), ensure_ascii=True).encode()

def openp(n, res):                    # S[n]: nonce, ciphertext, digest of page n
    s = S[n]; ct = bytes.fromhex(s['ciphertext']); no = bytes.fromhex(s['nonce'])
    k = hashlib.sha256(canon(res)).digest()
    ks = b''.join(hashlib.blake2b(no + struct.pack('>I', i), key=k, digest_size=32).digest()
                  for i in range(len(ct) // 32 + 1))
    p = bytes(a ^ b for a, b in zip(ct, ks))
    if hashlib.sha256(p).hexdigest() == s['digest']: return p
```

After that come puzzles such as nonograms, sudoku, minesweeper and mirror reflections, one per page.

I wrote one function per puzzle, such as backtracking or brute force, and solved all 35.

I took the SHA256 of the token and opened the archive, and another CSV came out, with the same size and hash as in the specification. Hmm?

![The run that opened the archive with the token](img/03.png)

This time, solving the sudoku and picking one character for each `glyph` with the digit in the cell it points to gives `DISPATCH-401A2A1E...`.

This value is the first key for the 19 records.

Here too, the answer to the previous record becomes the key to the next record.

```python
# gl: glyphs lined up in number order (row, column, character table), g: the solved sudoku
# F[q]: base64 fragments of record q, ans: the answer found for each record
prev=''.join(s[g[r][c]-1] for _,(r,c,s) in gl)
for q in sorted(F):
    ct=base64.b64decode(''.join(F[q][p] for p in sorted(F[q])))
    ks=hashlib.shake_256(b'WC'+q.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    x=zlib.decompress(bytes(a^b for a,b in zip(ct,ks))).decode()
    if q==max(F): print(q,x)
    else: prev=ans[q-1]
```

I solved the puzzles in the 18 records one after another with solver functions I had collected while solving other challenges in the same contest.

The 19th record is the flag.

Below is a run that opened all 19 records again from the beginning using the saved answers.

![The run that opened the 19 records with the saved answers](img/04.png)

flag is

***BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}***
