# BYPASS CTF 2026-27 Quals - [Forensics] Seattle Subway Echo

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-27 22:10 KST |

### Description

> The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. (omitted) The message itself remains buried in the recording, waiting for someone to recover its original form.

<br>

### Analysis

Listing the chunks of the WAV showed unfamiliar chunks called `bCFG` and `bDAT` attached after `data`.

`bCFG` is JSON, and it says exactly how to read the recording.

![Spec written in bCFG](img/01.png)

It is a 2x2 channel in which 2 sources are mixed into 2 microphones together with echoes.

There are 14 segments, and each one has a different channel.

The isolated sounds in the description were the two impulses at the front of each segment.

Their amplitude is 100, so dividing the 14 frames that follow by 100 gives the channel `H` directly.

<br>

### Exploit

With `H` known, the original sound can be recovered by going from the front, subtracting the echoes and multiplying by the inverse of `H[0]`.

```python
# s: one segment from bCFG, Y: recording of that segment (112 frames, 2 microphones)
H = np.stack([Y[t:t+14] / a for t, _, a in s['calibration_impulses']], 2)
inv = np.linalg.inv(H[0]); X = np.zeros_like(Y)
for t in range(len(Y)):
    echo = sum((H[k] @ X[t-k] for k in range(1, 14) if t >= k), np.zeros(2))
    X[t] = np.round(inv @ (Y[t] - echo))
v = X[s['readout_start'] + s['symbol_stride'] * np.arange(s['symbol_pairs'])]
out += [int(a * 16 + b) for a, b in v / 70 + 8]     # two nibbles make one byte
```

The values at the readout positions all came out as multiples of 70.

The joined hex is the token, and decrypting `bDAT` with `SHA256(token)` as the key gave a matching hash too.

Another WAV came out from inside.

This time the spec is in `ecOR`.

![Spec of the second WAV](img/03.png)

Two tones sound in every 384 samples, and the combination is one Base32 character.

The first 32 blocks are samples of `A` through `7`, so I built a reference table with FFT and read the rest.

```python
# x: samples of the second WAV
F = abs(np.fft.rfft(x.reshape(-1, 384), axis=1))
s = F[:, 12:20].argmax(1) * 8 + F[:, 32:40].argmax(1)
M = dict(zip(s[:32], 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'))
t = ''.join(M[c] for c in s[32:])
key = base64.b32decode(t + '=' * (-len(t) % 8))
```

`DISPATCH-056C3A5B...` came out, and the CRC matched too.

This value is the first key to the 19 records in `ecAR`.

After that, the answer to one record becomes the key to the next.

```python
# i: record number, prev: answer to the previous record, ct: ciphertext
s = hashlib.shake_256(b'EC' + i.to_bytes(4, 'big') + prev).digest(len(ct))
x = zlib.decompress(bytes(a ^ b for a, b in zip(ct, s)))
```

Each record has 2 puzzles, and I solved the 36 of them in order with the solver functions I had collected while solving other challenges in the same contest.

A wrong answer means the zlib of the next record does not decompress, so it is checked right away.

The 19th record is the flag.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}***
