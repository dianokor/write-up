# BYPASS CTF 2026-27 Quals - [Miscellaneous] Residual Signal

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 250 | 2026-12-26 22:26 KST |

### Description

> Scroll UP/DOWN

<br>

### Analysis

The description is a single line and there is no attachment.

Scrolling the first screen reveals a picture bit by bit in the bar on the right.

The image file is `/art/streak.png`.

It is 32x8192, and the PNG's tEXt Description holds some text.

```text
QZ 26 / mortuary ledger
Only the first 128 floors kept the old watch.
Start northwest. Every sunrise, west to east. Descend one floor.
Even the invisible stand roll call.
Of red, green and blue, the shortest wavelength speaks.
Only the two lightest weights on its eight-place scale survive.
Four in a file. Weights fall with every step. First to last, 64 to 1.
The gate reads FEDRA. The rest is in the ledger.
```

It seems to mean reading only the low 2 bits of blue in the first 128 rows and grouping them by 4 into a byte.

Transparent pixels have to be read too, but canvas throws away the color of transparent pixels.

So I decoded the PNG myself and put the RGBA into `px`.

```javascript
const pack = v => Uint8Array.from({ length: v.length / 4 }, (_, i) => v[4 * i] << 6 | v[4 * i + 1] << 4 | v[4 * i + 2] << 2 | v[4 * i + 3]);
// ...
// stage 1: rows 0~127, low 2 bits of blue
console.log(new TextDecoder().decode(pack(Array.from({ length: 128 * W }, (_, i) => px[i * 4 + 2] & 3))));
```

The next instructions came out, starting with `FEDRA / QZ 26 / 03:17`.

```text
At the start of EACH floor, add every opacity reading on that floor.
The remainder after full laps of 32 is the sentry's first post.
West is zero. Walk east on even floors, west on odd ones.
Wrap at the walls. Visit each post once.
...
But the lamps now take turns, one per post.
RED   GREEN   BLUE   RED   GREEN   BLUE   ...
...
The receiver remembers the last WIRE octet, even across floors.
It remembered 73 before the first arrival.
Write down only the rise from the previous wire reading to this one.
...
CLEAR / CRC32 / 4E82E224
```

<br>

### Exploit

From row 128 on, reading starts in each row at the position given by the sum of the opacities modulo 32.

Even rows go east and odd rows go west.

Read red, green and blue in turn and write down the difference from the byte right before.

The initial value is 73.

```javascript
const crc = a => { let r = -1; for (const b of a) { r ^= b; for (let k = 0; k < 8; k++) r = r & 1 ? (r >>> 1) ^ 0xEDB88320 : r >>> 1; } return ((r ^ -1) >>> 0).toString(16); };
const v = []; let lamp = 0;
for (let y = 128; y < H; y++) { let x = 0; for (let i = 0; i < W; i++) x += px[(y * W + i) * 4 + 3]; x %= W;
  for (let k = 0; k < W; k++) { v.push(px[(y * W + x) * 4 + lamp] & 3); lamp = (lamp + 1) % 3; x = (x + (y % 2 ? 31 : 1)) % W; } }
const wire = pack(v), clear = wire.map((b, i) => b - (i ? wire[i - 1] : 73));
console.assert(crc(clear) === '4e82e224', 'CLEAR CRC');
```

The CRC32 matched the instructions, and the decoded data held a third set of instructions and a WAV.

```text
RELAY 9 / choir
Skip 340 octets. Keep the next 44 intact.
16 equal takes. Seat numbers in tape order:
07 02 13 05 00 11 04 15 08 01 12 03 14 06 09 10
Odd SEATS sang backwards. One beat from each, seats 00 to 15, repeat.
Tape CRC32 CCE47224
HANN 256 / stride 128 / low notes below / time east.
```

I put the 16 takes back in seat number order, reversed the odd seats, and then interleaved them one byte at a time.

```javascript
const seats = [7, 2, 13, 5, 0, 11, 4, 15, 8, 1, 12, 3, 14, 6, 9, 10], body = clear.slice(384), L = body.length / 16, t = [];
seats.forEach((n, i) => { const b = body.slice(i * L, (i + 1) * L); t[n] = n % 2 ? b.reverse() : b; });
const wav = new Uint8Array(44 + body.length); wav.set(clear.slice(340, 384));
for (let k = 0; k < L; k++) for (let n = 0; n < 16; n++) wav[44 + k * 16 + n] = t[n][k];
console.assert(crc(wav) === 'cce47224', 'WAV CRC');
```

I drew the spectrogram as the last line of the instructions says, and there are letters in it.

![Spectrogram](img/01.jpg)

![The letters enlarged](img/02.jpg)

I told `1` from `I`, `4` from `A` and `S` from `5` by checking the cell values as well.

flag is

***BYPASS_CTF{DUSK_F4LLS_TW1CE}***
