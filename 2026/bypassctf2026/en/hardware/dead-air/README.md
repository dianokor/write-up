# BYPASS CTF 2026-27 Quals - [Hardware] dead air

| Category | Points | Solved |
|---|---|---|
| Hardware | 150 | 2026-12-27 18:09 KST |

### Description

> The capture has two channels. One of them is the wire that matters. The other is just the city at night.
>
> Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself.

<br>

### Analysis

I unpacked it and found a single `capture.vcd`, with two channels inside, `DATA` and `NOISE`.

I measured the gaps between transitions on `DATA`, and they were all multiples of 42.633us.

As a speed, that is about 23456 baud.

It looked like UART, so I tried decoding it with different numbers of data bits and stop bits.

![Comparing UART framings](img/04.png)

Only 8 data bits with 1 stop bit gives 0 framing errors, and 144 bytes come out.

There is a pause between bytes every 3 bytes, so I split them into 48 packets of 3 bytes.

The first byte is a sequence number, and the third byte is a check value, the XOR of the two bytes before it.

![Packets and check values](img/01.png)

After dropping the 14 that failed the check, exactly one packet is left for each sequence number from 0 to 33.

<br>

### Rabbit Hole

I XORed the start of the flag, `BYPASS_CTF{`, straight in to pull out the key, and got `51 f4 6c 6f 5d 5a ...`, which showed no pattern.

![Key pulled out with the prefix](img/05.png)

I tried an 8-bit LFSR, an LCG and a self-synchronizing scrambler, but nothing fit.

<br>

### Exploit

It seemed likely that the bits inside each byte were moved around before the XOR.

I applied bit rotations and reversal first, then pulled out the key again.

![Key after the nibble swap](img/02.png)

With a 4-bit rotation, that is, a nibble swap, the key goes up by 1 each time, as `37 38 39 3a ...`.

XORing with `(0x37 + sequence number)` and swapping the nibbles back is all it takes.

```python
# out: the 144 bytes decoded from the UART
pk = [tuple(out[k:k + 3]) for k in range(0, len(out), 3)]
good = sorted(p for p in pk if p[0] ^ p[1] == p[2])

def dec(n, c):
    x = c ^ ((0x37 + n) & 255)
    return (x >> 4) | (x << 4 & 255)

print(bytes(dec(n, c) for n, c, _ in good).decode())
```

![The run that printed the flag](img/03.png)

flag is

***BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}***
