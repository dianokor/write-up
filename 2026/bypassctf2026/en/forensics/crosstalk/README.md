# BYPASS CTF 2026-27 Quals - [Forensics] crosstalk

| Category | Points | Solved |
|---|---|---|
| Forensics | 200 | 2026-12-27 02:43 KST |

### Description

> An endpoint was beaconing out while an encrypted blob sat on disk. We captured the traffic and grabbed the blob. Work out what actually left the network, then open it. Files: capture.pcap and dump.bin.
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

`capture.pcap` holds only 16 DNS queries with no responses.

The query name is the same in all 16, `6e6f745f7468655f7265616c5f6368616e6e656c.example.com`.

Decoding the hex gave `not_the_real_channel`.

The name is a decoy, and the value was probably sent in some other field.

Comparing the packets with each other, the IP ID and source port only go up by 1 each time.

But the DNS transaction ID changes with no pattern, as in `0x5532`, `0x5385`, `0x45e6`.

I collected the high bytes and the low bytes separately.

```python
import struct, hashlib

raw = open("capture.pcap", "rb").read()
blob = open("dump.bin", "rb").read()

# Ethernet 14 + IP 20 + UDP 8 = from offset 42, 2 bytes are the transaction ID
ids, p = [], 24
while p < len(raw):
    n = struct.unpack("<I", raw[p + 8:p + 12])[0]
    ids.append(raw[p + 16 + 42:p + 16 + 44])
    p += 16 + n

print(bytes(i[0] for i in ids).decode())
key = bytes(i[1] for i in ids)
print(key.hex())
```

```
USE_THE_LOW_IDS!
3285e642a1affbbb46ffa9749cebe34a
```

The high bytes spell out a message saying to use the low bytes.

The low bytes put together are exactly 16 bytes, so they are probably the key for `dump.bin`.

<br>

### Rabbit Hole

I had found what looked like the key, but I could not tell the cipher.

`dump.bin` is 512 bytes with no header, and the description does not say the method either.

Using the key as it was or hashed, I ran about 440,000 combinations of the AES modes, XTS, ChaCha, Salsa, RC4 and hash counter keystreams, but no flag came out.

I also tested keys passed through PBKDF2 or scrypt and two layers of encryption, but all of them failed.

How should I approach this..

<br>

### Updated Description

Around 02:43 the challenge description changed.

The following, which was not in the first description, had been added.

> 16-byte key
>
> dump.bin is a raw keystream XOR (no header)
>
> block_i = SHA-256(key + b"CTR" + i.to_bytes(4, "big"))

The three letters `CTR` go between the key and the block number.

The hash counters I had run earlier were missing these letters.

<br>

### Exploit

For the key, the 16 low bytes found at the start can be used as they are.

A SHA-256 result is 32 bytes, so 16 blocks are needed to decrypt 512 bytes.

Continuing from the code above, I made the keystream and XORed it.

```python
ks = b"".join(hashlib.sha256(key + b"CTR" + i.to_bytes(4, "big")).digest() for i in range(16))
pt = bytes(a ^ b for a, b in zip(blob, ks))

s = pt.find(b"BYPASS_CTF{")
print(s, pt[s:pt.find(b"}", s) + 1].decode())
```

![The result of decrypting dump.bin with the keystream](img/01.png)

Most of the decrypted 512 bytes are random values, and the flag sits in between at offset 288.

flag is

***BYPASS_CTF{dns_txid_br34dcrumb_n0_s1gn4tur3_cr0ss_4rt1f4ct}***
