# BYPASS CTF 2026-27 Quals - [Forensics] WLF Midnight Dispatch

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-27 14:08 KST |

### Description

> A WLF field recorder recovered from an abandoned Seattle outpost captured the final exchange between two isolated stations. The transmissions arrived in fragments, and the record contains traces of earlier exchanges mixed with the last conversation. Everything stopped shortly after midnight. The surviving capture may reveal what the stations were trying to communicate before contact was lost.

<br>

### Analysis

Of 4066 packets, 3055 show up only as `data`.

They are cut IP fragments.

![Protocol statistics](img/01.png)

Grouping them by source, destination and IP ID and joining them gave one `SRCTRL9` JSON sent by `192.0.2.1`.

All of the assembly instructions are written there.

`SR9` packets are split into 7 streams, and each stream has its own first sequence number and epoch.

After dropping packets with a bad CRC and old ones with a different epoch, 106 were left in each stream.

The XOR mask comes from the plaintext and ciphertext pairs included with it.

I interleaved the 7 streams one byte at a time and decompressed the result with zlib, and another pcap came out. Hm?

![Restoring the streams](img/02.png)

The `False` in the middle is a comparison made before decompressing. After decompressing, it matches `archive_sha256`.

The inner pcap was IP fragments too, so I reassembled it the same way.

The `LDC3` packet holds the next rules.

![Rules in the inner pcap](img/03.png)

18 bundles are linked in a chain.

The answer to each bundle is the key to the next, and opening number 18 gives the flag.

<br>

### Exploit

This part solves the outer pcap, and `U` is the list of reassembled UDP payloads.

```python
C=json.loads(next(u for u in U if u.startswith(b'SRCTRL9\0'))[8:]);S=[]
for f in C['flows']:
    m=Counter(bytes(a^b for a,b in zip(*map(bytes.fromhex,c))) for c in f['calibration']).most_common(1)[0][0]
    D={}
    for u in U:
        if u[:3]!=b'SR9' or u[3]!=f['stream']:continue
        q,e,L=struct.unpack('>HBH',u[4:9]);b=u[9:-4]
        if zlib.crc32(u[:-4])!=int.from_bytes(u[-4:],'big') or e!=f['epoch']:continue
        i=(q-f['first_seq'])%65536;D[i]=bytes(x^m[(i+k)%8] for k,x in enumerate(b))
    x=b''.join(D[i] for i in sorted(D));assert hashlib.sha256(x).hexdigest()==f['sha256'];S.append(x)
out=bytes(s[i] for i in range(max(map(len,S))) for s in S if i<len(s))
inner=zlib.decompress(out)
```

This function opens the chain.

`RA[n]` is the `LDA3` pieces with a valid CRC, and the first `prev` is the `DISPATCH-...` string from the `LDP3` pieces.

```python
def openrec(n,prev):
    x=b''.join(RA[n][i] for i in sorted(RA[n]))
    k=hashlib.shake_256(b'SR'+struct.pack('>I',n)+prev.encode()).digest(len(x))
    return zlib.decompress(bytes(a^b for a,b in zip(x,k)))
```

If an answer is wrong, zlib does not decompress, so every step can be checked right away.

Bundles 1 to 17 hold 2 puzzles each, 34 in total.

For 26 of them, functions I had made for earlier challenges by the same author worked as they were, and I wrote 8 new ones.

Of the new ones, only `Anonymous Media` from number 5 is shown here.

It pairs up payloads cut in half by narrowing them down with the clock offset, then follows parent backwards from the last hash.

```python
def media(o):
    H=o['headers.json'];T={}
    for m in('amber','obsidian'):
        off=Counter(c['raw']-c['trusted'] for c in H['clock_calibration'] if c['medium']==m).most_common(1)[0][0]
        T[m]=defaultdict(set)
        for f in o[m+'.json']['fragments']:T[m][f['raw_time']-off].add(f['fragment'])
    V=defaultdict(list)
    for h in H['headers']:
        A,B=[{f for d in range(-2,3) for f in T[m][h['time']+d]} for m in('amber','obsidian')]
        for a in A:
            for b in B:
                s='|'.join([h['id'],str(h['sequence']),str(h['time']),a+b,h['parent']])
                if hashlib.sha256(s.encode()).hexdigest()==h['digest']:V[h['digest']].append((h,a+b))
    d=H['terminal'];ch=[]
    for q in range(H['records']-1,-1,-1):
        h,p=next((h,p) for h,p in V[d] if h['sequence']==q);ch.append((h['id'],p));d=h['parent']
    ch.reverse()
    return ','.join(i for i,_ in ch)+'|'+hashlib.sha256(''.join(p for _,p in ch).encode()).hexdigest()
```

Entering the answer to number 17 opened number 18.

![The run that printed the flag](img/04.png)

flag is

***BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}***
