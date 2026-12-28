# BYPASS CTF 2026-27 Quals - [Forensics] Joel's Tuning Fork

| Category | Points | Solved |
|---|---|---|
| Forensics | 100 | 2026-12-27 06:14 KST |

### Description

> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

The sound is only 0.8 seconds long, but the file is 397KB.

Listing the RIFF chunks showed a nonstandard `qCFG` chunk attached after `data`.

![List of RIFF chunks](img/01.png)

Inside, as JSON, are the modulation specs of 6 bursts and 19 encrypted note pages.

The key to each page is made from the answer to the page right before it and a salt, and page 1 takes the token demodulated from the sound.

It says the plaintext of the last page is the flag.

The filter `[4,0,-1,0,2]` could be read from the impulse response in the first 32 frames.

Applying the inverse filter to each burst and comparing with the 16 waveforms in the spec gives the symbol numbers.

The numbers are scrambled once with `(a*x+b)%16`, but the first 3 symbols are stated to be 1, 4 and 10, so I could work out `a` and `b`.

```python
# D = WAV file, C = JSON from qCFG, y = sound samples, tmpl(modulation, number, length) = waveform given in the spec
y=np.frombuffer(D[44:44+26208],'<i2').astype(float);h=y[:5]/100;out=b''
# ...
for b in C['bursts']:
    s=y[b['frame_start']:][:b['frame_count']];x=np.zeros(len(s));N=b['symbol_samples']
    for t in range(len(s)): x[t]=(s[t]-sum(h[d]*x[t-d] for d in range(1,5) if t>=d))/h[0]
    ks=[];w=0;g=1e9
    for i in range(0,len(x),N):
        e=[np.sqrt(np.mean((x[i:i+N]-tmpl(b['mode'],k,N))**2)) for k in range(16)]
        o=np.argsort(e);ks.append(int(o[0]));w=max(w,e[o[0]]);g=min(g,e[o[1]])
    S=[(a,c) for a in range(1,16,2) for c in range(16) if all((a*q+c)%16==k for q,k in zip(b['known_prefix'],ks))]
    assert len(S)==1,(ks,S)
    a,c=S[0];n=[pow(a,-1,16)*(k-c)%16 for k in ks][3:]
    r=bytes(n[i]<<4|n[i+1] for i in range(0,len(n),2));out+=r
```

![Token demodulation](img/02.png)

With the token, the SHA256 of page 1 matched.

<br>

### Rabbit Hole

Page 14 is a signal that turns 32 characters into chirp slopes.

I used the pilot waveform as the template as it was and compared correlations, and the hash was wrong.

![First attempt at page 14](img/03.png)

Fitting the first segment showed different initial phases, about -17 degrees for pilot and about -169 degrees for recording.

The initial phase differs for every symbol, so I dropped the phase and compared only the magnitude of the complex correlation, and the hash matched.

```python
# x = pilot or recording, K = slopes from -16 to 16, N = 89
t=np.arange(N)/N;W=np.array([np.exp(-2j*np.pi*(14*t+k*t*t/2)) for k in K])
X=x.reshape(-1,N);C=X@W.T;Q=abs(C)/np.linalg.norm(X,axis=1,keepdims=True)*np.sqrt(2/N);s=np.sort(Q,1);b=Q.argmax(1)
```

<br>

### Exploit

The other pages also come with both a puzzle and a check value, so I solved one page at a time and opened the next.

Spread spectrum, dual tone, Hamming, convolutional codes, F257 affine transforms, Huffman and polynomial codes come up one after another.

This is the part that opens a page.

```python
def page(n,ans):
    q=C['notebook'];r=q['pages'][n-1];assert r['number']==n
    key=hashlib.sha256(ans.encode()+bytes.fromhex(q['salt'])).digest();b=base64.b64decode(r['body'])
    ks=b''.join(hmac.digest(key,struct.pack('>HI',n,i),'sha256') for i in range(len(b)//32+1))
    p=zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
    assert hashlib.sha256(p).hexdigest()==r['sha256']
# ...

# m.solve = solver function written separately for each page. The first a is the token
while n<=19:
    p=page(n,a)
    # ...
    if n==19: print('FINAL',p.decode());break
    # ...
    a=m.solve(json.loads(p),print if n==V else (lambda *k:0));assert a,n
    # ...
```

Opening page 19 with the answer to page 18 gave the flag.

![The run that printed the flag](img/05.png)

flag is

***BYPASS_CTF{qu137_57r1n95_571ll_51n9}***
