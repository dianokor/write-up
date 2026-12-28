# BYPASS CTF 2026-27 Quals - [Forensics] WLF Midnight Dispatch

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-27 14:08 KST |

### Description

> A WLF field recorder recovered from an abandoned Seattle outpost captured the final exchange between two isolated stations. The transmissions arrived in fragments, and the record contains traces of earlier exchanges mixed with the last conversation. Everything stopped shortly after midnight. The surviving capture may reveal what the stations were trying to communicate before contact was lost.

<br>

### Analysis

패킷 4066개 중 3055개가 `data`로만 보인다.

잘린 IP 단편이다.

![프로토콜 통계](img/01.png)

출발지, 목적지, IP ID로 묶어 이어 붙이니 `192.0.2.1`이 보낸 `SRCTRL9` JSON이 하나 나왔다.

여기에 조립 방법이 전부 적혀있다.

`SR9` 패킷은 스트림 7개로 나뉘고 스트림마다 시작 번호와 epoch가 따로 있다.

CRC가 틀린것과 epoch가 다른 예전 패킷을 버리니 스트림마다 106개씩 남았다.

XOR 마스크는 같이 들어있는 평문과 암호문 쌍으로 구할수 있다.

7개를 1바이트씩 번갈아 섞고 zlib을 풀어보니 pcap이 또 나온다. 음?

![스트림 복원](img/02.png)

가운데 `False`는 압축을 풀기 전에 비교한 것이고 풀고 나면 `archive_sha256`과 맞는다.

안쪽 pcap도 IP 단편이라 똑같이 재조립했다.

`LDC3` 패킷에 다음 규칙이 있다.

![안쪽 pcap의 규칙](img/03.png)

묶음 18개가 사슬로 이어져있다.

앞묶음의 답이 다음 묶음의 키가 되고 18번을 열면 플래그가 나오는 구조다.

<br>

### Exploit

바깥 pcap을 푸는 부분이고 `U`는 재조립한 UDP payload 목록이다.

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

사슬을 여는 함수다.

`RA[n]`은 CRC가 맞는 `LDA3` 조각이고 첫 `prev`는 `LDP3` 조각에서 나온 `DISPATCH-...` 문자열이다.

```python
def openrec(n,prev):
    x=b''.join(RA[n][i] for i in sorted(RA[n]))
    k=hashlib.shake_256(b'SR'+struct.pack('>I',n)+prev.encode()).digest(len(x))
    return zlib.decompress(bytes(a^b for a,b in zip(x,k)))
```

답이 틀리면 zlib이 풀리지 않으므로 단계마다 바로 확인이된다.

1번부터 17번까지는 묶음마다 문제가 2개씩, 모두 34개다.

26개는 같은 출제자의 앞 문제를 풀때 만든 함수가 그대로 맞았고 8개는 새로 짰다.

새로 짠것 중 5번의 `Anonymous Media`만 넣는다.

반으로 잘린 payload를 시계 오차로 좁혀 짝을 맞추고 마지막 해시부터 parent를 거꾸로 따라간다.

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

17번 답까지 넣으니 18번이 열렸다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}***
