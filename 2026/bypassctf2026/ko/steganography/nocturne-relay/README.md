# BYPASS CTF 2026-27 Quals - [Steganography] Nocturne Relay

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 250 | 2026-12-27 14:08 KST |

### Description

> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.

<br>

### Analysis

WAV 하나를 준다.

덩어리부터 나눠보니 표준에 없는 `nrly`, `nIDX`, `nARC`가 보인다.

![WAV 덩어리 목록](img/01.png)

`nrly`에는 DTMF 복조 규격이, `nIDX`에는 `nARC`에 든 암호문 61개를 푸는 규격이 적혀있다.

앞서 푼 Dead Air Hymn과 같은 구조라 그때 만든 복조기를 옮겨왔다.

이번에도 `L-R`에서 파일럿 16개가 전부 다르게 나왔고 이것으로 톤과 16진수의 대응표를 만들었다.

<br>

### 삽질

조각 7개가 CRC를 통과했는데 2번이 없다. 음?

기호 길이가 480, 600으로 번갈아 나오니 순서가 뒤집힌것 같았다.

![순서를 바꿔가며 다시 추적](img/02.png)

확인해보니 순서를 그대로 둬도 시작점만 옮기면 풀렸다.

조각 사이에 360~465샘플의 쉬는구간이 있는데 기호 길이와 맞지 않아 2번 조각에서 추적이 어긋난 것이었다.

<br>

### Exploit

빠진 조각은 시작점을 옮겨가며 다시 추적했다.

1번과 4번은 CRC까지 맞는 조각이 두개씩 있어서 전체 `stream_crc`로 골라야한다.

`track`은 기호의 경계를 따라가고 `H`는 기호를 16진수로 바꾼다.

`packets`는 Hamming(7,4)를 고친 뒤 CRC가 맞는 조각만 돌려준다.

`g`는 지금까지 모은 조각이고 `b`는 첫 추적 결과다.

`t`는 전체 조각 수, `crc`는 `stream_crc` 값이다.

```python
if {x[0] for x in g}!=set(range(t)):
    g+=[x for st in range(-600,801,200) for x in packets(H(track(b[3][195][0]+st,b[2],100,b[4])[0]),lambda *a:None)]
c=[sorted({x[3] for x in g if x[0]==i}) for i in range(t)]
for p in itertools.product(*c):
    s=b''.join(p)
    if zlib.crc32(s)==crc: return zlib.decompress(s)
```

![dispatch 복원](img/03.png)

이 `DISPATCH-...`가 첫 열쇠다.

암호문을 풀면 매번 퍼즐 두 개가 나오고 답 두 개를 줄바꿈으로 이은 값이 다음 열쇠가 된다.

```python
def dec(seq,prev):
    c=C[seq-1];k=hashlib.shake_256(b'NR'+struct.pack('>I',seq)+prev).digest(len(c))
    return zlib.decompress(bytes(a^b for a,b in zip(c,k)))
```

답이 틀리면 다음 zlib이 풀리지 않으므로 단계마다 검증할수 있다.

퍼즐은 대부분 이 대회의 다른 문제에서 풀어본 유형이라 풀이 함수를 그대로 썼다.

처음보는 두 개는 새로 만들었다.

10단계는 틀린 값이 섞인 표에서 곱과 더하기를 찾아 거꾸로 돌리면 된다.

```python
@rec('Affine Transport')
def _(r):
    o=js(r);d=raw(r,'capture.bin')
    s,m,b=max((sum((m*x+b)%256==y for x,y in o['calibration']),m,b) for m in range(1,256,2) for b in range(256))
    iv=pow(m,-1,256);p=o['initial_feedback'];out=[]
    for y in d: out.append(iv*(y-b)%256^p);p=y
    out=bytes(out);assert hashlib.sha256(out).hexdigest()==o['archive_sha256'];return out[256:304].decode()
```

`js`와 `raw`는 퍼즐에 든 JSON과 파일을 꺼내는 함수다.

60단계까지 풀고나니 61번째 평문이 플래그였다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}***
