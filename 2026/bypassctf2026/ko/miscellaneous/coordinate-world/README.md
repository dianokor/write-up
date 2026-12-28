# BYPASS CTF 2026-27 Quals - [Miscellaneous] Coordinate World

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 18:41 KST |

### Description

> Twenty years after the outbreak, the last courier disappeared beyond the quarantine zone. All we recovered were two images from their pack: a photograph of the world before it fell, and the skin they wore on their final journey.
>
> Its trails are crowded with false markers. Somewhere among them, the courier left fifty waypoints, each guarding a fragment of the last transmission.
>
> Study both images before entering the world. The route matters.
>
> Recover the fragments in order. Whatever remains of the message belongs to you now.

<br>

### Analysis

접속하면 브라우저에서 걸어 다니는 마인크래프트 월드가 나온다.

지형 파일에서 표지판을 뽑아보니 자리는 50곳인데 표지판은 52장이다.

두 곳은 표지판이 위아래로 겹쳐있다.

![11번과 12번이 한자리에 있다](img/01.png)

지형 파일에는 글자가 없고, 정해진 순서대로 찾아가 3초를 머물러야 서버가 글자를 보내준다.

순서는 첨부된 `skin.png`에 있었다.

RGB 끝자리 비트를 이어보니 `CTF1:`로 시작하는 base64가 나왔고, 풀어보니 규칙이 그대로 적혀있었다.

```
ASCII HMAC key: 845c755020ccf251
World: RGB bit0 red/blue candidates. For each pixel: tag=((R>>1)&15)*256+((G>>1)&15)*16+((B>>1)&15).
Keep if tag equals first 3 hex digits of HMAC-SHA256(key, 'R:x:y' or 'B:x:y'), interpreted as hex.
Sort by pixel x, pair red x with next blue y as Minecraft X/Z.
Route: start at lowest X, repeatedly visit farthest unused point by squared XZ distance. Ties: lower X then Z.
```

`world.png`에서 이 규칙으로 좌표를 뽑으니 표지판 자리 50곳과 모두 일치했다.

```python
def pick(ch,n):     # W = world.png 화소, K = HMAC key
    o=[]
    for y,x in zip(*np.nonzero(W[:,:,ch]&1)):
        r,g,b=W[y,x]>>1&15; t=r*256+g*16+b
        if t==int(hmac.new(K,f'{n}:{x}:{y}'.encode(),hashlib.sha256).hexdigest()[:3],16): o.append((int(x),int(y)))
    return sorted(o)
def route(Q):       # 가장 먼 점으로 계속 이동
    Q=set(Q); c=min(Q); o=[c]; Q.discard(c)
    while Q: c=min(Q,key=lambda q:(-((q[0]-c[0])**2+(q[1]-c[1])**2),q)); Q.discard(c); o.append(c)
    return o
```

이동 API로 40분쯤 걸어 52글자를 모았다.

```
p2AT2Pq!#){dX&mqU\\:^$Qzptv-kAj<,%j[p|%BzP|EfP}\~}b7
```

<br>

### 삽질

이대로 `BYPASS_CTF{}`에 넣어 제출했지만 오답이었다.

`\\`와 `\~`를 이스케이프로 보고 풀면 자리 수와 같은 50글자가 되는데, 이것도 감싸서 내보니 오답이었다.

52글자에 ROT47을 돌리면 전부 Ascii85 글자가 되는것도 보았지만, 풀어도 읽히지 않아 우연으로 넘겼다.

번호와 글자의 매핑이 속임수인가 싶어 브라우저로 50곳을 다시 걸었는데 52장 모두 같은그림이었다.

그러다 운영진에게서 `only the ones at a checkpoint`라는 답을 받았다.

위에 얹힌 7번과 12번을 가짜로 보고 빼니 이번에도 50글자가 되었지만 역시 오답이었다.

<br>

### Exploit

마지막 해독은 다른 팀원이 풀었고, 나는 그 순서를 스크립트로 다시 돌려 확인했다.

두 장을 빼면서 버렸던, 마크다운 이스케이프만 푼 50글자가 맞는 암호문이었다.

ROT47을 돌리고 Ascii85로 푸는것까지도 맞았는데 묶음을 읽는 방향을 놓쳤다.

Ascii85를 다섯 글자 묶음마다 거꾸로 읽으면 40바이트가 나온다.

6비트씩 끊어보니 끝에 53이 9번 되풀이된다. 채움 글자다.

글자표를 뒤에서부터 대고 ROT13을 돌리니 플래그가 보인다.

```python
s = re.sub(r'\\([*_`~\\])', r'\1', s)                      # 마크다운 이스케이프 풀기
d = [(ord(c) + 14) % 94 for c in s]                         # ROT47 뒤 Ascii85 숫자(0~84)
n = [sum(x * 85**j for j, x in enumerate(d[i:i+5])) for i in range(0, 50, 5)]   # 묶음을 거꾸로 읽는다
bits = ''.join(format(x, '032b') for x in n)
v = [int(bits[i:i+6], 2) for i in range(0, 318, 6)]
A = string.ascii_uppercase + string.ascii_lowercase + string.digits + '{}'
t = codecs.encode(''.join(A[63 - x] for x in v), 'rot13')
print(t.rstrip('X').replace('Z', '_'))
```

![52글자를 풀어 나온 플래그](img/03.png)

flag is

***BYPASS_CTF{w3_p30pl3_47_15df_l0v3_m1n3cr4f7}***

