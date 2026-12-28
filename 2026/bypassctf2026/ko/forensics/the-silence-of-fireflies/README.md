# BYPASS CTF 2026-27 Quals - [Forensics] The Silence of Fireflies

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 150 | 2026-12-26 22:28 KST |

### Description

> A FEDRA patrol recovered a damaged radio receiver from an abandoned Firefly safehouse. Inside its memory were three fragments of a transmission intercepted hours before the entire outpost went silent.
>
> The operator assigned to decipher the transmission reported success. Six hours later, his entire squad was found dead.
>
> Among his belongings was a bloodstained page torn from his journal.
>
> “They knew we were listening.”

<br>

### Analysis

ZIP을 풀어보니 길이가 똑같은 WAV 파일 3개가 나온다.

700Hz 톤이 짧게 길게 끊기고 있어 모스 부호로 복호해보았다.

![세 파일의 모스 복호](img/01.png)

02 끝에서 잘린 톤과 03 맨앞의 톤을 합치면 `-.--`, 즉 `Y`가 된다.

송신 하나를 셋으로 자른것이었다.

이어 붙이면 `BYPASS_CTF{D0NT_TRUST_Y0UR_34RS}`이다. 음?

내용이 "네 귀를 믿지 마라"이고 일지에도 누가 듣고 있는 것을 알았다고 적혀있으니 듣는 사람에게 흘린 미끼일것 같다.

귀로 듣는게 아니라면 눈으로 봐야한다.

세 파일을 이어 스펙트로그램을 그려보았다.

`win`은 numpy의 `sliding_window_view`, `FS`는 24000이다.

```python
x = np.concatenate([np.frombuffer(open(f"{d}/Transmission_0{i}.wav", "rb").read()[44:], "<i2").astype(float) for i in (1, 2, 3)])
# ...
n, h = 1024, 128
S = np.array([abs(np.fft.rfft(x[i:i + n] * np.hanning(n))) for i in range(0, len(x) - n, h)]).T
L = win(np.pad(20 * np.log10(S + 1), ((2, 2), (5, 5)), "edge"), (5, 11)).mean((2, 3))
k = n / FS
r = L[int(1500 * k):int(9000 * k)]
```

2.3~8.1kHz에 글자 두 줄이 그려져 있다.

![이어 붙인 스펙트로그램](img/02.png)

<br>

### 삽질

모르는 글꼴이라 같은 모양끼리 번호로 묶고, 앞 9자에 `BYPASSCTF`를 대입해보았다.

나머지는 모양을 보고 읽으니 `YOU CAN TRUST SPECTRO`가 된다.

F와 R은 모양이 같아 단어를 보고 구분했다.

![글리프 대입으로 얻은 첫 답(오답)](img/03.png)

그림에 밑줄이 없어서 보이는 그대로 붙여 `BYPASS_CTF{YOUCANTRUSTSPECTRO}`를 제출했더니 오답이었다.

<br>

### Exploit

글꼴부터 찾아보니 젤다의 전설 "야생의 숨결"에 나오는 [하일리아 문자](https://www.dcode.fr/hylian-language-breath-of-the-wild)였다.

표준 글자 26개의 그림을 구해 스펙트로그램의 27칸과 겹쳐보고 가장 닮은 글자를 골랐다.

`T`는 표준 글자, `crop`은 여백을 잘라 같은 크기로 맞추는 함수이다.

```python
def iou(a,b): return max((a&s).sum()/(a|s).sum() for dy in range(-3,4) for dx in range(-3,4) for s in [np.roll(b,(dy,dx),(0,1))])
# ...
        g=B[int(a/hz):int(b/hz),int(xs[0]+c*P+6):int(xs[0]+(c+1)*P-6)][::-1]
        sc=sorted(((float(iou(crop(g,6),t)),l) for l,t in T.items()),reverse=True)
```

![표준 글자와 27칸 대조](img/04.png)

이 글꼴은 `F=R`, `J=T`, `O=Z`처럼 모양이 같은 짝이 있을 뿐 글자를 잘못 읽은 것은 아니었다.

그런데 플래그 형식이라면 꼭 있어야할 `BYPASS_CTF`의 밑줄도 그림에는 없다.

이 글꼴에 밑줄이 없어서 빠진것 같다.

같은 녹음의 모스 부호는 `D0NT_TRUST_Y0UR_34RS`처럼 낱말을 밑줄로 나눈다.

그러면 안쪽의 밑줄도 같이 빠졌을 것이므로 낱말 사이에 밑줄을 넣어 다시 제출하니 정답이었다.

flag is

***BYPASS_CTF{YOU_CAN_TRUST_SPECTRO}***
