# BYPASS CTF 2026-27 Quals - [Miscellaneous] Butter+Flyyy

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 150 | 2026-12-26 22:25 KST |

### Description

> The cities went quiet long ago, but the birds never left.
>
> Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.
>
> But what sat on that wire was never only what the eye can see.

<br>

### Analysis

압축을 풀어보니 `a, am, boy, good, i`라는 이름의 png 다섯 장이 나왔다.

단어가 하나씩이고 자기를 보증하는 말이라고 했으니 순서는 `i am a good boy`일것 같다.

![첨부 다섯 장의 크기](img/01.png)

높이는 모두 756이고 너비를 더하면 1344이다.

16:9 그림 한 장을 세로로 자른 조각인것 같다.

순서대로 옆으로 이어 보니 전선과 하늘이 끊기지 않고 이어졌다.

![이어 붙인 그림](img/02.png)

<br>

### 삽질

png 청크와 IEND 뒤에 붙은 자료를 확인해보았으나 아무것도 없었다.

낱장마다 비트 평면을 뽑아보니 `am.png`의 LSB에서 `CTF{`가 걸렸다.

그런데 앞부분이 잘려있다.

<br>

### Exploit

이어 붙인 그림의 LSB를 가로 방향, RGB 순서로 읽어보았다.

`d`는 압축을 푼 폴더이다.

```python
O=['i','am','a','good','boy']
A={n:np.array(Image.open(f'{d}/{n}.png').convert('RGB')) for n in O}
L={n:A[n]&1 for n in O}
def bits(order): return np.concatenate([L[n] for n in order],1).ravel()
b=bits(O); W=sum(A[n].shape[1] for n in O); s=np.packbits(b).tobytes()
# ...
for m in re.finditer(rb'BYPASS_CTF\{[ -~]*?\}',s):
    p=m.start()*8//3; e=(m.end()*8-1)//3
    # ...
    print('FLAG:',m.group().decode()); flag=m.group()
```

![플래그가 나온 실행](img/05.png)

플래그는 y=300 줄의 x=272부터 335까지 들어있고, `i`와 `am`의 이음매는 x=281이다.

그래서 앞 27비트는 `i.png`에, `SS_CTF{`부터는 `am.png`에 나뉘어 있었다.

마지막 줄의 빈 목록은 온전한 문자열이 다 들어있는 그림이 한 장도 없다는 뜻이다.

너무 쉽게 나와서 미끼가 아닌지 의심했다.

새는 윗줄에 15마리, 아랫줄에 4마리 앉아 있다.

새의 자세로 글자를 나타내는 [Birds on a Wire 암호](https://www.dcode.fr/birds-on-a-wire-cipher)가 있어 글자표와 하나씩 맞춰보았다.

![새 자세와 글자표 대조](img/06.png)

윗줄은 `BYPASSCTFYOUGOT`, 아랫줄은 `FLAG`로 읽힌다.

LSB에서 나온 문자열과 글자가 같다.

대소문자와 밑줄, 중괄호는 새로는 알수 없고 LSB에만 있다.

flag is

***BYPASS_CTF{YOu_GOt_FlaG}***
