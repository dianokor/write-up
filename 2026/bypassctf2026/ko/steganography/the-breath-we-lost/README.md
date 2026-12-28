# BYPASS CTF 2026-27 Quals - [Steganography] The Breath we lost

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 100 | 2026-12-27 02:07 KST |

### Description

> The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission.
>
> The last researcher left behind a note:
>
> *"The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out."*
>
> The surviving transmission reads:
>
> **bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid**
>
> Recover the missing vocabulary and decipher the transmission.

<br>

### Analysis

압축을 풀어보니 흉부 엑스레이 PNG 4장이 나온다.

4장 모두 1024x1024 RGB이고 텍스트 청크는 없었다.

설명에 `smallest traces`, `cancel one another out`이라는 문구가 보인다.

가장 작은 흔적은 LSB, 서로 지워진다는 말은 XOR일것 같다.

4장을 전부 XOR하고 비트별로 1의 비율을 확인해보니 비트 0만 `0.0348`이고 비트 1~4는 0.5 근처였다.

XOR한 비트 0의 앞부분을 바이트로 묶어보았으나 전부 `00`이었다.

이번에는 흑백 그림으로 저장해보니 단어표가 나왔다.

![네 장의 LSB를 XOR한 그림](img/03.png)

낱말 하나가 글자 하나이고 밑줄과 중괄호도 표에 들어있다.

한 장만 쓰거나 두세장만 XOR한 것은 비율이 전부 0.5 근처였다.

4장을 다 겹쳐야 글자가 보인다.

아래는 엑스레이의 빨간 상자 자리에서 비트 0을 한 장씩 누적해 XOR한 그림이다.

![한 장씩 더 XOR한 비트 0](img/05.png)

<br>

### Exploit

표를 옮겨적고 전문을 치환했다.

```python
import numpy as np
from PIL import Image

L = [np.array(Image.open(f'Patient_0{i}.png'))[..., 0] & 1 for i in range(1, 5)]
x = L[0] ^ L[1] ^ L[2] ^ L[3]
Image.fromarray((x * 255).astype('uint8')).save('lexicon.png')

# lexicon.png 를 보고 옮긴 표
T = '''ash=a bog=b cap=c dew=d elm=e fog=f gap=g hex=h ivy=i jar=j kit=k log=l mud=m
net=n oak=o pod=p qat=q rag=r sap=s tar=t urn=u vet=v web=w axe=x yam=y zip=z
ape=A bat=B cup=C fin=F pin=P sun=S tin=T yak=Y rut=_ den={ lid=}'''
M = dict(t.split('=') for t in T.split())
msg = 'bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid'
print(''.join(M[w] for w in msg.split()))
```

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{endure_and_survive}***
