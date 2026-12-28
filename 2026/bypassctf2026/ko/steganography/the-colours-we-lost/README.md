# BYPASS CTF 2026-27 Quals - [Steganography] The Colours We Lost

| 분야 | 점수 | 풀이 |
|---|---|---|
| Steganography | 150 | 2026-12-26 18:13 KST |

### Description

> Twenty years after the outbreak, a photograph was recovered from an abandoned survivor hideout.
>
> Something about it feels wrong. The world may have lost its colours, but not everything has faded.
>
> On the back of the photograph, someone had written:
>
> *“Three words. Three colours. One destination. Remember the order: RGB.”*
>
> Recover the words and discover the location they point to.
>
> Submit the latitude and longitude, rounded to exactly three decimal places.
>
> **Flag format:** `BYPASS_CTF{latitude,longitude}`

<br>

### Analysis

흑백 사진인데 PNG는 RGB로 저장되어 있다.

흑백이면 세 채널 값이 모두 같아야하니 값이 다른 픽셀만 흰색으로 찍어보았다.

![채널 값이 서로 다른 픽셀](img/06.png)

왼쪽에 글자가 겹쳐있는 자리가 보인다.

<br>

### 삽질

처음에는 PNG 청크와 채널별 하위 비트부터 확인해보았으나 덧붙은 데이터도, 읽히는 문자열도 없었다.

<br>

### Exploit

글자 자리의 픽셀을 보니 채널끼리 값이 1씩 차이난다.

픽셀마다 세 채널의 최솟값을 빼면 채널별로 글자만 남을것 같다.

```python
# 각 채널은 글자 자리에서만 +1. 픽셀의 최소값을 빼면 채널별 글자가 남는다.
# 세 채널이 모두 같은 자리(없음/모두 겹침)는 구분되지 않아 회색으로 둔다.
import numpy as np
from PIL import Image
a=np.array(Image.open('files/The_Colours_We_Lost.png')).astype(int)[485:580,285:750]
d=a-a.min(2,keepdims=True); amb=(d.sum(2)==0)
out=[]
for i in range(3):
    m=np.where(d[...,i]>0,255,0); m[amb]=70
    out+= [m,np.full((8,m.shape[1]),160)]
im=Image.fromarray(np.vstack(out).astype('uint8')); im.resize((im.width*3,im.height*3),0).save('work/out/words.png')
```

![위에서부터 R, G, B](img/02.png)

RGB 순서로 읽으면 `IRONIC`, `PARTIES`, `SOGGY`다.

세 단어로 위치를 나타내는 what3words 주소로 보고 `ironic.parties.soggy`를 요청해보니 curl은 403으로 막혔다.

브라우저로 다시 열어보았다.

![what3words 지도](img/04.png)

Army Institute of Technology 건물 위의 한 칸이 나온다.

지도 링크에 들어있는 좌표는 `18.606929, 73.8751`이고, 소수 셋째 자리로 반올림하니 `18.607, 73.875`가 되었다.

flag is

***BYPASS_CTF{18.607,73.875}***
