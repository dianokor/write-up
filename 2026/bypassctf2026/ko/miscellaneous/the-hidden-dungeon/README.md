# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Hidden Dungeon

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 10:24 KST |

### Description

> A faded Firefly transmission speaks of a dungeon hidden somewhere beyond the quarantine zone. The signal is gone, the coordinates lost. Recover its location before the trail goes cold.
>
> **Flag format:** `BYPASS_CTF{<32 lowercase hex>}`

<br>

### Analysis

Start challenge를 누르면 Minecraft Java 26.4 월드 시드와 지도 조각을 준다.

![첫 화면](img/05.png)

받은 시드는 `-2153303583344909320`이고, 지도 가운데에 있는 던전의 X, Z 좌표를 넣으면 된다.

![받은 지도 조각](img/01-original.png)

색을 뽑아보니 cubiomes의 바이옴 색에 명암을 준 것이었다.

deep cold, cold, deep frozen, frozen ocean 네 바다가 한 곳에서 만난다.

시드를 알고 있으니 같은 바다 배치가 나오는 곳을 찾으면 될것 같다.

<br>

### 삽질

네 바다가 만나는 점만 골라 지도 48x30칸과 맞대보았다.

북쪽이 위라고 보고 ±600,000 블록까지 넓혀도 맞는 곳이 없었다.

`app.js`에 세로 그림을 처리하는 `is-portrait`가 있어서 지도가 돌아가 있을것 같았다.

```python
# a: 지도를 48x30칸의 바다 종류로 바꾼 배열
for f in(0,1):
    for r in range(4):
        b=np.rot90(a[:,::-1] if f else a,r)   # f: 좌우 뒤집기 먼저, r: 반시계 90도 r번
```

그러나 8방향을 모두 넣어도 제일 높은 점수가 0.93이라 우연히 비슷한 곳과 구별되지 않았다.

위치를 아는 가짜 지도를 만들어 검색기부터 시험해보았다.

```text
== 정답 tile00 81600 -36280 1
...
score 0.9569 1378/1440 scale 4 tile00 -76884 65756 center -76787.25 65817.00
score 0.9563 1377/1440 scale 4 tile00 81600 -36280 center 81696.75 -36219.00
```

음? 정답 자리보다 엉뚱한 곳의 점수가 더 높다.

바이옴을 계산하기 전에 좌표를 조금 비트는 노이즈(`NP_SHIFT`)를 빠뜨린 것이었다.

넣고나니 같은 가짜 지도에서 정답 자리가 0.9993이 되었다.

```c
// 좌표 1 = 4블록. D: deep cold, C: cold, E: deep frozen, F: frozen, b: 해변과 육지, w: 그 밖의 바다
static char cls(int x,int z){
 double sx=x+sampleDoublePerlin(&g.bn.climate[NP_SHIFT],x,0,z)*4.,
        sz=z+sampleDoublePerlin(&g.bn.climate[NP_SHIFT],z,x,0)*4.;
 float t=sampleDoublePerlin(&g.bn.climate[NP_TEMPERATURE],sx,0,sz),
       c=sampleDoublePerlin(&g.bn.climate[NP_CONTINENTALNESS],sx,0,sz);
 if(c>=-0.19)return 'b';
 int f=t<-0.45,d=c<-0.455;
 if(t>=-0.15)return 'w';
 return f?(d?'E':'F'):(d?'D':'C');
}
```

<br>

### Exploit

8방향을 다시 넣어보니 180도 돌린 지도만 1394칸 중 1387칸이 맞았고 2등은 0.923이었다.

![180도 돌린 지도 검색](img/03.png)

고치기 전에 0.93이 나왔던 곳이 바로 이 자리였다.

다른 세션으로 받아둔 지도도 확인해보니 460x760 세로 그림이라, 서버가 지도를 돌려서 준다는것을 알 수 있었다.

출력의 `center`는 정방향 기준이므로 왼쪽 위 칸 `tile00`에서 180도 회전을 반영해 가운데를 다시 계산했다.

```text
x = -37412 + (48 - (380+7)/16) * 4 = -37316.75
z = -67200 + (30 - (230+14)/16) * 4 = -67141
```

던전의 정확한 블록은 26.4 서버를 같은 시드로 띄우고 주변 청크를 만들어 확인했다.

```text
forceload add -37392 -67216 -37248 -67072
save-all flush
```

region 파일에서 스포너를 뽑아보니 0.56블록 옆에 좀비 스포너가 있다.

```python
# q: region 파일에서 꺼낸 청크 하나의 NBT, c: 지도 가운데 좌표
for e in q.get('block_entities',[]):
    if 'spawner' in e.get('id',''):
        m=((e.get('SpawnData')or{}).get('entity')or{}).get('id')
        out.append((math.hypot(e['x']+.5-c[0],e['z']+.5-c[1]) if c else 0,
                    e['x'],e['y'],e['z'],e['id'],m))
```

![스포너 확인](img/04.png)

`-37317`, `-67141`을 넣으니 한번에 통과했다.

```text
POST /api/challenge/submit {"id":"aef9fac1-6a7f-428e-b35f-511142c5a137","x":-37317,"z":-67141}
{"correct":true,"challenge":{"status":"solved", ...
"attempts":1,"flag":"BYPASS_CTF{aab9812637086383aa7f5dd8c363443a}"}}
```

flag is

***BYPASS_CTF{aab9812637086383aa7f5dd8c363443a}***
