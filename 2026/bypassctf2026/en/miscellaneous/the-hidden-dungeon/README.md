# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Hidden Dungeon

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 10:24 KST |

### Description

> A faded Firefly transmission speaks of a dungeon hidden somewhere beyond the quarantine zone. The signal is gone, the coordinates lost. Recover its location before the trail goes cold.
>
> **Flag format:** `BYPASS_CTF{<32 lowercase hex>}`

<br>

### Analysis

Pressing Start challenge gives a Minecraft Java 26.4 world seed and a map fragment.

![The first screen](img/05.png)

The seed I received was `-2153303583344909320`, and the task was to enter the X and Z coordinates of the dungeon at the center of the map.

![The map fragment I received](img/01-original.png)

Extracting the colors showed that they were the biome colors of cubiomes with shading applied.

Four oceans, deep cold, cold, deep frozen and frozen ocean, meet at one place.

Since I knew the seed, finding a place with the same ocean layout seemed like the way to go.

<br>

### Rabbit Hole

I picked only the points where the four oceans meet and compared them with the 48x30 cells of the map.

Assuming north was up, I found no match even after widening the search to ±600,000 blocks.

`app.js` had an `is-portrait` that handles vertical images, so I thought the map might be rotated.

```python
# a: array of the map turned into 48x30 cells of ocean types
for f in(0,1):
    for r in range(4):
        b=np.rot90(a[:,::-1] if f else a,r)   # f: flip left-right first, r: rotate 90 degrees counterclockwise r times
```

But even with all 8 orientations the highest score was 0.93, which could not be told apart from places that were similar by chance.

I made a fake map whose location I knew and tested the search tool first.

```text
== answer tile00 81600 -36280 1
...
score 0.9569 1378/1440 scale 4 tile00 -76884 65756 center -76787.25 65817.00
score 0.9563 1377/1440 scale 4 tile00 81600 -36280 center 81696.75 -36219.00
```

Hm? A wrong place scored higher than the correct one.

I had left out the noise (`NP_SHIFT`) that shifts the coordinates slightly before the biome is calculated.

After I added it, the correct place scored 0.9993 on the same fake map.

```c
// 1 coordinate = 4 blocks. D: deep cold, C: cold, E: deep frozen, F: frozen, b: beach and land, w: other oceans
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

I tried the 8 orientations again, and only the map rotated 180 degrees matched, with 1387 of 1394 cells. Second place was 0.923.

![Searching with the map rotated 180 degrees](img/03.png)

This was the very place that had scored 0.93 before the fix.

I also checked a map I had received in another session. It was a 460x760 vertical image, so I could tell that the server rotates the map before giving it out.

The `center` in the output assumes the normal orientation, so I recalculated the center from the top left cell `tile00`, taking the 180 degree rotation into account.

```text
x = -37412 + (48 - (380+7)/16) * 4 = -37316.75
z = -67200 + (30 - (230+14)/16) * 4 = -67141
```

To confirm the exact block of the dungeon, I started a 26.4 server with the same seed and generated the chunks around it.

```text
forceload add -37392 -67216 -37248 -67072
save-all flush
```

Extracting the spawners from the region files showed a zombie spawner 0.56 blocks away.

```python
# q: NBT of one chunk taken from a region file, c: center coordinates of the map
for e in q.get('block_entities',[]):
    if 'spawner' in e.get('id',''):
        m=((e.get('SpawnData')or{}).get('entity')or{}).get('id')
        out.append((math.hypot(e['x']+.5-c[0],e['z']+.5-c[1]) if c else 0,
                    e['x'],e['y'],e['z'],e['id'],m))
```

![Checking the spawner](img/04.png)

Entering `-37317` and `-67141` passed on the first try.

```text
POST /api/challenge/submit {"id":"aef9fac1-6a7f-428e-b35f-511142c5a137","x":-37317,"z":-67141}
{"correct":true,"challenge":{"status":"solved", ...
"attempts":1,"flag":"BYPASS_CTF{aab9812637086383aa7f5dd8c363443a}"}}
```

flag is

***BYPASS_CTF{aab9812637086383aa7f5dd8c363443a}***
