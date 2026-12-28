# BYPASS CTF 2026-27 Quals - [Miscellaneous] Dead Air II

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 250 | 2026-12-26 18:40 KST |

### Description

> Twenty years after the Cordyceps outbreak, a long-abandoned FEDRA evacuation terminal mysteriously comes back online.
>
> Every dusk, the voice of a dead officer echoes through the quarantine zone, drawing the infected closer to twelve survivors awaiting a Firefly rescue.
>
> The last Firefly operator left behind a fractured system, conflicting testimonies and one final transmission.
>
> Silence the broadcast before nightfall. And when you're lost in the darkness, look for the light.

<br>

### Analysis

이 문제는 다른 팀원이 풀었고, 나는 끝난 화면과 마지막 계산만 다시 확인했다.

첫 접속은 nginx 403이었는데 우회하지 않고 몇 분 뒤 같은 입구로 다시 들어가니 열렸다.

가짜 OS 바탕화면에 앱이 8개 있고, 앱마다 증거 글과 답 칸이 있다.

`app.js`를 읽어보니 stage가 0부터 8까지 있고 8이 되면 화면에 플래그가 나온다.

답이 틀리면 대기와 noise가 늘어나고 탐침은 6칸짜리 전지를 1칸씩 쓴다.

Floor plan은 답을 넣으면 계단이 확정되어 되돌릴수 없어서 모든 앱의 증거를 먼저 다 읽었다.

<br>

### Exploit

회로는 조건 퍼즐이라 스크립트로 풀었고 답은 각각 하나뿐이었다.

Power는 `565000261035005`, Dispatch는 `BHFADCEG`가 나왔다.

Floor plan은 서쪽 16걸음 `SSWWSWWESESEWWNE`도 가능했지만 규칙 해석이 덜 갈리는 동쪽 14걸음 `NSSEENWWSWEEWE`를 골랐다.

Radio는 `201566234520125`, Console은 `EEBBDIEBBDDIEAGGDIAAAGHICCFGHHCCFFFH`, Memory는 `NGMCPHBKJALEFQD`다.

Isolation은 앞에서 나온 값을 표에 넣으면 HOT 선이 `DHKPV` 하나로 정해진다.

마지막 Shut down은 실시간 라운드 9개(빛 추적 3, 움직이는 틈 3, 조이스틱 순서 3)를 통과해야 최종 순서를 넣을수 있다.

화면 픽셀로 다음 위치를 예측해 마우스 이벤트를 보내는 코드를 콘솔에 넣었다.

빛 추적은 빛이 벽에 튕길 때 예측이 어긋나서 기록한 프레임에서 경계를 재고 튕김을 계산에 넣으니 통과했다.

최종 순서는 앞 앱들의 답으로 계산한다.

```python
for t in range(15):
    c=O[t%8]
    if c in rep: d=-d
    hop=int(radio[t])+1; pos=(pos+d*hop)%15
    line=chr(65+(v(beads[pos])+t)%25)
    k=(pos+(hop if line in hot else -hop))%36
    out+=rack[k]
```

`O`는 Dispatch, `radio`는 Radio, `beads`는 Memory, `rack`은 Console의 답이고 `hot`은 `DHKPV`다.

`rep`는 재방송된 호출자다.

Memory 앱에 도착 순서 4, 6, 7번이 재방송이라고 적혀있고 Dispatch 답 `BHFADCEG`에 대보면 `A`, `C`, `E`다.

재방송이 나오면 hop 전에 방향이 뒤집히고 다음 재방송까지 그대로 간다(Power 앱).

시작은 첫 구슬에서 앞으로라서 `pos=0`, `d=1`이고(Dispatch 앱) `v()`는 `A`를 10으로 세는 36진수 값이다(Isolation 앱).

받은 설명에 이 값들이 빠져있을때 내가 조합을 전부 돌려봤는데, 같은 순서 `EBDCEBGDFEEIDEC`가 나오는 것도 이 값 하나뿐이었다.

남은 전지로 12번과 15번 박자를 탐침해 계산과 같은지 확인하고 입력하니 방송이 꺼지면서 플래그가 나왔다.

![끝난 화면. 크롬 자동 번역이라 한국어로 보인다](img/01.jpg)

앱의 답은 모두 한번에 통과했고 화면의 "4번의 시도 실패"는 실시간 라운드의 규칙을 보려고 일부러 실패하게 둔 것이다.

flag is

***BYPASS_CTF{l00k_f0r_th3_l1ght_52e97578cd2c1e57ed115aea4d347ce36289aa3e2d04d655}***
