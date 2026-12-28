# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Last Retry

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 10:08 KST |

### Description

> Clear 24 rounds of hand gestures in 88 seconds. One wrong move and it is back to day one. Your webcam is the controller - allow camera access and keep your nerve.
>
> Requires a webcam and camera permission (HTTPS).

<br>

### Analysis

웹캠으로 손동작 24개를 88초 안에 맞추는 게임이다.

![첫 화면](img/05.png)

영상은 기기에만 남는다는 문구가 보인다.

영상을 안 보낸다면 서버는 무엇을 보고 판정하는가..

`main.js`를 확인해보니 브라우저가 계산한 손 좌표 `samples`를 서버로 보내고, 24단계를 넘기면 응답으로 플래그를 받는다.

```javascript
const data=await api({action:'answer',token:current.token,samples:input.slice(-6),recoveryMs});
// ...
$('flag').textContent=data.flag;
```

다음 동작의 이름도 응답의 `target`에 그대로 들어있다.

`mode`가 `reverse`이면 그림(`art`)은 속임수이고 `target`이 정답이다.

판정 코드 `gestures.js`도 받을 수 있으므로, 좌표를 직접 만들어 보내면 카메라 없이 통과할 수 있을것 같다.

<br>

### 삽질

손목부터 손끝까지 21개 점으로 손 모델을 만들고 `gestures.js`에 먼저 넣어보았다.

손동작 38종 중 20종이 실패했다.

```text
fist               0/300 min 1.000 free pinch_middle {"pinch_middle":300}
```

음? 주먹을 넣었는데 `pinch_middle`로 읽힌다.

접은 엄지 끝이 말린 손가락 끝과 겹쳐서 두 손가락을 맞댄 동작으로 판정된 것이다.

엄지 위치를 무작위로 바꿔가며 판정 코드에 넣어보니 검지 뿌리 옆에서 점수가 가장 높았다.

엄지를 따지지 않는 동작은 엄지를 펴두니 38종 모두 통과했다.

![고친 손 모델로 다시 판정(네 묶음 중 하나)](img/02.png)

<br>

### Exploit

손 모델은 손가락 뿌리에서 마디마다 굽힘 각도를 더해 점을 찍는 방식이다.

```javascript
const R = d => d * Math.PI / 180;
const MCP = [[-.27,-.94,0],[-.04,-1,0],[.17,-.94,0],[.36,-.82,0]];           // 손가락 뿌리
const LEN = [[.46,.28,.22],[.50,.32,.23],[.46,.30,.22],[.36,.22,.19]];       // 마디 길이
const SPREAD = [-10,-2,5,14];
const BEND = { open:[4,5,4], curl:[80,100,62], pinch:[48,52,32] };           // 마디마다 굽히는 각도
function finger(i, kind) {
  let p = MCP[i], a = 0; const s = R(SPREAD[i] * (kind === 'open' ? 1 : .3)), out = [p];
  LEN[i].forEach((l, k) => { a += R(BEND[kind][k]);
    p = [p[0] + l*Math.cos(a)*Math.sin(s), p[1] - l*Math.cos(a)*Math.cos(s),
         p[2] - l*Math.sin(a)]; out.push(p); });
  return out;
}
export const TUCK = { t3:[-.47,-.55,-.28], t4:[-.27,-.83,.05] };             // 고친 엄지 위치
// ... 엄지 (pin: 맞댈 손가락 번호, pat[0]: 엄지를 펴면 1, 접으면 0, 안 따지면 null)
if (pin >= 0) { /* ... 엄지 끝을 그 손가락 끝에 붙인다 */ }
else if (pat[0] !== 0) { t3 = [-.70,-.62,-.12]; t4 = [-.92,-.80,-.13]; }
else { t3 = TUCK.t3; t4 = TUCK.t4; }
```

이 좌표에 작은 흔들림을 더해 문제의 `features()`에 넣으면 `samples`가 된다.

화면과 같은 순서로 한단계씩 보냈다.

```javascript
// api(data): /api/run에 JSON을 POST하고 응답을 돌려준다
// frames(target): 동작 이름에 맞는 손 모델로 features() 결과 6개를 만든다
let cur = await api({ action: 'start' }), retries = 0;
while (cur.ok) {
  await sleep(1000);                       // 사람이 자세를 잡고 180ms 이상 유지하는 시간
  // ...
  const res = await api({ action: 'answer', token: cur.token, samples: frames(cur.target), recoveryMs: 0 });
  // ...
  if (res.retry) { if (++retries > 3) break; continue; }
  if (!res.ok || res.won) break;
  cur = res;
}
```

첫판에 24단계를 모두 통과했고 서버 기준 29.4초가 걸렸다.

```text
 33.01 step 24 target=dual_10 art=dual_10 mode=copy ->
{"ok":true,"won":true,"flag":"BYPASS_CTF{e2621e83763cad62ce2ae36f6c51}","elapsed":29404}
```

flag is

***BYPASS_CTF{e2621e83763cad62ce2ae36f6c51}***
