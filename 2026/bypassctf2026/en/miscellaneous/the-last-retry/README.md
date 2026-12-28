# BYPASS CTF 2026-27 Quals - [Miscellaneous] The Last Retry

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 10:08 KST |

### Description

> Clear 24 rounds of hand gestures in 88 seconds. One wrong move and it is back to day one. Your webcam is the controller - allow camera access and keep your nerve.
>
> Requires a webcam and camera permission (HTTPS).

<br>

### Analysis

It is a game where you match 24 hand gestures through the webcam within 88 seconds.

![First screen](img/05.png)

A line on the screen says the video stays on the device.

If the video is not sent, what does the server judge by..

I checked `main.js`. The browser sends the hand coordinates it computed, `samples`, to the server, and after step 24 the flag comes back in the response.

```javascript
const data=await api({action:'answer',token:current.token,samples:input.slice(-6),recoveryMs});
// ...
$('flag').textContent=data.flag;
```

The name of the next gesture is also right there in `target` in the response.

When `mode` is `reverse`, the picture (`art`) is a trick and `target` is the right answer.

The judging code `gestures.js` can be downloaded too, so it looked possible to pass without a camera by making the coordinates myself and sending them.

<br>

### Rabbit Hole

I built a hand model from 21 points, wrist to fingertips, and ran it through `gestures.js` first.

20 of the 38 gestures failed.

```text
fist               0/300 min 1.000 free pinch_middle {"pinch_middle":300}
```

Hm? I put in a fist, but it is read as `pinch_middle`.

The tip of the folded thumb overlapped the tip of a curled finger, so it was judged as a gesture with the two fingers touching.

I tried random thumb positions against the judging code, and the score was highest next to the base of the index finger.

For gestures that do not care about the thumb I left it extended, and all 38 passed.

![Judged again with the fixed hand model (one of four batches)](img/02.png)

<br>

### Exploit

The hand model starts at the base of each finger and places points by adding a bend angle at every joint.

```javascript
const R = d => d * Math.PI / 180;
const MCP = [[-.27,-.94,0],[-.04,-1,0],[.17,-.94,0],[.36,-.82,0]];           // finger bases
const LEN = [[.46,.28,.22],[.50,.32,.23],[.46,.30,.22],[.36,.22,.19]];       // segment lengths
const SPREAD = [-10,-2,5,14];
const BEND = { open:[4,5,4], curl:[80,100,62], pinch:[48,52,32] };           // bend angle at each joint
function finger(i, kind) {
  let p = MCP[i], a = 0; const s = R(SPREAD[i] * (kind === 'open' ? 1 : .3)), out = [p];
  LEN[i].forEach((l, k) => { a += R(BEND[kind][k]);
    p = [p[0] + l*Math.cos(a)*Math.sin(s), p[1] - l*Math.cos(a)*Math.cos(s),
         p[2] - l*Math.sin(a)]; out.push(p); });
  return out;
}
export const TUCK = { t3:[-.47,-.55,-.28], t4:[-.27,-.83,.05] };             // fixed thumb position
// ... thumb (pin: index of the finger to touch, pat[0]: 1 if the thumb is extended, 0 if folded, null if it does not matter)
if (pin >= 0) { /* ... put the thumb tip on that fingertip */ }
else if (pat[0] !== 0) { t3 = [-.70,-.62,-.12]; t4 = [-.92,-.80,-.13]; }
else { t3 = TUCK.t3; t4 = TUCK.t4; }
```

Adding a small jitter to these coordinates and passing them to the challenge's `features()` gives `samples`.

I sent them one step at a time, in the same order as the screen does.

```javascript
// api(data): POSTs JSON to /api/run and returns the response
// frames(target): makes 6 features() results from the hand model for that gesture name
let cur = await api({ action: 'start' }), retries = 0;
while (cur.ok) {
  await sleep(1000);                       // time for a person to get into the pose and hold it for at least 180ms
  // ...
  const res = await api({ action: 'answer', token: cur.token, samples: frames(cur.target), recoveryMs: 0 });
  // ...
  if (res.retry) { if (++retries > 3) break; continue; }
  if (!res.ok || res.won) break;
  cur = res;
}
```

I passed all 24 steps on the first try, and it took 29.4 seconds by the server's clock.

```text
 33.01 step 24 target=dual_10 art=dual_10 mode=copy ->
{"ok":true,"won":true,"flag":"BYPASS_CTF{e2621e83763cad62ce2ae36f6c51}","elapsed":29404}
```

flag is

***BYPASS_CTF{e2621e83763cad62ce2ae36f6c51}***
