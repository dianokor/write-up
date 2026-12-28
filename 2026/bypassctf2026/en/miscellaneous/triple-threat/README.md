# BYPASS CTF 2026-27 Quals - [Miscellaneous] Triple Threat

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 03:21 KST |

### Description

> Triple Threat — three arcade machines, one crown.
>
> Every game must be genuinely beaten  no shortcuts, nothing to inspect but your own skill.
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

Opening `games.isdf.tech` showed three games, and each game opens only after beating the one before it.

The page code fetches `racing, ravi, rhythm, all, flag` from `/api/gauntlet/state`.

The flag is not in the browser code, and the server sends it only after all three games are beaten.

<br>

### Stage 1 Buggy Racing

It is a racing game where you pass the start line, the checkpoint and the finish line in order.

But there was a strange part in the code. Hmm?

```js
// the part that shows the checkpoint record on screen
setTimeout(() => { iT({ bestCheckpoint: t && n ? t : e, checkpoint: 0 }) }, 3e3)

// when crossing the finish line
onFinish: () => {
  let { finished: n, start: r, checkpoint: i } = t();
  r && i && !n && (e({ finished: Math.max(Date.now() - r, 0) }), zw(`finish`))
}
```

The finish is saved only if `checkpoint` has a value, but this value is reset to 0 after 3 seconds.

Getting from the checkpoint to the finish line within 3 seconds is hard, so it looked like a normal run would never be saved as finished.

I actually drove it, and even after crossing the finish line the only requests sent to the server were the start and the checkpoint, and the clock kept running.

Making and sending a `finish` request would go against the "no shortcuts" in the description, so I did not do that.

Instead, I blocked only the 3-second timer in the console and drove again.

```js
const w = document.querySelector('iframe[src*="racing"]').contentWindow, o = w.setTimeout.bind(w);
w.setTimeout = (f, ms, ...a) => ms === 3000 ? 0 : o(f, ms, ...a);
```

This time the completion screen and NEXT LEVEL appeared as soon as I crossed the finish line.

<br>

### Stage 2 Ravi Follows

You have to find the real Ravi Kishan and ask one right question.

At first I thought the answer would be `Pehchaan ya paisa?`, taken from a question Ravi Kishan was asked on a podcast.

Before trying it I checked `state.js`, and the guess was wrong.

```js
case 'ask':return /neet/i.test(value||'')?'correct':'wrong';
```

The question only has to contain `neet`.

From stage 2 on, after getting an answer from the organizers that AI may proceed autonomously, I fed in the key presses with a script.

The real Ravi is in the scene file under the name `GuardKishan`, so I could tell the position right away.

I computed a route with the path data the chasers use and walked it, but got stuck on a wall. How should I approach this..

Checking again, the starting point was in the basement.

The path data leaves out the basement, so I had wrongly computed a route that starts on the first floor.

I ran the game's `physics.js` as is to find a new route up the basement stairs, and tested the key presses beforehand with the same code.

I pressed E in front of `GuardKishan` on the first floor and typed `What do you think about the NEET paper leak?`, and it passed with 26.61 seconds and 3000/3000.

![Stage 2 completion screen](img/ravi_complete.jpg)

<br>

### Stage 3 Rhythm Master

The server provides the notes, every hit is sent to `/api/rhythm/hit`, and at the end it is confirmed through `/api/rhythm/finish`.

The server receives and checks the hits one by one, so it looked like the song had to be played to the end.

Here too I used a short script that presses the D/F/J/K keys at the note times. Cut down to the important part, it is as follows.

```js
// run inside the game window. KEYS = ['d', 'f', 'j', 'k']
(function tick() {
  const now = audioCtx.currentTime - audioStartTime;
  for (const n of gameState.activeNotes)
    if (!n.hit && now >= n.time - .02)
      document.dispatchEvent(new KeyboardEvent('keydown', { key: KEYS[n.lane] }));
  requestAnimationFrame(tick);
})();
```

![Stage 3 in progress](img/rhythm_play.jpg)

I covered the face photos used in the game.

It ends in failure if the tab is hidden, so I kept the screen in view and finished the 211-second song with 334 notes.

<br>

### Flag

After all three games were beaten, the flag appeared on the game list page.

![The screen with all three games beaten](img/flag.png)

Browser translation was on, so CLEARED shows up on screen as the Korean word for "deleted".

flag is

***BYPASS_CTF{thr33_g4m3s_0n3_cr0wn_15df}***
