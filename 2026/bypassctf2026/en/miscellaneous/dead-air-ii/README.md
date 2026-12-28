# BYPASS CTF 2026-27 Quals - [Miscellaneous] Dead Air II

| Category | Points | Solved |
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

A teammate solved this challenge, and I only checked the finished screen and the last calculation again.

The first connection got an nginx 403. I did not bypass it, and it opened when I went in through the same entrance again a few minutes later.

There are 8 apps on a fake OS desktop, and each app has evidence text and an answer field.

Reading `app.js` showed that there are stages 0 to 8, and the flag appears on the screen when the stage becomes 8.

A wrong answer increases the wait and the noise, and each probe uses 1 cell of a 6-cell battery.

In Floor plan, entering an answer fixes the stairs and cannot be undone, so I read the evidence in every app first.

<br>

### Exploit

The circuits are constraint puzzles, so I solved them with scripts, and each had only one answer.

Power gave `565000261035005` and Dispatch gave `BHFADCEG`.

For Floor plan, the 16 steps west `SSWWSWWESESEWWNE` were also possible, but I chose the 14 steps east `NSSEENWWSWEEWE`, where the rules leave less room for interpretation.

Radio is `201566234520125`, Console is `EEBBDIEBBDDIEAGGDIAAAGHICCFGHHCCFFFH`, and Memory is `NGMCPHBKJALEFQD`.

For Isolation, putting the earlier values into the table leaves `DHKPV` as the only set of HOT lines.

The last one, Shut down, requires passing 9 real-time rounds (3 of following the light, 3 of moving gaps, 3 of joystick sequences) before the final sequence can be entered.

I put code into the console that predicts the next position from the screen pixels and sends mouse events.

In following the light, the prediction went wrong when the light bounced off a wall, so I measured the boundary from recorded frames and added the bounce to the calculation, and it passed.

The final sequence is calculated from the answers of the earlier apps.

```python
for t in range(15):
    c=O[t%8]
    if c in rep: d=-d
    hop=int(radio[t])+1; pos=(pos+d*hop)%15
    line=chr(65+(v(beads[pos])+t)%25)
    k=(pos+(hop if line in hot else -hop))%36
    out+=rack[k]
```

`O` is the answer of Dispatch, `radio` of Radio, `beads` of Memory and `rack` of Console, and `hot` is `DHKPV`.

`rep` is the callers that were rebroadcast.

The Memory app says that numbers 4, 6 and 7 in order of arrival are rebroadcasts, and matched against the Dispatch answer `BHFADCEG` they are `A`, `C` and `E`.

When a rebroadcast comes up, the direction flips before the hop and stays that way until the next rebroadcast (Power app).

It starts forward from the first bead, so `pos=0` and `d=1` (Dispatch app), and `v()` is the base 36 value that counts `A` as 10 (Isolation app).

When these values were missing from the explanation I received, I ran every combination myself, and this was also the only set of values that gave the same sequence `EBDCEBGDFEEIDEC`.

With the remaining battery I probed beats 12 and 15 and confirmed that they matched the calculation. When I entered the sequence, the broadcast went off and the flag came out.

![The finished screen. It appears in Korean because of Chrome's automatic translation](img/01.jpg)

(The Korean text on screen reads "Broadcast stopped" and "4 failed attempts".)

All of the app answers passed on the first try, and the "4 failed attempts" on the screen are ones I let fail on purpose to see the rules of the real-time rounds.

flag is

***BYPASS_CTF{l00k_f0r_th3_l1ght_52e97578cd2c1e57ed115aea4d347ce36289aa3e2d04d655}***
