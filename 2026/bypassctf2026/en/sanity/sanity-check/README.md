# BYPASS CTF 2026-27 Quals - [Sanity] Sanity Check

| Category | Points | Solved |
|---|---|---|
| Sanity | 101 | 2026-12-26 16:04 KST |

### Description

> SANITY is supposed to be easy ig? is it really xD

<br>

### Analysis

I opened the link, and it is a game where you type a password and the rules are added one at a time.

All the rule texts are images, and entering everything at once ends the game with `Bulk input detected`.

Breaking a rule that has already passed ends it too. So I had to type one character at a time and keep the changed part short.

For the digit sum of 67 I laid down several `9`s near the front, and whenever a new digit was needed I took that much off a `9` next to it.

I picked `V` and `VII` for the Roman numerals, `Rc1` for chess, `react` for today's Wordle, and the unused `N` and `Q` as the letters to sacrifice.

For the Morse code I measured the lengths from the volume of the sound, and it is `--- --. --.. -`, so `OGZT`.

![Up to rule 24](img/01.png)

<br>

### Rabbit Hole

I put the leap year `2000` at the very end while lowering a digit at the very front, and `Bulk input detected` came up.

When the two places are far apart, it seems to treat everything between them as changed.

<br>

### Exploit

The password has to contain its own length, and the length has to be prime. The input box takes at most 131 characters, and 131 is prime.

![The length rules](img/02.png)

I padded it to 131 characters with `z`, and wrote the time and the Morse word that came later over the `z`s.

There was no run of free places for the last token, `ttmb`. How should I approach this..

Putting `13113` in front of `06:56` makes `1311306:56`, which contains both `131` and `130`.

Then I can delete one `z` far away (130) and insert one character where it is needed (131). The game did not end at 130 either.

```text
1314z06 -> 1311306      (contains both 131 and 130)
GZTz    -> GZTt         (131)
delete '!', add t       (130 -> 131)
b5z131  -> b5131, add m (130 -> 131)
56z1    -> 561, add b   (130 -> 131)
```

![All 29 rules passed](img/03.png)

After retyping the whole thing within 105 seconds, the final 3 rounds appear.

You memorize a path, react to arrows, and press the path again on a rotated board. Round 3 is pressed in reverse.

Rotating the cell `(r, c)` 90 degrees clockwise gives `(c, 2-r)`. I read the path on the screen, converted it with this formula and pressed it.

```text
R1 path 2,1,4,3,7 / no rotation / in order -> 2,1,4,3,7
R2 path 5,3,4,2,6,1 / 90 degrees clockwise / in order -> 7,1,4,8,0,5
R3 path 5,1,8,0,6,2,4 / 90 degrees clockwise / in reverse -> 4,8,0,2,6,5,7
```

![Remembering the path](img/04.png)

![The flag](img/05.png)

flag is

***BYPASS_CTF{sanity\_4b8f9275a4e54a8998610cfe392cd6e3f8e88c2907b3b3b4}***
