# BYPASS CTF 2026-27 Quals - [Web] Build Games

| Category | Points | Solved |
|---|---|---|
| Web | 100 | 2026-12-27 23:02 KST |

### Description

> 🎮 **Build Games** is our brand-new browser arcade — sign in, climb the leaderboard, and play.
>
> Demo account: `priya` / `priya123`

<br>

### Analysis

Logging in with the account given in the challenge shows a list of games, a score input box and a leaderboard.

Names on the leaderboard link to `/player/<number>`, but `BuildGamesStaff` alone has no link and is marked `private`.

```html
BuildGamesStaff <span class="pill">private</span></td>
<a href="/player/8">priya</a> <span class="pill">you</span></td>
```

The other 15 have numbers from 2 to 16, and only number 1 is missing.

I opened my own card, `/player/8`, and there was a `Private vault` box at the very bottom.

If only the link is hidden, card 1 can probably be opened directly by its address too.

<br>

### Exploit

While logged in as priya, I changed the number in the address to 1.

```
http://<server>:8081/player/1
```

The server does not check who owns the card, so the staff vault simply opened.

![Card 1 opened with priya's session](img/02.png)

flag is

***BYPASS_CTF{1d0r_pl4y3r_l0ck3r_1d_sw4p}***
