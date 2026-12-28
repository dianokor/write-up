# BYPASS CTF 2026-27 Quals - [Miscellaneous] Free Bonussssss

| Category | Points | Solved |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 09:09 KST |

### Description

> FOLLOW FOR FLAG
>
> Don't just follow us. Explore us too !

<br>

### Analysis

There was no attachment and no address to connect to, and at first there was only the one line `FOLLOW FOR FLAG`.

The second line was added during the contest.

It says not to just follow but to explore, so the flag is probably somewhere on the official Instagram.

<br>

### Rabbit Hole

Opening a story leaves a view record for the other side, so I went through the places that leave no record first.

For the official account I looked at the alt text of 31 posts, and for the 5 posts from this year I also read the body and the comments visible on screen.

I also looked at the club account's bio and list of recent posts, linktr.ee, and the Unstop contest page.

I even dug through the front page of the contest site and the HTML of `/team` and `/user`, but there was no text shaped like a flag.

How should I approach this..

<br>

### Exploit

All that was left was the stories, so in the end I opened the official account's stories.

The fifth story is a 56.8-second video of the contest site, with `Don't Skipppp` written in the corner.

At 38 seconds this challenge is clicked, and from 47 to 50 seconds the flag appears as it is in the input box.

The letters were small, so I enlarged the frame at 50 seconds.

![Enlarged input box in the frame at 50 seconds](img/05_flag_crop.jpg)

I could not tell whether it was the digit 0 or the letter O, so I compared it with the O in `FOLLOW FOR FLAG` right above.

In the flag both characters are narrower, so they are the digit 0, and only `u` is lowercase.

At 53 seconds it even shows that flag being accepted as correct.

![The frame at 53 seconds](img/04_story_accepted.png)

I submitted it exactly as I read it, and it was correct.

![Submission result](img/03_accepted.jpg)

(The Korean text on screen reads "Free Bonus" at the top and "Correct" under FLAG ACCEPTED.)

flag is

***BYPASS_CTF{F0LL0W_GuYS}***
