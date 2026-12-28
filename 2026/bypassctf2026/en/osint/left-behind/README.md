# BYPASS CTF 2026-27 Quals - [OSINT] Left Behind

| Category | Points | Solved |
|---|---|---|
| OSINT | 250 | 2026-12-26 19:33 KST |

### Description

> You are standing on the wrong road. The name on that board is a doorway, not a destination, and the door is shut. But doors open for those who know which last letter to change.
>
> Where the new name leads, travellers once knew the place by another name, short and rustic, spoken by grandfathers who never saw the new sign. Someone with a stamp and a signature decided it should no longer be called that and changed
>
> Flag format: BYPASS_CTF{oldname_DDMMYYYY}
>
> Don't forget the state where the organising club is based.

<br>

### Analysis

![The challenge photo](img/01.png)

The text talks about a board, but there is no board in the photo. Hm?

I compared it with photos on Google Maps, and it was Dighi Hills in Pune, India. The address of the school that hosts ISDF, the organizing club, is Dighi Hills too.

The challenge says to change the last letter, so `Dighi` becomes `Digha`.

There are places called Digha in several Indian states, but it says not to forget the state where the club is, so that narrows it down to the Digha in Maharashtra.

There is a Digha Gaon station here, and its old name is `Dighe`.

<br>

### Rabbit Hole

The name came out quickly, but there were several candidates for the date.

The news says the state government approved the new name on August 31, 2023. I tried `dighe_31082023`, but it was wrong.

`dighe_08012024`, with the January 8, 2024 I found in an official notice, was wrong too, so I went back to doubting the name.

An answer in last year's edition of the same contest had started with a capital letter, so I tried `Dighe_31082023` as well, but that was wrong too.

<br>

### Exploit

August 31 is the approval, and there is a separate document that actually changed the name.

The Central Railway notice (ARN No. 2 of 2024) says that a notification from the Maharashtra state government changed the station name.

![The Central Railway notice](img/02-masked.png)

The original notification attached to the notice has the date `08 January, 2024`, the old name `DIGHE` and the signature of the officer in charge. This seems to be the signature the challenge mentions. The name and the signature are masked in the figure.

![The original state government notification](img/03-masked.png)

I changed the first letter to a capital and entered this date, and it was correct.

flag is

***BYPASS_CTF{Dighe_08012024}***
