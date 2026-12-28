# BYPASS CTF 2026-27 Quals - [OSINT] Greedy Admins?

| Category | Points | Solved |
|---|---|---|
| OSINT | 150 | 2026-12-26 22:28 KST |

### Description

> Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till.
>
> | Price- You get |
>
> | 05 - a hint |
>
> | 10 -an accurate hint |
>
> | 20 - the flag |
>
> aybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it.
>
> What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people.
>
> Have you missed anythingg???
>
> Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of.
>
> Mind the name. A name that is spoken aloud is never the same as a name that is carried away. The username must not be ignored, yet the owner of this one would rather you forgot the part of him that was handed down from his family, and the road that starts where the name ends belongs to what you carry out as much as the name itself does. Add nothing, change nothing, take away only what he asks to be forgotten.
>
> Note-Money is non-refundable...

<br>

### Analysis

The attachment is a QR image for sending money, with one address written at the top.

![The attached image](img/01.png)

Reading the QR gave the same address as the one written above it.

There are no name, amount or note fields.

```text
upi://pay?pa=<surname>.make.me.richh@fam
```

It says that paying 20 gets the flag, but also that there are no refunds.

It looked solvable without sending any money.

<br>

### Rabbit Hole

I first looked for anything hidden separately inside the image.

There was no EXIF, no comment and no data appended to the end of the file, and brightening the background did not bring out any text.

I also computed the padding cells of the QR.

5 bytes differed from the standard values, but all of them were cells covered by the logo in the middle.

<br>

### Exploit

Reading the description again, the `Mind the name` paragraph tells me how to change the address.

The part handed down from the family is the surname, so the `<surname>` at the front is taken out.

The road that starts where the name ends is `@fam`, and this stays.

It says `Add nothing, change nothing`, so the two h's in `richh` stay as they are too.

But should the dot at the very front stay..

```text
<surname>.make.me.richh@fam
.make.me.richh@fam        only the surname removed
make.me.richh@fam         the separator dot removed as well
```

Followed to the letter, the dot stays, and if the surname is seen as one field of the name, the dot goes with it.

Nothing in the description or the attachment settled which one it was.

I submitted the one without the dot, and it was correct.

flag is

***BYPASS_CTF{make.me.richh@fam}***
