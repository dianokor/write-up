# BYPASS CTF 2026-27 Quals - [OSINT] Greedy Admins? II

| Category | Points | Solved |
|---|---|---|
| OSINT | 500 | 2026-12-27 23:39 KST |

### Description

> The admins accept help at the QR below. Giving is optional and non-refundable, and those who help are helped in return.🥹
>
> The admins are in debt, and this time they have stopped pretending otherwise. The year did not pay what it promised, the till came up short, and the ledger bleeds a little more with every page they turn.😝
>
> Help them recover what they lost. A hand that helps is never turned away, whatever that hand happens to carry. Do this, and the keepers of the ledger will not forget it: when the books are balanced, they will help you reach the flag.
>
> The pen-holder wears many faces, and one remembers last year.
>
> Part one gave you something to carry. Do not leave it at the gate.
>
> Flag format: BYPASS_CTF{...}
>
> Jack Sparrow- First Part was just a DEMO , this is the whole movie    : )

<br>

### Analysis

Opening the attachment showed the same QR image as in part 1, with only the file name changed. The payment address and part of the QR are covered here.

![The attached image](img/01.jpeg)

Again I did not send any money and read the description first.

It says the pen-holder has many faces, and one of them remembers last year.

The last line is signed `Jack Sparrow`.

The answer to an OSINT challenge at last year's contest was this very challenge author's name.

I found the author's account in the following list of the official Instagram, and there was one more public account of the same person. I left the account name out here.

The first item in the public account's highlight is a photo of an organizer's badge from last year's finals.

![Photo of the badge from last year's finals](img/02.png)

The face that remembers last year seems to be this account.

But no matter how many times I looked at it on PC web there was no code or QR, so I just closed it.

<br>

### Rabbit Hole

I used the value from part 1 as a password and checked whether any data was hidden in the QR image, but there was none.

It sounded like I was being told to bring the value from part 1, so I handed it to the author by DM, and was turned down.

I submitted several guesses, among them the author's name and the account name each with `@fam` attached, and one with the surname dropped in part 1 put back, but all were wrong.

In the end I opened the paid hint, and it says the flag is hidden inside the author's social media.

On LinkedIn I expanded everything down to the comments and found nothing, and the TryHackMe bio says `NO FLAG HEREEE !!`. Hmm?

I also went through the 157 highlight items on the author's other account, with the videos at 0.5-second intervals, but there was no flag.

<br>

### Exploit

I opened that same badge photo again in the Instagram app on my phone.

Below the photo is the poster's own comment.

![The poster's comment at the bottom of the same screen](img/03.png)

(The Korean text on screen reads "Author".)

Story comments do not show up on PC web, so I had looked at the same photo many times without knowing.

flag is

***BYPASS_CTF{JA4K_S6A6R0W}***
