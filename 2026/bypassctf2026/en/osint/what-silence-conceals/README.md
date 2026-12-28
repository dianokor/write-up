# BYPASS CTF 2026-27 Quals - [OSINT] What Silence Conceals

| Category | Points | Solved |
|---|---|---|
| OSINT | 100 | 2026-12-26 20:48 KST |

### Description

> Silent streets where shadows remain,  
> The world has forgotten every name.  
> Echoes linger where daylight died,  
> Guarded secrets sleep inside.  
> Hollow walls have tales to tell,  
> In frames where fallen memories dwell.  
> Deeper than what meets the eye,  
> Even the dead have truths to hide.
>
> When hope collapsed and none could thrive,  
> Only one word was left — “SURVIVE”.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

Unpacking the archive gives a single `unknown_img.jpeg`. It is a 243x304 photo of a sculpture, and the EXIF has no photographer or date.

Joining the first letters of the poem's eight lines gives `STEGHIDE`. Then the last word, `SURVIVE`, is probably the password.

![Hidden text extracted with steghide](img/02.png)

What came out was not the flag but a question. I had to find the person who took the photo, the year and the abbreviation of the country.

The artifact in the photo is `Head of a Guardian` at the Brooklyn Museum in the United States.

Reverse searches with Google Lens and Yandex only found other photos of the same artifact, and TinEye had 0 results.

Visitor photos on Google Maps show the uploader and the date. I scrolled down the Brooklyn Museum photo list and measured the similarity of each photo to the attachment.

The 318th photo scored 0.99, and the next best was 0.66.

![The attachment on the left, the Maps photo on the right](img/03.png)

It is the same photo. The uploader and the date are shown too.

![What Google Maps shows](img/04.png)

<br>

### Rabbit Hole

I took the name and year on the screen, added `USA` and submitted it, but it was wrong. Huh?

The photo was certain, so I assumed the notation was the problem and tried changing the country abbreviation, the letter case and the spacing of the name.

```text
BYPASS_CTF{First_Last_2023_USA}
BYPASS_CTF{First_Last_2023_US}
BYPASS_CTF{First_Last_2023_Usa}
BYPASS_CTF{FirstLast_2023_USA}
BYPASS_CTF{FirstLast_2023_Usa}
BYPASS_CTF{First Last_2023_USA}
BYPASS_CTF{FirstLast_2023_US}
```

All of them were wrong. Google Maps said `Dec 2023`, so I had left the year as it was in all seven.

<br>

### Exploit

The remaining clue was the size of the attachment. Where does 243x304 come from...

I changed the end of the Maps photo address to `=w243-h304-n-k-no` and downloaded it. The size was the same as the attachment, and the correlation measured with `ncc` below was 0.99973.

```python
import numpy as np
# ...
def gray(im): return np.asarray(im.convert('L'),float)
def ncc(a,b):
    a=a-a.mean();b=b-b.mean();return float((a*b).sum()/np.sqrt((a*a).sum()*(b*b).sum()))
```

The Maps screen uses other sizes such as `w203-h270` or `w224-h298`. The screen that uses 243x304 was in Google Search.

Search for `Brooklyn Museum`, open the photo window and click the `Head of a Guardian` group, and the same photo is in the grid as `w243-h304-n-k-no-nu`.

![The photo window in Google Search](img/05.png)

The author probably saved the photo from this window. Clicking the photo here shows only `2 years ago`, with no `Dec 2023`.

![The date shown in the photo window](img/06.png)

Someone who wrote down the year from this window alone would subtract 2 from 2026 and get 2024. I kept the country as `USA`, the most common three letters, changed only the year and submitted it, and it was correct.

The uploader's name, profile pictures and a visitor's head are covered.

flag is

***BYPASS_CTF{First_Last_2024_USA}***
