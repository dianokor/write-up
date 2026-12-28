# BYPASS CTF 2026-27 Quals - [OSINT] Quarantine Zone Perimeter

| Category | Points | Solved |
|---|---|---|
| OSINT | 100 | 2026-12-26 21:30 KST |

### Description

> The picture was taken from outside the wall. Nothing on it says whose wall it is, and the sign that would have told you was cut out of the frame. But the survivors never marked their camps; they marked what stood beside them. Look past the wall, and find the one place nearby that everyone in this city could name.
>
> Flag format: `BYPASS_CTF{CODE}`

<br>

### Analysis

![The attached photo](img/02.png)

A `© 2026 Google` watermark is faintly visible on the ground. The photo is a capture of Street View.

I found exactly the same scene in the March 2026 Street View of Alandi Road in Pune, India.

Even the positions of the people and motorcycles are the same.

Turning the view to the left shows the sign that was cut out of the photo. It is the main gate of the Army Institute of Technology (AIT).

![Street View turned to the left](img/03.png)

<br>

### Rabbit Hole

I had found the place, but I could not tell what `CODE` was.

The description says it is a place past the wall that everyone knows, so I thought I had to look for something next to the school, not the school itself.

First I tried the Pune airport codes `PNQ` and `VAPO`, but both were wrong.

But when I measured the bearing of the photo, the airport did fall beyond the wall, so I could not easily give up on the airport.

The abbreviations of neighboring facilities `CME`, `DRDO` and `VSNL`, the postal code `411015`, the station code `PUNE` and the school's abbreviation `AIT` were all wrong too.

In fact, I had already computed the Plus Code of the main gate's coordinates during the first round of research.

But I decided it did not fit a place that everyone in the city knows, and dropped Plus Codes as a whole category.

Later I did try the airport's Plus Code `HWH5+PH`, but it was wrong. The school was still ruled out for being the owner of the wall, so it never occurred to me to try the school's.

The mistake was removing candidates based only on my reading of the description.

<br>

### Exploit

This was the answer I got from the organizers.

> find the exact image then look around you will find the main spot then just put the code of that place

The place you find when you look around is the school at the main gate.

I opened the school in Google Maps, and there is one code written on the place card. It is a Plus Code.

![The Plus Code on the place card](img/04.png)

The value I had computed from the gate's coordinates was `JV4F+R9`, but the map pin is on the school building, so it is different, `JV4G+Q2`.

`JV4G+Q2`, without the city name, was the correct answer, and a teammate submitted it.

flag is

***BYPASS_CTF{JV4G+Q2}***
