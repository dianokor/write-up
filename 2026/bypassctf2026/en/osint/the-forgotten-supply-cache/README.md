# BYPASS CTF 2026-27 Quals - [OSINT] The Forgotten Supply Cache

| Category | Points | Solved |
|---|---|---|
| OSINT | 150 | 2026-12-26 15:14 KST |

### Description

> Before the city fell, a group of survivors marked a supply cache hidden inside a storefront.
>
> The only surviving record is this surveillance frame. Unfortunately, the name of the reference store has been obscured.
>
> The supplies weren't hidden there, but directly across the street.
>
> Identify the store facing the obscured storefront.
>
> **Flag format:** `BYPASS_CTF{store_name}`
>
> Use lowercase letters and replace spaces with underscores.

<br>

### Analysis

The attachment is a single Street View screen, with one store sign hidden by a mosaic.

![The photo attached to the challenge](img/01.png)

There are NYPD vehicles, so it is New York, and to the left of the hidden store I could see a PRET store and a subway entrance.

I had to find the store across the street from the hidden one.

<br>

### Rabbit Hole

The photo's metadata only had Canva authoring information and no location.

PRET is a chain, so I took a list of its New York store addresses and compared them one by one in Street View.

I looked at 9 places right up to the storefront, including 60 Broad St, 1200 6th Ave and 319 Broadway, but they were different from the photo.

For the rest I only saw a nearby view or could not open them, and the 26th ended without finding the location.

<br>

### Exploit

A teammate found the location.

The teammate also compared PRET stores in Street View, and I was told that the 100 Church St store matched the photo down to the metal pillars, the white panels and the window layout.

I was told that going around the corner into Park Place gave the same view, down to police car number 4015 and the `TWO WAY TRAFFIC AHEAD` sign.

I opened the coordinates I was given, `40.7134096,-74.0095804`. It was 44 Park Place, and the hidden sign was SALAD BOX.

![The hidden sign is SALAD BOX](img/02.jpg)

(The Korean text on screen reads "44 Park Place, New York, New York".)

Turning around at the same spot, the other side has The UPS Store, a utility door with no sign and 7-Eleven, in that order.

![The other side seen from the same spot](img/03.jpg)

Huh? The middle of the screen is the utility door, so by eye it is unclear which one is directly across.

My teammate's rough estimate, using the angles from two Street View points, put the SALAD BOX entrance 3.2m east of the camera, and the 7-Eleven sign starts 1.3m east and continues from there, so it faces the entrance.

The UPS Store ends 5.4m to the west, so it does not overlap SALAD BOX.

What was left was the notation.

The rules only say to use lowercase and replace spaces with underscores, and say nothing about hyphens.

The first three submissions were wrong (there is no record of what was submitted), and lowercase `7_eleven`, with the hyphen also changed to an underscore, was correct.

flag is

***BYPASS_CTF{7_eleven}***
