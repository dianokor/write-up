# BYPASS CTF 2026-27 Quals - [Miscellaneous] Residual Signal

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 250 | 2026-12-26 22:26 KST |

### Description

> Scroll UP/DOWN

<br>

### Analysis

설명은 한 줄뿐이고 첨부도 없다.

첫 화면을 스크롤하면 오른쪽 막대에 그림이 조금씩 드러난다.

그림 파일은 `/art/streak.png`이다.

크기가 32x8192이고 PNG의 tEXt Description에 글이 들어있다.

```text
QZ 26 / mortuary ledger
Only the first 128 floors kept the old watch.
Start northwest. Every sunrise, west to east. Descend one floor.
Even the invisible stand roll call.
Of red, green and blue, the shortest wavelength speaks.
Only the two lightest weights on its eight-place scale survive.
Four in a file. Weights fall with every step. First to last, 64 to 1.
The gate reads FEDRA. The rest is in the ledger.
```

첫 128줄에서 파랑의 하위 2비트만 읽고 4개씩 묶어 한 바이트로 만들라는 뜻인것 같다.

투명한 픽셀도 읽어야 하는데 canvas는 투명 픽셀의 색을 지운다.

그래서 PNG를 직접 풀어 RGBA를 `px`에 담았다.

```javascript
const pack = v => Uint8Array.from({ length: v.length / 4 }, (_, i) => v[4 * i] << 6 | v[4 * i + 1] << 4 | v[4 * i + 2] << 2 | v[4 * i + 3]);
// ...
// 1단계: 0~127줄, 파랑 하위 2비트
console.log(new TextDecoder().decode(pack(Array.from({ length: 128 * W }, (_, i) => px[i * 4 + 2] & 3))));
```

`FEDRA / QZ 26 / 03:17`로 시작하는 다음 안내가 나왔다.

```text
At the start of EACH floor, add every opacity reading on that floor.
The remainder after full laps of 32 is the sentry's first post.
West is zero. Walk east on even floors, west on odd ones.
Wrap at the walls. Visit each post once.
...
But the lamps now take turns, one per post.
RED   GREEN   BLUE   RED   GREEN   BLUE   ...
...
The receiver remembers the last WIRE octet, even across floors.
It remembered 73 before the first arrival.
Write down only the rise from the previous wire reading to this one.
...
CLEAR / CRC32 / 4E82E224
```

<br>

### Exploit

128줄부터는 줄마다 투명도 합을 32로 나눈 나머지 자리에서 읽기 시작한다.

짝수 줄은 동쪽, 홀수 줄은 서쪽으로 간다.

빨강, 초록, 파랑을 번갈아 읽고 바로 앞 바이트와의 차이를 적으면 된다.

처음 값은 73이다.

```javascript
const crc = a => { let r = -1; for (const b of a) { r ^= b; for (let k = 0; k < 8; k++) r = r & 1 ? (r >>> 1) ^ 0xEDB88320 : r >>> 1; } return ((r ^ -1) >>> 0).toString(16); };
const v = []; let lamp = 0;
for (let y = 128; y < H; y++) { let x = 0; for (let i = 0; i < W; i++) x += px[(y * W + i) * 4 + 3]; x %= W;
  for (let k = 0; k < W; k++) { v.push(px[(y * W + x) * 4 + lamp] & 3); lamp = (lamp + 1) % 3; x = (x + (y % 2 ? 31 : 1)) % W; } }
const wire = pack(v), clear = wire.map((b, i) => b - (i ? wire[i - 1] : 73));
console.assert(crc(clear) === '4e82e224', 'CLEAR CRC');
```

CRC32가 안내와 맞았고 풀린 자료에는 세 번째 안내와 WAV가 들어있었다.

```text
RELAY 9 / choir
Skip 340 octets. Keep the next 44 intact.
16 equal takes. Seat numbers in tape order:
07 02 13 05 00 11 04 15 08 01 12 03 14 06 09 10
Odd SEATS sang backwards. One beat from each, seats 00 to 15, repeat.
Tape CRC32 CCE47224
HANN 256 / stride 128 / low notes below / time east.
```

16조각을 자리 번호대로 되돌리고, 홀수 자리는 뒤집은 다음 한 바이트씩 번갈아 이어붙였다.

```javascript
const seats = [7, 2, 13, 5, 0, 11, 4, 15, 8, 1, 12, 3, 14, 6, 9, 10], body = clear.slice(384), L = body.length / 16, t = [];
seats.forEach((n, i) => { const b = body.slice(i * L, (i + 1) * L); t[n] = n % 2 ? b.reverse() : b; });
const wav = new Uint8Array(44 + body.length); wav.set(clear.slice(340, 384));
for (let k = 0; k < L; k++) for (let n = 0; n < 16; n++) wav[44 + k * 16 + n] = t[n][k];
console.assert(crc(wav) === 'cce47224', 'WAV CRC');
```

안내의 마지막줄대로 스펙트로그램을 그려보니 글자가 보인다.

![스펙트로그램](img/01.jpg)

![글자 확대](img/02.jpg)

`1`과 `I`, `4`와 `A`, `S`와 `5`는 칸 값까지 보고 구분했다.

flag is

***BYPASS_CTF{DUSK_F4LLS_TW1CE}***
