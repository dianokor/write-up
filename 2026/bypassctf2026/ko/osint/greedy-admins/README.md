# BYPASS CTF 2026-27 Quals - [OSINT] Greedy Admins?

| 분야 | 점수 | 풀이 |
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

첨부는 송금용 QR 그림이고 위쪽에 주소가 하나 적혀있다.

![첨부 그림](img/01.png)

주소의 성과 QR 일부는 가렸다.

QR을 읽어보니 위에 적힌 주소와 같다.

이름, 금액, 메모 칸은 없다.

```text
upi://pay?pa=<성>.make.me.richh@fam
```

20을 내면 플래그를 준다고 하는데 환불은 안된다고 한다.

돈은 보내지 않고 풀수 있을것 같다.

<br>

### 삽질

그림 안에 따로 숨긴 것이 있는지부터 찾아보았다.

EXIF, 주석, 파일 끝에 붙은 자료는 없었고 배경을 밝게 올려봐도 글자는 나오지 않았다.

QR의 채움 칸도 계산해보았다.

표준 값과 다른 5바이트가 있었으나 전부 가운데 로고에 가려진 칸이었다.

<br>

### Exploit

설명을 다시 읽어보니 `Mind the name` 문단이 주소를 어떻게 고칠지 말해주고 있다.

집안에서 물려받은 부분은 성이므로 맨앞의 `<성>`을 뺀다.

이름이 끝나는 곳에서 시작하는 길은 `@fam`이고, 이것은 남긴다.

`Add nothing, change nothing`이라고 했으니 `richh`의 h 두개도 그대로 둔다.

그런데 맨앞의 점은 남겨야 하는가..

```text
<성>.make.me.richh@fam
.make.me.richh@fam        성만 뺀 것
make.me.richh@fam         구분점까지 뺀 것
```

글자 그대로 따르면 점이 남고, 성을 이름의 한 칸으로 보면 점도 같이 빠진다.

설명과 첨부에는 어느 쪽인지 정할 근거가 없었다.

점이 없는 쪽을 제출해보니 정답이었다.

flag is

***BYPASS_CTF{make.me.richh@fam}***
