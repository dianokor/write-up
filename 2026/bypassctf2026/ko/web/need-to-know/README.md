# BYPASS CTF 2026-27 Quals - [Web] Need To Know

| 분야 | 점수 | 풀이 |
|---|---|---|
| Web | 250 | 2026-12-26 14:30 KST |

### Description

> A regional ops dashboard that a few teams use to keep tabs on fleet status day to day. The page itself is tidy -- a couple of stat tiles, nothing more. But browsers these days are handed a lot more than what actually gets drawn on screen, and not everyone who built this remembered that.
>
> Somewhere in what your browser already downloaded is a function this dashboard would rather you not call yourself.

<br>

### Analysis

체험 계정으로 로그인하니 `/dashboard`가 나온다.

역할은 `operator`이고 화면에는 숫자 타일 세개와 Log out 버튼 정도가 전부다.

브라우저가 이미 받은 것에 함수가 있다고 했으니 대시보드 JS를 열어보았다.

```javascript
// /_next/static/chunks/app/dashboard/page-072a1462d7823250.js
l=(0,r.$)("607f7769e56d192f55e330682d03024a29b94c9d"),i=(0,r.$)("7fb44debca576332c92361f2f1de62b7a91422f1"),c=(0,r.$)("83b3e16a42b36bd72d5c05c2b29946080843c8f9");
// ...
async function s(){let e=await l();t(t=>[...t,"rotateMasterKey -> ".concat(e.status,": ").concat(e.masterKey)])}
async function r(){let e=await c();t(t=>[...t,"maintenanceQueue -> ".concat(e.length," vehicles due")])}
// ...
"admin"===c&&(0,n.jsx)(d,{})
```

`r.$`는 Next.js의 `createServerReference`이고 긴 16진수는 서버 액션의 ID다.

Admin Tools 버튼은 역할이 `admin`일때만 그려지는데, 버튼이 부르는 액션의 ID는 `operator`가 받는 JS에도 그대로 들어있다.

숨긴 곳이 화면뿐이라면 ID만 알아도 직접 부를수 있을 것 같다.

<br>

### Exploit

먼저 조회만 하는 `maintenanceQueue`를 `operator` 쿠키로 불러보니 결과가 돌아왔다.

서버가 역할을 확인하지 않는다.

같은 방법으로 `Next-Action` 헤더에 `rotateMasterKey`의 ID를 넣고 `/dashboard`로 POST를 보냈다.

인자가 없는 함수라서 본문은 `[]`이다.

![operator 쿠키로 rotateMasterKey 호출](img/01.png)

`masterKey`에 플래그가 들어있다.

대회에서 안내한 형식은 `BYPASS_CTF{...}`인데 이 문제는 응답에 나온 `bypass{...}` 그대로 통과했다.

flag is

***bypass{f1c7d2bb1aa2a930fc7bf031}***
