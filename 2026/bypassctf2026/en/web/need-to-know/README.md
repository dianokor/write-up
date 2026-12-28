# BYPASS CTF 2026-27 Quals - [Web] Need To Know

| Category | Points | Solved |
|---|---|---|
| Web | 250 | 2026-12-26 14:30 KST |

### Description

> A regional ops dashboard that a few teams use to keep tabs on fleet status day to day. The page itself is tidy -- a couple of stat tiles, nothing more. But browsers these days are handed a lot more than what actually gets drawn on screen, and not everyone who built this remembered that.
>
> Somewhere in what your browser already downloaded is a function this dashboard would rather you not call yourself.

<br>

### Analysis

Logging in with the trial account leads to `/dashboard`.

The role is `operator`, and the page has little more than three number tiles and a Log out button.

The description says the function is in something the browser already downloaded, so I opened the dashboard JS.

```javascript
// /_next/static/chunks/app/dashboard/page-072a1462d7823250.js
l=(0,r.$)("607f7769e56d192f55e330682d03024a29b94c9d"),i=(0,r.$)("7fb44debca576332c92361f2f1de62b7a91422f1"),c=(0,r.$)("83b3e16a42b36bd72d5c05c2b29946080843c8f9");
// ...
async function s(){let e=await l();t(t=>[...t,"rotateMasterKey -> ".concat(e.status,": ").concat(e.masterKey)])}
async function r(){let e=await c();t(t=>[...t,"maintenanceQueue -> ".concat(e.length," vehicles due")])}
// ...
"admin"===c&&(0,n.jsx)(d,{})
```

`r.$` is `createServerReference` from Next.js, and the long hex strings are server action IDs.

The Admin Tools buttons are drawn only when the role is `admin`, but the IDs of the actions they call are also in the JS that an `operator` receives.

If they are hidden only on the screen, knowing the ID is probably enough to call them directly.

<br>

### Exploit

First I called `maintenanceQueue`, which only reads data, with the `operator` cookie, and a result came back.

The server does not check the role.

In the same way, I put the ID of `rotateMasterKey` in the `Next-Action` header and sent a POST to `/dashboard`.

The function takes no arguments, so the body is `[]`.

![Calling rotateMasterKey with the operator cookie](img/01.png)

The flag is in `masterKey`.

The format announced by the contest is `BYPASS_CTF{...}`, but this challenge accepted `bypass{...}` exactly as it appeared in the response.

flag is

***bypass{f1c7d2bb1aa2a930fc7bf031}***
