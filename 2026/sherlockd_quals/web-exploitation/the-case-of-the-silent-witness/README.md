# Sherlock'd 2026 Quals - [Web Exploitation] The Case of the Silent Witness

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Web Exploitation | 100 | 2026-12-20 22:11 KST |

### Description

> Sherlock recovered an authentication service belonging to an abandoned investigation system. According to the records, Case #7319 contains classified evidence, but accessing it requires a verification token. [...]
>
> There doesn't appear to be any obvious difference between a wrong token and a token that is almost correct. But Sherlock noticed something strange about the service. Not everything about a response is contained in its response body.

<br>

### Analysis

`/`는 정적 페이지이고 쓸 만한 건 `POST /api/verify`(JSON `{"token": "..."}`) 하나다. token이 없으면 400, 틀리면 403 `{"status":"denied"}`. 헤더도 본문도 늘 같고 쿠키도 없다.

설명대로 본문 밖을 봤더니 응답 시간이 달랐다. 기본 RTT가 약 133ms인데 첫 글자가 맞으면 약 355ms가 걸렸다. 한 글자씩 비교하면서 맞을 때마다 sleep을 거는 구조인 듯(맞은 글자 하나당 약 +200ms).

<br>

### Solve

위치마다 `prefix + "\x01"`로 기준 시간을 재고, 문자 집합을 돌다가 기준보다 120ms 넘게 느린 글자가 나오면 두 번 더 재서 확정했다. 서버 부담을 줄이려고 요청은 순차로, 사이에 0.1초씩 쉬었다.

```python
base = sorted(req(prefix + "\x01")[0] for _ in range(3))[1]
while True:
    for c in CS:
        d, r = req(prefix + c)
        if d > base + 0.12:
            d2, _ = req(prefix + c); d3, _ = req(prefix + c)
            if min(d2, d3) > base + 0.12:
                found = c; nb = min(d, d2, d3); break
    prefix += found
    base = nb          # 간략화 (재시도, 로그, 종료 조건 생략)
```

6글자 토큰(`<redacted>`)이 나왔고 `/api/verify`가 200 `{"status":"authenticated"}`를 줬다. 그런데 verify는 쿠키를 주지 않는다. 같은 토큰으로 `POST /api/session`을 부르니 그제야 쿠키가 붙었고, 그 쿠키로 `GET /api/evidence`를 읽었다.

```
{"case":"7319","evidence":"The witness was moved at 23:41.","flag":"sherlockdgdg{...}"}
```

<br>

### Flag

```
sherlockdgdg{s1l3nce_sp34ks_1n_m1ll1s3c0nds}
```
