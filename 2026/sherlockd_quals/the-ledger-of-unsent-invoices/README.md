# Sherlock'd 2026 Quals - [Web Exploitation] The Ledger of Unsent Invoices

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Web Exploitation | 100 | 2026-12-20 15:37 KST |

### Description

> The Cinderhall Claims Bureau closed its doors years ago, but its portal still answers. One claim was never paid out: an invoice whose margin note is sealed in the night vault.
>
> **Target:** https://claims.gdgrvce.club
>
> [...] Roles, seals, and an audit that only runs at night.

<br>

### Analysis

가입하면 `warrant` 쿠키를 준다. 형식은 `b64url(정렬된 JSON).b64url(32바이트 서명)`이고 JSON에는 `badge, clearance, exp, nonce, uid`가 들어 있다. 처음 clearance는 1이고 `/vault`는 401 `INSPECTOR CLEARANCE REQUIRED`였다.

필드를 하나씩 바꿔 보니 서명은 `uid, badge, exp`만 덮고 `clearance`는 덮지 않았다.

<br>

### Solve

1. clearance를 3으로 바꾸고 서명은 그대로 뒀다. `/vault`가 403 `VAULT LOCKED, night audit incomplete for this bearer.`로 바뀌고, 메뉴에 `/claims/search`와 `/mirror`가 생겼다.
2. `/claims/search?q=`는 `LIKE '%q%'`에 그대로 들어가는 SQLite SQLi다. `UNION SELECT`는 막혀 있었지만 `UNION VALUES`는 통했다.

```
q='                                         -> 400 {"error":"archive index corrupted"}
q=x' UNION VALUES((SELECT ...),('t'),('s'))--   -> 첫 칸에 스칼라 서브쿼리 결과가 찍힌다
```

테이블은 `users, claims, config` 세 개였고, `config`에서 `audit_key`(값은 `<redacted>`), `audit_path=/internal/night-audit`, `audit_port=5001`이 나왔다.

3. `/mirror`는 `http://archive.cinderhall.invalid`로 시작하는 URL만 가져온다. URL userinfo 자리에 그 문자열을 넣고 호스트를 루프백으로 바꾸면 내부 5001 포트로 간다.

```
url=http://archive.cinderhall.invalid@<loopback>:5001/internal/night-audit?key=<redacted>&uid=<내 uid>
-> NIGHT AUDIT ACCEPTED uid=<내 uid>
```

4. `/vault`가 열렸다. `sherlockd{1nv01ce_0f_C1nd3r5}`(gdg 접미사 없음)와 키 `WK-<redacted>`, 그리고 "장부 마지막 줄은 Bureau 창구에 있다"며 `https://bureau.gdgrvce.club`을 알려 줬다.
5. 창구 양식은 team, password, key 세 칸이다. 운영진이 다시 배포한 뒤 key 칸 옆에 `<!-- Flag format: sherlockd{<vault words>_<mark>}gdg -->` 주석이 생겼다. 운영진 안내대로 CTFd 팀 이름과 팀 비밀번호, vault 키를 넣으니 dossier에 `The mark: wright`가 찍혔다.

vault 문구 뒤에 mark를 붙이면 플래그다.

#### 삽질

처음엔 창구에 claims 포털 계정을 넣었는데, 첫 요청부터 429 `The window is closed to you.`(약 22시간 뒤 재개)가 떴다. 모든 팀이 한 제한을 같이 쓰는 듯해서 운영진에 문의했고, 초기화 뒤 안내를 받아 풀었다.

<br>

### Flag

```
sherlockd{1nv01ce_0f_C1nd3r5_wright}gdg
```
