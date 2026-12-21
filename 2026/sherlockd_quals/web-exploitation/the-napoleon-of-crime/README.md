# Sherlock'd 2026 Quals - [Web Exploitation] The Napoleon of Crime

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Web Exploitation | 474 | 2026-12-20 23:02 KST |

### Description

> The Metropolitan Police Service's retired Dossier portal is still answering, and somewhere behind it is the ledger that closes the case.
> Start at the Dossier: https://dossier.gdgrvce.club/

<br>

### Analysis

Dossier 포털은 가입할 때 `department`를 직접 고를 수 있어서 JSON 필드 하나로 `admin` 계정이 생긴다. 이 계정으로 숨은 SSO 호스트에서 로그인하면 형식이 다른 JWT가 나오고, 숨은 원장 탐색기가 그 토큰을 받아 준다. 챗봇이 흘린 트랜잭션 해시로 지갑 메모를 찾고, 메모로 Moriarty의 호스트를 열고, 해시로 이름 붙은 숨은 파일(CTFd 플러그인이 팀별로 열어 줌)에서 플래그를 얻었다.

Dossier는 Next.js 16 App Router 앱이고 응답마다 `x-middleware-rewrite: /dossier`가 붙는다. `POST /api/register`가 주는 `session` 쿠키는 HS256 JWT(`{user:{id,username,department},iat,exp}`)이고 서명 검증은 제대로 한다. 포털 챗봇 LANTERN(`POST /api/assistant`, 응답 `{reply, fumbled}`)은 게스트에게 답하지 않는다. HTML 주석의 `?admin=true`, "backup creds", JS 주석의 가짜 플래그, `robots.txt` 경로는 다 미끼였다.

진짜 버그는 가입 핸들러가 JSON 본문의 `department`를 그대로 JWT에 넣는 것이었다. `forensics`, `admin` 다 통했고, forensics 계정이면 LANTERN이 답을 한다.

<br>

### Solve

#### 1. LANTERN

LANTERN은 사건 파일 10개를 퍼지 검색한다. 0100번에는 마지막 트랜잭션 해시가 아카이브 안에 있다고, 0097번 제목은 "The Reichenbach Cipher"라고 적혀 있다. 이야기 속 명사를 하나씩 보내 보니 `Reichenbach`만 매번 `fumbled:true`를 냈다.

```text
A: {"reply":"... Take this before I close again:\n\n
   MHhkNGY5ZTFjMmI4YTczMDE2ZmU1MDI5YzM3NDU4OTFhNmJkMGUyZjdjODQ5NjFkM2E1YjIwZTdmOGM5MDQxMjM1
   ...","fumbled":true}
```

base64를 풀면 트랜잭션 해시 `0xd4f9e1c2b8a73016fe5029c3745891a6bd0e2f7c84961d3a5b20e7f8c9041235`다.

#### 2. 숨은 호스트

확인한 공개 체인 20여 개 어디에도 이 해시가 없어서 체인이 문제 안에 있는 것 같았음. 404 뒤 레이아웃은 자신을 "secure services gateway"라 부르고, 번들에 Dossier가 안 쓰는 터미널 스타일 클래스가 있었다. 테마 이름 30개쯤을 DNS로만 확인해 `vault.gdgrvce.club`을 찾았다. `/`는 뭘 보내도 `notFound()`였지만 CSS에 `.vault-search-bar`, `.memo-box.memo-real`이 있어서 없는 게 아니라 잠긴 페이지인 듯. 나중에 `auth.gdgrvce.club`("Yard-Auth SSO", "Session tokens issued here are honoured by connected Yard services")이 나오면서 vault의 404가 인증 관문이라는 게 확인됐다.

#### 3. Host마다 다른 로그인 토큰

auth의 `/account`에서 `admin`을 고르면 "not assignable through self-service"로 거부된다. 우회는 API였다. middleware가 `/api`를 건너뛰어 같은 API가 모든 호스트에서 돌고, `/api/login`은 호출된 Host에 따라 다른 토큰을 준다. Dossier에서 `"department":"admin"`으로 만든 계정으로 `auth.gdgrvce.club/api/login`에 로그인하면 Yard-Auth 토큰(`{username, department, isStaff:true, iat}`)이 나오고 department는 그대로 `admin`이다. vault는 이 토큰에 admin일 때만 200 "Threadneedle Ledger Explorer"를 보여 줬다. forensics 계정이나 포털 형식 토큰은 404였다. 쿠키가 host-only라 `session` 쿠키는 손으로 옮겨 붙였다.

#### 4. 지갑 메모와 spider

유출된 트랜잭션의 수신자는 "Napoleon Final Disbursement Wallet"이고, `memo-box memo-real` 메모에 "Access the web via spider.gdgrvce.club / Pass: `<redacted>`"가 있었다. spider 호스트에 Yard-Auth admin 쿠키로 들어가 `/unlock`에 패스프레이즈를 넣으면 `spider_unlocked` 쿠키가 생기고, 페이지에 주석이 숨어 있다.

```text
TODO(ops): exported files follow ledger_<sha256(txhash)[:16]>.txt
```

`/archive` 목록에는 없는 파일이라 해시 표기별로 이름을 계산했다.

```python
# ledgername.py (간략화)
h = "0xd4f9e1c2b8a73016fe5029c3745891a6bd0e2f7c84961d3a5b20e7f8c9041235"
forms = {"str_0x_lower": h.encode(), "str_no0x": h[2:].encode(),
         "str_0x_upper": ("0x" + h[2:].upper()).encode(), "raw32bytes": bytes.fromhex(h[2:])}
for k, v in forms.items():
    print(f"{k:15s} ledger_{hashlib.sha256(v).hexdigest()[:16]}.txt")
```

탐색기에 찍힌 66자 소문자 문자열 그대로인 `ledger_7476ad3a4180c44f.txt`가 존재했다. 내용은 "This file is sealed until the Registrar assigns it to your case."뿐이었다.

#### 5. Registrar

봉인 페이지의 링크는 CTF 플랫폼의 `/plugins/napoleon/start?next=...`였다. CTFd 로그인이 필요해 로그인된 브라우저로 한 번 열었고, `napoleon_team` 쿠키(`Domain=.gdgrvce.club`)가 생겼다. Yard-Auth admin, `spider_unlocked`, `napoleon_team`을 함께 보내자 파일이 열렸다.

```text
Closure Seal ................. BASKERVILLE-221B-SEAL-f828
Registrar's endorsement: sherlockdgdg{th3_n4p0l30n_0f_cr1m3_BASKERVILLE-221B-SEAL-f828}
```

#### 삽질

포털 JWT 위조(`alg:none`, `kid`, 약한 secret 660여 개)는 다 실패했고, department를 마음대로 정할 수 있으니 애초에 필요 없었다. `Vault`, `Tier 0` 같은 부서명 쿠키를 vault에 보낸 것도 전부 404였다. vault는 포털 토큰 형식 자체를 안 받는다. `/account`에 `approved=1`, `department[]=admin` 같은 값을 넣어도 guest로 떨어졌다.

<br>

### Flag

```
sherlockdgdg{th3_n4p0l30n_0f_cr1m3_BASKERVILLE-221B-SEAL-f828}
```
