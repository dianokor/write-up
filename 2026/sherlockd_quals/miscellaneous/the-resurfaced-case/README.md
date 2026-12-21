# Sherlock'd 2026 Quals - [Miscellaneous] The Resurfaced Case

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Miscellaneous | 75 | 2026-12-20 14:23 KST |

### Description

> Dr John H Watson's trainee identity remains registered in the Scotland Yard personnel gateway, but his legacy access phrase was not included in the recovered briefing.
> Recover Watson's trainee credentials using publicly available information, enter the personnel system, obtain sufficient clearance to access the internal archive, and determine the contents of the intercepted transmission.

<br>

### Analysis

포털(scotland-yard-ctf.vercel.app)과 사용자명 watson.trainee만 주어진다. 루트 HTML 주석에 "one who tends the world's code", "creature with eight arms" 같은 수수께끼가 있었다. Octocat, 곧 GitHub다. 거기서 `JHW-221B-public-casebook` 저장소를 찾았다.

공지 문구는 "records migration removed obsolete access material, but revision histories may persist"였다. 비밀번호가 현재 파일이 아니라 커밋 히스토리에 남았다는 말이다.

<br>

### Solve

1. 히스토리에서 지워진 접근 메모를 찾았다. 비밀번호는 "도로명 + 첫 배속 연도 + 전보 끝 문장부호"를 이어 붙이는 레시피였고, 저장소 문서에서 조각을 모아 로그인했다(`<redacted>`).
2. 프로필 화면은 displayName과 department만 고치지만 API는 clearance도 받았다. mass assignment로 VII 권한을 얻었다.
3. 아카이브 터미널은 틀린 명령에 60초 잠금이 걸린다. 정비 탭의 ROT13 스풀을 풀면 명령 형식이 나왔고, cabinet 값을 채워 실행했다.
4. 릴 주소 /media/reel-221b-1937.mp4는 YouTube 영상으로 302 리다이렉트된다. 증거 묶음의 문서들에서 watch=2, route=21, locker=37을 모아 02:21:37 시점으로 갔다. 그 프레임에 INTERCEPTED TRANSMISSION 카드와 RADIX-64 봉투가 있다.
5. 봉투를 base64 디코드하고 IRENEADLER로 반복 XOR했다. "THE WOMAN"은 별칭일 뿐 키가 아니었다.

```python
# 간략화
# 로그인 생략
s.patch(B + "/api/profile", json={"displayName": "Watson", "department": "Field", "clearance": 7})
s.post(B + "/api/archive/command", json={"command": "ARCHIVE RETRIEVE --CASE SY-221B --SEAL VII-R4"})

envelope = "OjogPCkuJychNS01PnktchsrcT96DXR7GnUoO3ErfA1xKHVxczE="
raw = base64.b64decode(envelope)
flag = bytes(b ^ b"IRENEADLER"[i % 10] for i, b in enumerate(raw)).decode("ascii")
```

<br>

### Flag

```
sherlockdgdg{7h3_g4m3_15_4lw4y5_4f007}
```
