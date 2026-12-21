# Sherlock'd 2026 Quals - [OSINT] The Reichenbach Heist

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 75 | 2026-12-20 22:13 KST |

### Description

> A Stradivarius vanished from the Lalbagh Glass House before it could go to auction. Lestrade has a perimeter camera frame and three suspects who say they were elsewhere.
>
> Start with the case dossier (https://sherlockd.gdgrvce.club/reichenbach/). Follow the evidence to the final dispatch and submit one flag in the format **sherlockd{...}gdg**.

<br>

### Analysis

dossier에 할 일이 정리돼 있었다.

- Exhibit A: 2026-09-22, Lalbagh(12.9502N 77.5846E)에서 높이 8.5m 마스트의 그림자가 6.3m, 그림자 방위 72°. 가장 가까운 정수 UTC 시를 구한다.
- 용의자 셋의 알리바이 게시물: Marlowe(시드니 Barangaroo, 2:47 PM), Julian Vance(벵갈루루, 2:32 PM), Maya Thorne(Bangalore Palace, 2:28 PM).
- `/reichenbach-checkpoint`에 시각과 성을 내면 dispatch가 나오고, 플래그는 `sherlockd{해독문_성_UTC시}gdg`를 leet(a->4, e->3, i->1, o->0)으로 쓴 것.

<br>

### Solve

태양 위치를 계산하니 09:00 UTC(IST 14:30)에서 고도 53.6°, 그림자 방위 72.3°, 그림자 길이 6.26m로 딱 맞았다. 시는 `09`.

알리바이 중 Marlowe의 시드니 사진은 "맑음"인데, 게시 시각 2:47 PM IST는 시드니 현지 19:17 AEST로 이미 해가 진 뒤다. 거짓 알리바이다.

Marlowe 쪽을 더 팠다. 아바타 이미지 EXIF의 Artist가 `v.marlowe_1889`, Copyright가 `https://sherlockd.gdgrvce.club/marlowe/`였다. 거기 `robots.txt`가 `/marlowe/drops/`를 막고 있었고, 그 안에 글리프 암호 "The Reichenbach Dispatch"가 있었다. 페이지의 가림 표시가 editions 저장소를 가리켰고, 키 시트는 그 저장소의 첫 커밋(`dc77902`)에 남아 있었다. 다음 커밋에서 가려진 것이다. 해독문 `THE STRADIVARIUS IS MINE`은 페이지 주석에 평문으로 그대로 있었다.

checkpoint에 `09`, `Marlowe`를 내니 "The evidence agrees"가 나왔다. 해독문, 성, 시를 leet으로 이어 붙였다.

<br>

### Flag

```
sherlockd{th3_str4d1v4r1us_1s_m1n3_m4rl0w3_09}gdg
```
