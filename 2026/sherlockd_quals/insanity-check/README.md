# Sherlock'd 2026 Quals - [OSINT] Insanity Check

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 50 | 2026-12-20 18:49 KST |

### Description

> Before he vanished, The Cipher left one letter in the drop that wasn't encrypted. Scotland Yard missed it because they assumed everything he wrote was a puzzle.
>
> Flag Format : sherlockd{}

<br>

### Analysis

첨부도 접속 정보도 없다. "The Cipher"와 "drop"은 Deadletter 문제 세계관이다. Deadletter 3단계에서 Discord 서버 Cipher's Laboratory 초대장이 나오는데, 그 서버가 drop인 것 같았음.

서버에 들어가 보면 보이는 건 입장 알림만 있는 `#general`과 암호 과제를 내는 봇 하나다. 다들 봇 쪽 암호만 붙잡고 있을 테니, "암호화되지 않은 편지"는 서버 어딘가에 그냥 평문으로 놓여 있을 것 같았음.

<br>

### Solve

서버 채널을 다시 훑다가 음성 채널 `General`을 찾았다. Discord 음성 채널에는 딸린 텍스트 채팅이 있는데, 거기에 메시지가 딱 하나 있었고 그게 플래그였다. 음성 채널에 접속할 필요는 없었다.

메시지 그대로, gdg 접미사 없이 넣어 정답 처리됐다.

#### 삽질

봇에게 받은 숫자, safehouse 이미지 비트평면, DNS TXT, 비슷한 이름의 GitHub 계정까지 뒤졌지만 다 헛수고였다. `{3347447927}`, `{p}`, `{o}`는 오답이었다. 대회 `/rules` 페이지의 숨은 주석도 여기 넣어 봤는데 오답이었고, 그 값은 같이 올라온 [sanity check](../sanity-check/)의 답이었다.

<br>

### Flag

```
sherlockd{th3_c1ph3r_l3ft_4_d34dl3tt3r}
```
