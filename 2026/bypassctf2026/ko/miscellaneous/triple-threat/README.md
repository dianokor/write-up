# BYPASS CTF 2026-27 Quals - [Miscellaneous] Triple Threat

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 100 | 2026-12-27 03:21 KST |

### Description

> Triple Threat — three arcade machines, one crown.
>
> Every game must be genuinely beaten  no shortcuts, nothing to inspect but your own skill.
>
> Flag format: BYPASS_CTF{...}

<br>

### Analysis

`games.isdf.tech`에 들어가니 게임 세 개가 보이고, 앞 게임을 깨야 다음 게임이 열린다.

페이지 코드를 보니 `/api/gauntlet/state`에서 `racing, ravi, rhythm, all, flag`를 받아온다.

플래그는 브라우저 코드에 없고 세 게임을 모두 깨야 서버가 보내준다.

<br>

### 1단계 Buggy Racing

출발선, 체크포인트, 결승선을 순서대로 지나면 되는 레이싱 게임이다.

그런데 코드에 이상한 부분이 보인다. 음?

```js
// 체크포인트 기록을 화면에 띄우는 부분
setTimeout(() => { iT({ bestCheckpoint: t && n ? t : e, checkpoint: 0 }) }, 3e3)

// 결승선을 지날 때
onFinish: () => {
  let { finished: n, start: r, checkpoint: i } = t();
  r && i && !n && (e({ finished: Math.max(Date.now() - r, 0) }), zw(`finish`))
}
```

결승은 `checkpoint` 값이 있어야 저장되는데, 이 값이 3초 뒤에 0으로 지워진다.

체크포인트에서 결승선까지 3초 안에 가기는 어려워 정상 주행으로는 완주가 저장되지 않을것 같다.

직접 달려보니 결승선을 넘었는데도 서버로 간 요청은 출발과 체크포인트뿐이고 시계는 계속 돌아갔다.

`finish` 요청을 만들어 보내는 것은 설명의 no shortcuts에 걸리므로 하지 않았다.

대신 콘솔에서 3초 타이머만 막고 다시 달렸다.

```js
const w = document.querySelector('iframe[src*="racing"]').contentWindow, o = w.setTimeout.bind(w);
w.setTimeout = (f, ms, ...a) => ms === 3000 ? 0 : o(f, ms, ...a);
```

이번에는 결승선을 넘자 완주 화면과 NEXT LEVEL이 떴다.

<br>

### 2단계 Ravi Follows

진짜 Ravi Kishan을 찾아 올바른 질문 하나를 해야한다.

처음에는 Ravi Kishan이 팟캐스트에서 받은 질문에서 따온 `Pehchaan ya paisa?`가 답일 것 같았다.

넣어보기 전에 `state.js`를 확인해보니 틀린 짐작이었다.

```js
case 'ask':return /neet/i.test(value||'')?'correct':'wrong';
```

질문에 `neet`가 들어있기만 하면 된다.

2단계부터는 운영진에게 AI가 자율로 진행해도 된다는 답을 받고 키 입력을 스크립트로 넣었다.

진짜 Ravi는 장면 파일에 `GuardKishan`이라는 이름으로 들어있어 위치를 바로 알 수 있었다.

추격자가 쓰는 길 자료로 경로를 계산해 걸어갔으나 벽에 막혔다. 어떻게 접근해야 하는가..

다시 확인해보니 시작점이 지하실이었다.

길 자료에는 지하가 빠져있어 1층에서 출발하는 길로 잘못 계산한것이다.

게임의 `physics.js`를 그대로 돌려 지하 계단으로 올라가는 길을 다시 찾고, 키 입력도 같은 코드로 미리 시험해보았다.

1층의 `GuardKishan` 앞에서 E를 누르고 `What do you think about the NEET paper leak?`를 입력하니 26.61초, 3000/3000으로 통과했다.

![2단계 완료 화면](img/ravi_complete.jpg)

<br>

### 3단계 Rhythm Master

음표는 서버가 주고, 칠 때마다 `/api/rhythm/hit`로 보낸 뒤 마지막에 `/api/rhythm/finish`로 확인받는다.

서버가 타격을 하나씩 받아 확인하니 곡을 끝까지 쳐야할 것 같다.

여기도 음표 시각에 맞춰 D/F/J/K 키 입력을 넣는 짧은 스크립트로 진행했다. 중요한 부분만 줄이면 다음과 같다.

```js
// 게임 창 안에서 실행. KEYS = ['d', 'f', 'j', 'k']
(function tick() {
  const now = audioCtx.currentTime - audioStartTime;
  for (const n of gameState.activeNotes)
    if (!n.hit && now >= n.time - .02)
      document.dispatchEvent(new KeyboardEvent('keydown', { key: KEYS[n.lane] }));
  requestAnimationFrame(tick);
})();
```

![3단계 진행 화면](img/rhythm_play.jpg)

게임에 들어있는 얼굴 사진은 가렸다.

탭이 가려지면 실패로 끝나므로 화면을 띄워둔 채 211초짜리 곡, 음표 334개를 완주했다.

<br>

### Flag

세 게임을 모두 깨니 게임 목록 페이지에 플래그가 나타났다.

![세 게임을 모두 깬 화면](img/flag.png)

브라우저 번역이 켜져있어 CLEARED가 "삭제됨"으로 보인다.

flag is

***BYPASS_CTF{thr33_g4m3s_0n3_cr0wn_15df}***
