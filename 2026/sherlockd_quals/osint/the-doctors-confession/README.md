# Sherlock'd 2026 Quals - [OSINT] The Doctor's Confession

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 50 | 2026-12-20 16:19 KST |

### Description

> Watson came home late with his sleeve torn and his pride in pieces. All he would say was that he had taken a corner too fast where old walls squeeze the road, and found the barrier first.
>
> Holmes didn't look up. "Interesting, Watson. You aren't the first to say those words in that very spot."
>
> Flag Format : sherlockdgdg{xx.xxxx,yy.yyyy}

<br>

### Analysis

첨부 파일은 없다. "옛 성벽이 길을 좁히는 코너", "너무 빨리 들어가 방벽부터 닿음", "그 자리에서 그 말을 한 사람이 처음이 아니다"를 묶으면 2019 F1 아제르바이잔 GP 예선 Q2가 떠오른다. 바쿠 시가지 서킷 8번 코너(구시가 성벽 구간)에서 르클레르가 벽에 박고 무전으로 "I am stupid"라고 했고, 같은 예선에서 쿠비차도 같은 자리에 먼저 사고를 냈다.

장소는 금방 정했지만 좌표 소수 넷째 자리가 문제였다.

<br>

### Solve

8번 코너 꼭짓점(GeoJSON 트랙 선, OSM의 Aziz Aliyev 거리 굽은 점)은 위도 40.3687과 40.3688 경계에 걸쳐 있었다. 둘 다 넣어 봤는데 오답이었다. 코너 기하가 아니라 출제자가 찍은 "그 자리" 핀을 찾아야 하는 것 같았음.

팬들이 구글 지도에 등록한 장난 장소들을 뒤졌다. 결국 `I am stewpid`라는 팬 등록 장소(지금은 구글 지도에서 지워짐)를 업체 목록 사이트 cybo.com에서 찾았고, 거기 남은 좌표가 `40.36879, 49.83712`였다.

소수 넷째 자리로 반올림해 `40.3688,49.8371`을 냈고 정답이었다.

#### 삽질

8번 코너 꼭짓점, 성문(Qosa Qala), 위키 좌표, 다른 장난 핀('favourite wall' 등), 15번 코너, 영화 촬영지까지 40개 넘게 넣었다가 전부 틀렸다. 대회 측이 기준으로 삼은 건 지도 위 특정 핀이었던 것 같음.

<br>

### Flag

```
sherlockdgdg{40.3688,49.8371}
```
