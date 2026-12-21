# Sherlock'd 2026 Quals - [Computer Vision] The Photograph That Lies

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Computer Vision | 50 | 2026-12-20 15:16 KST |

### Description

> Two photographs were recovered from Sherlock Holmes' study. Inspector Lestrade insists that both photographs were taken at the same scene and contain the same evidence.
> Determine what evidence was changed between the two photographs. The altered evidence is the key to solving the case.

<br>

### Analysis

handout.zip에는 설명만 든 case.txt.docx와 evidence_A.png, evidence_B.png가 있었다. 둘 다 1536x1024 RGB다. docx에는 "3/3 attempts"라는 문구가 붙어 있었다.

tEXt 청크는 5개(Case=221B, Camera, Lens=50mm, Exposure, Investigator=S. Holmes)이고 Exposure만 A=1/47, B=1/48로 달랐다.

픽셀 차분은 의미가 없었다. 1572864 픽셀 중 1572470개가 다르다. 두 장은 같은 방을 다른 시점에서 따로 렌더링한 그림이고, SIFT 정합도 책등 글자 말고는 맞는 곳이 없었다.

<br>

### Solve

스테고 쪽은 전부 음성이었다. zsteg, 채널과 비트 조합별 순차 LSB, A^B, FFT, OpenStego와 Stegosuite 후보 키 대입, 블라인드 워터마크 검사까지 봤지만 숨은 문자열은 없었다.

그래서 물체 단위 비교로 바꿨다. 눈으로 본 차이는 이렇다.

- A에만 있음: 회중시계(10:10 근처), 돋보기, 지도, 흉상
- B에만 있음: 신문 "The London Chronicle", 앞쪽 의자, 러그
- 양쪽에 있지만 내용이 다름: 편지

후보가 많아서 객관적인 기준이 필요했다. COCO 검출 모델 3개로 두 장의 클래스 집합을 비교했다.

```python
# 간략화
for mn in ['yolov8n.pt', 'yolov8x.pt', 'yolo11x.pt']:
    m = YOLO(mn)
    for conf in (0.25, 0.1):
        for name, p in (('A', pa), ('B', pb)):
            r = m.predict(p, conf=conf, imgsz=1536, verbose=False)[0]
            print(mn, conf, name, Counter(r.names[int(c)] for c in r.boxes.cls))
```

세 모델 모두에서 A에만 일관되게 나온 클래스는 `clock` 하나였다. 나머지 차이는 모델마다 바뀌는 오검출이었다. 바뀐 증거는 회중시계로 정했고, 표기는 물체 이름을 하나씩 넣어 맞췄다. pocketwatch 다음에 넣은 `watch`가 정답이었다.

#### 삽질

회중시계로 좁히기 전에 pocket_watch, newspaper, letter, exposure, Exposure를 넣었다가 모두 틀렸다. docx의 "3/3 attempts"는 실제 제한이 아니라 화면 문구를 옮겨 둔 것이었던 것 같음.

<br>

### Flag

```
sherlockdgdg{watch}
```
