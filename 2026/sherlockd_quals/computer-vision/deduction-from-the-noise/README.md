# Sherlock'd 2026 Quals - [Computer Vision] Deduction From the Noise

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Computer Vision | 50 | 2026-12-20 14:12 KST |

### Description

> The Yard's surveillance camera caught the culprit's calling card on the wall of 221B, but the sensor was failing, and every exposure came back drowned in static.
> One photograph tells you nothing. Holmes never trusted a single observation.

<br>

### Analysis

1024x160 회색조 노이즈 프레임 100장을 받았다. 한 장만 보면 정말 잡음뿐이다.

"한 번의 관찰은 믿지 않는다"는 문장이 그대로 힌트였다. 같은 장면을 여러 번 찍었으니 평균을 내면 잡음은 상쇄되고 글자만 남을 것 같았음. 먼저 프레임끼리 어긋났는지 위상상관으로 확인했는데 모든 프레임의 이동량이 0이었다. 이미 정렬돼 있었다.

<br>

### Solve

정렬이 필요 없으니 그냥 평균을 내고 1~99 퍼센타일로 늘려 저장했다.

```python
# 간략화
a = np.stack([np.asarray(Image.open(f), dtype=np.float64) for f in fs])

def save(img, name):
    lo, hi = np.percentile(img, [1, 99])
    out = np.clip((img - lo) / (hi - lo + 1e-9) * 255, 0, 255).astype(np.uint8)
    Image.fromarray(out).resize((img.shape[1], img.shape[0] * 2)).save(name)

save(a.mean(0), 'mean.png')
save(np.median(a, 0), 'median.png')
```

mean.png에 플래그 글자가 바로 떠올랐다. 헷갈린 건 `l`과 `1`, `0`과 `O` 정도였다. h0lm3s의 l은 sherlock의 l과 같은 글리프(윗부분이 평평한 세리프)였고, 0은 안쪽에 점이 있는 글꼴이라 숫자로 확정했다.

<br>

### Flag

```
sherlockdgdg{s33_wh4t_h0lm3s_s33s}
```
