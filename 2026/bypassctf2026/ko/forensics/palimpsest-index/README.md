# BYPASS CTF 2026-27 Quals - [Forensics] Palimpsest Index

| 분야 | 점수 | 풀이 |
|---|---|---|
| Forensics | 250 | 2026-12-27 14:19 KST |

### Description

> A recovered FEDRA archive holds the last surviving account of a quarantine zone's mysterious collapse.
>
> **Flag format:** `BYPASS_CTF{...}`

<br>

### Analysis

첫 섹터를 열어보니 `PALM2`와 함께 레코드 규격이 평문으로 적혀있다.

![첫 섹터에 적힌 규격](img/01.png)

`HIX2`는 해시 체인이고 `PLF2`는 매체 두개에 나뉘어 있는 16바이트 조각이다.

1339번 섹터에는 두번째 규격 `PLV4`가 있고 그 뒤로 암호화된 `PLX4` 스트림 61개가 이어진다.

규격에 따르면 앞 스트림의 답이 다음 스트림의 키가 되고 마지막 61번은 플래그다.

<br>

### 삽질

첫 스트림을 풀어놓고 머리와 파일 목록을 한번만 읽었더니 뒤에 데이터가 남는다. 음?

규격을 다시 보니 `repeat`라고 적혀있다.

스트림 하나에 퍼즐이 두개씩 들어있었다.

<br>

### Exploit

먼저 `HIX2`마다 해시가 맞는 `PLF2` 두 조각을 찾았다.

```python
# H = HIX2 (h[4] = prev, h[5] = sha256, h[6] = seq|tick|id|prev), P = PLF2 (a[3] = 조각)
# raw = 1이면 조각을 XOR 없이 그대로 넣어본다
base=hashlib.sha256(h[6]); prev=h[4]
for raw in (0,1):
    for a in P:
        fa=a[3] if raw else bytes(x^y for x,y in zip(a[3],prev))
        ba=base.copy(); ba.update(fa)
        for b in P:
            fb=b[3] if raw else bytes(x^y for x,y in zip(b[3],prev[16:]))
            c=ba.copy(); c.update(fb)
            if c.digest()==h[5]:
                pl=bytes(x^y for x,y in zip(a[3]+b[3],prev)); # ...
```

단마다 레코드가 5개씩이라 첫 섹터에 적힌 마지막 해시에서 `prev`를 거꾸로 따라갔다.

24단이 이어졌고 `D`로 시작하는 조각 세개를 모아 zlib로 풀었다.

![dispatch 문자열](img/02.png)

플래그는 아니고 이 값이 1번 스트림의 키다.

```python
# blob(q) = q번 스트림에서 CRC가 맞은 조각을 이은 것
# prev = 1번은 DISPATCH 문자열, 그다음부터는 바로 앞 스트림의 두 답을 줄바꿈으로 이은 것
b=blob(q)
ks=hashlib.shake_256(b'PI'+q.to_bytes(4,'big')+prev.encode()).digest(len(b))
zlib.decompress(bytes(x^y for x,y in zip(b,ks)))
```

![1번 스트림에 든 퍼즐](img/03.png)

이런 퍼즐을 120개 풀어야한다.

답이 틀리면 다음 zlib이 풀리지 않으니 그때그때 확인할 수 있었다.

오류가 섞인 연립식은 일부만 뽑아 푼 뒤 틀린 개수를 문제에 적힌 수와 비교했고, 경로나 배치 문제는 DP와 백트래킹으로 풀었다.

40번부터는 앞에서 본 유형이 숫자만 바뀌어 나와서 만들어둔 풀이를 다시 돌렸다.

60번까지 풀고 61번을 열어보니 플래그가 들어있다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}***
