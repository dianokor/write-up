# BYPASS CTF 2026-27 Quals - [Miscellaneous] Winter Protocol

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 200 | 2026-12-27 14:21 KST |

### Description

> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.

<br>

### Analysis

텍스트 파일 하나를 준다.

첫 줄은 JSON이고 나머지는 `번호|base85` 꼴의 암호문 55줄이다.

![첨부 첫 줄](img/01.png)

JSON 안에 푸는 규격이 그대로 적혀있다.

첫 열쇠는 57층짜리 경로 문제의 답이고 그 뒤로는 앞 기록의 답이 다음 기록의 열쇠가 된다.

55번째가 플래그다.

경로 문제는 남은 예산을 상태로 둔 DP로 풀었다.

![디스패치 DP](img/02.png)

이 값으로 1번을 열어보니 퍼즐 두개가 나왔다.

기록마다 규격과 답 표기가 글로 적혀있다.

![26번 기록의 미로 퍼즐](img/03.png)

<br>

### 삽질

3번의 Factory Interlock은 순서를 전부 재귀로 돌렸더니 2분이 넘어도 끝나지 않았다.

상태(작업별 진행, 작업과 기계가 비는 시각)를 기억해두게 바꾸니 3초에 끝났다.

<br>

### Exploit

4번까지는 기록마다 스크립트를 따로짜서 열었다.

퍼즐이 모두 108개라 5번부터는 제목으로 풀이 함수를 찾아 돌리는 틀을 만들었다.

같은 출제자의 다른 문제에서 만든 풀이를 옮겨오고 없는유형이 나오면 멈춰서 규격을 보여주게 했다.

`answer_sha256`이 있으면 그것으로, 없으면 다음 기록의 zlib이 풀리는지로 답을 확인했다.

아래는 줄여 적은 코드다.

```python
def dec(seq, prev):
    c = C[seq]                      # base85를 푼 암호문
    k = hashlib.shake_256(b'WP' + struct.pack('>I', seq) + prev).digest(len(c))
    return zlib.decompress(bytes(a ^ b for a, b in zip(c, k)))

prev = dispatch()                   # 경로 DP의 답
for seq in range(1, 56):
    p = dec(seq, prev)
    if seq == 55:
        print(p.decode()); break
    cases = json.loads(p)['cases']  # 퍼즐 두 개
    prev = '\n'.join(S[r['record']](r) for r in cases).encode()  # S: 제목별 풀이 함수. 답 후보가 여럿이면 다음 기록이 열리는 것을 쓴다
```

새로 짠것 중 미로는 위치, 열쇠, 문, 스위치, 시각 mod 5를 상태로 두고 시간순으로 훑었다.

거짓 관측이 섞인 퍼즐은 몇 개만 뽑아 식을 풀고 규격에 적힌 거짓 개수와 맞는 해를 골랐다.

처음부터 다시 돌려도 26초만에 끝까지열린다.

![플래그가 나온 실행](img/04.png)

flag is

***BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}***
