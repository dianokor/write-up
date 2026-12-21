# Sherlock'd 2026 Quals - [Cryptography] The Peppercorn Permutation

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Cryptography | 50 | 2026-12-20 17:53 KST |

### Description

> [...] Her stock-book was written in a private mark-alphabet and run through the tally lamp, a counting machine her father built from a church clock's wheel-train. [...] All that survives is a clerk's fair copy of the ledger, the maker's directions for the lamp, a journal leaf that contradicts them, and a newspaper clipping of the auction.
>
> The lamp still stands in the counting-house [...] and it answers anyone who sets a card before it. Recover the ward.

<br>

### Analysis

`crypto.zip` 안에 장부 사본(띠 5개 x 81자), 램프 매뉴얼, 매뉴얼과 말이 다른 저널 한 장, 경매 기사가 있다. 알파벳은 `A-Z a-z 0-9 { } _ -` 66자다.

램프는 `https://lamp.gdgrvce.club` 오라클이다. `POST /session`으로 sid를 받고 `POST /press`에 카드를 내면 66칸짜리 `lamp` 문자열이 돌아온다. 카드는 선반 11개 x (표시 6개 + 합 mod 66 검사칸)이다. Python 기본 User-Agent는 403이 나서 `curl/8.5.0`으로 바꿨다.

<br>

### Solve

1. 선반 11개의 표시를 전부 같은 글자 s로 채운 카드(검사칸은 `6s mod 66`)를 내면 `K[i] == s`인 칸만 켜진다. 글자를 바꿔 가며 65번, 처음 한 번까지 66번 눌러 바퀴 키 K(66자, 순열은 아님)를 다 읽었다.
2. 장부 띠 I~V는 열 키 A7 B2 C9 D4 E6의 열 전치다. 키가 작은 순서대로 B, D, E, A, C 열이라 그 자리에 돌려놓고 A~E를 가로로 읽었다.
3. 매뉴얼 공식을 적힌 그대로 적용했다.

```python
A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789{}_-"
def decrypt(ct, K):
    out, prev = [], 0
    for j, ch in enumerate(ct):
        idx = (j % 66 + j // 66 + prev) % 66
        p = (A.index(ch) - A.index(K[idx])) % 66
        out.append(p)
        prev = p                      # 직전 평문 글자가 다음 바퀴 위치에 더해진다
    return "".join(A[x] for x in out)
```

평문은 `page_9_waste_book_of_lusk_and_daughters_...`로 시작해 `..._read_across_ward_sherlockdgdg{...}--`로 끝났다. `/attest`에 ward를 한 번 내서 `{"proof":"sealed"}`도 확인했다.

#### 삽질

저널은 바퀴가 한 바퀴마다 거꾸로 돈다고 한다. 이를 `j // 66`을 빼는 것으로 읽어 적용하면 첫 바퀴(66자)가 지나면서 글자가 깨진다. 평문에도 "he turned the wheel backwards and the ward went into smoke"라고 적혀 있다. 저널이 미끼다.

<br>

### Flag

```
sherlockdgdg{qu1nc3_4nd_5cumb1e_117}
```
