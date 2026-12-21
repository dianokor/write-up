# Sherlock'd 2026 Quals - [Cryptography] The Valley of Fear

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Cryptography | 100 | 2026-12-20 17:52 KST |

### Description

> On opening the book, he found a note saying, "The clue to Moriarty's whereabouts is closer to home than you think, but are you capable of solving numerous mysteries and decoding messages to find it?
> Every instance of the appearance of Moriarty helps you get one step closer to the result."

<br>

### Analysis

Letter.docx와 180쪽짜리 The_Valley_of_Fear.pdf를 받았다.

PDF 본문에서 Moriarty는 16번 나오고, 그중 몇 곳 뒤에 괄호로 감싼 인코딩 문자열이 붙어 있다. 대부분 미끼다. 첫 등장 뒤 base64는 "The first instance is never the one!"로 시작하고, 20쪽의 Base58은 "So close! Almost there, but not this one ;)"이다.

docx는 "My dear Watson"으로 시작하는 편지인데 문장 중간중간에 `{1731723NFHDJS}` 같은 중괄호 조각이 끼어 있다.

<br>

### Solve

마지막 등장(179쪽) 뒤의 `(RVtX7iWp)`를 Base58로 풀면 `12 4 5`가 나온다.

```python
A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58(s):
    n = 0
    for c in s: n = n * 58 + A.index(c)
    return n.to_bytes((n.bit_length() + 7) // 8, 'big')
b58('RVtX7iWp')                  # b'12 4 5'
base64.a85decode('1,:RN')        # b'221B'
```

뒤의 4와 5를 docx의 4번째 `{`, 그 뒤 5글자로 읽었다. 4번째 중괄호는 `{1,:RNN87HDGDJEJDK }`이고 앞 5글자 `1,:RN`을 ASCII85로 풀면 `221B`다. 12가 무엇을 가리키는지는 확인하지 못했다.

<br>

### Flag

```
sherlockdgdg{221B}
```
