# Sherlock'd 2026 Quals - [Forensics] The Withdrawn Enclosure

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| Forensics | 50 | 2026-12-20 14:12 KST |

### Description

> In 1893, registrar Thomas Ellery catalogued Lot 417 as "A Stone of Uncertain Water." He was made to change the title the same day. He struck it through and wrote "Pale Stone, Unidentified" above it. He sealed a private note "under the lot's title as first entered."
> In 1901 the lot resurfaced as Lot 52, marked withdrawn, and the note was detached. The archive kept the digital file; it just never got re-saved properly.

<br>

### Analysis

PDF 한 개를 받았다. "제대로 다시 저장되지 않았다"는 말에서 증분 업데이트를 의심했다. 증분 저장된 PDF는 예전 리비전의 객체가 파일 안에 그대로 남는다.

실제로 리비전이 4개였고, 첫 리비전에만 첨부 파일 enclosure_417.zip(obj 8)이 있었다. 뒤 리비전에서는 첨부가 빠져 있다.

<br>

### Solve

객체를 정규식으로 훑어 스트림을 전부 풀어 저장했다.

```python
# 간략화
for m in re.finditer(rb'(\d+) 0 obj', d):
    end = d.find(b'endobj', m.end())
    body = d[m.end():end]
    si = body.find(b'stream')
    if si < 0: continue
    L = int(re.search(rb'/Length (\d+)', body[:si]).group(1))
    p = m.end() + si + 6
    p += 2 if d[p:p+2] == b'\r\n' else 1
    raw = d[p:p + L]
    try: data = zlib.decompress(raw)
    except Exception: data = raw
```

꺼낸 ZIP은 AES-256으로 잠겨 있고 코멘트가 "sealed under the lot's first title"였다. 설명에 나온 첫 제목을 그대로 넣자 pyzipper로 enclosure.txt가 풀렸다. 다른 리비전의 텍스트에는 플래그 모양 문자열이 없었다.

<br>

### Flag

```
sherlockdgdg{struck_from_the_record_not_the_file}
```
