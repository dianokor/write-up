# BYPASS CTF 2026-27 Quals - [Miscellaneous] WLF Roll Call

| 분야 | 점수 | 풀이 |
|---|---|---|
| Miscellaneous | 150 | 2026-12-27 22:13 KST |

### Description

> The remains of a WLF settlement contain a fragmented roll call that was never completed. (중략) Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed.

<br>

### Analysis

CSV를 열어보니 `register` 줄에 규격이 그대로 적혀있다.

`district` 1쪽만 평문이고 `sealed` 35쪽은 암호문이다.

앞 쪽의 답을 JSON으로 적어 SHA256 한 값이 다음 쪽의 열쇠가 된다.

쪽마다 평문의 SHA256도 `digest`로 들어있어서, 답이 맞았는지 그자리에서 확인할 수 있다.

맨끝 쪽은 token이고 이것으로 뒤에 붙은 `archive_data`를 푼다.

![규격이 적힌 줄](img/01.png)

<br>

### Exploit

1쪽은 6x6 건물 시야 퍼즐이다.

풀어서 넣으니 2쪽이 열리고 digest도 맞았다.

```python
def canon(x): return json.dumps(x, separators=(',', ':'), ensure_ascii=True).encode()

def openp(n, res):                    # S[n]: n쪽의 nonce, ciphertext, digest
    s = S[n]; ct = bytes.fromhex(s['ciphertext']); no = bytes.fromhex(s['nonce'])
    k = hashlib.sha256(canon(res)).digest()
    ks = b''.join(hashlib.blake2b(no + struct.pack('>I', i), key=k, digest_size=32).digest()
                  for i in range(len(ct) // 32 + 1))
    p = bytes(a ^ b for a, b in zip(ct, ks))
    if hashlib.sha256(p).hexdigest() == s['digest']: return p
```

뒤로도 노노그램, 스도쿠, 지뢰찾기, 거울 반사 같은 퍼즐이 한쪽에 하나씩 나온다.

퍼즐마다 백트래킹이나 전수 대입 같은 함수를 하나씩 만들어 35개를 풀었다.

token을 SHA256 해서 archive를 풀었더니 크기와 해시가 규격과 같은 CSV가 또 나왔다. 음?

![token으로 archive를 연 실행](img/03.png)

이번에는 스도쿠를 풀고 `glyph`가 가리키는 칸의 숫자로 글자를 하나씩 고르면 `DISPATCH-401A2A1E...`가 된다.

이 값이 기록 19개의 첫 열쇠다.

여기서도 앞 기록의 답이 다음 기록의 열쇠가 된다.

```python
# gl: glyph를 번호순으로 늘어놓은 것 (행, 열, 글자표), g: 푼 스도쿠
# F[q]: q번 기록의 base64 조각, ans: 기록마다 구한 답
prev=''.join(s[g[r][c]-1] for _,(r,c,s) in gl)
for q in sorted(F):
    ct=base64.b64decode(''.join(F[q][p] for p in sorted(F[q])))
    ks=hashlib.shake_256(b'WC'+q.to_bytes(4,'big')+prev.encode()).digest(len(ct))
    x=zlib.decompress(bytes(a^b for a,b in zip(ct,ks))).decode()
    if q==max(F): print(q,x)
    else: prev=ans[q-1]
```

기록 18개의 퍼즐은 같은 대회의 다른 문제를 풀며 모아둔 풀이 함수로 차례로 풀었다.

19번째 기록이 플래그다.

아래는 구해둔 답을 넣어 기록 19개를 처음부터 다시 연 실행이다.

![구해둔 답으로 기록 19개를 연 실행](img/04.png)

flag is

***BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}***
