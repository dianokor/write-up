# BYPASS CTF 2026-27 Quals - [Hardware] The Last Witness

| 분야 | 점수 | 풀이 |
|---|---|---|
| Hardware | 250 | 2026-12-27 02:10 KST |

### Description

> Twenty years after the outbreak, a recorder recovered from a sealed FEDRA research station still holds its final testimony. Its battered 8051 controller has outlasted its creators. Recover the last surviving record.
>
> **Flag format:** `BYPASS_CTF{sha256_digest}`

<br>

### Analysis

압축을 풀어보니 ROM 덤프 `reader.bin`과 로직 캡처 2개, ROM 리더 배선을 잰 `continuity.csv`, 코드 바이트 10개를 잰 `code-probe.csv`가 들어 있다.

`submission.txt`에는 마지막 세대의 완전한 측정 그룹만 모아 SHA-256을 구하라고 적혀있다.

ROM은 주소선과 데이터선이 섞여있다.

`continuity.csv`의 빈칸을 순열로 채우고 코드 바이트 10개와 맞춰보니 A12~A14 순서만 다른 6가지가 남았다.

![ROM 배선 복원](img/01.png)

남은 6가지는 4KB 뱅크의 순서만 다르므로 일단 디스어셈블해보았다.

녹음할 때는 16바이트 레코드 64개를 `0x3000`부터 돌려쓰고, ADC 값은 직전 값과의 차이를 S-box로 인코딩한다.

재생할 때는 I2C로 읽은 키 매트릭스 값으로 주소를 섞고, 메모리 3바이트를 XOR해서 9비트 UART로 내보낸다.

그렇다면 캡처에서 프레임을 모아 GF(2) 연립방정식으로 풀면 메모리가 나올것 같다.

프레임 하나에서 방정식 64개가 나온다.

```python
# tab: 펌웨어의 계수표(p는 읽을 자리), k: I2C로 읽은 키 8바이트, n: 캡처 번호, idx: 프레임 번호, f: 프레임
for j in range(8):
    acc=[0]*8
    for t in range(3):
        c0,c1,c2,c3,c4,c5=tab[p:p+6];p+=6
        A=(((c0*idx+c1)&255)^k[c2])+rotl(k[c3],4)&0x7f
        acc=[x^y for x,y in zip(acc,rolm(rd(n,0x3000+A*8+c4),(c5+idx)&7))]
    for i in range(8): eq.append((acc[i]|(RHS if f[5+j]>>i&1 else 0),(n,idx,j,i)))
```

`rd`는 그 주소의 바이트를 변수 8개로 바꾸고, `rotl`은 바이트를, `rolm`은 변수 8개를 회전시킨다.

`RHS`는 상수항 비트다.

<br>

### 삽질

비트 폭을 고정하고 UART를 읽으니 정상 프레임이 캡처별로 52개, 57개뿐이었다.

확인해보니 첫 캡처의 비트 폭이 4.87us에서 5.78us까지 늘어난다.

문자마다 폭을 다시 맞추니 두 캡처 모두 94개가 CRC16을 통과했다.

방정식을 세웠더니 이번에는 어느 뱅크로 풀어도 모순이 1,800개 가까이 나왔다. 음?

번호가 같고 내용이 다른데 CRC16은 맞는 프레임이 캡처마다 7쌍 있었다.

![중복 프레임](img/03.png)

중복된 번호를 빼고 풀어보니 뱅크 하나에서만 모순이 0이 되었다.

중복 프레임도 `bad`가 0인 쪽이 진짜임을 알수 있었다.

![모순 0](img/04.png)

메모리를 구한 뒤에는 레코드의 CRC8이 전부 틀렸다.

코드를 다시 보니 CRC8 계산(`LCALL 0480`)이 S-box 인코딩보다 먼저 돈다.

디코딩한 값으로 검사해야한다.

![CRC8이 먼저 도는 코드](img/02.png)

<br>

### Exploit

12바이트는 펌웨어가 두 주소씩 `m[a] ^ rl(m[b])`로 묶어 보내서 방정식만으로는 구해지지 않는다.

CRC8과 이 12바이트의 합이 든 `D2` 프레임을 같이 걸었더니 해가 하나만 남았다.

세대는 `fe`, `ff`, `00` 순서로 넘어가므로 `00`이 마지막이다.

시리얼 `fff8`부터 `0017`까지 4그룹이 완전하고, `0018`부터는 3개뿐이라 뺐다.

```python
# inv: S-box 역표, ser: 시리얼, e: 인코딩된 8바이트, prev: 직전 표본(키프레임이면 0)
def dec(ser, e, prev):
    out = []
    for ch in range(4):
        r4 = 0x11 * ch
        e0, e1 = e[2*ch:2*ch+2]
        t = (inv[e0] - r4) & 255
        cy = (t + r4) >> 8
        lo = (t - ser) & 255
        hi = ((inv[e1] - r4 - cy) & 255) ^ e0 ^ (ser >> 8)
        out.append((prev[ch] + (hi << 8 | lo)) & 0xffff)
    return out

# ... 메모리 복원, 레코드마다 CRC8 확인
# rows: 완전한 그룹의 [serial, ADC0, ADC1, ADC2, ADC3, T1] 32줄
out = b''.join(struct.pack('<6H', *row) for row in rows)
print('BYPASS_CTF{%s}' % hashlib.sha256(out).hexdigest())
```

![플래그가 나온 실행](img/06.png)

flag is

***BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}***
