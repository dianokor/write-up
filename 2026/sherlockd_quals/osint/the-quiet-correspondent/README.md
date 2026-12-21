# Sherlock'd 2026 Quals - [OSINT] The Quiet Correspondent

| 분야 | 점수(최종) | 풀이 |
|---|---|---|
| OSINT | 100 | 2026-12-20 15:32 KST |

### Description

> Recover the four statements. Each yields one word. Assemble them in the order they were filed and apply C.'s private typeface.
> First lead: he kept a public workbench where every change is signed and every draft is kept in branches.
> The last room is kept at the lodge. A cat named Mr Matchie keeps the counter, and he opens the last room for a treat.

<br>

### Analysis

osint.zip에는 README.md와 같은 내용의 instructions.pdf만 있었다. 출제용 가상 인물 "C."의 흔적을 웹에서 모아 진술 네 개를 각각 한 단어로 풀고, 마지막 방에서 단어 두 개를 더 받는 구조다. 페르소나 계정은 GitHub, X, YouTube에 같은 날(2026-09-19) 만들어져 있어서 진짜 단서와 잡음을 구분하는 기준이 됐다.

<br>

### Solve

1. 진술 I. "public workbench"는 GitHub다. `quiet-correspondent/case-file-1919` README의 숫자 22-5-12-12-21-13을 A1Z26으로 읽으면 VELLUM이다.
2. 진술 II. README가 가리킨 X 계정 `lensman_ii`의 고정 트윗 이미지에 취소선 단어 Quiet Unsent Ink Letters Lies가 있다. 첫 글자를 모으면 QUILL이다.
3. 진술 III. "Mr Matchie" 문구를 검색하다 YouTube `@wire-room-1919`의 14초 영상에 닿았다. 700Hz 단음 모스이고 단위는 120ms였다. `.--. .... --- ... .--. .... --- .-.`은 PHOSPHOR다.
4. 진술 IV. 같은 영상 설명에 암호문 MIJRVM과 규칙이 있다. 키는 첫 지하철이 강 밑을 지난 곳의 이름(crossing)이고 A=0, 뒤로 걷는다. 링크된 rooms.gdgrvce.club/the-crossing/ 파노라마가 Tower Bridge였다. 키 TOWERB를 빼면 TUNNEL이다.

```python
def vig(c, k, sign=-1):
    """A=0 Vigenere. sign=-1 walks back (cipher - key)"""
    k, out, i = letters(k), [], 0
    for ch in c.upper():
        if ch.isalpha():
            out.append(A[(A.index(ch) + sign * A.index(k[i % len(k)])) % 26]); i += 1
        else:
            out.append(ch)
    return "".join(out)
# vig("MIJRVM", "TOWERB") -> TUNNEL
```

Tower Subway에서 따온 TOWERS를 넣으면 TUNNEU라는 엉뚱한 단어가 나온다. 파노라마가 Tower Bridge라서 TOWERB로 바꾸니 TUNNEL이 됐고, 나중에 산 힌트 1("The plate on the wall outranks the number over the door")도 이 해석과 맞았다. 힌트 2는 서체 규칙이었다. 진술 네 단어에만 E→3, I→1, O→0, T→7을 적용하고 전부 소문자로 밑줄로 잇는다.

lodge는 대회 공식 Discord에 나중에 추가된 Mr Matchie 봇이었다. `/verify`에 영상 설명에 나온 key `treat time`을 넣자 마지막 방 페이지로 안내했고, 거기 양식에 진술 네 개를 넣으니 "THE LAST ROOM" 시트 PDF를 줬다. 다섯째 단어는 "read it from the sheet's own edge"라고만 돼 있고 페이지 안에는 없다. 가장자리를 파일 이름으로 읽은 것 같음. 시트 파일 이름 `l3v3l`을 그대로 썼다. 여섯째는 그 단어를 Atbash한 뒤 22칸 민다. l은 o를 거쳐 k, v는 e를 거쳐 a가 되고 숫자는 그대로라 `k3a3k`다.

#### 삽질

lensman 스레드가 말한 공개 플레이리스트(song-shelf)는 끝까지 못 찾았다. 원래 경로는 그쪽이었던 것 같음. 시트를 받기 전에 다섯째, 여섯째 단어를 추측으로 8번 넣었다가 모두 틀렸다.

<br>

### Flag

```
sherlockd{v3llum_qu1ll_ph0sph0r_7unn3l_l3v3l_k3a3k}gdg
```
