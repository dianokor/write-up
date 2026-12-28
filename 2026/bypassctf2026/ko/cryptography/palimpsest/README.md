# BYPASS CTF 2026-27 Quals - [Cryptography] PALIMPSEST

| 분야 | 점수 | 풀이 |
|---|---|---|
| Cryptography | 150 | 2026-12-27 22:37 KST |

### Description

> An old field cipher machine turned up in an archive, together with a stack of its traffic. The wiring diagram survived in full — but the page of the manual that described how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key.

<br>

### Analysis

첨부를 풀어보니 바퀴 10개짜리 기계의 배선(`machine.json`)과 기록 세 종류, 그리고 AES-GCM으로 잠긴 `flag.enc`가 들어있다.

`short_records.json`은 누를 때마다 창을 다 보여주는데 한 번 누를때 움직이는 바퀴들은 언제나 트리에서 이어진 한 경로였다.

바퀴를 움직인 뒤 창이 engage에 들면 부모로, 아니면 아직 안 지난 자식으로 가고 갈 곳이 없으면 멈춘다고 두니 누름 21번이 모두 설명되었다.

![전파 규칙으로 짧은 기록을 맞춘 결과](img/01.png)

처음 움직이는 바퀴, 방향(+1/-1), 자식이 둘일때 고르는 법이 남았다.

`samples.json`에는 단어 끝 창만 있어서 시작 바퀴는 정하지 않고 다음 암호문 글자가 맞는 가지만 남기며 누름별 창을 복원했다.

방향은 바퀴마다 숨은 상태로, 모두 +1로 시작하고 경로 두 번째 바퀴부터 새 창이 앞 바퀴의 새 창보다 작으면 뒤집힌다.

자식은 뒤집기까지 끝낸 방향이 +1이면 번호가 작은 쪽, -1이면 큰 쪽으로 가고, 고른 자식을 이미 지나왔으면 다른 자식으로 넘어가지 않고 거기서 멈춘다.

시작 바퀴만 정하지 않고 돌리니 짧은 기록 14개와 메시지 7개가 모두 통과했고 합쳐서 누름 359번 중 329번은 시작 바퀴까지 하나로 정해졌다.

<br>

### 삽질

시작 바퀴는 창으로 정해질것 같아서 창의 선형식, 바퀴마다 창에 값을 매겨 더하는 식, 점수를 매겨 1등을 고르는 순위 방식을 대보았지만 전부 모순이었다.

루트에서 창과 방향을 보고 내려가는 방식은 충돌 수가 시작 바퀴를 무작위로 섞은 것과 차이가 없었다.

직전 경로의 시작과 끝, 뒤집힌 횟수 같은 이력까지 선형식에 넣어도 안 맞았다.

바퀴 6 하나만 움직인 누름 22번을 모아 다음 시작 바퀴와의 차이를 세어보니 `[3, 2, 1, 3, 6, 2, 1, 1, 1, 2]`로 0~9가 다 나왔다. 음?

창 하나가 한 칸 바뀐것뿐이니 누를 때마다 바뀌는 다른 입력이 끼어있을것 같아서 직전 누름의 정보와 이번 글자를 둘씩 묶어 충돌을 세어보았다.

<br>

### Exploit

(이번 평문 `P`, 직전 누름이 멈춘 바퀴의 지금 창 `w[pe]`) 쌍에서만 충돌이 0이었다.

![두 특징 쌍의 충돌 수](img/03.png)

`start = (P + w[pe]) % 10`이고 더할때 mod 26을 하지 않는다.

아까 이력을 넣은 선형식에는 직전에 멈춘 바퀴의 번호만 있었고 그 바퀴의 창을 골라 넣은 적은 없었다.

시작 바퀴가 하나로 정해진 첫 누름 17개에 공통으로 맞는 기준 바퀴는 7뿐이었다.

![306건 일치와 첫 누름 기준 바퀴](img/04.png)

복호할때는 글자를 먼저 풀어 `P`를 얻은 다음 바퀴를 돌리면 된다.

코드에서 `E`, `PAR`, `CH`는 machine.json의 engage, parent, children이고 `A`는 글자를 0~25로, `S`는 그 반대로 바꾼다.

`F`는 final.json, `nonce`, `ct`, `tag`는 flag.enc의 base64를 푼 값이다.

```python
class Machine:
    def __init__(s,start):
        s.w=list(start);s.d=[1]*10;s.last=7          # 숨은 방향은 모두 +1, 처음 기준 바퀴는 7
    def step(s,p):
        x=(p+s.w[s.last])%10                         # 시작 바퀴 = (평문 + 직전에 멈춘 바퀴의 창) % 10
        path=[];prev=None
        while True:
            s.w[x]=(s.w[x]+s.d[x])%26;path.append(x)
            if prev is not None and s.w[x]<s.w[prev]: s.d[x]=-s.d[x]   # 앞 바퀴의 새 창보다 작으면 방향 뒤집기
            if s.w[x] in E[x]: n=PAR[x]                                   # engage면 부모로
            elif CH[x]: n=CH[x][0] if s.d[x]>0 else CH[x][-1]           # 아니면 방향에 따라 첫째/마지막 자식
            else: n=-1
            if n<0 or n in path: break
            prev=x;x=n
        s.last=path[-1];return path
    def decrypt(s,c):
        p=dec(c,s.w);s.step(p);return p             # dec: letter_path를 거꾸로 wiring_inverse로 지나기

m=Machine(F['start_windows']);pt=S(m.decrypt(c) for c in A(F['ciphertext']));endw=','.join(map(str,m.w))
key=hashlib.sha256(b'PALIMPSEST-v1|'+pt.encode()+b'|'+endw.encode()).digest()
flag=AES.new(key,AES.MODE_GCM,nonce=nonce).decrypt_and_verify(ct,tag)
```

![모든 기록 재현과 플래그](img/05.png)

flag is

***BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}***

