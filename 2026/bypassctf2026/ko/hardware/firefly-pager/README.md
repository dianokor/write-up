# BYPASS CTF 2026-27 Quals - [Hardware] firefly pager

| 분야 | 점수 | 풀이 |
|---|---|---|
| Hardware | 150 | 2026-12-27 18:08 KST |

### Description

> One routine inside produces the device's one-time code. Another routine, sitting right next to it and just as polished, produces nothing that is ever sent anywhere -- but it looks exactly like the real thing if you stop reading too early.
>
> Find the code that is actually reached from reset, not the code that merely compiles.
>
> *Target:* `handout/firefly_pager.bin` -- a raw ARM Cortex-M0 (Thumb) firmware image, no OS, no symbols. Load address `0x0`. If you emulate: the device "sends" its output by writing one byte at a time to address `0x40000000`.

<br>

### Analysis

417바이트짜리 펌웨어다.

벡터 테이블을 보니 SP는 `0x20004000`, reset은 `0x9`이고 `0x8`에서 바로 `0xf8`을 부른다.

![디스어셈블](img/01.png)

`0xf8`에서는 `0x78`과 `0x98`을 연달아 부른다. 음?

둘다 reset에서 실행된다.

그래서 결과가 어디로 가는지를 확인해보았다.

`0x78`은 결과를 `sp+4`에 쓰는데 그 뒤로 읽는곳이 없다.

`0x98`이 `sp+0x20`에 만든 키스트림은 `0x180`의 33바이트와 XOR되어 `0x40000000`으로 나간다.

<br>

### Exploit

reset 벡터부터 unicorn으로 그대로 실행하고 `0x40000000`에 쓰는 바이트만 모았다.

```python
fw = open(sys.argv[1], 'rb').read()
sp, reset = struct.unpack('<II', fw[:8])
# ...
uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
uc.mem_map(0, 0x1000); uc.mem_write(0, fw)
uc.mem_map((sp - 0x4000) & ~0xfff, 0x8000)
uc.mem_map(0x40000000, 0x1000)
uc.reg_write(UC_ARM_REG_SP, sp)
out, seen = bytearray(), set()
uc.hook_add(UC_HOOK_MEM_WRITE, lambda u, t, a, s, v, d: out.append(v & 0xff) if a == 0x40000000 else None)
def code(u, a, s, d):
    seen.add(a)
    if bytes(u.mem_read(a, 2)) == b'\x30\xbf': u.emu_stop()   # wfi
uc.hook_add(UC_HOOK_CODE, code)
try:
    uc.emu_start(reset | 1, 0, count=2_000_000)
except UcError as e:
    print('uc error', e, hex(uc.reg_read(UC_ARM_REG_PC)))
# ...
print('tx', len(out), out.hex()); print('tx ascii', bytes(out))
```

![플래그가 나온 실행](img/03.png)

<br>

### 삽질

에뮬레이터 없이 다시 계산해보았는데 처음에는 첫글자 `B` 뒤로 깨졌다.

quarter round 결과 16바이트를 통째로 쓴 것이 문제였다.

실제로는 워드마다 1바이트씩 뽑고 4바이트마다 라운드를 한번 더 돈다.

고쳐서 다시 돌려보니 `0x98`의 값이 에뮬레이션 결과와 같게 나왔다.

`0x78`의 값은 플래그처럼 생겼지만 전송되지 않는 미끼다.

![미끼와 진짜 값](img/02.png)

flag is

***BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}***
