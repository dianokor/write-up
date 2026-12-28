# BYPASS CTF 2026-27 Quals - [Hardware] firefly pager

| Category | Points | Solved |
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

It is a 417-byte firmware.

The vector table shows that SP is `0x20004000` and reset is `0x9`, and `0x8` calls `0xf8` right away.

![Disassembly](img/01.png)

`0xf8` calls `0x78` and `0x98` one after the other. Hm?

Both of them run from reset.

So I checked where the results go.

`0x78` writes its result to `sp+4`, but nothing reads it after that.

The keystream that `0x98` makes at `sp+0x20` is XORed with the 33 bytes at `0x180` and goes out to `0x40000000`.

<br>

### Exploit

I ran it as it was from the reset vector with unicorn and collected only the bytes written to `0x40000000`.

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

![The run that printed the flag](img/03.png)

<br>

### Rabbit Hole

I calculated it again without an emulator, but at first everything after the first letter `B` was broken.

The problem was that I had used all 16 bytes of the quarter round result.

In fact it takes 1 byte from each word and runs the round once more every 4 bytes.

After the fix, the value from `0x98` came out the same as the emulation result.

The value from `0x78` looks like a flag, but it is a decoy that is never sent.

![The decoy and the real value](img/02.png)

flag is

***BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}***
