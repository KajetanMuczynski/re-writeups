# stckwzrd

**Source:** [crackmes.one – stckwzrd by Reiika](https://crackmes.one/crackme/6acdbcb9ace07d1c3fbc4bb1)  
**Platform:** Linux x86-64  
**Difficulty:** 3/6  
**Techniques:** custom stack-based VM, silent anti-debug (`ptrace`), SIMD-decoded bytecode  
**Tools:** Ghidra, GDB + GEF, readelf, strings, Python

> Prose edited with AI from my own notes. `disasm.py` was written with AI from my opcode table.
> The analysis, opcode table and solution approach are my own.

## TL;DR

The binary implements a small stack-based virtual machine. A 0x125-byte bytecode program is
decoded at startup, reads the 16-character serial, transforms each character with a chained
running key and compares it against a hard-coded 16-byte target. A `ptrace` anti-debug check
silently changes the starting key under a debugger, so every check fails without any warning.
I dumped the decoded bytecode with GDB, wrote a disassembler for the VM, derived the per-character
equation and inverted it in a Python solver.

## Recon

- `readelf`: non-PIE (addresses in Ghidra match GDB), stripped, only `libc.so.6` needed.
- Imports: `fgets`, `strlen`, `strcspn`, `puts`, `printf`, `ptrace`. There's no `strcmp`/`memcmp`,
  so the comparison is custom. `ptrace` in a password checker is a strong anti-debug hint.
- Strings: the prompt `serial>`, a `(wrong length)` message, and "stack"-themed success/failure
  messages ("the stack unwinds cleanly. ACCESS GRANTED.").

## Static analysis

### Finding main
The binary is stripped, so I found `main` from the entry point (the first argument passed to
`__libc_start_main`).

### Anti-debug
```c
lVar40 = ptrace(PTRACE_TRACEME,0,0,0);
local_138[1] = 0;
if (lVar40 != -1) {
  local_138[1] = 0x5a;
}
```
`local_138` turns out to be the VM's bytecode, and byte 1 is the operand of the very first
instruction (`PUSH 0x5a`), the starting value of the running key. Under a debugger `ptrace`
returns -1, the key becomes `0` instead of `0x5a`, and every check silently fails, with no exit
and no warning. The program behaves "normally" while giving wrong results.

### Bytecode decoding (SIMD)
A compiler-vectorised loop decodes 288 (0x120) bytes from `DAT_00402140` into `local_138`,
16 bytes per iteration. Ghidra renders the SSE code as hundreds of lines of `auVar` lane shuffling.
After the loop, 5 more bytes are appended (`0f 06 10 80 fe`) and the 16-byte target is written
into `local_388`. I skipped decoding this loop statically and dumped its result with GDB instead.

Excerpt of what Ghidra produced (the full loop is ~190 lines):

```c
  do {
    pbVar42 = pbVar41 + 0x10;
    iVar82 = auVar68._0_4_;
    iVar85 = auVar68._4_4_;
    ...
    auVar32._2_8_ = auVar70._8_8_;
    auVar32._0_2_ = uVar83;
    auVar32._10_6_ = 0;
    auVar69._0_12_ = SUB1612(auVar32 << 0x30,4);
    ...
    *pbVar47 = ((uVar1 != 0) * (uVar1 < 0x100) * auVar80[0] - (0xff < uVar1)) * 'm' + 0x3bU ^
               *pbVar41;
    pbVar47[1] = ((uVar2 != 0) * (uVar2 < 0x100) * auVar80[2] - (0xff < uVar2)) * 'm' + 0x3bU ^
                 bVar36;
    ...  /* 14 more lines like this */
    pbVar41 = pbVar42;
    pbVar47 = pbVar47 + 0x10;
  } while (pbVar42 != &DAT_00402260);
```

### Input
```c
fgets(local_388 + 0x50, 0x100, stdin);
input[strcspn(input, "\r\n")] = '\0';
if (strlen(input) == 0x10) { ... }
```
The serial must be exactly 16 characters.

### The VM
`local_388` is used as three separate regions, so I created a struct and retyped it:

| offset | field | size |
|---|---|---|
| 0x00 | `target` | 16 bytes |
| 0x10 | `stack` | 64 bytes |
| 0x50 | `input` | 256 bytes |

Total 0x150, which exactly matches the gap to the next stack variable. After the retype, the
interpreter became readable: a `pc` indexing the bytecode, a stack pointer bounded to 64 entries,
a separate 256-byte memory, a sticky fail flag, and a `switch` dispatching on the opcode byte.
The loop ends on `0xfe`; the run succeeds only if the fail flag was never set.

The same case (`0x01`, PUSH) before and after the retype and renaming:

```c
// before (reconstructed; original Ghidra variable names may differ slightly)
case 1:
  if (0x3f < (int)uVar48) goto switchD_0040132d_caseD_12;
  lVar40 = (long)(int)uVar48;
  iVar51 = iVar51 + 2;
  uVar48 = uVar48 + 1;
  local_388[lVar40 + 0x10] = local_138[iVar63];
  break;

// after
case 1:
  if (0x3f < (int)stack_pointer) goto switchD_0040132d_fail;
  old_sp = (long)(int)stack_pointer;
  counter = counter + 2;
  stack_pointer = stack_pointer + 1;
  vm_mem.stack[old_sp] = local_138[operand_pos];
  break;
```

### Opcode table
All arithmetic is mod 256. "len" is the instruction length in the bytecode.

| op | mnemonic | effect | len |
|---|---|---|---|
| 01 n | PUSH n | push constant n | 2 |
| 02 | POP | discard top | 1 |
| 03 | DUP | duplicate top | 1 |
| 04 | SWAP | swap top two | 1 |
| 05 n | PUSHIN n | push input[n] | 2 |
| 06 | ADD | pop b, pop a, push a+b | 1 |
| 07 | SUB | pop b, pop a, push a-b | 1 |
| 08 | XOR | pop b, pop a, push a^b | 1 |
| 09 | MUL | pop b, pop a, push a*b | 1 |
| 0a | AND | pop b, pop a, push a&b | 1 |
| 0b | OR | pop b, pop a, push a\|b | 1 |
| 0c n | ROL n | rotate top left by n&7 | 2 |
| 0d n | ROR n | rotate top right by n&7 | 2 |
| 0e n | SHL n | shift top left by n&0x1f | 2 |
| 0f n | SHR n | shift top right by n&0x1f | 2 |
| 10 n | STORE n | pop x, mem[n] = x | 2 |
| 11 n | LOAD n | push mem[n] | 2 |
| 12 | – | invalid (fail) | – |
| 13 n | CHECK n | pop x, fail if x != target[n] | 2 |
| 14 | – | invalid (fail) | – |
| 15 n | ADDI n | pop x, push x+n | 2 |
| 16 n | XORI n | pop x, push x^n | 2 |
| 17 n | MULI n | pop x, push x*n | 2 |
| fe | HALT | stop, then final verdict | 1 |

`0x00` and anything above `0x17` (except `0xfe`) also fail.

## Dynamic analysis

Run in an isolated VM. To get the decoded bytecode and the target, two breakpoints were enough:

```
gef➤ break *0x4010d7      # right after call ptrace
gef➤ break *0x401256      # after the bytecode and target are fully written
gef➤ run
gef➤ set $rax = 0         # pretend ptrace succeeded (no debugger)
gef➤ continue
gef➤ dump binary memory bytecode.bin $rsp+0x260 $rsp+0x260+0x125
gef➤ dump binary memory target.bin   $rsp+0x10  $rsp+0x10+0x10
```

The offsets come from the instruction bytes. `local_138[0x124] = 0xfe` compiles to
`c6 84 24 84 03 00 00 fe`, i.e. `mov byte [rsp+0x384], 0xfe` (displacement `84 03 00 00`,
little-endian). So `local_138 = rsp + 0x384 - 0x124 = rsp + 0x260`. The target is written by
`movaps [rsp+0x10], xmm0`, so `local_388 = rsp + 0x10`.

Sanity check: the bytecode dump ends with `0f 06 10 80 fe`, and the target starts with
`48 f3 e0 d2`, matching the decompiler.

## Solution

### Disassembly
With the opcode table, [`disasm.py`](disasm.py) turns the dump into a listing. After a 2-instruction
setup, the same block repeats 16 times, once per character; only the `ADDI` and `ROL` operands change:

```
0000: 01 5a     PUSH    0x5a
0002: 10 80     STORE   mem[0x80]
0004: 05 00     PUSHIN  input[0]
0006: 03        DUP
0007: 11 80     LOAD    mem[0x80]
0009: 08        XOR
000a: 15 62     ADDI    0x62
000c: 0c 01     ROL     1
000e: 16 9e     XORI    0x9e
0010: 03        DUP
0011: 13 00     CHECK   target[0]
0013: 06        ADD
0014: 10 80     STORE   mem[0x80]
...
0124: fe        HALT
```

### One block, traced
With `c = input[i]` and `k = mem[0x80]` (the running key, starting at `0x5a`):

```
PUSHIN input[i]   [c]
DUP               [c, c]
LOAD mem[0x80]    [c, c, k]
XOR               [c, c^k]
ADDI A            [c, (c^k)+A]
ROL R             [c, rol((c^k)+A, R)]
XORI 0x9e         [c, v]            v = rol((c^k)+A, R) ^ 0x9e
DUP               [c, v, v]
CHECK target[i]   [c, v]            v must equal target[i]
ADD               [c+v]
STORE mem[0x80]   []                k' = c + v
```

So each character must satisfy:

```
rol((c ^ k) + A, R) ^ 0x9e == target[i]
k' = (c + target[i]) mod 256
```

The key is chained: each character depends on the previous one, so the characters are solved in
order. Note that `ROL 8` appears in some blocks; since the amount is `n & 7`, it's a no-op.

### Solver
Each operation is reversible (XOR by XOR, ROL by ROR, ADD by SUB mod 256), so the equation is
inverted step by step in reverse order:

```python
target = open("target.bin", "rb").read()
code   = open("bytecode.bin", "rb").read()

def ror8(x, n):
    n &= 7
    return ((x >> n) | (x << (8 - n))) & 0xff

A = [code[4 + 18*i + 7] for i in range(16)]   # ADDI operand per block
R = [code[4 + 18*i + 9] for i in range(16)]   # ROL operand per block

k = 0x5a
serial = []
for i in range(16):
    t = target[i]
    x = t ^ 0x9e
    x = ror8(x, R[i])
    x = (x - A[i]) & 0xff
    c = x ^ k
    serial.append(c)
    k = (c + t) & 0xff

print(bytes(serial))
```

<details>
<summary>Result (spoiler)</summary>

```
$ ./stckwzrd
  stckwzrd :: the stack wizard guards this gate
  serial> The solver prints out the 16-character serial
  the stack unwinds cleanly. ACCESS GRANTED.
```
</details>

## What tripped me up

- The SIMD decode loop was unreadable in Ghidra. I got stuck there before switching to a GDB dump.
- I renamed variables far too late. The interpreter only became readable after renaming `pc`/`sp`
  and retyping `local_388` as a struct.
- At the start it was hard to tell what each variable was and how to name it properly.
- I first read the cases line by line, which was confusing. Tracking the stack before/after with
  concrete values made each opcode obvious, and I learned to ignore the repeated bounds checks.
- Reading the per-block equation correctly took a few attempts.
