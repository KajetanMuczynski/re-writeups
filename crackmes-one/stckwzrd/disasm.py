#!/usr/bin/env python3
"""Disassembler for the stckwzrd stack VM.

Usage: python3 disasm.py bytecode.bin
"""
import sys

# opcode: (mnemonic, length, operand kind)
# operand kinds: None, "imm" (constant), "input", "target", "mem", "bits"
OPS = {
    0x01: ("PUSH",   2, "imm"),     # push n
    0x02: ("POP",    1, None),      # discard top
    0x03: ("DUP",    1, None),      # duplicate top
    0x04: ("SWAP",   1, None),      # swap top two
    0x05: ("PUSHIN", 2, "input"),   # push input[n]
    0x06: ("ADD",    1, None),      # pop b, pop a, push a+b
    0x07: ("SUB",    1, None),      # pop b, pop a, push a-b
    0x08: ("XOR",    1, None),
    0x09: ("MUL",    1, None),
    0x0a: ("AND",    1, None),
    0x0b: ("OR",     1, None),
    0x0c: ("ROL",    2, "bits"),    # rotate left by n & 7
    0x0d: ("ROR",    2, "bits"),    # rotate right by n & 7
    0x0e: ("SHL",    2, "bits"),    # shift left by n & 0x1f
    0x0f: ("SHR",    2, "bits"),    # shift right by n & 0x1f
    0x10: ("STORE",  2, "mem"),     # pop x, mem[n] = x
    0x11: ("LOAD",   2, "mem"),     # push mem[n]
    0x13: ("CHECK",  2, "target"),  # pop x, fail if x != target[n]
    0x15: ("ADDI",   2, "imm"),     # pop x, push x + n
    0x16: ("XORI",   2, "imm"),     # pop x, push x ^ n
    0x17: ("MULI",   2, "imm"),     # pop x, push x * n
    0xfe: ("HALT",   1, None),
}


def fmt_operand(kind, n):
    if kind == "imm":
        return f"0x{n:02x}"
    if kind == "input":
        return f"input[{n}]"
    if kind == "target":
        return f"target[{n}]"
    if kind == "mem":
        return f"mem[0x{n:02x}]"
    if kind == "bits":
        return str(n)
    return ""


def main():
    code = open(sys.argv[1], "rb").read()
    pc = 0
    while pc < len(code):
        op = code[pc]
        if op not in OPS:
            print(f"{pc:04x}: {op:02x}        INVALID  <-- stop")
            break
        name, length, kind = OPS[op]
        raw = code[pc:pc + length]
        operand = fmt_operand(kind, raw[1]) if length == 2 else ""
        print(f"{pc:04x}: {raw.hex(' '):<8}  {name:<7} {operand}")
        if op == 0xfe:
            break
        pc += length
    else:
        print("(reached end of bytecode without HALT)")


if __name__ == "__main__":
    main()
