# Solver for stckwzrd. Needs bytecode.bin and target.bin dumped with GDB (see README).
target = open("target.bin", "rb").read()
code   = open("bytecode.bin", "rb").read()

def ror8(x, n):
    n &= 7
    return ((x >> n) | (x << (8 - n))) & 0xff

# per-block constants, read straight from the bytecode
# (no typing: every block is 18 bytes long and starts at offset 4)
A = [code[4 + 18*i + 7] for i in range(16)]   # ADDI operand
R = [code[4 + 18*i + 9] for i in range(16)]   # ROL operand

k = 0x5a       # starting mem[0x80], from the setup
serial = []

for i in range(16):
    t = target[i]
    # undo, in reverse order:
    x = t ^ 0x9e    # undo XORI 0x9e
    x = ror8(x, R[i])    # undo ROL R[i]
    x = (x - A[i]) & 0xff    # undo ADDI A[i] (mod 256)
    c = x ^ k    # undo XOR with the running key
    serial.append(c)
    k = (c + t) & 0xff   # new key: c + v, where v == target[i]

print(bytes(serial))
