# <Challenge name>

**Difficulty:** <easy / medium / hard>  
**Techniques:** <e.g. XOR encoding, control-flow flattening, custom VM>  
**Tools:** <Ghidra, GDB/GEF, ...>

## TL;DR
<2–3 sentences: what the check does and how you beat it.>

## Recon
```
$ file <binary>
$ checksec --file=<binary>
$ strings -n 6 <binary>
```
<What these told you and your first hypothesis.>

## Static analysis
<Decompiled snippets (cleaned up, renamed variables), what each part does.
Screenshot: ![](img/<name>.png)>

## Dynamic analysis
<GDB breakpoints, register/memory state that confirmed or broke your hypothesis.>

## Solution
<The key / patch. If you wrote a solver or keygen, include it:>
```python
# solve.py
```

## What tripped me up
<Wrong turns, what you'd do faster next time.>
