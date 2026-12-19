# Lab 3 — `sample2.exe`

**Module 4 · Chapter 3 lab · Indirect syscalls · Static only**

> ⚠️ Detonation sandbox rules apply. Static work on `xavm`. If you run it at
> all, `wvvm` only, snapshot first. See `BENIGN_PAYLOAD.md` in the module's `Assets/Docs/` (instructor copy).

---

## Brief

`sample2.exe` performs the same end behaviour as `sample1.exe`
— five NT calls, allocate, copy, flip, thread — but its manufacturer claims an
EDR that caught C2 did not blink at this one.

Your chapter-2 YARA rule returns **nothing** on this file. That is the point.

**Your job:**

1. Prove it is an indirect-syscall loader and say why the YARA rule missed it.
2. Recover the two runtime values the trampoline depends on.
3. Recover the flag statically.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | How many times does the `0F 05` pair appear in this image? | one number | 15 | ⭐ |
| 2 | Which hex pair encodes `mov r10, rcx` in this binary? | hex pair | 15 | ⭐⭐ |
| 3 | Which module holds the borrowed `syscall` instruction? | one name | 25 | ⭐⭐ |
| 4 | Which global does the per-call setter update — SSN or gadget? | one word | 15 | ⭐⭐ |
| 5 | Which single program does the payload launch? | one word | 10 | ⭐ |
| 6 | What is the flag? | `CTF{...}` | 20 | ⭐⭐⭐ |

**Total: 100 points.** Answers 1–5 are one word (or one number/hex pair).

> **Marking is on the answer word only.** The "justify it" line after each task
> is not a second answer — it is how you show you derived it rather than guessed.

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module4/Sample2
ls -l          # sample2.exe + CHALLENGE.md only - no source
mkdir -p ~/triage/lab3 && cd ~/triage/lab3
cp /home/LocalAdmin/Desktop/samples/Module4/Sample2/sample2.exe .
sha256sum sample2.exe | tee baseline.txt
```

Run your Chapter 2 rule first — **expect silence**, and understand why:

```bash
yara ~/triage/lab2/sample1.yar sample2.exe
# (no output — correct, and it is evidence, not a failure)
```

---

## Task 1 — The missing instruction (15 pts)

**Question:** The Chapter 2 YARA rule keys on a `0F 05` byte pair. How many
times does that pair appear in **this** image?

**Answer with:** one number — `0`, `1`, `2`, …

```bash
python3 -c "d=open('sample2.exe','rb').read(); \
print('0f05:', d.count(bytes.fromhex('0f05')))"
yara ~/triage/lab2/sample1.yar sample2.exe   # silent - and that is the point
```

**Justify it:** if the answer is zero, where does this binary's syscall
instruction come from at runtime? One sentence, and name the module.

---

## Task 2 — The trampoline encoding (15 pts)

**Question:** The trampoline begins with `mov r10, rcx`. Which byte pair encodes
it in **this** binary?

**Answer with:** a hex pair, e.g. `4C 8B`

> ⚠️ `ntdll` uses `4C 8B D1` for the same instruction. GNU-as does not. If you
> answer from the `ntdll` form you will conclude there is no trampoline here.

```bash
python3 - <<'EOF'
d = open('sample2.exe','rb').read()
for n,h in [("4c8bd1","MS/ntdll form"),("4989ca","GNU-as form")]:
    print(f"{d.count(bytes.fromhex(n)):4d}  {h}")
EOF
```

**Justify it:** say which assembler produced this binary and how you know.

---

## Task 3 — What the gadget is (25 pts)

**Question:** The loader does not *contain* a `syscall` instruction — it
borrows one, and stores its address in the `.data` global the trampoline jumps
through. Which **module** does that borrowed instruction live in?

**Answer with:** one name, e.g. `xxxxx.dll`

Trace it: the trampoline does `jmp qword ptr [rip+X]`. Follow where that global
is written at startup, and what the writer was scanning.

**Justify it:** in one sentence, why does the technique need the instruction to
live in that module rather than in the loader's own memory? What detection
heuristic does that defeat?

---

## Task 4 — The shared state (15 pts)

**Question:** The trampoline is *one* function shared by five different NT
calls, so the SSN and the gadget address are **mutable globals**. Between two
`RunSyscall` calls, the loader therefore calls a small setter. Which *piece of
data* does that setter update — the syscall number, or the gadget address?

**Answer with:** one word — `ssn` or `gadget`

> The setter is stripped, so there is no name to read. Find it by shape: it is
> a short function that takes two arguments and writes them to two `.data`
> globals. Look at what the trampoline reads (`mov eax,[…]` and `jmp […]`) and
> trace back where those two globals are filled.

**Justify it:** state what would happen if the loader forgot one call — which
of the two globals would be stale, and what the kernel would then do with the
wrong value.

---

## Task 5 — The payload's effect (10 pts)

**Question:** Which single program does the embedded payload launch?

**Answer with:** one word — the program name, without the file extension

```bash
strings -n 6 sample2.exe | grep -iE '\.exe'
```

**Justify it:** note whether the payload contains any networking capability, and
what that tells you about this sample's risk.

---

## Task 6 — The flag (20 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

Masked the same way as Lab 2, but with a **different key**. Same two facts:

1. the masked blob is in `.rdata`
2. the 8-byte key is a `movabs` immediate in the unmask loop

```bash
x86_64-w64-mingw32-objdump -d -M intel sample2.exe | grep -i movabs
```

```python
key  = 0x????????????????     # from the movabs
blob = bytes.fromhex("...")   # from .rdata
print(bytes(b ^ ((key >> (8*(i % 8))) & 0xFF) for i, b in enumerate(blob)))
```

**Justify it:** show your decoder. `CTF{` in the output confirms you have the
key byte order right.

---

## Task 7 (bonus, no points) — Dynamic confirmation

On `wvvm`, break on the trampoline's `jmp [rip+X]`. Single-step. Where is RIP
after the step? It should be **inside `ntdll.dll`**.

Then do the same on `sample1.exe` at a patched stub. RIP will be in
your heap buffer — outside every loaded module.

**That difference is the entire point of Chapter 3.** Do not skip this if you
have access to `wvvm`; it is the only way the abstract distinction becomes real.

---

## Submission

```
lab3/
├── baseline.txt
└── ANSWERS.md
```

`ANSWERS.md` — answer word first, then your one-or-two sentence justification:

```
1. 0           - no 0F 05 in image; syscall borrowed from ntdll at runtime
2. 49 89 CA    - GNU-as 64-bit form, not ntdll's 4C 8B D1
3. ntdll.dll   - gadget is a 0F 05 inside ntdll; RIP looks legitimate
4. ssn         - setter refreshes both; a stale SSN dispatches the wrong syscall
5. calc        - payload is windows/x64/exec CMD=calc.exe, no network code
6. CTF{...}    - key from movabs, XOR blob little-endian
```
