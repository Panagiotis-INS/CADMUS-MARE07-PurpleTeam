# Lab 2 — `sample1.exe`

**Module 4 · Chapter 2 lab · Direct syscalls · Static only**

> ⚠️ **This is a detonation-sandbox exercise.** Do all static work on `xavm`.
> If you run it at all, run it on `wvvm` **after taking a snapshot**. Never on
> the analyst workstation. See `BENIGN_PAYLOAD.md` in the module's `Assets/Docs/` (instructor copy).

---

## Brief

You have been handed `sample1.exe`. It is a 64-bit Windows console
binary. The threat-intel feed says it is a direct-syscall loader, but the
previous analyst could not get it to run — it crashes with
`0xC0000005` at an address just past a `syscall`.

**Your job, before running anything:** answer seven questions. Six have a
one-word answer; the seventh is the flag. Every answer must be *derivable from
the binary alone* — you have no source.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | Which DLL is **absent** from the import table, despite the sample performing NT calls? | one name | 10 | ⭐ |
| 2 | How many syscall stubs are in the binary? | one word | 10 | ⭐ |
| 3 | At which offset within a stub does the SSN value begin? | one number | 15 | ⭐⭐ |
| 4 | Which scan direction contains the planted defect? | one word | 20 | ⭐⭐⭐ |
| 5 | What single bcrypt/Python-visible string, other than the payload, is the **only** effect of this sample? | one word | 10 | ⭐ |
| 6 | Which 2-byte opcode is present exactly 5 times — once per stub? | hex pair | 15 | ⭐⭐ |
| 7 | What is the flag? | `CTF{...}` | 20 | ⭐⭐⭐ |

**Total: 100 points.** Answers 1–6 are one word (or one number/hex pair).
Answer 7 is the flag, `CTF{...}` in 1337-speak.

> **Marking is on the answer word only.** Each task then asks you to *justify*
> it in one or two sentences — that is not a separate answer, it is how you
> show you did not guess.

---

## Rules of engagement

- ✅ Static analysis: `objdump`, `strings`, `xxd`, `python3`, Ghidra, PE-bear, DIE, `yara`
- ❌ Do **not** run the binary on `xavm`
- ❌ Do **not** run on `wvvm` until tasks 1–7 are done — the point is static reasoning
- ❌ You do **not** receive source. Only `sample1.exe` is provided.
- ✅ You may consult the module theory, and your own disassembly

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module4/Sample1
ls -l          # you should see: sample1.exe
mkdir -p ~/triage/lab2 && cd ~/triage/lab2
cp /home/LocalAdmin/Desktop/samples/Module4/Sample1/sample1.exe .
```

Establish your baseline first — every later claim hangs off these:

```bash
sha256sum sample1.exe > baseline.txt
file sample1.exe >> baseline.txt
x86_64-w64-mingw32-objdump -h sample1.exe >> baseline.txt
cat baseline.txt
```

> **Habit:** if you cannot state the hash of the file you analysed, you cannot
> claim anything about it later.

---

## Task 1 — The missing import (10 pts)

**Question:** A direct-syscall loader performs NT calls but must *not* import
the DLL those calls live in. Which DLL is absent from this sample's import
table?

**Answer with:** one name, e.g. `xxxxx.dll`

```bash
x86_64-w64-mingw32-objdump -p sample1.exe | grep "DLL Name"
```

**Justify it:** name the two DLLs that *are* present, and say in one sentence
why the absence you found is the whole point of the technique.

---

## Task 2 — Count the stubs (10 pts)

**Question:** How many syscall stubs does this binary carry?

**Answer with:** one word — `one`, `two`, … `ten`

```bash
python3 - <<'EOF'
d = open('sample1.exe','rb').read()
sig = bytes.fromhex('4c8bd1b8')
i, hits = 0, []
while (i := d.find(sig, i)) != -1:
    hits.append(i); i += 1
print(len(hits), [hex(h) for h in hits])
print("gaps:", [b-a for a,b in zip(hits, hits[1:])])
EOF
```

**Justify it:** state the gap size you observed and what a *uniform* gap tells
you about whether these are independent stubs or one contiguous block.

---

## Task 3 — The patch offset (15 pts)

**Question:** A syscall stub contains the instruction `mov eax, imm32` at offset
`+3`. The 32-bit value that follows it is the SSN. At which byte offset does
that SSN begin?

**Answer with:** one number between `0` and `10`

Stub layout for reference — the SSN row is blanked on purpose:

```
+0   4C 8B D1      mov r10, rcx
+3   B8            mov eax, imm32
+?   ?? ?? ?? ??   <-- SSN lives here. Where?
+8   0F 05         syscall
+10  C3            ret
```

**Justify it:** find the store in the loader that writes the SSN and state
whether it uses the offset you answered. If it wrote one byte later, name the
instruction byte it would destroy.

---

## Task 4 — The planted defect (20 pts)

**Question:** The SSN resolver scans neighbouring stubs in **two directions**.
One direction returns the wrong sign, which is why this sample crashes. Which
direction carries the defect?

**Answer with:** one word — `up` or `down`

> "Up" = scanning to **higher addresses** (`fn + delta*0x20`).
> "Down" = scanning to **lower addresses** (`fn - delta*0x20`).

Derive it from first principles before you look:

- SSNs **ascend** with address.
- A clean stub found `k` entries **above** `fn` has an SSN `k` **higher** than
  the target — so the target is `found − k`.
- A clean stub found `k` entries **below** has an SSN `k` **lower** — target is
  `found + k`.

Whichever branch breaks that rule is the answer.

**Justify it:** state the offending expression (`return up ±delta` /
`return down ±delta`) and why the console still prints a plausible `SSN=0x…`
even though the patch is wrong.

---

## Task 5 — The payload's effect (10 pts)

**Question:** The sample is benign by construction. Which single program does
its embedded payload launch?

**Answer with:** one word — the program name, without the file extension

```bash
strings -n 6 sample1.exe | grep -iE '\.exe'
```

**Justify it:** in one sentence, why is a program that *does this* still worth
studying as malware? (Hint: what technique did you just prove it uses?)

---

## Task 6 — The syscall opcode (15 pts)

**Question:** Which 2-byte machine-code opcode appears exactly as many times as
there are stubs — once per stub — and nowhere else in the image?

**Answer with:** a hex pair, exactly as `objdump`/`xxd` prints it, e.g. `8B C3`

```bash
python3 -c "d=open('sample1.exe','rb').read(); \
print('count:', d.count(bytes.fromhex('0f05')))"
```

**Justify it:** say what the CPU does when it executes that instruction, and
why its *count* matching the stub count is the confirming evidence for Task 2.

---

## Task 7 — The flag (20 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

The flag is **XOR-masked** and is not recoverable with `strings`. Two facts are
all you need:

1. The masked blob (25 bytes) is in `.rdata`.
2. The 8-byte key is a `movabs` immediate in the unmask loop.

Find the `movabs`, read the key, walk the blob:

```bash
x86_64-w64-mingw32-objdump -d -M intel sample1.exe | grep -i movabs
```

Then:

```python
key = 0x????????????????          # from the movabs you found
blob = bytes.fromhex("...")       # 25 bytes from .rdata
print(bytes(b ^ ((key >> (8*(i % 8))) & 0xFF) for i, b in enumerate(blob)))
```

**Justify it:** show your decoder. If the output is scrambled rather than
garbage, your key byte order is reversed — the lowest byte is used first.

---

## Submission

```
lab2/
├── baseline.txt
└── ANSWERS.md
```

`ANSWERS.md` — one line per task, answer word first, then your one-or-two
sentence justification:

```
1. ntdll.dll      - only KERNEL32 + msvcrt imported; NT calls come from the PEB walk
2. five           - 5 hits, uniform 11-byte gaps = one contiguous block
3. 4              - imm32 follows the B8 at +3; +5 would smash the 0F of syscall
4. up             - returns up+delta where it must be up-delta
5. calc           - payload is windows/x64/exec CMD=calc.exe
6. 0F 05          - syscall; 5 occurrences = 5 stubs
7. CTF{...}       - key 0x???????????????? from movabs, XOR blob little-endian
```

---
