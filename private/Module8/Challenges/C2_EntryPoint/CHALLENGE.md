# Challenge 2 — `dropper.exe` · "3N7RY"

**Module 8 · Final CTF · Category: Static Analysis / PE structure · Difficulty: ⭐⭐**

> ⚠️ **Static-only.** No detonation needed for any task. If you do run it, use
> `wvvm` after a snapshot. The payload is the standard benign `calc.exe` blob.

---

## Brief

`dropper.exe` is an unremarkable-looking 64-bit console binary. It is not
packed, not obfuscated, and `strings` shows you everything.

That is the point. Most analysts can read a section table. Far fewer can
correctly convert a **file offset** to an **RVA** to a **virtual address**, and
still fewer do it *before* writing a number in a report. Getting this wrong is
one of the most common errors in real write-ups — a wrong address sends the
next analyst to the wrong place in the debugger.

**Your job:** map this binary by hand, and derive the flag from the arithmetic.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | How many sections does the PE have, and is any of them RWX? | number + `yes`/`no` | 10 | ⭐ |
| 2 | What is the entry point's **RVA**? | `0x` hex | 10 | ⭐ |
| 3 | What is the entry point's **file offset**? | `0x` hex | 15 | ⭐⭐ |
| 4 | What are the first 4 bytes at that file offset? | 8 hex chars | 15 | ⭐⭐ |
| 5 | What is the **virtual address** of the string `stage1:drop`? | `0x` + 9 hex | 15 | ⭐⭐⭐ |
| 6 | What is the **file offset** of `stage1:drop`? | `0x` hex | 15 | ⭐⭐⭐ |
| 7 | What is the flag? | `CTF{...}` | 20 | ⭐⭐⭐ |

**Total: 100 points.**

> ⚠️ **Do not confuse RVA and VA.** An RVA is relative to the image base (0 for
> an EXE's load address). A VA includes the image base, which for this binary is
> `0x140000000`. Answers using the wrong one score 0.

---

## Rules of engagement

- ✅ Static analysis: `objdump`, `strings`, `xxd`, `python3`, PE-bear, DIE, Ghidra
- ✅ You may use your own script to parse the section table — but you must
  state what it does
- ❌ Do **not** run the binary on `xavm`
- ❌ You do **not** receive source

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module8/C2_EntryPoint
mkdir -p ~/ctf/c2 && cd ~/ctf/c2
cp /home/LocalAdmin/Desktop/samples/Module8/C2_EntryPoint/dropper.exe .
sha256sum dropper.exe > baseline.txt
objdump -h dropper.exe >> baseline.txt
```

---

## Task 1 — Sections (10 pts)

**Question:** How many sections does the PE have, and is any of them both
writable and executable (RWX)?

**Answer with:** a number, then `yes` or `no`

```bash
objdump -h dropper.exe
```

**Justify it:** quote the `CONTENTS, ALLOC, LOAD, READONLY, CODE` flags for the
code section. What would a normal Windows loader do with an RWX section on a
modern OS?

> **Relevance:** Module 4 used the *absence* of an RWX section as evidence that
> a loader copies and patches, rather than building one RWX buffer. Confirm the
> same property here.

---

## Task 2 — Entry point RVA (10 pts)

**Question:** What is the entry point's RVA?

**Answer with:** hex, e.g. `0x1234`

```bash
objdump -f dropper.exe | grep -i "start address"
```

**Justify it:** `objdump` prints a *virtual address*. Show your subtraction to
get the RVA, and state the image base you subtracted.

---

## Task 3 — Entry point file offset (15 pts)

**Question:** At what **file offset** does the entry point begin?

**Answer with:** hex, e.g. `0x1234`

This is **not** the same number as Task 2. To convert RVA → file offset:

```
file_off = section.File off + (RVA − section.VMA_as_offset)
```

where `VMA_as_offset` is the section's `VMA` **with the image base removed**
(i.e. `0x1000` for `.text`, not `0x140001000`).

**Justify it:** show the section you used, its `File off`, and its `VMA`. Then
show the arithmetic. **Students who skip this step produce `0x1440` and are
wrong** — the section is not at file offset 0.

---

## Task 4 — Confirm by reading bytes (15 pts)

**Question:** What are the first 4 bytes at the file offset from Task 3?

**Answer with:** 8 hex characters, e.g. `4883ec28`

```bash
xxd -s 0x<task3> -l 8 dropper.exe
```

**Justify it:** interpret what you see. A function prologue on x64 typically
opens by adjusting the stack pointer. Does your 4 bytes match that pattern? If
it does not, your Task 3 answer is wrong — **fix it before continuing**.

> **This is the verification step most analysts skip.** A number in a report
> that was never cross-checked against the bytes is a guess with a citation.

---

## Task 5 — VA of `stage1:drop` (15 pts)

**Question:** What is the **virtual address** (image base `0x140000000`) of the
string `stage1:drop`?

**Answer with:** `0x` followed by 9 hex digits

```bash
strings -t x dropper.exe | grep "stage1:drop"
objdump -h dropper.exe      # find which section the offset falls in
```

**Justify it:** show the chain `file offset → RVA → VA`. State both conversions
explicitly; do not skip from file offset straight to VA.

---

## Task 6 — File offset of `stage1:drop` (15 pts)

**Question:** At what file offset does `stage1:drop` begin?

**Answer with:** hex, e.g. `0x1234`

**Justify it:** this is the same evidence as Task 5 read in reverse. Show that
`Task6_offset − section.File off + section.VMA_offset == Task5_RVA`.

---

## Task 7 — The flag (20 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

The flag is **not embedded in the binary**. It is derived from your answers:

```
part_a = Task 2 answer (entry point RVA),   as 4 lowercase hex digits, no 0x
part_b = Task 3 answer (entry point offset), as 3 lowercase hex digits, no 0x
part_c = Task 1 answer (section count)

flag = CTF{3n7ry_<part_a>_<part_b>_<part_c>_5ec7}
```

Example of the *shape* only (these are **not** the real values):

```
CTF{3n7ry_1234_abc_9_5ec7}
```

**Justify it:** show the three answers you are using and the assembled string.
If your flag is rejected, one of Tasks 1–3 is wrong — **go back and verify with
Task 4**.

---

## Submission

```
c2/
├── baseline.txt
└── ANSWERS.md
```

---

## Why this challenge exists

Every downstream tool — a debugger, a YARA rule, a Volatility plugin, a CVE
write-up — expects you to know the difference between where bytes *live in the
file* and where they *appear in memory*. Confusing the two is not a small
mistake:

- a debugger breakpoint set at a **file offset** will not be hit — that
  "address" lands in the PE headers, not in code
- an RVA pasted into a report as a VA will send the reader to unmapped memory
- an IOC list built from file offsets will never match a memory scan

The arithmetic is trivial. Doing it **every time, and verifying it against the
bytes**, is the skill.
