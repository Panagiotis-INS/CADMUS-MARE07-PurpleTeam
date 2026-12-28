# Module 4 — Solutions and Instructor Guide

> **Do not distribute this file to students.** It contains both flags and the
> expected reasoning.

---

## Challenges at a glance

| Sample | Technique | Size | SHA-256 | Flag |
|---|---|---|---|---|
| **`Sample1/sample1.exe`** (shipped, Lab 2) | **direct + planted bug** | 46,080 | `517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96` | `CTF{0dd_by_0n3_55n_5h1f7}` |
| **`Sample2/sample2.exe`** (shipped, Lab 3) | **indirect** | 46,080 | `aa3d3424a7995ef6069bf8f5dd538d74315a8c1591e85ad14811d623077760db` | `CTF{1nd1r3c7_7r4mp0l1n3_pwn}` |
| `OLD/Sample1/sample1.exe` (legacy, not shipped) | direct | 45,568 | `7177628513d77744e0734440480dfec15f5a6336dd6b799caa5a1fb3524c439d` | — |
| `OLD/Sample2/sample2.exe` (legacy, not shipped) | indirect | 46,080 | `ecc78aa79a91d68daa6c5c70f7fdd25574a5cb04a2af774d3b23b47816f5f315` | — |
| **`Challenges/Direct_Odd_Loader/direct_odd_loader.exe`** | **direct + planted bug** | 46,080 | `517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96` | `CTF{0dd_by_0n3_55n_5h1f7}` |
| **`Challenges/Indirect_Payload/indirect_payload.exe`** | **indirect** | 46,080 | `c2dc19e3afc020ae881c19258674d7a9258f25746a8f3fa448ad3ba530fda554` | `CTF{1nd1r3c7_7r4mp0l1n3_pwn}` |
| **`Sample3/syswhispers3_loader.exe`** | **SysWhispers3 (jumper)** | 46,080 | `efea9e5c5e2f95e82145de8886cdbfd91eb6d93a267f300ca7a0768a19f564b2` | `CTF{5w3_6en3r473d_5y5c4ll5}` |

All four share the same benign 276-byte payload
(`68f32dc0…89d8`, `calc.exe` only). See `Assets/Docs/BENIGN_PAYLOAD.md`.

**Note on determinism:** the two challenge binaries build byte-identically from
their sources (`make clean && make` reproduces the hash). If a student's rebuild
differs, they have changed a flag or a compiler version — that is itself a
finding worth discussing.

---

## REA-backed analysis

A full evidence-backed static writeup of both binaries lives in
[`REA_WRITEUP.md`](REA_WRITEUP.md), produced with **REA `rea-agents@6.7.0` +
Ghidra 12.1.4**. Every claim carries an Evidence ID that maps to a specific
Ghidra observation, and each is tagged `[observed]` / `[inferred]` / `[unknown]`.

Use it to:
- confirm an answer key with instruction-level evidence
- show students what a properly evidenced analysis looks like
- settle disputes ("the answer is `up`" — here is the `ADD EAX,R8D` at
  `0x14000178c` that proves it)

> ⚠️ **Two places where Ghidra's pseudocode is misleading** are documented in
> §1.5 and §2.2 of that writeup. Both are worth using as a teaching moment:
> the decompiler *hides* the Task 4 defect entirely, and it *elides* the SSN
> load in the C3 trampoline. Students working only in pseudocode will get both
> wrong.

---

---

## Lab 1 — Chapter 1 quiz: the taught answers

Lab 1 has no binary. It is the ten-question quiz in
[`Quiz/Quiz_01_Windows_Calls.md`](../Quiz/Quiz_01_Windows_Calls.md); the key is
[`Quiz_01_Windows_Calls_ANSWERS.md`](../Quiz/Quiz_01_Windows_Calls_ANSWERS.md).
What follows is the **instructor walkthrough** — what to actually say, and
which wrong answers are diagnostic rather than random.

### Answer key

| Q | Ans | The one sentence to say out loud |
|---|---|---|
| 1 | **B** | The kernel dispatches `SSDT[EAX]`; the *address* of the `syscall` is irrelevant — that is exactly the gap indirect syscalls exploit. |
| 2 | **C** | `syscall` clobbers `RCX` (return address) and `R11` (flags), so the first argument is preserved in `R10` first. |
| 3 | **C** | SSNs are build-specific — assigned when `ntdll` was linked, and reshuffled between Windows builds. Hence runtime resolution. |
| 4 | **B** | Classic user-mode hooking patches the **first bytes of the stub in `ntdll`**, in the process's own mapping. |
| 5 | **B** | No `ntdll` import + privileged memory ops = resolving exports at runtime. This is the direct-syscall premise. |
| 6 | **B** | `4C 8B D1` = `mov r10, rcx`; `B8` = `mov eax, imm32`. The SSN follows at `+4`. |
| 7 | **B** | `+0`..`+2` = `mov r10,rcx`, `+3` = `B8`, `+4` = imm32, `+8` = `0F 05`. |
| 8 | **C** | Copy-then-patch needs no RWX section and never writes to an RX code page. |
| 9 | **C** | Indirect trampoline (SSN from a global + `jmp` through a pointer) *plus* absent `ntdll` imports is the strongest static tell. |
| 10 | **A** | Both techniques read a valid SSN from a clean `mov eax, imm32` in `ntdll`. Neither unhooks anything. |

### The three diagnostic wrong answers

Grade the quiz for **which** wrong answer was chosen, not just how many.

- **Q7 → A or C (off-by-one).** This is not a trivia miss. It is the exact bug
  the Lab 2 binary *plants*: patch at `+5` instead of `+4` and you overwrite the
  `0F` of the `syscall`. A student who picks C will fail Lab 2 Task 3 *and* Task
  4 for the same reason. Fix it here, before they touch the binary.
- **Q9 → D (RWX section).** The seductive answer, and wrong. RWX sections are
  everywhere — JIT engines, packed binaries, some legit installers — and modern
  ACG/CFG configurations refuse to load them anyway. Absent-`ntdll`-imports +
  trampoline is a far stronger signal. If a student picks D, they will also
  answer Lab 3 Task 1 by "seeing no `syscall` bytes" and then fail Task 2.
- **Q10 → D.** The opcode is not the secret; `0F 05` is public and fixed. The
  *build-specific SSN* is the secret. Students who pick D have not understood
  why Halo's Gate exists at all.

### Running Lab 1 in the room (20–25 min)

1. **Set** (5 min). Draw the ring-3 → ring-0 transition on the whiteboard.
   Insist on the point that `syscall` carries **no function identity** — only
   `EAX`. Everything in the module follows from that one sentence.
2. **Sit the quiz** (10 min, closed book). Collect scores before revealing key.
3. **Debrief** (10 min). Work Q7, Q9, Q10 aloud off the *disassembly* below, not
   off the key. Show the stub bytes on screen:

   ```bash
   xxd -s 0xba0 -l 11 samples/Module4/Sample1/sample1.exe
   # 00000ba0: 4c8b d1b8 0000 0000 0f05 c3              L..........
   #           ^       ^         ^    ^
   #           +0      +3        +8   +10
   #                   SSN imm32 starts at +4
   ```

4. **Gate.** Under 8/10 → re-read §1.2 and §1.4 before Chapter 2. The hook
   model (§1.4) is the part that repairs a 6–7 score.

### Teaching notes carried forward

The quiz is designed so that every answer is a **precursor to a lab task**:

| Quiz Q | Feeds |
|---|---|
| Q6, Q7 | Lab 2 T2 (stub count) and T3 (patch offset) |
| Q8 | Lab 2 overall architecture (why no RWX section exists) |
| Q9 | Lab 3 T1/T2 (trampoline detection, `49 89 CA` encoding) |
| Q10 | Lab 3 T3 (gadget borrowed from `ntdll`) |

Say this out loud. Students who treat the quiz as a formality and skip the
reading arrive at Lab 2 unable to explain why the console still prints a
plausible `SSN=0x…` — because they never internalised Q10.

---

## Lab 2 — `sample1.exe`: step-by-step writeup

The answer key table further below gives the answers. This section is the
**worked path** — the commands an instructor runs on screen, what each one
proves, and the two places a cohort reliably goes wrong.

> **Sample identity — read this first.** The *shipped* student binary
> `samples/Module4/Sample1/sample1.exe` is the current build:
> `517a036b…3e96`, 46,080 B, containing the flag and the **planted upward-scan
> defect**. The legacy `private/Module4/OLD/Sample1/sample1.exe`
> (`71776285…439d`, 45,568 B) is the *pre-existing* sample and carries **no
> flag**. Students get the former. Do not debug a rollout against the OLD tree.

### Baseline (before any question)

```bash
cd ~/triage/lab2
sha256sum sample1.exe
# 517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96
file sample1.exe
# PE32+ executable (console) x86-64, for MS Windows, 9 sections
```

Everything below hangs off that hash. If a student's hash differs, they are
analysing the wrong file (usually the `OLD/` build, or a rebuild from `_build/`).

### Task 1 — the missing import → `ntdll.dll`

```bash
objdump -p sample1.exe | grep "DLL Name"
#   DLL Name: KERNEL32.dll
#   DLL Name: msvcrt.dll
```

**Verified:** exactly two import descriptors — `KERNEL32.dll` and `msvcrt.dll`.
No `ntdll.dll`. Yet:

```bash
strings -n 6 sample1.exe | grep -E '^Nt[A-Z]'
# NtAllocateVirtualMemory
# NtProtectVirtualMemory
# NtCreateThreadEx
# NtWaitForSingleObject
# NtClose
```

**Teaching point.** The `Nt*` names are *present as plaintext in `.rdata`* but
*absent from the import table*. That combination is the signature of the
technique: the names are fed to a manual PEB-walk / export-parser, not to the
loader. A student who runs only `strings` will see `NtAllocateVirtualMemory` and
answer "ntdll **is** imported" — that is the trap. They must run `objdump -p`.

> Expect this specific error from ~20% of a cohort. It is a fair error: it comes
> from not distinguishing "string present" from "import descriptor present".
> Useful 30-second discussion on why `strings` is a triage tool, not a verdict.

### Task 2 — stub count → `five`

```bash
python3 - <<'EOF'
d = open('sample1.exe','rb').read()
sig = bytes.fromhex('4c8bd1b8'); i = 0; hits = []
while (i := d.find(sig, i)) != -1:
    hits.append(i); i += 1
print(len(hits), [hex(h) for h in hits])
print("gaps:", [b-a for a,b in zip(hits, hits[1:])])
EOF
```

**Verified output:**

```
5 ['0xba0', '0xbab', '0xbb6', '0xbc1', '0xbcc']
gaps: [11, 11, 11, 11]
```

**Teaching point.** The *uniform 11-byte gap* is the real answer, not the count.
Eleven bytes = `4C 8B D1` (3) + `B8` + imm32 (5) + `0F 05` (2) + `C3` (1). A
uniform stride proves these are five copies of one **template**, laid out
contiguously — which is what makes the neighbour-scan in Task 4 possible at all.
Five stubs are also corroborated by the five `Nt*` name strings from Task 1.
Two independent lines of evidence agreeing is the standard to model.

### Task 3 — SSN offset → `4`

Two ways, and students should show the second:

```bash
# (a) read the stub layout
xxd -s 0xba0 -l 11 sample1.exe
# 00000ba0: 4c8b d1b8 4000 0000 0f05 c3

# (b) find the store that patches it
objdump -d -M intel sample1.exe | sed -n '/1400015c0/,/1400015c8/p'
#   1400015c0: 89 51 04    mov DWORD PTR [rcx+0x4],edx
#   1400015c3: b8 01 00 00 00  mov eax,0x1
#   1400015c8: c3          ret
```

**Verified:** the patch function is a 3-instruction stub that writes the SSN at
`+4`. The answer is confirmed from two directions — the layout and the writer.

**The "what breaks if you write at `+5`" question.** At `+4` the imm32 occupies
bytes `+4..+7`. Writing at `+5` shifts by one and the 4-byte store now covers
`+5..+8` — the last byte lands on **`0F`, the first byte of `0F 05`**. The stub
no longer contains a `syscall`; it contains `05 C3` and garbage. This is exactly
the quiz Q7 / Lab 2 T3 linkage flagged in the Lab 1 section.

#### Wording note — Task 3 was reworded to close an answer leak

The **shipped** Task 3 text was changed after review. The old wording read
*"Inside a syscall stub, at which byte offset does the 32-bit SSN value begin?"*
and printed a reference diagram in which the SSN row was already labelled `+4`:

```
+3   B8            mov eax, imm32
+4   ?? ?? ?? ??   <-- ?          <-- answer printed here
```

A student could read `4` straight off the diagram without reasoning about
instruction length. The question was testing hexdump-reading, not encoding.

**Current wording** (in `Challenges/Sample1/CHALLENGE.md`):

> A syscall stub contains the instruction `mov eax, imm32` at offset `+3`. The
> 32-bit value that follows it is the SSN. At which byte offset does that SSN
> begin?

and the diagram now blanks the row:

```
+3   B8            mov eax, imm32
+?   ?? ?? ?? ??   <-- SSN lives here. Where?
```

**Why this is better, not just different.** The student is handed the one fact
they cannot derive (`B8` occupies 1 byte at `+3`) and must do the arithmetic
`+3 + 1 = +4` themselves. The skill under test is *understanding that an opcode
is one byte and its immediate follows it* — which is exactly what quiz Q7
measures and what the `+5` failure mode depends on.

**Do not "restore" the labelled diagram.** If a student's handout still shows
`+4`, they are working from a stale copy.

#### Marking impact — the justification carries the marks

The answer is a single digit and is guessable in 11 tries, so **the number alone
must not earn full marks.** Award:

| Evidence supplied | Marks |
|---|---|
| `4` + the store `mov DWORD PTR [rcx+0x4],edx` quoted, offset matched | **15 / 15** |
| `4` + layout reasoning (`B8` at `+3`, imm32 follows) only | **10 / 15** |
| `4` with no justification | **3 / 15** |
| `5` (off-by-one) | 0 — and probe Task 4, same misconception |
| Any answer naming a byte (e.g. `B8`) rather than an offset | 0 — question asks for an offset |

> **The single most diagnostic wrong answer is `5`.** It is not a typo: it is the
> same off-by-one that the binary *plants* in Task 4 (`add eax,r8d` where
> `sub` belongs) and that quiz Q7 punishes. A student answering `5` has an
> encoding mental model off by one byte, and will fail Task 4 for that reason
> regardless of whether they find the branch.

### Task 4 — the planted defect → `up`

This is the discriminator (20 pts) and worth the most discussion time.

```bash
objdump -d -M intel sample1.exe | sed -n '/140001720/,/140001798/p'
```

**Verified disassembly of the resolver:**

```asm
140001748  call   0x140001590        ; ssn_from_stub(fn)  — the READ path
14000174d  test   eax,eax
14000174f  jns    0x14000178f        ; clean → done
140001751  lea    rdx,[r9+0x20]      ; probe = fn + 1*0x20   (UPWARD)
140001755  mov    r8d,0x1            ; delta = 1
14000175b  add    r9,r9              ; r9 = 2*fn
14000175e  jmp    0x140001780
140001780  mov    rcx,rdx            ; --- upward probe ---
140001783  call   0x140001590
140001788  test   eax,eax
14000178a  js     0x140001760        ; not clean → downward
14000178c  add    eax,r8d            ; RETURNS up_ssn + delta  <-- DEFECT
140001760  mov    rcx,r9             ; --- downward probe ---
140001763  sub    rcx,rdx            ; fn - delta*0x20
140001766  call   0x140001590
14000176b  test   eax,eax
14000176d  jns    0x14000178c        ; clean → same ADD EAX,R8D
14000176f  add    r8d,0x1
140001773  add    rdx,0x20
140001777  cmp    r8d,0x1f5          ; bound 501
14000177e  je     0x140001798
```

**The reasoning to put on the board:**

- SSNs **ascend** with address in `ntdll`.
- A clean stub `delta` slots *above* `fn` has an SSN `delta` **higher** →
  target = `found − delta`.
- A clean stub `delta` slots *below* has an SSN `delta` **lower** →
  target = `found + delta`.
- Both branches converge on the **same** `add eax,r8d`. That is correct for the
  downward branch and **wrong by `2·delta`** for the upward branch.

→ **Answer: `up`.**

**Why the console still prints a plausible `SSN=0x…`** (the half-marks
discriminator, 10/20 if answered, 0 if not):

The **read** path `0x140001590` is correct and is what gets logged at the
`[+] %-32s SSN=0x%03X` format string. Only the **write** path (`0x1400015c0`,
Task 3) is fed the corrupted value. A correct log line is therefore *not*
evidence of a correct patch. This is the single best lesson in the module.

**Symptom** to expect on `wvvm`: `EAX` is `2·delta` too high → the kernel
dispatches a *different* NT function → argument registers no longer match that
function's prototype → typically `0xC0000005`, and **not** a fault at the stub
itself. Students who predict "it will crash on the `syscall`" have not followed
the chain through.

### Task 5 — the payload effect → `calc`

```bash
strings -n 6 sample1.exe | grep -iE '\.exe'
# calc.exe
```

**Verified.** The 276-byte payload is `windows/x64/exec CMD=calc.exe`. See
`Assets/Docs/BENIGN_PAYLOAD.md`. Discuss: the binary is *harmless in effect* and
*textbook-hostile in method* — which is precisely why it is safe to detonate and
still worth analysing.

### Task 6 — the opcode → `0F 05`

```bash
python3 -c "d=open('sample1.exe','rb').read(); \
print('count:', d.count(bytes.fromhex('0f05')))"
# count: 5
```

**Verified:** exactly 5 occurrences, matching the 5 stubs from Task 2. Note for
contrast: the **Lab 3** binary contains **zero** — that is the headline
difference and the hook for the next lab. Say so now.

### Task 7 — the flag → `CTF{0dd_by_0n3_55n_5h1f7}`

```bash
objdump -d -M intel sample1.exe | grep -i movabs | head
#   1400015dc: 49 b9 70 40 0f bd da  movabs r9,0x60b867dabd0f4070
```

```python
key  = 0x60b867dabd0f4070
blob = bytes.fromhex('331449c6ea03dc3f1239508db454e755452e5088b256de570d')  # 25 B from .rdata
print(bytes(b ^ ((key >> (8*(i % 8))) & 0xFF) for i, b in enumerate(blob)))
# b'CTF{0dd_by_0n3_55n_5h1f7}'
```

**Verified end-to-end against the shipped binary.** Key is the `movabs r9`
immediate at `0x1400015dc`; blob is 25 bytes in `.rdata`. **Lowest byte of the
key is used first** — if a student's output is scrambled rather than garbage,
they have reversed the byte order.

Note there are **nine** `movabs` instructions in this binary; only one is
0x60b867… The rest (`0x7ffffffeffff`, `0xffffffff00000000`, …) are mingw/CRT
boilerplate. Students who decode against the wrong key get garbage, not
scrambled text — worth telling them the distinction, because it saves 10 minutes
of confused desk time.

### Marking Lab 2

| # | Answer | Pts | Half-mark condition |
|---|---|---|---|
| 1 | `ntdll.dll` | 10 | — |
| 2 | `five` | 10 | count right, no gap reasoning → 6 |
| 3 | `4` | 15 | offset right, no `+5`-breaks-`0F` explanation → 10 |
| 4 | `up` | 20 | found `up`, cannot explain the log line → 10 |
| 5 | `calc` | 10 | — |
| 6 | `0F 05` | 15 | — |
| 7 | `CTF{0dd_by_0n3_55n_5h1f7}` | 20 | correct flag, no decoder shown → 12 |
| | **Total** | **100** | |

**Task 4 is mandatory to pass the lab** regardless of total. A student can score
80 and still not have learned the objective — if T4 is 0, the module did not
land.

---

## Answer keys

Marking is on the **answer word** only. The justification is graded separately
as evidence of method — a correct word with no reasoning scores half.

### Lab 2 — `direct_odd_loader.exe`

| # | Answer | Where it comes from | Pts |
|---|---|---|---|
| 1 | `ntdll.dll` | `objdump -p` shows only `KERNEL32.dll` + `msvcrt.dll` | 10 |
| 2 | `five` | 5 × `4C 8B D1 B8`, uniform 11-byte gaps | 10 |
| 3 | `4` | imm32 begins after the `B8` opcode at `+3` | 15 |
| 4 | `up` | buggy branch returns `up + delta`, must be `up − delta` | 20 |
| 5 | `calc` | `strings` finds `calc.exe` in the payload | 10 |
| 6 | `0F 05` | `syscall`; exactly 5 occurrences | 15 |
| 7 | `CTF{0dd_by_0n3_55n_5h1f7}` | key `0x60b867dabd0f4070` from `movabs`, XOR little-endian | 20 |

**Task 4 in detail — the discriminator.** The upward branch:

```c
int up = ssn_from_stub(fn + (delta * 0x20));
if (up >= 0) {
#ifdef BUGGY_GATE
    return up + delta;   /* WRONG — 2*delta too high */
#else
    return up - delta;   /* correct */
#endif
}
```

A clean stub above `fn` has an SSN `delta` **higher**, so the target is
`found − delta`. Accept only `up`. Naming the downward branch is wrong (that
branch, `down + delta`, is correct). Full marks need the symptom too: the
patched stub's `EAX` is off by `2·delta`, the kernel dispatches a **different**
NT function, and the argument registers no longer match its prototype —
typically `0xC0000005`, not a fault at the stub.

Half marks (10/20) if they find `up` but cannot explain why the console still
prints a plausible `SSN=0x…` (answer: the **read** path at `+4` is correct and
is what gets logged; corruption is in the **write**).

### Lab 3 — `indirect_payload.exe`

| # | Answer | Where it comes from | Pts |
|---|---|---|---|
| 1 | `0` | zero `0F 05` in the whole image | 15 |
| 2 | `49 89 CA` | GNU-as 64-bit form, not ntdll's `4C 8B D1` | 15 |
| 3 | `ntdll.dll` | gadget is a `0F 05` found inside ntdll | 25 |
| 4 | `ssn` | setter writes both globals; trampoline loads SSN from `[wSystemCall]` | 15 |
| 5 | `calc` | payload is `windows/x64/exec CMD=calc.exe` | 10 |
| 6 | `CTF{1nd1r3c7_7r4mp0l1n3_pwn}` | key `0xdf9524f65c581501`, different from Lab 2 | 20 |

**Task 2 is where cohorts lose marks.** Students who grep only `4C 8B D1`
conclude there is no trampoline and answer `0` for task 1 *and* fail task 2.
Expect ~30%. The teaching point is that `mov r10, rcx` has two encodings.

**Task 4 caveat.** `SetSSn` is stripped, so there is no symbol to read — that
is why the question asks which *piece of data* is updated, not the routine's
name. Accept `ssn`; accept `syscall number`. Reject a routine name.

**Task 1 follow-on.** If a student answers `0` but cannot say the instruction
is borrowed from ntdll at runtime, they guessed.

---

## Cross-sample discussions to run after marking

1. **Sample1 vs C2.** Both direct. Sample1's stubs are in a heap copy; C2's are
   too. So what differs? *Only the SSN-resolution correctness.* Good place to
   discuss why "same technique" ≠ "same detection".
2. **Sample2 vs C3.** Both indirect. Show the pre-existing `Sample2/README.md`
   and ask students whether its claims survive scrutiny — this ties directly to
   the `Sample2` doc issue flagged in the repository.
3. **The honest limits.** Read `Theory/03_Indirect_Calls/theory.md` §3.5 aloud.
   Neither technique evades kernel callbacks. Ask: *which of these five samples
   would a `PsSetCreateThreadNotifyRoutine` driver see?* (Answer: **all five**.)

---

## Marking summary sheet

| Lab | T1 | T2 | T3 | T4 | T5 | T6 | T7 | Total |
|---|---|---|---|---|---|---|---|---|
| Lab 2 | 10 | 10 | 15 | 20 | 10 | 15 | 20 | 100 |
| Lab 3 | 15 | 15 | 25 | 15 | 10 | 20 | — (bonus) | 100 |
| Lab 4 | 15 | 20 | 15 | 15 | 10 | 25 | — | 100 |

Suggested pass: ≥60 per lab, **with Lab 2 Task 4 and Lab 3 Task 1 mandatory**
regardless of total — those two carry the actual learning objective.

Suggested per-task split: **answer 60% / justification 40%**. A correct answer
word with no reasoning is worth 6/10, not 10/10.

---

## Answer key — Lab 4 `syswhispers3_loader.exe`

| # | Answer | Where it comes from | Pts |
|---|---|---|---|
| 1 | `0` | both `0F 05` hits are the imm32 `0x0000050f` in `SW3_GetSyscallAddress`'s compare | 15 |
| 2 | `jumper` | 5 × `41 FF E3` (`jmp r11`), zero executed `syscall` | 20 |
| 3 | `41 FF E3` | `jmp r11`; `r11` ← `call SW3_GetSyscallAddress` at stub entry | 15 |
| 4 | `hash` | operand is the function-name hash resolved at runtime, not an SSN | 15 |
| 5 | `calc` | payload is `windows/x64/exec CMD=calc.exe` | 10 |
| 6 | `CTF{5w3_6en3r473d_5y5c4ll5}` | key `0xecd54ba065e8697c` from `movabs`, XOR little-endian | 25 |

**Task 1 is the trap, and it is deliberate.** A naive byte count returns **2**,
not `0`, on every SysWhispers3 x64 binary — the resolver's expected pattern
`0x0000050f` embeds the bytes `0F 05` as an *immediate*, in `SyscallAddress`.
Accept `0` with a correct explanation ("both hits are data inside a compare
against `0x50f`"). Half marks for `2` with no reasoning; **zero** for `2` with
a confident wrong explanation, because it shows the student did not look at the
disassembly.

**Task 2 marking.** `jumper` is the shipped method. `egg_hunter` cannot be built
with MinGW at all (the generator exits early — see the theory chapter), so a
student who answers `egg_hunter` has guessed from the absence of `syscall`
without checking for the egg bytes, which are absent. `embedded` is wrong on
the `41 FF E3` count.

**On `jumper` vs `jumper_randomized`.** These are **not statically
distinguishable** once symbols are stripped — both give `jmp r11`, two resolver
calls per stub, and zero real `syscall`s. Accept `jumper` as the answer. Reward
a student who says so explicitly and names what would settle it (symbols, or
runtime correlation between the gadget address and the SSN in `EAX`). That is
the best answer in the cohort and should be marked as such.

**Task 4 marking.** The expected word is `hash`. A student answering `0`,
`rust`, or a specific number has misread the operand. The stretch part of the
justification — that regeneration changes the hash but not the stub *shape* —
is the learning objective of the whole chapter; weigh it heavily.

**Expected flag:** `CTF{5w3_6en3r473d_5y5c4ll5}`

### Build tree notes (`Sample3/build/`)

- The shipped binary is `METHOD=jumper`. Rebuild with `make METHOD=<m>`.
- `SW3_DIR` must point at a SysWhispers3 checkout; the generator is *not*
  vendored into this repo (it is a third-party tool and changes upstream).
- `Tools/sw3_to_gas.py` exists because SysWhispers3's `-c mingw` mode emits
  **MASM-dialect** `asm()` strings that GNU as rejects. It rewrites the naked
  bodies to AT&T operand order — operand order only; opcodes and immediates are
  unchanged, so the stub the analyst reverses is still the generator's stub.
- Verified building: `embedded`, `jumper`, `jumper_randomized`.
  **`egg_hunter` cannot be built with MinGW** (`-c msvc` required).

---

## Appendix — notes formerly embedded in the student labs

- **Task 4 is the discriminator.** Students who find the sign bug and *predict
  the symptom* understand syscall dispatch. Students who only diff the source
  learned grep, not RE.
- **Expected flag:** `CTF{0dd_by_0n3_55n_5h1f7}`
- The buggy build is the **shipped** artefact. The fixed variant lives in the
  instructor build tree (`NEW/_build/`); rebuild it there for the "compare the
  two" debrief. Do not hand students the build tree.
- Common failure: reporting the *read* offset (`+4`) as the *write* offset and
  declaring the binary correct. Re-read §2.3.


---
