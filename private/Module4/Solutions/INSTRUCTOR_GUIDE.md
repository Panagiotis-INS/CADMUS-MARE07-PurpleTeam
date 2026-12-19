# Module 4 — Solutions and Instructor Guide

> **Do not distribute this file to students.** It contains both flags and the
> expected reasoning.

---

## Challenges at a glance

| Sample | Technique | Size | SHA-256 | Flag |
|---|---|---|---|---|
| `Sample1/sample1.exe` (pre-existing) | direct | 45,568 | `7177628513d77744e0734440480dfec15f5a6336dd6b799caa5a1fb3524c439d` | — |
| `Sample2/sample2.exe` (pre-existing) | indirect | 46,080 | `ecc78aa79a91d68daa6c5c70f7fdd25574a5cb04a2af774d3b23b47816f5f315` | — |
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
