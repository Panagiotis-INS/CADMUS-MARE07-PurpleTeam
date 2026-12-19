# Chapter 4 — SysWhispers3: Generated Syscall Stubs

**Module 4, Part 4 of 4** · Reading ≈ 35 min · then **Lab 4** (~90 min)

> Prerequisite: Chapters 1–3. You need the stub layout (Ch. 2), the SSN sign
> convention (Ch. 2), and the trampoline shape (Ch. 3). This chapter does not
> introduce a new syscall technique — it introduces the **tool that generates
> variants of the ones you already know**, and the reason per-sample
> signatures stop working.

---

## Learning objectives

1. Say what SysWhispers3 is and which two techniques from this module it
   automates.
2. Name its four recovery methods and describe what each produces in the
   image.
3. Recognise SysWhispers3 output statically — the hash constant, the
   stack-shuffle prologue, the `SW3_` symbols, the random seed.
4. Explain the *jumper* family and why it defeats the Chapter 3 RIP check in a
   way Hell's Hall does not.
5. Explain why a signature tuned to `sample1.exe` or `sample2.exe` cannot
   generalise, and what a durable rule must key on instead.
6. Recover this sample's flag without running it.

---

## 4.1 What SysWhispers3 is

**SysWhispers3** (klezvirus) is a Python generator. You give it a list of
`Nt*` functions; it emits a `.h`/`.c` pair (or `.h`/`.c`/`.asm` for MSVC) that
your program compiles against. Each generated function is a **naked stub**
that issues a direct or indirect syscall on your behalf.

Its lineage matters:

| Generation | Author | Adds |
|---|---|---|
| SysWhispers (v1) | jthuraisamy | per-function SSN constants, one stub each |
| SysWhispers2 | jthuraisamy | **runtime** SSN resolution + sort by address (FreshyCalls) — no hardcoded numbers |
| **SysWhispers3** | klezVirus | x86/WoW64, **egg hunting**, **direct jumps to syscalls** (`jumper`), **randomised jumps** (`jumper_randomized`), `int 2eh` option |

The single most important thing for an analyst: **SysWhispers3 does not
invent a technique. It industrialises yours.** `embedded` mode produces
exactly the `4C 8B D1`-style stub you reversed in Chapter 2. `jumper` mode
produces exactly the `jmp`-into-ntdll behaviour you reversed in Chapter 3. The
difference between this chapter and the last two is that the stub is not
hand-written any more — which means the **stub is not the artifact worth
signing.**

> **Scope note.** This module covers **SysWhispers3 only**. SysWhispers2 and
> v1 are named here for lineage, not taught. If you meet a SysWhispers2
> binary, the reporting shape below still applies minus `jumper`/`egg_hunter`.

---

## 4.2 The output is generated from a template

Everything SysWhispers3 emits comes from `data/base.c`, `data/base.h` and the
per-function assembly fragments built in `syswhispers.py`. Three consequences
you can exploit:

1. **The scaffolding is constant across all generated binaries** — the hash
   function, the PEB walk, the syscall-list populater, the `SW3_` prefixes.
   That is the *durable* signature.
2. **The variables are per-run** — the seed, the function hashes, the
   egg bytes, and (for `jumper_randomized`) the gadget choice.
3. **The seed is a `#define` in the header** that lands in the image:
   `#define SW3_SEED 0x769430A3`. It drives `SW3_ROL8`/`SW3_ROR8` when the
   function names are obfuscated. It is a random 32-bit value per generation,
   not per binary.

---

## 4.3 The four recovery methods

`-m` selects how the stub reaches the kernel. This is the axis to identify
first, because it tells you which static tells to look for next.

| `-m` | What the stub does at the end | `0F 05` in image? | RIP during syscall |
|---|---|---|---|
| `embedded` | `syscall` inline, then `ret` | **yes** — 1 per stub (+2, see below) | stub, in your image |
| `egg_hunter` | 8 bytes of `DB` egg bytes where `0F 05` should be; patched at runtime | no (egg present) | stub, in your image |
| `jumper` | `jmp r11`, where `r11` = a `0F 05` address inside ntdll | **not as an instruction** — 2 as data (see below) | **ntdll** |
| `jumper_randomized` | `jmp r11`, where `r11` = a **random** other function's `syscall` | same as `jumper` | **ntdll**, *wrong* function |

> **Measured baseline — do not trust a raw byte count.** Compile any
> SysWhispers3 x64 binary and `count("0f05")` returns **2 even when the stubs
> contain none**. The resolver in `data/base.c` builds its expected
> `syscall; ret` pattern in registers, and the imm32 `0x0000050f` embeds the
> bytes `0F 05`:
>
> ```
> 1400014e4:  b8 0f 05 00 00        mov    eax,0x50f
> 1400014f3:  66 81 79 12 0f 05     cmp    WORD PTR [rcx+0x12],0x50f
> ```
>
> Both are inside `SyscallAddress`/`GetSyscallAddress`, in `.text`, and are
> *data*, not executed `syscall` instructions. For the `jumper` family the
> correct static statement is **"zero `syscall` instructions; two `0F 05` byte
> pairs that belong to a `0x50f` immediate"** — and `embedded` measures 5
> stubs + these 2 = **7**. Verified on this module's build tree.

Read that table against Chapter 3's detection table. `embedded` is
Chapter 2's sample. `jumper` is Chapter 3's sample. `egg_hunter` is a
Chapter 2 stub with the tell *removed* until runtime. `jumper_randomized` is
Chapter 3's technique with the "did you land where we expected?" assumption
broken.

### `embedded` — the Chapter 2 shape, generated

```asm
mov ecx, <FUNCTION_HASH>   ; not an SSN — a hash of the name
call SW3_GetSyscallNumber  ; returns the SSN in EAX
...
mov r10, rcx
syscall
ret
```

The difference from Chapter 2 is the *operand*. Chapter 2's stub embedded the
SSN as `B8 imm32`. SysWhispers3 embeds a **function hash** and resolves the
SSN at runtime, so the binary does not go stale on the next Windows build.
That hash is a constant — and it is in `.text` for every function.

### `egg_hunter` — the tell, deferred

Instead of `0F 05`, the stub contains **8 bytes of a random egg** (two
lowercase letters expanded to four bytes and repeated). The program patches
that egg to `0F 05 C3` at runtime, after scanning its own memory for it.

Statically there is **no `0F 05`** — same as `jumper`. The discriminator is the
egg itself: an 8-byte run of a repeated 4-byte pattern sitting exactly where a
`syscall` should be. The generator helpfully prints the bytes to search for.

### `jumper` — the Chapter 3 shape, generated

```asm
mov ecx, <FUNCTION_HASH>
call SW3_GetSyscallAddress ; returns a `0F 05` address INSIDE ntdll
mov r11, rax
mov ecx, <FUNCTION_HASH>
call SW3_GetSyscallNumber  ; returns the SSN for THIS function
...
mov r10, rcx
jmp r11                    ; ← executes ntdll's syscall, for THIS function
```

Functionally identical to Hell's Hall, but note **two resolver calls per
invocation**: one address, one number. That double-call is a distinctive
static shape.

### `jumper_randomized` — the one that breaks Ch. 3's assumption

This mode calls `SW3_GetRandomSyscallAddress` instead. Read what it does
(verified against `data/base.c`):

```c
DWORD index = ((DWORD) rand()) % SW3_SyscallList.Count;
while (FunctionHash == SW3_SyscallList.Entries[index].Hash) {
    index = ((DWORD) rand()) % SW3_SyscallList.Count;
}
return SW3_SyscallList.Entries[index].SyscallAddress;
```

It picks a **different function's** `syscall` instruction. The SSN in `EAX`
still selects the right kernel function — `syscall` takes its number from
`EAX`, as Chapter 3 established — but the *instruction* belongs to an
unrelated `Nt*` export.

Why this matters: any detector that says "the `syscall` that retired belongs to
an address consistent with the SSN in `EAX`" is defeated, because the address
and the SSN now deliberately disagree. Chapter 3's indirect sample would pass
that check; this one will not.

> **Also note:** `rand()` without `srand()` means a **deterministic** sequence.
> The gadget choice is random-*looking* but reproducible run-to-run from the
> same binary. That is a finding you can exploit in a lab, and a bug a defender
> should not rely on being there.

---

## 4.4 Static identification — the durable tells

Work down this list. Tells 1–3 are **template fingerprints**: they survive
every regeneration, every method, every compiler. Tells 4–6 are **method
tells**: they tell you which `-m` was used.

### Tell 1 — the `SW3_` symbol family *(MSVC builds only)*

A non-stripped MSVC build is trivially identifiable: `SW3_PopulateSyscallList`,
`SW3_GetSyscallNumber`, `SW3_GetSyscallAddress`, `SW3_GetRandomSyscallAddress`,
`SW3_HashSyscall`, `internal_cleancall_wow64_gate`, and per-function
`Sw3NtClose`-style names.

> **Strip these and they vanish.** MinGW builds inline everything into
> `__declspec(naked)` functions and the names go away with `-s`. This repo's
> samples are built with MinGW and `-s` (`Makefile: LDFLAGS := -s ...`), so on
> our binaries **Tell 1 gives you nothing** — which is itself the lesson: never
> make a signature the only thing you check.

### Tell 2 — the stub prologue shape

Every generated x64 stub, regardless of method or compiler, begins with the
same **stack-shuffle** sequence — save the argument registers into the shadow
space, reserve `0x28`, restore afterwards:

```
48 89 4C 24 08      mov [rsp+8],  rcx
48 89 54 24 10      mov [rsp+16], rdx
4C 89 44 24 18      mov [rsp+24], r8
4C 89 4C 24 20      mov [rsp+32], r9
48 83 EC 28         sub rsp, 0x28
```

It is present on **every** SysWhispers3 function in the image — the count
matches the function list. This prologue has nothing to do with syscalls; it
exists so `SW3_GetSyscallNumber` can be called without clobbering arguments.
That makes it a clean, intent-revealing fingerprint that no ordinary
compiled code reproduces at scale.

### Tell 3 — the SSN is *not* an immediate

This is the Chapter 2 lesson upgraded. In a SysWhispers2/3 binary:

```
B9 <hash32>         mov ecx, <function hash>
E8 <rel32>          call <resolver>
```

Not `B8 <ssn32>`. A `mov r10, rcx` stub whose `mov eax, imm32` operand is a
plausible SSN (small, ascending) is hand-written or v1. One whose operand is a
**hash** (any 32-bit value) followed by a call is generated.

### Tell 4 — `jmp r11` rather than `syscall`

`41 FF E3` (`jmp r11`). One occurrence per stub in `jumper` and
`jumper_randomized`. In `embedded` you see `0F 05`; in `egg_hunter` you see
neither, and instead the 8-byte egg.

### Tell 5 — the neighbour-walk code, reused

`[wSyscallAddress]` resolution in `base.c` uses the **same `±0x20` neighbour
scan** as Chapter 2's Halo's Gate, with the same sign convention. If you
learned to read `up` vs `down` in Lab 2, you can read this resolver too. The
generated code even scans "below" then "above" with `distance + n*0x20` and
`distance - n*0x20`.

### Tell 6 — the seed and the hash function

`SW3_SEED` appears as an immediate in `SW3_HashSyscall`'s initialisation, and
the rotate macros (`ROL8`/`ROR8`) appear as inline shifts/rotates. A loop
that XORs a `ROR8` of an accumulator with a 16-bit slice of a string is the
name-hashing routine.

### Summary of method discrimination

| Method | `0F 05` pairs | `41 FF E3` (`jmp r11`) | Egg bytes | Resolver calls/stub |
|---|---|---|---|---|
| `embedded` | **7** = 5 stubs + 2 data | 0 | 0 | 1 (`GetSyscallNumber`) |
| `egg_hunter` | 2 (data only) | 0 | 8 per stub | 1 |
| `jumper` | **2** (data only, no instruction) | **5** | 0 | 2 (address + number) |
| `jumper_randomized` | **2** (data only, no instruction) | **5** | 0 | 2 (random address + number) |

> Counts are for this lab's five-gate loader; the invariant is
> **stubs + 2** for `embedded`, and **exactly 2** for the rest. The `41 FF E3`
> column is the reliable discriminator within the jumper family — it is 1:1
> with stub count, and it is absent everywhere else.

> **MinGW scope.** `-c mingw` supports `embedded`, `jumper` and
> `jumper_randomized`. `egg_hunter` **cannot be built with MinGW** — the
> generator exits early with `Egg-Hunter not compatible with MinGW` because
> GNU as has no `DB` directive. Building that variant requires MSVC
> (`-c msvc`, giving a `.c` + `.asm` pair). This is an upstream limitation,
> not a lab defect; it is listed here so you do not chase it, and it is why
> the shipped sample uses `jumper`.

> **`jumper` vs `jumper_randomized` statically:** both produce `jmp r11` and
> two resolver calls. The difference is *which* resolver is called — and after
> stripping you cannot read its name. This is the honest limit: **`-m
> jumper` and `-m jumper_randomized` are not reliably distinguishable
> statically once symbols are gone.** Detecting the randomisation requires
> either symbols or runtime observation (does the gadget address correlate
> with the SSN?). Say so in a report rather than guessing.

---

## 4.5 Why the Chapter 2 and 3 rules do not generalise

This is the point of the chapter, and the reason the lab is not another "read
this binary".

Chapter 2 taught you a YARA rule keyed on
`4C 8B D1 B8 00 00 00 00 0F 05 C3` — the **unpatched stub template**. It
matched `sample1.exe` five times. It is a good rule *for that sample*.

Now regenerate with SysWhispers3 and ask what survives:

| Rule component | Survives regeneration? | Why |
|---|---|---|
| `4C 8B D1 B8 <ssn> 0F 05 C3` | **no** | SysWhispers3 embeds a *hash*, calls a resolver; and `jumper`/`egg_hunter` remove `0F 05` |
| FEA of the trampoline (`49 89 CA`, `8B 05`, `FF 25`) | **no** | mingw jumper uses `B9 hash; E8 rel32; ... jmp r11` — different shape |
| Absolute address or RVA from a writeup | **no** | every build differs |
| Flag/key immediates | **no** | per-sample by design |
| **Stack-shuffle prologue + resolver call** | **yes** | fixed template |
| **Name-hash routine** | **yes** | fixed template |
| **"Many identical naked stubs, each hashing then calling"** | **yes** | structural |

The lesson generalises past SysWhispers: **sign the generator, not the
sample.** A rule that describes *how generated syscall stubs are shaped* —
argument save/shuffle, hash-resolve, `mov r10, rcx`, indirect transfer — stays
valid across methods and rebuilds, where a rule describing one sample's bytes
does not.

It also explains why Chapter 5 of the course is YARA, and why rule-writing is
a discipline separate from sample-reading.

---

## 4.6 What SysWhispers3 does *not* change

Everything in Chapter 3 §3.5 still holds. Generated or not:

- Kernel thread-creation callbacks still see the thread.
- Image-load notification still sees the file.
- ETW-TI, where enabled, can see the call stack — and `jumper` puts a
  legitimate `ntdll` frame on it, which is the point, but the *chain* from
  non-module code still exists further down.
- The payload still has an effect you can observe (`calc.exe`).
- `jumper_randomized` does not hide from "a syscall instruction is being
  reached by an indirect jump" — it only breaks SSN/address correlation.

SysWhispers3 is an **AV/EDR user-mode hook bypass with variant sprawl**. It is
not a kernel-level evasion. Report it as T1106 + the injection technique, with
a note on the specific user-mode control bypassed.

### ATT&CK mapping

| ID | Technique | Basis |
|---|---|---|
| T1106 | Native API | generated `Nt*` stubs, hash-resolved |
| T1027.009 | Embedded payload | msfvenom blob in `.rdata` |
| T1620 | Reflective code loading | RW→RX staging of the payload |
| T1055 | Process Injection | `NtCreateThreadEx` into own process |
| T1562.001 | Impair Defenses | user-mode hook bypass by design |

---

## 4.7 Deobfuscating the flag

Identical scheme to Chapters 2 and 3: a masked `.rdata` blob, an 8-byte key as
a `movabs` immediate, little-endian byte ordering, XOR per byte with
`key >> (8 * (i % 8))`.

The only difference in this sample: the unmask routine is reached from a
generated-stub loader, so **the `movabs` sits next to the `SW3_`-shaped code
rather than next to a hand-written stub block.** Find the `movabs` the same
way:

```bash
x86_64-w64-mingw32-objdump -d -M intel syswhispers3_loader.exe | grep -i movabs
```

---

## → Lab 4

**[Open Lab 4 →](../../../../samples/Module4/Sample3/CHALLENGE.md)**

You will identify the recovery method from static evidence alone, prove the
Chapter 2 signature fails, find the SSN/hash indirection, and recover the flag.

---

## Further reading

[`Assets/LINKS.md`](../../Assets/LINKS.md) §1 — SysWhispers3, SysWhispers2,
SysWhispers v1, Hell's Gate, Halo's Gate, FreshyCalls.

> The SysWhispers3 repository is the authoritative source for the template.
> Read `data/base.c` and `syswhispers.py::_get_function_asm_code_mingw` once —
> they are short, and every claim in this chapter is verifiable against them.
