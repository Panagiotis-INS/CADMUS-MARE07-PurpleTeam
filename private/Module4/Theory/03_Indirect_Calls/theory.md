# Chapter 3 — Identifying Indirect Syscalls by Static Analysis

**Module 4, Part 3 of 4** · Reading ≈ 30 min · then **Lab 3** (~90 min)

> Prerequisite: Chapters 1 and 2. You need the stub layout and the Hell's/Halo's
> Gate sign convention before this makes sense.

---

## Learning objectives

1. Explain what an indirect syscall changes, and what it does not.
2. Read the three-instruction trampoline and say where the `syscall` retires.
3. Find the SSN store and the gadget pointer in a stripped binary.
4. Explain why the naive YARA rule from Chapter 2 misses this sample.
5. Recover the embedded flag without running the binary.

---

## 3.1 The one sentence that matters

> **`syscall` takes its number from `EAX`, not from where the instruction
> lives.**

Chapter 2 used that fact to execute `0F 05` from a heap buffer. That works, but
it leaves a tell: at the instant the syscall retires, **`RIP` points outside any
loaded module**. Detection logic that says "a syscall came from non-image
memory" catches it.

An **indirect syscall** keeps the SSN in `EAX` — but makes the instruction
execute from **inside `ntdll`**, so `RIP` looks legitimate.

![Indirect syscall flow](../img/04_indirect_syscall_flow.png)

---

## 3.2 The trampoline

An indirect loader uses **one shared trampoline** instead of N stubs. From
Challenge `C3`'s `syscall_trampoline.asm`:

```asm
.data
wSystemCall:        .long 0        ; the SSN, refreshed before each call
    .align 8
qSyscallInsAdress:  .quad 0        ; address of a `0F 05` inside ntdll

.text
SetSSn:                            ; SetSSn(DWORD ssn, PVOID gadget)
    mov [qSyscallInsAdress], rax
    mov [wSystemCall], eax
    mov  eax, ecx                  ; ssn
    mov [wSystemCall], eax
    mov [qSyscallInsAdress], rdx   ; gadget
    ret

RunSyscall:                        ; same arg registers as the Nt* prototype
    mov  r10, rcx                  ; syscall ABI
    mov  eax, [wSystemCall]        ; ← SSN from a GLOBAL, not an immediate
    jmp  [qSyscallInsAdress]       ; ← jump into ntdll's 0F 05
    ; unreachable - ntdll's ret returns to RunSyscall's caller
```

Three differences from the direct design, and they are all that matters:

| | Direct | Indirect |
|---|---|---|
| SSN opcode | `B8 imm32` (immediate, embedded) | `8B 05 disp32` (`mov eax, [rip+…]`, from a global) |
| How control reaches `0F 05` | falls through into it | `jmp [mem]` to an address resolved at runtime |
| RIP during `syscall` | your buffer | `ntdll` |

**The `jmp [qSyscallInsAdress]` is the signature.** An indirect load followed by
an indirect jump, where the jump target is a global the code wrote to at
startup, is the static shape. There is no `0F 05` anywhere in the image.

---

## 3.3 Finding the gadget — "Hell's Hall"

The trampoline needs *an* address of a `0F 05` instruction inside `ntdll`. The
observation behind Hell's Hall is that it **does not have to be a canonical stub
tail**. Any `0F 05` in `ntdll` works, because the number comes from `EAX`.

The implementation (in `Challenges/hellsgate.h::find_syscall_instruction`):

```
start = anchor + 0xFF              // anchor = the resolved Nt* export
for z in 0 .. 0x1000:
    if start[z] == 0F && start[z+1] == 05: return start + z
fallback: scan backwards from anchor
```

Why start `0xFF` past the anchor? To get out of the hooked stub body and land in
unrelated code — a `0F 05` that no EDR bothers to hook because it isn't a stub.

> **Historical note:** early implementations required the gadget to be the tail
> of a *canonical* stub (with the `4C 8B D1 B8` prologue). That breaks on builds
> where the stub layout differs. Dropping that constraint is what makes the
> technique portable — and it's why you should not be surprised by a gadget
> address that is *not* inside any `Nt*` function.

---

## 3.4 Static tells, in priority order

### Tell 1 — no `0F 05` in the image at all

```bash
python3 -c "print(open('indirect_payload.exe','rb').read().count(bytes.fromhex('0f05')))"
# 0
```

A binary that clearly does NT work but has **zero** `0F 05` bytes is not
"clean" — it's indirect. This is the single strongest tell, and it's why the
Chapter 2 YARA rule returns nothing here.

### Tell 2 — the trampoline shape

```
mov r10, rcx                 49 89 CA      (note: NOT 4C 8B D1 — see below)
mov eax, [rip+disp32]        8B 05 xx xx xx xx
jmp  [rip+disp32]            FF 25 xx xx xx xx
```

> **Why `49 89 CA` and not `4C 8B D1`?** `mov r10, rcx` has two encodings
> depending on operand size prefix usage by the assembler. GNU-as emits
> `49 89 CA` (64-bit form) in the trampoline, whereas Microsoft's linker emits
> `4C 8B D1` in `ntdll`. **A tool that greps only for `4C 8B D1` will miss this
> sample entirely.** Search for both, and prefer
> `mov r10, rcx` *followed by* an indirect load and indirect jump.

> **False-positive warning, measured.** Run `Tools/triage.py` on either
> challenge sample and you will see ~52 hits for `8B 05` and ~53 for `FF 25` —
> in *both*, including the direct one. Those encodings are everywhere in normal
> compiler output. **Counting them tells you nothing.** What matters is that
> they appear *adjacent* to `mov r10, rcx`, in that exact three-instruction
> order. This is why the YARA rule in Task 6 uses a contiguous pattern rather
> than a count.

### Tell 3 — two writable globals beside the trampoline

In `.data` you will see a 4-byte and an 8-byte value, both zero in the file,
both written by `SetSSn` before any call. In Ghidra these show up as
`DAT_14000a000` (the SSN) and `DAT_14000a008` (the gadget pointer), referenced
by the trampoline and by `SetSSn`.

### Tell 4 — `jmp [mem]` into a non-imported module

The trampoline's `jmp qword ptr [rip+X]` target is computed at runtime from
`ntdll`'s export table. Statically the target is unknown — you must reconstruct
it. That reconstruction **is** the lab exercise.

### Tell 5 — the import table is *even thinner* than a direct loader

| Sample | `ntdll` | `VirtualAlloc` | `VirtualProtect` |
|---|---|---|---|
| normal | ✅ | ✅ | ✅ |
| direct (C2) | ❌ | ✅ (for stubs) | ✅ (for stubs) |
| indirect (C3) | ❌ | ❌ | ❌ |

A binary that imports neither `VirtualAlloc` **nor** `ntdll` but still allocates
and threads is issuing those calls through the trampoline. There is nowhere else
they can come from.

---

## 3.5 What indirect syscalls do *not* evade

This is the part students get wrong. An indirect syscall is **not stealth**.

| Control | Direct | Indirect |
|---|---|---|
| User-mode prologue hook on `Nt*` | evaded | evaded |
| "syscall from non-image memory" heuristic | **caught** | evaded |
| Kernel thread-creation callback (`PsSetCreateThreadNotifyRoutine`) | **caught** | **caught** |
| Image-load notification (file on disk) | **caught** | **caught** |
| ETW-TI provider (if enabled) | caught | often caught — it can inspect the *call stack*, not just RIP |
| A console window and a `calc.exe` child | visible | visible |

The point of indirect syscalls is to survive **one specific heuristic**. It buys
you nothing against kernel callbacks, which sit *below* everything discussed in
this module.

![Detection surface](../img/06_detection_surface.png)

---

## 3.6 Deobfuscating the embedded flag

Both challenge samples carry their flag in a **masked rodata blob**, not as
plaintext. Static recovery is arithmetic, not execution:

```
for i in range(len(blob)):
    flag[i] = blob[i] XOR ((KEY >> (8 * (i % 8))) & 0xFF)
```

The `KEY` is a `#define` baked into the generated `flag_blob.h`. In a *shipped*
binary you do not have that header — you recover the key by watching what the
unmask loop XORs with, or simply try the 8 key bytes you see as immediates in
the loop.

**This is the core Flag-Finding skill for this module:** if `strings` finds
nothing and the blob is non-printable, stop looking for plaintext and start
looking for the XOR.

---

## 3.7 Summary table — direct vs indirect, end to end

| Question | Direct (C2) | Indirect (C3) |
|---|---|---|
| `0F 05` in image? | 5 | 0 |
| Stub prologue in image? | 5 × `4C 8B D1 B8` | 1 × `49 89 CA` trampoline |
| SSN operand | immediate `B8 imm32` | memory `8B 05 disp32` |
| Needs RWX? | no | no |
| Needs `VirtualAlloc` import? | yes (stub buffer) | no |
| RIP during syscall | own buffer | ntdll |
| Chapter 2 YARA rule matches? | yes | **no** |

---

## → Lab 3

**[Open Lab 3 →](../../Challenges/Indirect_Payload/CHALLENGE.md)**

You will recover the SSN store address, the gadget pointer slot, and the flag —
all statically.

---

## Further reading

[`Assets/LINKS.md`](../../Assets/LINKS.md) §1 — Hell's Hall, SysWhispers3,
Tartarus Gate.

> **Next:** [Chapter 4 — SysWhispers3](../04_SysWhispers3/theory.md) takes the
> two techniques from Chapters 2 and 3 and shows what happens when a
> *generator* produces them.
