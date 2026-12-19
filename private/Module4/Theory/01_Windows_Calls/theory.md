# Chapter 1 — How Windows Calls Work

**Module 4, Part 1 of 3** · Reading time ≈ 25 min · Quiz at the end (10 questions)

---

## Learning objectives

By the end of this chapter you can:

1. Trace a call from a Win32 API function down to the kernel and back.
2. Explain what a **syscall number (SSN)** is and why it is build-specific.
3. Read a `ntdll` stub byte-for-byte and say what each instruction does.
4. Explain how user-mode hooks work, and therefore what they can and cannot see.
5. Say precisely what "direct" and "indirect" syscalls are *bypassing*.

---

## 1.1 The four layers of a Windows call

Almost every Windows operation a program performs travels through the same
stack of layers. Take `CreateFileW` — opening a file:

```
   your code
      │  call CreateFileW
      ▼
 ┌────────────────────────────────────────────┐
 │ LAYER 1 — Win32 API    kernel32.dll         │  documented, friendly
 │           CreateFileW                        │  (convert types, do
 │              └─► CreateFileA ─► ...          │   error translation)
 └────────────────────────────────────────────┘
      │
      ▼
 ┌────────────────────────────────────────────┐
 │ LAYER 2 — Native API   ntdll.dll            │  UNdocumented, raw
 │           NtCreateFile                       │  NTSTATUS returns
 └────────────────────────────────────────────┘
      │   mov r10, rcx
      │   mov eax, <SSN>
      │   syscall          ← the Ring3 → Ring0 gate
      ▼
═══════════════════ privilege boundary ═══════════════════
      │
      ▼
 ┌────────────────────────────────────────────┐
 │ LAYER 3 — Kernel       ntoskrnl.exe          │  the real implementation
 │           nt!NtCreateFile                    │
 └────────────────────────────────────────────┘
      │
      ▼
 ┌────────────────────────────────────────────┐
 │ LAYER 4 — Drivers / filesystem               │  fltmgr, ntfs.sys, disk
 └────────────────────────────────────────────┘
```

**Key idea.** Layers 1, 3 and 4 are the system's actual behaviour. **Layer 2 is
a doorway.** Everything this module is about lives at Layer 2.

![Windows API call chain](../img/01_win_api_call_chain.png)

### Why Layer 1 exists at all

`kernel32.dll` (and `user32`, `advapi32`, …) are **convenience wrappers**.
`CreateFileW` does things `NtCreateFile` does not:

- converts a Unicode path into an NT object-manager path (`\??\C:\…`)
- turns `NTSTATUS` (`0xC0000034`) into a Win32 error (`ERROR_FILE_NOT_FOUND`)
- fills in `SECURITY_ATTRIBUTES`, translates `dwShareMode` flags, etc.

Functionally you *could* call `NtCreateFile` directly. Malware often does,
precisely because **fewer layers means fewer hooks**.

### Not every Win32 call is a syscall

`GetLastError`, `lstrlenW`, `IsDebuggerPresent` (the naive version) and much of
the C runtime are **pure user-mode**. They never cross into the kernel. Knowing
which is which matters when you start counting syscalls.

---

## 1.2 The Native API and the SSN

`ntdll.dll` is the lowest user-mode layer before the CPU switches to Ring 0. It
exports two families of functions with **identical bodies**:

| Family | Example | Who calls it |
|---|---|---|
| `Nt*` | `NtCreateFile` | everything (documented by MS for drivers) |
| `Zw*` | `ZwCreateFile` | kernel-mode code |

In user mode `ZwCreateFile` and `NtCreateFile` are **the same address**. Inside
the kernel they differ (the `Zw` variant sets the previous-mode flag). This
module only deals with the user-mode side.

Each `Nt*` function begins with a **syscall stub**. On x64 it is exactly 21
bytes of boilerplate followed by a `ret`:

![SSN stub anatomy](../img/02_ssn_stub_anatomy.png)

```asm
ntdll!NtCreateFile:
    4C 8B D1        mov  r10, rcx        ; syscall ABI: arg1 shadow
    B8 xx xx xx xx  mov  eax, <SSN>      ; <-- THE SYSCALL NUMBER (SSN)
    0F 05           syscall              ; cross to Ring 0
    C3              ret                  ; back in user mode
```

> `xx xx xx xx` is deliberately shown as a placeholder. The real value differs
> per Windows build — see §1.2. Look it up for *your* target in
> [j00ru's syscall table](https://github.com/j00ru/windows-syscalls) rather
> than trusting a number from a tutorial.

Four things to internalise:

1. **`mov r10, rcx`** — the syscall instruction destroys `rcx`, so the first
   argument is parked in `r10` first. This is an AMD64 ABI convention, not a
   Windows one. **It is also the perfect signature** — the byte sequence
   `4C 8B D1` is how every tool in this module finds a stub.
2. **`mov eax, imm32`** — the SSN goes in `EAX`. **The kernel dispatches on
   `EAX`, not on where the instruction lives.** This single fact is the entire
   basis of indirect syscalls.
3. **`syscall`** — transitions to Ring 0, lands in `nt!KiSystemCall64`.
4. **`ret`** — returns to the caller.

### The SSN is build-specific and NOT alphabetical

This trips up everyone the first time:

- SSNs are **assigned by the linker** that builds `ntdll.dll`.
- They change **between Windows builds** — the same `NtCreateFile` has a
  different number on Windows 10 1903 than on Server 2019 or Windows 11 24H2.
- They follow **address order** of the stubs in `ntdll`, which is generally
  *not* alphabetical by name and is not stable across versions.

> **Worked example you can run:** on the detonation host (`wvvm`), open
> `ntdll.dll` in x64dbg, go to the export `NtAllocateVirtualMemory`, and read
> the `mov eax, ...` immediate. Repeat on any other Windows build you can
> access. The numbers differ. That is the entire argument for runtime
> resolution, demonstrated in ninety seconds.

> **Consequence:** you cannot hard-code SSNs for a target you don't know. You
> must *resolve them at runtime* — which is exactly what Chapter 2 and 3 teach.

---

## 1.3 What happens inside `syscall`

![Direct syscall flow](../img/03_direct_syscall_flow.png)

On x64 the sequence is:

```
user mode                     │  kernel mode
─────────────────────────────┼───────────────────────────────
mov r10, rcx                  │
mov eax, <SSN>               │
syscall ──────────────────────┼─► nt!KiSystemCall64
                              │     save user RIP → RCX, RFLAGS → R11
                              │     swap to kernel stack
                              │     read SSDT[EAX]  ← dispatch by SSN!
                              │     call nt!NtCreateFile
                              │     sysret ────────┐
◄─────────────────────────────┼────────────────────┘
                              │
ret                           │
```

The **SSDT** (System Service Descriptor Table) is the kernel's lookup array:
index `EAX` → function pointer. This is why the SSN is all that matters.

---

## 1.4 User-mode hooks — and their blind spot

EDR products do not usually patch the kernel. They patch **`ntdll` in user
mode**, in your process. The classic move:

```
BEFORE                          AFTER (EDR loaded)
ntdll!NtCreateFile:              ntdll!NtCreateFile:
  4C 8B D1  mov r10, rcx           E9 12 34 56 78  jmp <edr.dll+0x1234>
  B8 xx..   mov eax, <SSN>        ...             (copied original elsewhere,
  0F 05     syscall                                   or re-emitted later)
  C3        ret
```

Any program calling `NtCreateFile` **by name through the IAT** lands in the
hook first. The EDR logs it, optionally inspects arguments, then lets it
through.

### The blind spot, in one sentence

> The hook lives at the *stub's entry point*. If you never call the stub's entry
> point, the hook never runs.

Your program can:

- read the SSN out of the stub (`mov eax, imm32` is still in the hooked stub's
  bytes, or in a neighbouring clean stub), and
- execute a `syscall` instruction **itself**,

and the EDR's user-mode hook is simply skipped. The kernel still runs the same
`nt!NtCreateFile`.

![Direct vs indirect](../img/05_direct_vs_indirect.png)

---

## 1.5 Direct vs Indirect — the distinction in one table

Both techniques skip the hook. They differ in **where the `0F 05` instruction
physically is** when it executes.

| | **Direct syscall** | **Indirect syscall** |
|---|---|---|
| Where `syscall` lives | your own code (heap buffer or `.text`) | inside `ntdll.dll` |
| How SSN reaches EAX | `mov eax, imm32` (your bytes) | `mov eax, [global]` then `jmp [gadget]` |
| RIP during `syscall` | your address → **outside any module** | `ntdll` address → **looks legitimate** |
| Defeats prologue hooks | ✅ | ✅ |
| Defeats "syscall from non-module memory" heuristics | ❌ | ✅ |
| Where the SSN still comes from | `ntdll` (read once) | `ntdll` (read once) |

**Both still borrow the SSN from `ntdll`.** Neither one "unhooks" anything —
they both rely on the real, clean `mov eax, imm32` bytes being readable
somewhere in `ntdll`. That is why the next two chapters are really about
**finding an SSN safely**, not just about issuing a syscall.

---

## 1.6 Why an analyst should care

If you only ever look at the **import table**, all three of these look
identical — and none of them look like they allocate memory:

| Sample | `ntdll` import | `VirtualAlloc` import | actually allocates? |
|---|---|---|---|
| normal malware | ✅ `NtAllocateVirtualMemory` | maybe | yes, visibly |
| direct syscall | ❌ | ✅ (for stubs) | yes, invisibly |
| indirect syscall | ❌ | ❌ | yes, invisibly |

The import table will lie to you. From Chapter 2 onward, you will learn the
structural tells that survive a stripped binary.

---

## 1.7 Quick self-check before the quiz

Answer these to yourself:

1. Which `EAX` value does the kernel dispatch on — the SSN or the address?
2. Where does `mov r10, rcx` come from, and what is it for?
3. Why can't I hard-code `NtCreateFile`'s SSN?
4. If an EDR hooks `NtCreateFile`'s first byte, what exactly does a direct
   syscall skip?
5. What is different about the RIP at the moment `syscall` executes, direct vs
   indirect?

---

## → Quiz

**[Open the Chapter 1 quiz (10 questions) →](../../Quiz/Quiz_01_Windows_Calls.md)**

Answer key is in a separate file: `Quiz/Quiz_01_Windows_Calls_ANSWERS.md`.
Do not open it until you have answered all ten.
