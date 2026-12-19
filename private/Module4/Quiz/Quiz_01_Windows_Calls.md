# Quiz — Chapter 1: How Windows Calls Work

**10 questions · multiple choice · one correct answer each**

Do not open `Quiz_01_Windows_Calls_ANSWERS.md` until you have finished.
Scoring guide at the bottom.

---

### Q1. What does the `syscall` instruction on x64 use to decide *which* kernel
function runs?

- **A.** The address of the instruction that executed `syscall`
- **B.** The value in `EAX` (the syscall number)
- **C.** The value in `RCX`
- **D.** The address stored in `ntdll`'s export table entry for `Nt*`

---

### Q2. In a canonical `ntdll` syscall stub, what is the purpose of
`mov r10, rcx`?

- **A.** It clears the first argument register before the call
- **B.** It copies the SSN into `R10` for the kernel to read
- **C.** It preserves the first argument, because `syscall` clobbers `RCX`
- **D.** It is a nop-equivalent inserted for alignment

---

### Q3. Which statement about syscall numbers (SSNs) is correct?

- **A.** They are fixed across all Windows versions for a given function name
- **B.** They are assigned alphabetically by export name
- **C.** They are build-specific and must be resolved at runtime
- **D.** They are supplied by the PE loader at image-load time

---

### Q4. An EDR product wants to observe every `NtCreateFile` call. Where does
the *classic* user-mode hooking technique place its patch?

- **A.** In `ntoskrnl.exe`, on `nt!NtCreateFile`
- **B.** At the entry point of `ntdll!NtCreateFile`
- **C.** In the SSDT
- **D.** On the `0F 05` instruction inside `KiSystemCall64`

---

### Q5. A sample has **no** `ntdll.dll` import descriptor, but the import table
shows `VirtualAlloc` and `VirtualProtect` from `kernel32.dll`. What is the most
likely explanation?

- **A.** The binary is packed and the import table is fake
- **B.** It resolves NT calls directly from `ntdll` by parsing exports at runtime
- **C.** It never allocates memory
- **D.** It is a .NET assembly that imports nothing meaningful

---

### Q6. What is the byte signature `4C 8B D1 B8` used for in these labs?

- **A.** Detecting UPX-packed sections
- **B.** Locating a syscall stub and the SSN that follows it
- **C.** Identifying a TLS callback
- **D.** Finding the PE entry point

---

### Q7. The bytes of a canonical x64 syscall stub are:

```
4C 8B D1 B8 xx xx xx xx 0F 05 C3
```

At which offset within the stub does the 32-bit SSN begin?

- **A.** `+3`
- **B.** `+4`
- **C.** `+5`
- **D.** `+8`

---

### Q8. You `VirtualAlloc` 55 bytes RW, copy five 11-byte stub templates into it,
patch the SSNs, then `VirtualProtect` the region to RX and execute from it.
Which statement is true?

- **A.** This requires an RWX PE section, otherwise Windows refuses to load it
- **B.** This writes to `.text`, which will fault with `0xC0000005`
- **C.** No RWX section is needed and no code page is written to
- **D.** The stubs must remain RW after patching or the CPU cannot read them

---

### Q9. Which import-table observation is the *strongest* static indicator that
a binary may be issuing **indirect** syscalls?

- **A.** It imports `CreateFileW` and `WriteFile`
- **B.** It imports `ntdll.dll` and `LoadLibraryExW`
- **C.** It has no `ntdll` import yet performs privileged memory operations, and
  its `.text` contains a trampoline that loads an SSN from a global and `jmp`s
  through a pointer
- **D.** It has an RWX section

---

### Q10. Both direct and indirect syscalls still depend on reading something
from `ntdll` at runtime. What is it?

- **A.** The syscall number, read from a clean stub's `mov eax, imm32` bytes
- **B.** The kernel's SSDT base address
- **C.** The PE loader's import descriptors
- **D.** The `syscall` instruction's opcode, which is not known otherwise

---

## Scoring

| Score | Verdict |
|---|---|
| 10/10 | You are ready for Chapter 2 |
| 8–9 | Re-read §1.2 and §1.4, then proceed |
| 6–7 | Re-read the whole chapter; the hook model is the part to fix |
| ≤5 | Chapter 2 will not make sense yet — redo the chapter and the self-check |

Record your answers before opening the key.
