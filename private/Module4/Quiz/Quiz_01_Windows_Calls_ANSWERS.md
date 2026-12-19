# Quiz — Chapter 1: Answer Key

> **Spoilers.** Do not read until you have answered all ten questions.

| Q | Answer | Why |
|---|---|---|
| 1 | **B** | The kernel dispatches `SSDT[EAX]`. The instruction's address is irrelevant to dispatch — which is the whole basis of indirect syscalls (§1.3). |
| 2 | **C** | `syscall` overwrites `RCX` with the return address and `R11` with the flags, so the first argument is preserved in `R10` first (§1.2). |
| 3 | **C** | SSNs are assigned by the `ntdll` linker and vary between builds; hence runtime resolution (§1.2). |
| 4 | **B** | User-mode EDR hooks the stub's entry point in the process's own `ntdll` mapping (§1.4). Kernel callbacks exist too, but they are not the *classic user-mode* hook. |
| 5 | **B** | No `ntdll` import but privileged memory ops present is the direct/indirect syscall pattern; `VirtualAlloc` is imported only for the stub buffer (§1.6). |
| 6 | **B** | `4C 8B D1` = `mov r10, rcx`; `B8` = `mov eax, imm32`. The SSN follows at `+4` (§1.2). |
| 7 | **B** | `+0` = the three bytes of `mov r10,rcx`, `+3` = the `B8` opcode, `+4` = the imm32. Writing at `+5` corrupts the `syscall` (§1.2). |
| 8 | **C** | The copy-then-patch approach needs no RWX section and never writes to RX code pages — it was designed specifically to avoid both failure modes (§1.4 and Chapter 2). |
| 9 | **C** | An indirect trampoline (SSN loaded from a global, `jmp` through a pointer) plus absent `ntdll` imports is the strongest *static* tell. RWX sections are a different indicator and are weak/ambiguous (§1.5–1.6). |
| 10 | **A** | Both techniques need a valid SSN for the target build, read from a clean `mov eax, imm32` in `ntdll`. Neither unhooks anything (§1.5). |

---

## Notes on common wrong answers

- **Q7 answered A or C.** Off-by-one in the stub is *the* classic bug this
  module's Challenge C2 plants deliberately. The imm32 starts at `+4`.
- **Q9 answered D.** RWX sections are a *poor* indicator — many legitimate
  binaries and JIT engines have them, and modern failing configurations refuse
  to load them at all. Absent `ntdll` imports + a trampoline is far stronger.
- **Q10 answered D.** The opcode `0F 05` is well known; what is *not* known
  ahead of time is the SSN for the target build.
