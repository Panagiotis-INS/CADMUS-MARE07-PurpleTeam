# Sample1 — Direct-Syscall Shellcode Loader (x64)

Student writeup for **CADMUS-MARE07, Module 4 / Sample 1**.

A 45,568-byte MinGW-built PE32+ that resolves five NT syscall numbers at runtime,
copies its own syscall stubs into a private RW→RX buffer, and executes a 276-byte
msfvenom `windows/x64/exec CMD=calc.exe` payload without ever passing through a
`kernel32` → `ntdll` jump stub.

> Detonate on `wvvm` only, snapshot first. Static triage on `xavm`. Never run it
> on the analyst workstation.

---

## 0. Quick facts

| Field | Value |
|---|---|
| Path | `samples/Module4/Sample1/sample1.exe` |
| SHA-256 | `7177628513d77744e0734440480dfec15f5a6336dd6b799caa5a1fb3524c439d` |
| MD5 | `a0a662e53436de748fb7c54515bdc4bd` |
| Format | PE32+ executable, x86-64, console subsystem (CUI) |
| Size | 45,568 bytes |
| Sections | 9 — **no RWX section** |
| `TimeDateStamp` | `0x00000000` (deterministic build) |
| Entrypoint RVA | `0x1440` |
| ImageBase | `0x140000000` |
| Payload SHA-256 | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` (276 B) |
| Built with | MinGW-w64 GCC, `--no-insert-timestamp` |

The timestamp is **zero by design** — `-Wl,--no-insert-timestamp` makes the build
reproducible. Two clean builds produce identical bytes. This matters for
analysis: a stable hash is the anchor every other claim hangs off.

---

## 1. Static triage (xavm)

### 1.1 Hashing and type

```bash
sha256sum sample1.exe
file sample1.exe          # PE32+ executable (console) x86-64
```

Record the hash now. Confirm reproducibility with `make clean && make` twice.

### 1.2 Section table

```bash
x86_64-w64-mingw32-objdump -h sample1.exe
```

Nine sections: `.text .data .rdata .pdata .xdata .bss .idata .tls .reloc` —
the standard MinGW template. **Check that none is RWX.** Windows refuses to load
an RWX-sectioned PE on many configurations ("not a valid application for this OS
platform"), and EDR products flag it. This sample deliberately has no RWX
section; the executable buffer is allocated at runtime instead (§2.2).

### 1.3 Imports — the important one

```bash
x86_64-w64-mingw32-objdump -p sample1.exe | sed -n '/DLL Name/,/^$/p'
```

**Two DLLs, 51 functions:** `KERNEL32.dll` and `msvcrt.dll`. Every one is
CRT/runtime plumbing — `VirtualAlloc`, `VirtualProtect`, `GetLastError`,
`EnterCriticalSection`, `__getmainargs`, `_initterm`, `atexit`, …

Three absences are the signal:

1. **No `ntdll.dll` import.** A program calling `NtAllocateVirtualMemory` normally
   imports it. This one does not.
2. **No `CreateThread`.** A thread is spawned somewhere (§2.2).
3. **No `RtlMoveMemory` / `memcpy` from the API side** for the payload copy.

`VirtualAlloc` and `VirtualProtect` *are* imported — but only for the stub
buffer, not for the payload. The distinction matters and is visible in §2.2.

### 1.4 Strings

```bash
strings -n 6 sample1.exe | grep -iE 'nt[A-Z]|stub|SSN|region|thread'
```

```
[*] payload: %u bytes
[+] stub copy @ %p (%zu bytes, RW)
NtAllocateVirtualMemory
NtProtectVirtualMemory
NtCreateThreadEx
NtWaitForSingleObject
NtClose
[-] %s: SSN not resolved (hooked or missing)
[+] %-32s SSN=0x%03X
[+] stub copy RX
[+] RW region @ %p (%zu bytes)
[+] RX region @ %p (old prot 0x%lX)
[+] thread %p created
[+] done
```

A development build: full debug printf left in. Production malware strips these.
Their presence is a gift to the analyst and an indicator of a training sample.

### 1.5 YARA

```bash
cat > sample1.yar <<'EOF'
rule DirectSyscallStub_x64
{
    meta:
        description = "Unpatched direct-syscall stub template (SSN==0)"
    strings:
        $stub = { 4C 8B D1 B8 00 00 00 00 0F 05 C3 }
    condition:
        #stub >= 3
}
EOF
yara sample1.yar sample1.exe
```

Confirmed: **5** matches. The `SSN == 0` in the pattern is deliberate — these are
the **read-only templates** in `.text`. After a run they stay zeroed; only the
heap copy is patched.

Also worth checking: no `0x0F 0x05` outside the five stubs.

### 1.6 Locate the payload blob

`payload.h` compiles to a `static const` array in `.rdata`.

```bash
python3 -c "d=open('sample1.exe','rb').read(); print(d.count(open('payload.bin','rb').read()))"
```

Expect **1**. Carve it without executing anything:

```bash
python3 -c "
d=open('sample1.exe','rb').read()
i=d.find(bytes.fromhex('fc4883e4f0'))
open('carved.bin','wb').write(d[i:i+276])
"
sha256sum carved.bin   # must equal 68f32dc0... above
```

---

## 2. Findings from static analysis

All findings below are from **Ghidra 12.1.4** decompilation via REA, not from
reading the source.

### 2.1 The loader logic

`main` is **`FUN_140008de0`** (859 bytes). The PE entrypoint
`0x140001440 → 0x140001020` is MinGW's `__tmainCRTStartup` and only does
`__getmainargs` → `_initterm` → `__main` → `main`.

Ghidra reports **179 procedures**, **142 strings**, 10 segments, image base
`0x140000000`.

Order of operations, as decompiled:

1. `VirtualAlloc(NULL, 0x37, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)` — **0x37 = 55
   bytes = 5 stubs × 11 bytes**.
2. `memcpy` the 55-byte stub block from `.text` (`&DAT_140001720`) into that buffer.
3. For each stub: resolve SSN, patch it into the **copy**, print `SSN=0x%03X`.
4. `VirtualProtect(buffer, 0x37, PAGE_EXECUTE_READ)` — flip to RX.
5. Call through the patched copies:
   `NtAllocateVirtualMemory` → copy payload → `NtProtectVirtualMemory(RX)` →
   `NtCreateThreadEx` → `NtWaitForSingleObject` → `NtClose`.

### 2.2 Why the runtime copy exists

This is the most interesting design decision in the sample, and it is **not**
cosmetic.

The obvious implementation patches the SSNs in place, directly into `.text`. That
**faults**: `.text` is `MEM_EXECUTE + MEM_READ`, so writing `[stub+4]` raises
`0xC0000005`.

The obvious workaround — put the stubs in their own RWX section — is worse: many
Windows configurations **refuse to load** the binary entirely, returning
*"The specified executable is not a valid application for this OS platform."*

The sample therefore does neither. It copies the templates to a private RW
allocation, patches there, then flips to RX. Result: **no RWX section in the PE**,
**no write to code pages**, and the syscall stubs execute from a buffer the OS was
told about explicitly.

Analysts should recognise this pattern: `VirtualAlloc(RW) → memcpy → VirtualProtect(RX)`
on a small (~55 byte) buffer at startup is a direct-syscall loader, not a payload
staging step. The payload allocation comes *later*.

### 2.3 The stub layout — and the byte that broke it

Decompiled `patch_stub` (`FUN_1400015b0`, 9 bytes):

```c
*(undefined4 *)(param_1 + 4) = param_2;   /* MOV dword ptr [RCX + 0x4], EDX */
```

The offset **`+4`** is load-bearing. The stub is:

```
+0   4C 8B D1        mov r10, rcx      (3 bytes)
+3   B8              mov eax, imm32    (1 byte opcode)
+4   xx xx xx xx     <- imm32 STARTS HERE
+8   0F 05           syscall
+10  C3              ret
```

Writing the SSN at `+5` instead of `+4` shifts it one byte right and smashes the
leading `0x0F` of the `syscall`. The CPU then hits a corrupt opcode at `+8`.
During development this exact off-by-one produced `0xC0000005` at `<copy>+8`
while the console printed perfectly valid SSNs — because the *read* side
(`ssn_from_stub`) correctly used `+4` throughout, so resolution succeeded while
patching silently corrupted the code.

**Verification habit:** dump the patched bytes, don't trust the log line.
`SSN=0x018` proves the number was *known*, not that it was *written correctly*.

### 2.4 The SSN resolution (Hell's Gate)

`FUN_140001690` walks the PEB and parses ntdll's export directory:

1. `gs:[0x60]` → PEB → `Ldr` → `InMemoryOrderModuleList`
2. Case-insensitive compare on `BaseDllName` against `L"ntdll.dll"`
3. PE parse: `MZ` (`0x5a4d`) → `e_lfanew` → `PE` (`0x4550`) → export directory
4. Prologue check `4C 8B D1 B8` → read SSN from `+4`
5. If hooked, scan neighbours at `0x20` stride in both directions, bound 501
   iterations → Halo's Gate fallback, `ssn = neighbour_ssn ∓ delta`

Only the **number** is borrowed from ntdll, never the code.

### 2.5 Compiler / build fingerprint

- MinGW-w64 GCC (`Mingw-w64 runtime failure:` string, `__getmainargs`, `_initterm`)
- `msvcrt.dll` imports — MinGW links the MSVC runtime for stdio, not its own
- `TimeDateStamp = 0` — reproducible build, not a timer-stomp
- No digital signature (Security Directory size 0)
- No PDB path, stripped (`-s`)

### 2.6 Deliberately-evaded controls

| Control | Status |
|---|---|
| ntdll userland hooks on `Nt*` | **Evaded** — syscalls issued directly |
| EDR hook on `VirtualAlloc` for payload | **Evaded** — NT gate used for payload |
| RWX memory scanner | **Evaded** — RW then RX; no RWX section |
| Import-table heuristic | **Partially** — `ntdll` absent, but `VirtualAlloc` present for stubs |
| `NtCreateThreadEx` telemetry | **Not evaded** |
| Image-load event | **Not evaded** — real file on disk |
| Console window | **Not evaded** — CUI, printf to visible console |

The evasion targets userland hooking specifically. Kernel callbacks
(`PsSetCreateThreadNotifyRoutine`, image-load notify) see the whole sequence.

---

## 3. Dynamic analysis (wvvm) — observed

This section reflects an **actual run** on the detonation host, not prediction.

### 3.1 Baseline output

```
[*] payload: 276 bytes
[+] stub copy @ 0000012a93b20000 (55 bytes, RW)
[+] NtAllocateVirtualMemory          SSN=0x018
[+] NtProtectVirtualMemory           SSN=0x050
[+] NtCreateThreadEx                 SSN=0x0C9
[+] NtWaitForSingleObject            SSN=0x004
[+] NtClose                          SSN=0x00F
[+] stub copy RX
[+] RW region @ 0x...
[+] RX region @ 0x...
[+] thread 0x... created
[+] done
```

`calc.exe` opens. Exit code `0`.

**SSN values are build-specific.** On the Server 2019 test host they were
`0x018 / 0x050 / 0x0C9 / 0x004 / 0x00F`. Conversely, a run that resolves
*different* numbers than these is not automatically suspicious — but a run where
any SSN is `0` or the `[-] ... not resolved` line appears means the resolver
failed, likely due to an ntdll hook or a patched export.

### 3.2 Confirming the stub buffer

The `[+] stub copy @ <addr>` line gives the allocation directly. In Process
Explorer / x64dbg, that address should be a **55-byte private RW region** that
becomes **RX** immediately before the first syscall. Dump it:

- `stub+0` must be `4C 8B D1` for every stub
- `stub+4` holds the SSN
- `stub+8` must be `0F 05` — **if this is not `0F 05`, the build is broken**

That last check is the one that would have caught the off-by-one in seconds.

### 3.3 Behaviour under a debugger

Set a breakpoint on `kernel32!VirtualAlloc` and `ntdll!NtAllocateVirtualMemory`:

- `VirtualAlloc` **trips once** (the 55-byte stub buffer, size `0x37`)
- `VirtualAlloc` **does not trip** for the 276-byte payload
- `ntdll!NtAllocateVirtualMemory` **does not trip** — the payload allocation
  goes through the copied stub

The 0x37 allocation size is a reliable fingerprint of this sample.

### 3.4 Runtime artefacts

- **Procmon:** `Thread Create` on the sample's PID at an address outside any
  loaded module — that is the payload region.
- **TCPView:** `calc.exe` appears with **no network sockets**. This payload is a
  `CMD=` exec, not a beacon.

---

## 4. ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Native API | T1106 | Five `Nt*` gates, no ntdll import |
| Direct Syscalls / API unhooking | T1562.001-adjacent | `mov r10, rcx` / `syscall` stubs |
| Process Injection | T1055 | Shellcode executed in a new thread |
| Obfuscated Files or Information | T1027 | Raw shellcode embedded as a data array |
| Execution: Command and Scripting Interpreter | T1059 | `calc.exe` via `windows/x64/exec` |

---

## 5. Detection opportunities

**1. Small RW→RX buffer at startup.** A `VirtualAlloc` of ≤ 128 bytes followed
within milliseconds by `VirtualProtect(RX)` and a `syscall` from that buffer is
highly specific. This sample's signature is **`VirtualAlloc(size=0x37)`**.

**2. `0F 05` outside `ntdll`.** ETW Threat-Intelligence
(`Microsoft-Windows-Threat-Intelligence`) raises syscall-from-non-expected-region
events on Win10 1803+ when the provider is enabled.

**3. Import-table heuristic.** `.text` containing `mov r10, rcx` + `mov eax, imm32`
+ `syscall` sequences — the YARA rule in §1.5.

**4. Thread start outside any module.** Sysmon **event 8**, filtered against
loaded-module ranges.

**5. NtCreateThreadEx telemetry.** Unavoidable without deeper evasion; still the
cheapest detection surface for this class.

---

## 6. What this sample does not do

- **No networking.** No `connect`, `WinInet`, `ws2_32`. Cannot beacon or exfiltrate.
- **No persistence.** No registry, Startup folder, or service.
- **No anti-debug.** Runs happily under x64dbg.
- **No ntdll re-mapping.** Uses the real ntdll to *read* SSNs; only the call path bypasses it.
- **No packing.** No UPX; `Mingw-w64 runtime failure` string is plainly visible.
- **No self-modification** beyond patching its own heap copy of the stubs.

---

## 7. Build

```bash
make payload     # msfvenom -> payload.bin -> payload.h
make             # sample1.exe
make asm         # objdump the stub templates
make clean
```

Requires `x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-as`, `python3`,
`msfvenom`.

**Two Makefile flags are load-bearing — do not remove them:**

- **`-masm=intel` must NOT be present.** With it set, GCC reinterprets AT&T
  inline-asm operand order and turns the PEB read `mov rax, gs:[0x60]` into a
  **store** `mov gs:[0x60], rax`, corrupting the TEB's PEB pointer and faulting
  at the first dereference.
- **`-Wl,--no-insert-timestamp`** keeps `TimeDateStamp` at zero so builds are
  byte-identical. Without it every `make` yields a different hash and no test
  result is attributable to a specific binary.

---

## 8. Report template

```
Sample:      sample1.exe
SHA-256:     7177628513d77744e0734440480dfec15f5a6336dd6b799caa5a1fb3524c439d
Family:      direct-syscall loader (Hell's Gate), msfvenom windows/x64/exec
Stager:      none — single-stage, fully embedded
Payload:     calc.exe (276 B, no encoder)
C2:          none
Persistence: none
Evasion:     direct syscalls, runtime stub copy (RW->RX), no RWX section
Verdict:     BENIGN_TEST — calc.exe is the only effect
Confidence:  high (byte-verified, observed execution, reproducible build)
```
