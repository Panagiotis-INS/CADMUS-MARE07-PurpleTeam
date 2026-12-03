# Sample1 — Direct-Syscall Shellcode Loader (x64)

Student writeup for **CADMUS-MARE07, Module 4 / Sample 1**.

A 45 KB MinGW-built PE32+ that resolves five NT syscall numbers at runtime and
executes a 276-byte msfvenom `windows/x64/exec CMD=calc.exe` payload without
ever touching a `kernel32` → `ntdll` jump stub.

> Detonate on `wvvm` only, snapshot first. Static triage on `xavm`. Never run it
> on the analyst workstation.

---

## 0. Quick facts

| Field | Value |
|---|---|
| Path | `samples/Module4/Sample1/sample1.exe` |
| SHA-256 | `4d027966ee5d227b6fa65dbf4e1f7a316f6d31d6eced837dca67edabd135cb29` |
| MD5 | `20c6e55bb5255a4c02338a5a40d57ffb` |
| Format | PE32+ executable, x86-64, console subsystem (CUI) |
| Size | 45,568 bytes |
| Compile stamp | 2026-12-04 00:39:10 UTC (**future-dated — see §2**) |
| ImageBase | `0x140000000`, entrypoint RVA `0x1440` |
| Payload SHA-256 | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` (276 B) |

Build it yourself with `make` (see `Makefile`); the repo copies `samples/` to
every VM's Desktop during provisioning.

---

## 1. Static triage (xavm)

Run these in order. Each one either rules something out or hands the next step
a concrete pointer.

### 1.1 Hashing and type

```bash
sha256sum sample1.exe
file sample1.exe          # PE32+ executable (console) x86-64
```

Record the hash in the case notes now — every later claim hangs off it.

### 1.2 PE header walk

```bash
python3 - <<'EOF'
import pefile
pe = pefile.PE("sample1.exe")
print("machine :", hex(pe.FILE_HEADER.Machine))       # 0x8664 = x64
print("subsys  :", pe.OPTIONAL_HEADER.Subsystem)      # 3 = console
print("entry   :", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print("built   :", pe.FILE_HEADER.TimeDateStamp)
for s in pe.sections:
    print(s.Name.decode().strip("\x00"), hex(s.Characteristics))
EOF
```

**What to look for.** Nine sections (`.text .data .rdata .pdata .xdata .bss
.idata .tls .reloc`) is the normal MinGW template — the section *count* is not
the finding. The finding is what is inside `.text` and what is **absent** from
the import table.

### 1.3 Imports — the important one

```bash
x86_64-w64-mingw32-objdump -p sample1.exe | sed -n '/DLL Name/,/^$/p'
```

Result: **two DLLs, 50 functions total** — `KERNEL32.dll` (14) and
`msvcrt.dll` (36). Every one is CRT/runtime plumbing (`EnterCriticalSection`,
`GetCPInfo`, `MultiByteToWideChar`, `SetUnhandledExceptionFilter`, `Sleep`,
`TlsGetValue`, `__getmainargs`, `_initterm`, `atexit`, …). Not a single
authentic Win32 API.

Three absences are the signal:

1. **No `ntdll.dll` import.** A program that wants to call `NtAllocateVirtualMemory`
   the normal way imports it. This one does not.
2. **No `VirtualAlloc`.** Memory for the payload has to come from somewhere.
3. **No `CreateThread`, no `LoadLibrary`/`GetProcAddress` pair that would be
   used to fetch either.** `GetProcAddress` is present, but nothing in the
   import list explains what it resolves.

An executable that allocates, marks executable, and spawns a thread while
importing none of the APIs that do those things is doing them below the API
layer. `msvcrt` is the giveaway that this is a GCC/MinGW C program: MinGW links
the MSVC runtime for stdio rather than its own. That is the hypothesis the rest
of the analysis tests.

### 1.4 Strings

```bash
strings -n 6 sample1.exe | grep -iE 'nt[A-Z]|payload|SSN|region|thread'
```

Yields, in order:

```
[*] payload: %u bytes
NtAllocateVirtualMemory
NtProtectVirtualMemory
NtCreateThreadEx
NtWaitForSingleObject
NtClose
[-] %s: SSN not resolved (hooked or missing)
[+] %-32s SSN=0x%03X
[-] NtAllocateVirtualMemory: 0x%08lX
[+] RW region @ %p (%zu bytes)
...
```

The symbol names plus the `SSN=0x%03X` format string confirm the hypothesis
before disassembly. This is a **development build** — the author left debug
printf in. Production malware strips these; their presence is a gift to the
analyst and worth noting as an indicator of a training/student sample.

### 1.5 YARA

```bash
cat > sample1.yar <<'EOF'
rule DirectSyscallStub_x64
{
    meta:
        description = "Contiguous direct-syscall prologues in a PE"
    strings:
        $stub = { 4C 8B D1 B8 ?? ?? ?? ?? 0F 05 C3 }
    condition:
        #stub >= 3
}
EOF
yara sample1.yar sample1.exe
```

Confirmed match: **5** occurrences of the stub pattern and **5** `0F 05`
(`syscall`) instructions in the whole binary — one per stub, no others.

Also worth a pass: raw shellcode scanners (e.g. `findstr`/hex for the msfvenom
`fc 48 83 e4 f0` `call $+0` prologue, which sits in `.rdata` inside the copied
`payload[]` array).

### 1.6 Locate the payload blob

`payload.h` compiles to a `static const` array, so it lands in `.rdata`.

```bash
grep -aob $'\xfc\x48\x83\xe4\xf0' sample1.exe
python3 -c "d=open('sample1.exe','rb').read(); print(d.count(open('payload.bin','rb').read()))"
```

Expect exactly one hit at **file offset `0x89c0`**, inside `.rdata`
(file range `0x8800`–`0x9a58`, RVA `0x14000b000` + `0x1258`), and exactly one
exact copy of `payload.bin` in the whole file. Carving it out gives you the
stage-2 bytes without executing anything:

```bash
python3 -c "
d=open('sample1.exe','rb').read()
i=d.find(bytes.fromhex('fc4883e4f0'))
open('carved.bin','wb').write(d[i:i+276])
"
sha256sum carved.bin   # should equal the payload SHA-256 above
```

---

### 1.7 REA evidence — Ghidra 12.1.4 decompilation + engine-free inspectors

REA (`reverse-engineer-anything`, `rea-agents@6.7.0`) was used throughout.
Native decompilation ran against **Ghidra 12.1.4**
(`GHIDRA_INSTALL_DIR=/home/neuro/Desktop/Tools/GHIDRA/ghidra_12.1.4_PUBLIC`);
`rea doctor --client claude_code --json` reports `providerInspections.ghidra`
as `configured: true, available: true, version: 12.1.4` with all nine checks
green (`configuration`, `platform`, `architecture`, `installation`, `version`,
`headless`, `native_decompiler`, `java`).

Run these yourself:

```bash
npx -y rea-agents@6.7.0 inspect-pe-resources ./sample1.exe --json
npx -y rea-agents@6.7.0 inspect-go-binary     ./sample1.exe --json
npx -y rea-agents@6.7.0 inspect-rust-binary   ./sample1.exe --json
```

| Operation | Evidence ID | Result | Confidence |
|---|---|---|---|
| `inspect` (Ghidra 12.1.4) | `ev_547570cd…` | 10 segments, **178 procedures**, 136 strings, image base `0x140000000` | observed |
| `function 0x140008b60` | — | **`main`**, 1230 bytes — gate table + resolver, pseudocode in §2.2 | observed |
| `function 0x140001490` | — | stub, 11 bytes: `MOV R10,RCX / MOV EAX,0 / SYSCALL / RET` | observed |
| `function 0x140001020` | — | MinGW `__tmainCRTStartup`, not application code | observed |
| `search "NtProtectVirtualMemory"` | — | 2 hits: `0x14000b043` (name), `0x14000b120` (printf format) | observed |
| `inspect_pe_resources` | `ev_1a717e9b…` | `pe32-plus`, machine `0x8664`, **0 resources, 0 icon groups**, coverage `complete` | observed |
| `inspect_go_binary` | — | `build_info: null` — **not a Go binary** | observed |
| `inspect_rust_binary` | — | `auditable_metadata: null` — **no cargo-auditable section** | observed |

**What this proves and what it does not.**

- *Observed:* the file carries no PE resources at all. A stock MinGW console
  binary with no manifest, no icon, and no version info — consistent with a
  hand-built sample, and it means an analyst cannot pivot on resource
  fingerprints.
- *Observed:* it is **not** Go or cargo-auditable Rust. This narrows the
  compiler question to the C/MinGW conclusion in §2.3 — but note the pairing:
  REA's own limitation text says a missing record is an **unknown, not proof**
  a binary is not Go. The `Mingw-w64 runtime failure:` string is stronger
  evidence here than the absent metadata.
- *Observed (decompiled):* the resolver's PEB walk, export parse, `4C 8B D1 B8`
  prologue check, `0x20`-stride bidirectional scan bounded at `0x1f5`
  iterations, and the `+5` patch offset. See §2.2 — these are no longer
  inferences from source.

**Residual unknowns (REA limitations, stated as such).** Pseudocode is a
decompiler rendering, not original source. Ghidra *removed* eight unreachable
blocks in `FUN_140008b60`; those bytes are unanalyzed here. Static analysis
did not observe execution — everything in §3 remains prediction until the
sample runs on `wvvm`.

Command form used:

```bash
export GHIDRA_INSTALL_DIR=/home/neuro/Desktop/Tools/GHIDRA/ghidra_12.1.4_PUBLIC
rea inspect sample1.exe --provider ghidra --json
rea function sample1.exe 0x140008b60 --provider ghidra --json
```

---

## 2. Findings from static analysis

### 2.1 The loader logic (Ghidra 12.1.4, evidence `ev_547570cd…`)

Decompiled from the shipped artifact, not reconstructed from source. The real
`main` is **`FUN_140008b60`** (1230 bytes); the PE entrypoint
`0x140001440 → FUN_140001020` is MinGW's `__tmainCRTStartup` and only calls
`__getmainargs` → `_initterm` → `__main` → `main`. Ghidra reports **178
procedures** and 136 strings across 10 segments.

The decompiled `main` shows the gate table laid out on the stack as
`{name, stub}` pairs, in source order:

```c
FUN_1400027a0("[*] payload: %u bytes\n", 0x114, ...);   /* 0x114 = 276 */
local_b0 = "NtAllocateVirtualMemory"; local_a8 = FUN_140001490;
local_98 = "NtProtectVirtualMemory";  local_90 = FUN_14000149b;
local_80 = "NtCreateThreadEx";        local_78 = FUN_1400014a6;
local_68 = "NtWaitForSingleObject";   local_60 = FUN_1400014b1;
local_50 = "NtClose";                 local_48 = FUN_1400014bc;
```

Execution order, as compiled:


1. Resolve SSNs for five gates, patch each into its stub.
2. `NtAllocateVirtualMemory(size=276, RW)` — size is **compile-time constant**,
   not computed.
3. `memcpy` the payload byte by byte (a `for` loop, not `RtlCopyMemory`).
4. `NtProtectVirtualMemory(RX)` on the same region — **W^X**, no RWX allocation.
5. `NtCreateThreadEx(start=<region>)`.
6. `NtWaitForSingleObject`, `NtClose`.

### 2.2 The SSN resolution (Hell's Gate) — confirmed by decompilation

`FUN_140008b60` is the `resolve_ssn` loop, inlined per gate. Its pseudocode
shows every step claimed in §1.4:

```c
/* 1. ntdll via PEB: GS:[0x60] -> Ldr -> InMemoryOrderModuleList */
*(code **)(unaff_GS_OFFSET + 0x60) = pcVar11;      /* the PEB itself */
plVar20 = *(longlong **)(lVar7 + 0x20);
do {  pwVar16 = (wchar_t *)plVar20[10];            /* BaseDllName */
      compare against L"ntdll.dll", lowercasing a-zA-Z  /* +0x20 mask */
      plVar20 = (longlong *)*plVar20;
} while (...);

/* 2. PE parse: MZ (0x5a4d) -> e_lfanew (+0x3c) -> PE (0x4550) -> export dir */

/* 3. Clean stub check: 'L' 'u' 0xd1 0xb8  == 4C 8B D1 B8 */
if (pcVar14[0]=='L' && pcVar14[1]==0xd1 && pcVar14[2]==0xb8) { ... }

/* 4. Halo's Gate: 0x20-byte stride, both directions, 0x1f5 = 501 iterations */
if (pcVar8[0x20]=='L' && ...) { param_3 = uVar4 - iVar23; }
   ... pcVar14 += -0x20; iVar23++;

/* 5. Patch: SSN written at stub + 5 */
*(int *)(ppcVar19[1] + 5) = (int)param_3;
```

The `0x1f5` loop bound is the decompiler's rendering of the 500-iteration scan.
`+5` confirms the patch offset in §1.5 — the imm32 of `mov eax, imm32`.

The `0x%03X` format and the `SSN not resolved (hooked or missing)` string
identify the technique. Byte-level confirmation in `.text`:

```
4C 8B D1          mov r10, rcx
B8 xx xx xx xx    mov eax, <SSN>      <- patched at runtime
0F 05             syscall
C3                ret
```

Decompiled stub `FUN_140001490` (11 bytes, 4 incoming refs, called only from
`FUN_140008b60`) matches the marker layout exactly:

```
0x140001490: MOV R10, RCX
0x140001493: MOV EAX, 0x0        <- zero here means "unpatched"
0x140001498: SYSCALL
0x14000149a: RET
```

The resolver walks `PEB->Ldr->InMemoryOrderModuleList` for `ntdll.dll`
(via `gs:[0x60]`), parses the export directory, and reads the 4-byte imm32 at
stub offset +4. If the prologue is hooked (`E9`/`FF 25`), it scans outward in
`+/- 0x20` steps and derives the SSN from the nearest clean neighbour — the
Halo's Gate fallback. Note the hardcoded `0x20` stub stride.

### 2.3 Compiler / build fingerprint

- MinGW-w64 GCC (`Mingw-w64 runtime failure:` string, `libgcc` handlers,
  `DeleteCriticalSection`/`InitializeCriticalSection` CRT pair).
- **Not stripped of debug strings** — dev build.
- `TimeDateStamp` is **2026-12-04** — a future date relative to the lab's
  reference build. Either a skewed build host clock or the file was produced
  recently on a machine with the clock wrong. Weak, but worth recording: real
  families often use this to dodge timestamp-based signing checks.
- No digital signature (Security Directory size = 0).

### 2.4 Deliberately-evaded controls

| Control | Status |
|---|---|
| `ntdll` userland hooks on `Nt*` | **Evaded** — syscalls issued directly |
| EDR API-hook on `VirtualAlloc` | **Evaded** — NT gate used |
| RWX memory scanner | **Evaded** — RW then RX transition |
| Import-table heuristic | **Evaded** — no `ntdll` import at all |
| Console window | **Not evaded** — CUI subsystem, printf to a visible console |
| `NtCreateThreadEx` / thread-creation telemetry | **Not evaded** |
| Image-load event | **Not evaded** — a real file on disk |

The evasion is aimed squarely at *userland* hooking. Kernel callbacks
(`PsSetCreateThreadNotifyRoutine`, image-load notify) still see the whole
sequence.

---

## 3. Dynamic analysis (wvvm)

Snapshot first. Then, in this order:

### 3.1 Baseline observation

1. **Procmon.** Filter `Process Name is sample1.exe`. Expect, in order:
   - `Process Create` for `sample1.exe`
   - `Thread Create` on the sample's PID at a base address *outside* any
     loaded module (that address is the shellcode region)
   - no `VirtualAlloc` op from `kernel32` — the allocation appears under the
     `NtAllocateVirtualMemory` name if Procmon's NT-level tracing is on
2. **Process Explorer.** Double-click the PID → **Threads** tab. The new
   thread's **Start Address** is the payload region. Right-click → *Properties*
   → see the `\BaseNamedObjects` / memory map. Right-click the region →
   **Create dump** to capture the decrypted/live shellcode.
3. **TCPView.** `calc.exe` should appear with no network sockets — this payload
   is a `CMD=` exec, not a beacon. Any *outbound* connection from a sample with
   this layout is a different payload than the one documented here.

### 3.2 Verify the evasion actually happened

Set an API breakpoint on **`kernel32!VirtualAlloc`** and
**`ntdll!NtAllocateVirtualMemory`** in x64dbg, then run.

- `VirtualAlloc` **never trips**.
- `ntdll!NtAllocateVirtualMemory` **does** trip.

If the reverse is true, either the hooks are behaving differently than
assumed or the SSN resolution fell through to Halo's Gate — check the console
output for `SSN=0x…` lines and compare against a known-good Windows build's
SSN table.

### 3.3 x64dbg — OEP and the syscall boundary

1. Break at the entrypoint (`0x140001440`).
2. `bp NtCreateThreadEx` (ntdll symbol) — or hard-break on the `0F 05` in the
   patched stub once you have its address from the `[+] thread … created`
   console line.
3. Step into the `0F 05`. Execution leaves user mode. Single-stepping past it
   lands in the payload thread.

**Module 4 teaching point:** you cannot breakpoint the transition itself from
user mode. Compare a `kernel32!VirtualAlloc` call (breakable, visible) with
this `syscall` (not breakable without a kernel debugger or instrumentation
callback). That difference is the whole reason this technique exists.

### 3.4 Confirm the payload is what msfvenom emitted

```powershell
# on wvvm, PowerShell
(Get-FileHash .\sample1.exe -Algorithm SHA256).Hash   # must match §0
```

Then carve `payload.bin` with the Python one-liner in §1.6 and diff against a
freshly generated `msfvenom -a x64 --platform windows -p windows/x64/exec
CMD=calc.exe -f raw`. Byte-identical output means no encoder or crypter was
applied.

### 3.5 Capa / FLOSS (optional, xavm)

```bash
capa -vv sample1.exe          # expect ATT&CK T1055-style process injection hints
floss sample1.exe             # decodes the printf format strings
```

`capa` will not see the syscalls themselves (they are not API calls it can
resolve), which is itself a useful observation: **capa blindness to direct
syscalls** is a known gap worth writing down.

---

## 4. ATT&CK mapping

| Technique | ID | Evidence |
|---|---|---|
| Virtualization/Sandbox Evasion: Time Based | T1497.003 | Future timestamp (weak) |
| Process Injection | T1055 | Shellcode into a new thread |
| Native API | T1106 | `Nt*` gates used |
| Direct Syscalls / API unhooking | T1562.001 effort | `mov r10, rcx` / `syscall` stubs |
| Obfuscated Files or Information | T1027 | Raw shellcode embedded as a data array |
| Execution: Command and Scripting Interpreter | T1059 | `calc.exe` via `windows/x64/exec` |

---

## 5. Detection opportunities

Defensive counterpart for the blue team (the point of the purple-team lab).

**1. Thread start address outside any module.** High-fidelity for this sample:

```yaml
# Sigma-style pseudo-rule
title: Thread start address outside loaded module
detection:
  selection:
    EventID: 8          # Sysmon CreateRemoteThread
  filter:
    StartAddress|in: [loaded_module_ranges]
  condition: selection and not filter
```

Sysmon **event 8** (`CreateRemoteThread`) fires even for same-process threads
with a non-module start address on modern builds; combine with image-load
events to confirm.

**2. Import-table heuristic.** A PE with `NtAllocateVirtualMemory` /
`NtProtectVirtualMemory` present as *strings* but absent from the import
directory is a strong direct-syscall indicator. That is exactly the rule in
§1.5.

**3. `syscall` instruction in non-`ntdll` modules.** Legitimate code almost
never executes `0F 05` from user-allocated memory. ETW TI (`Microsoft-
Windows-Threat-Intelligence`) raises `KERNEL_THREATINT_TASK_...` events for
syscalls from non-expected regions on Win10 1803+ with the provider enabled.

**4. RW → RX transition on the same page.** The W^X sequence is *less* noisy
than RWX, not more: look for `NtProtectVirtualMemory` flips within milliseconds
of `NtAllocateVirtualMemory` on the same base address.

---

## 6. What this sample does not do

Keep the claims honest; note the negatives.

- **No networking.** No `connect`, no `WinInet`, no `ws2_32`. It cannot
  beacon or exfiltrate.
- **No persistence.** No registry, no `Startup` folder, no service.
- **No anti-debug.** No `IsDebuggerPresent`, no PEB `BeingDebugged` check, no
  `NtQueryInformationProcess` checks. It runs happily under x64dbg.
- **No self-modification.** The stubs are patched (SSN written in-place), but
  no code is decrypted or self-deleted.
- **No `ntdll` re-mapping.** It uses the *real* ntdll to get the SSNs; only the
  *call* path bypasses ntdll.
- **Not packed.** UPX would have changed the section layout and the
  `Mingw-w64 runtime failure` string would have been compressed.

---

## 7. Reproduce the build

```bash
make payload     # msfvenom -> payload.bin -> payload.h
make             # sample1.exe
make asm         # objdump the stub bytes
```

Requires `x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-as`,
`python3`, `msfvenom` on `PATH`. See `Makefile` for the 4 build bugs that had
to be fixed to get a clean compile (x64 vs x86 payload, GAS comment syntax,
canonical `4C 8B D1` encoding, and CRT init in the link flags).

---

## 8. Report template

Fill these in when you hand the analysis back:

```
Sample:      sample1.exe
SHA-256:     4d027966...
Family:      direct-syscall loader (Hell's Gate), msfvenom windows/x64/exec
Stager:      none — single-stage, fully embedded
Payload:     calc.exe (276 B, no encoder)
C2:          none
Persistence: none
Evasion:     direct syscalls, W^X, import-table scrubbing
Verdict:     BENIGN_TEST — calc.exe is the only effect
Confidence:  high (byte-verified against §0 hashes)
```

For a real sample, replace the payload hash and C2 fields with what you carved
and what Procmon/TCPView saw. Keep the structure.
