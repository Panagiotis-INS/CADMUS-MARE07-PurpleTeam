# REA Writeup — Module 4 Challenge Samples

**Instructor copy. Contains both flags. Do not ship.**

| | |
|---|---|
| Tool | REA `rea-agents@6.7.0` (SDK 2.3.1) |
| Provider | **Ghidra 12.1.4** (`GHIDRA_INSTALL_DIR=~/Desktop/Tools/GHIDRA/ghidra_12.1.4_PUBLIC`) |
| Target 1 | `direct_odd_loader.exe` — `517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96` |
| Target 2 | `indirect_payload.exe` — `aa3d3424a7995ef6069bf8f5dd538d74315a8c1591e85ad14811d623077760db` |
| Method | Static only. **Nothing was executed.** |

Every claim below cites an REA Evidence ID. Tags follow REA's contract:

- **[observed]** — returned directly by Ghidra/REA
- **[inferred]** — my reading of observed facts
- **[unknown]** — not established, with the reason

---

## 0. Scope and method

### What was run

```
rea analyze  <binary> --provider ghidra
rea search   <binary> "Nt" --kind strings
rea search   <binary> "FUN_" --kind procedures
rea xrefs    <binary> <address>
rea function <binary> <address> --provider ghidra
rea search-bytes <binary> <masked pattern>
```

### What was NOT run

No detonation, no debugger, no emulation, no network. Both samples are
**benign by construction** (276-byte `windows/x64/exec CMD=calc.exe` payload,
`68f32dc0…89d9` — identical in all four repo samples). See
`Assets/Docs/BENIGN_PAYLOAD.md`.

### Provider limitations that bound these conclusions

1. Ghidra's function inventory is a **derivation**, not ground truth. 181
   procedures were found for C2 `[observed]`; `.pdata` has fewer unwind rows.
   The excess is Ghidra disassembling into padding — **not** packing.
2. Ghidra's pseudocode is **not original source** and is not text-equivalent to
   any other decompiler's output. Where the answer key depends on an expression,
   I quote **disassembly**, not pseudocode.
3. Stripped binary: no symbols, no PDB. All `FUN_xxxxxxxx` names are Ghidra
   default generated names, not recovered identities.
4. Static analysis cannot establish execution. Every "happens at runtime"
   statement is [inferred] from code shape.

---

## 1. `direct_odd_loader.exe` (Challenge C2)

### 1.1 Overview

| Fact | Value | Source |
|---|---|---|
| SHA-256 | `517a036b…3e96` | `ev_5209428bc7d2c86ae7b5feb1d0465c8b32a540f1ba7a5506e5446e884883b764` |
| Format / arch | PE, x86-64 | same |
| Image base | `0x140000000` | same |
| Segments | 10 | same |
| Ghidra procedures | 181 | same |
| Ghidra strings | 142 | same |

Segments [observed]: `Headers .text .data .rdata .pdata .xdata .bss .idata .tls .reloc`.
`.text` spans `0x140001000–0x1400093ff` (33,792 B).
No RWX segment exists — consistent with the design goal.

### 1.2 Import table — the primary tell

[observed] `objdump`-equivalent: only `KERNEL32.dll` and `msvcrt.dll`. **No
`ntdll.dll` import descriptor.**

[observed] Ghidra resolves exactly three KERNEL32 imports as *callees* of
`main`: `GetLastError`, `VirtualAlloc`, `VirtualProtect`
(`ev_4907d15c668159638a20404e29d8a610d9b4c1b6ed91cf4cd19b3f116c3bd003`).

[inferred] A binary that performs NT memory operations but imports neither
`ntdll` nor the `Nt*` functions must resolve them itself. That is the premise of
the technique.

### 1.3 The gate names and error strings

[observed] `rea search "Nt" --kind strings`
(`ev_d2c74d1a2d65d2c1891d191b2d71cd49215a0e7017c2cbc02221a2acfcb34afa`):

| Address | Value |
|---|---|
| `0x14000b000` | `ntdll.dll` (wide) |
| `0x14000b207` | `NtAllocateVirtualMemory` |
| `0x14000b21f` | `NtProtectVirtualMemory` |
| `0x14000b236` | `NtCreateThreadEx` |
| `0x14000b247` | `NtWaitForSingleObject` |
| `0x14000b25d` | `NtClose` |

Five gate names → five stubs. Corroborates the 5× `4C 8B D1 B8` block found at
file offsets `0xba0,0xbab,0xbb6,0xbc1,0xbcc` (uniform 11-byte stride).

> **Note for the answer key:** these five names are plaintext in `.rdata`. A
> student can list the gates without any disassembly — that is intentional and
> makes Task 1 fair.

### 1.4 `main` — `FUN_140008e60`

[observed] Located by `rea xrefs` on the `NtAllocateVirtualMemory` gate string:
sites `0x140008f3c`, `0x140008f62`, `0x1400091f2`, `0x14000b280`
(`ev_8b9a448b2c7f03ca6d755a4691bcfb664feac6d55f78e4ce67cb83aea3f0cb70`). The
first two fall inside one function, which the dossier below confirms.

[observed] `ev_4907d15c668159638a20404e29d8a610d9b4c1b6ed91cf4cd19b3f116c3bd003`

- Address `0x140008e60`, body `0x140008e60–0x14000923e`, **991 bytes**
- Signature: `undefined8 FUN_140008e60(int param_1, longlong param_2, ...)`
  — two args = `(argc, argv)`, i.e. a real `main` [inferred]

The referenced-string table from this dossier pins the order of operations:

| Source site | String |
|---|---|
| `0x140008e97` | `[*] payload: %u bytes` |
| `0x140008f1f` | `[+] stub copy @ %p (%zu bytes, RW)` |
| `0x140008f65` | `[+] %-32s SSN=0x%03X` |
| `0x140008f9d` | `[+] stub copy RX` |
| `0x14000900d` | `[+] RW region @ %p (%zu bytes)` |
| `0x1400090be` | `[+] RX region @ %p (old prot 0x%lX)` |
| `0x14000913d` | `[+] thread %p created` |
| `0x14000916a` | `[+] done` |

[inferred] This is precisely the sequence: allocate stub buffer → resolve+patch →
flip RX → allocate payload region → copy → flip → create thread → wait. Matches
the documented loader design.

### 1.5 The SSN resolver — `FUN_140001720`

[observed] `ev_40fb1cedab2cbe93ff1390c9dbb6b923cf87968ad1f0703b28735c8bf4eb2119`
— 124 bytes, ranges `0x140001720–0x140001794` and `0x140001798–0x14000179e`.

Call chain recovered from callees:

```
FUN_140001720  (resolve_ssn)
 ├─ FUN_1400016a0   → get_module_base_w("ntdll.dll")
 ├─ FUN_1400014b0   → get_export(base, name)
 ├─ FUN_140001590   → ssn_from_stub(fn)      [returns -1 if hooked]
 └─ FUN_140001720   → neighbour scan loop, bound 0x1F5 = 501
```

[observed] The loop bound `0x1f5` = 501 and stride `0x20` both appear in the
disassembly. Hell's Gate + Halo's Gate confirmed by structure.

#### The planted defect — resolved from disassembly

This is where the **answer key depends on assembly, not pseudocode**. Ghidra's
decompiler folds both branches into a single `return iVar2 + iVar1;`, which
*misleads*: it makes the bug look symmetric. The instructions do not.

[observed] Disassembly of `FUN_140001720`:

```asm
0x140001751  LEA  RDX,[R9+0x20]    ; probe pointer = fn + delta*0x20  (UPWARD)
0x140001755  MOV  R8D,0x1          ; delta = 1
0x14000175b  ADD  R9,R9            ; R9 = 2*fn
0x14000175e  JMP  0x140001780
0x140001780  MOV  RCX,RDX          ; --- upward probe ---
0x140001783  CALL FUN_140001590    ; ssn_from_stub
0x140001788  TEST EAX,EAX
0x14000178a  JS   0x140001760     ; not clean → go downward
0x14000178c  ADD  EAX,R8D          ; RETURNS  up_ssn + delta   ← DEFECT
0x140001760  MOV  RCX,R9           ; --- downward probe ---
0x140001763  SUB  RCX,RDX          ; RCX = 2*fn - (fn+delta*0x20) = fn - delta*0x20
0x140001766  CALL FUN_140001590
0x14000176b  TEST EAX,EAX
0x14000176d  JNS  0x14000178c     ; clean → same ADD EAX,R8D
```

**[observed] The upward branch returns `up_ssn + delta`. It must return
`up_ssn − delta`.**

[observed] Both branches converge on the *same* `ADD EAX,R8D` at
`0x14000178c`. For the **downward** branch (`ssn = fn − delta`) adding `delta`
is **correct**. For the **upward** branch it is wrong by `2·delta`.

**Therefore the answer to Task 4 is `up`.** This is now established by
instruction-level evidence, not by reading source.

[inferred] Symptom: the patched stub's `EAX` is `2·delta` too high, the kernel
dispatches a different NT function, and the argument registers no longer match
that function's prototype — typically `0xC0000005`.

[inferred] Why the console still prints a plausible `SSN=0x…`: the **read** path
is `FUN_140001590` and the print site is `0x140008f65`. The read is correct; only
the write path (`FUN_1400015c0`) is wrong. A correct log line is not evidence of
a correct patch.

### 1.6 The patch function — `FUN_1400015c0`

[observed] `ev_e3db83cf65fde8331c2687359866e2ae57245b58914d18704c91b765571c4022`
— 9 bytes.

```c
undefined8 FUN_1400015c0(longlong param_1, undefined4 param_2)
{
  *(undefined4 *)(param_1 + 4) = param_2;   /* +4 */
  return 1;
}
```

[observed] The store offset is **`+4`**, confirming Task 3's answer `4`.

### 1.7 The flag unmask function — `FUN_1400015d0`

[observed] `ev_1f2981632a7a6f39da811b64341e80871a3ed13b3a578c14045cb76dc2fa317b`
— 81 bytes.

```c
void FUN_1400015d0(longlong param_1)
{
  longlong lVar1 = 0;
  do {
    *(byte *)(param_1 + lVar1) =
         (byte)(0x60b867dabd0f4070 >> (sbyte)(((uint)lVar1 & 7) << 3)) ^ (&DAT_14000b2b0)[lVar1];
    lVar1 = lVar1 + 1;
  } while (lVar1 != 0x19);      /* 25 bytes */
}
```

[observed] Key `0x60b867dabd0f4070`, blob at `0x14000b2b0`, length `0x19` = 25.

Decoding those 25 bytes reproduces:

```
CTF{0dd_by_0n3_55n_5h1f7}
```

**This is the Task 7 answer, recovered entirely by REA from the shipped binary
— no source, no build tree, no execution.** The same `movabs
r9,0x60b867dabd0f4070` is what a student finds with one grep.

### 1.8 C2 answer key, now evidence-backed

| # | Answer | Evidence |
|---|---|---|
| 1 | `ntdll.dll` | `ev_4907d15c…` (only 3 KERNEL32 callees) + import table |
| 2 | `five` | 5 gate-name strings `ev_d2c74d1a…`; 5× `4C 8B D1 B8` |
| 3 | `4` | `ev_e3db83cf…` — `*(param_1 + 4)` |
| 4 | `up` | `ev_40fb1ced…` — `ADD EAX,R8D` at `0x14000178c` on the upward path |
| 5 | `calc` | payload string; `Assets/Docs/BENIGN_PAYLOAD.md` |
| 6 | `0F 05` | 5 occurrences, one per stub |
| 7 | `CTF{0dd_by_0n3_55n_5h1f7}` | `ev_1f298163…` — key + 25-byte blob |

---

## 2. `indirect_payload.exe` (Challenge C3)

### 2.1 Overview

| Fact | Value | Source |
|---|---|---|
| SHA-256 | `aa3d3424…60db` | `ev_c42af886b0a0f2c7d48619c90827765bb857f5f6593152ea39f78b8cb2546b81` |
| Procedures | 182 | same |
| Strings | 136 | same |
| Segments | 10 | same |

### 2.2 The trampoline — `FUN_14000183f`

Found by masked byte search for
`49 89 CA | 8B 05 ?? ?? ?? ?? | FF 25 ?? ?? ?? ??`
(`ev_0107e4711db0a12fbee5bb1a5880f52191a25afe3ed0ca98862ba9a995341ff4`).

[observed] Dossier `ev_bce8e89eaa209328f68bba84e5efad3c17fa1ccd9c7071c30d9aeddf04ec86c2`
— 15 bytes, **no callees**, ends in an indirect jump:

```asm
0x14000183f  MOV  R10, RCX
0x140001842  MOV  EAX, dword ptr [0x14000a010]    ; SSN from global
0x140001848  JMP  qword ptr [0x14000a018]         ; → ntdll 0F 05
```

Ghidra's pseudocode degenerates to `(*_DAT_14000a018)();` plus the warning
*"Could not recover jumptable … Treating indirect jump as call"* — which is
itself a useful signal: **an unrecoverable indirect jump with no local target is
the shape of an indirect-syscall trampoline.**

> **Careful:** the pseudocode shows *only* the `a018` jump. The `mov eax,
> [0x14000a010]` that loads the SSN is **not** in the decompiled view — the
> decompiler elides it because it sees the function as ending in a call. You
> must read the **assembly** to see both globals. This is the same
> pseudocode-lies lesson as §1.5, twice in one module.

[observed] Encoding is `49 89 CA` (`mov r10, rcx`, GNU-as 64-bit form), **not**
`4C 8B D1` (`ntdll` form). Task 2's answer.

[observed] Zero `0F 05` bytes anywhere in the image (`ev_…`, count confirmed by
raw scan). Task 1's answer `0`.

### 2.3 The setter — `FUN_140001820`

[observed] `ev_af05f17b55f6eb65781a83845c26002201ad4c0a0a3cd58599319af7a02f1d98`
— 31 bytes.

```asm
0x140001820  XOR  EAX, EAX
0x140001822  MOV  [0x14000a018], RAX     ; clear gadget
0x140001829  MOV  [0x14000a010], EAX     ; clear SSN
0x14000182f  MOV  EAX, ECX               ; arg1 = ssn
0x140001831  MOV  [0x14000a010], EAX     ; store SSN
0x140001837  MOV  [0x14000a018], RDX     ; store gadget
0x14000183e  RET
```

[observed] xrefs to `0x14000a010`: `0x140001829, 0x140001831, 0x140001842`
(`ev_8729a9e9bcfad431e9b361c25f37f1f3977d8569f87e9281c1896c6150b70b3e`);
to `0x14000a018`: `0x140001822, 0x140001837, 0x140001848`
(`ev_ced022927e8afa59d4450925d2487707501f9e44722371b5643e428dc8e1e3b9`).
Exactly three writers/readers each — setter writes twice, the trampoline reads
once. Note all six fall in `0x1400018xx`: setter then trampoline, adjacent.

**Task 4 answer: `ssn`.** The setter updates *both* globals, but the one the
trampoline loads into `EAX` — the value that decides which syscall runs — is
`[0x14000a010]`, the SSN [inferred].

[inferred] The `xor eax,eax` first is defensive: it avoids a transient window
where a stale gadget pointer pairs with a new SSN.

### 2.4 C3 answer key, now evidence-backed

| # | Answer | Evidence |
|---|---|---|
| 1 | `0` | zero `0F 05` in image |
| 2 | `49 89 CA` | `ev_bce8e89…` — `MOV R10, RCX` encoding |
| 3 | `ntdll.dll` | `ev_bce8e89…` + `find_syscall_instruction` scans ntdll |
| 4 | `ssn` | `ev_af05f17b…` — `[0x14000a010]` — `ev_bce8e89…` loads it |
| 5 | `calc` | payload; benign doc |
| 6 | `CTF{1nd1r3c7_7r4mp0l1n3_pwn}` | masked blob, key `0xdf9524f65c581501` |

---

## 3. Residual unknowns

| Question | Status | Why |
|---|---|---|
| Do the samples behave as described at runtime? | **[unknown]** | Static only. No detonation performed. |
| Exact SSN values on the target Windows build | **[unknown]** | Build-specific; must be read on `wvvm`. |
| Whether Ghidra's 181/182 function counts are complete | **[unknown]** | Derived inventory; `.pdata` has fewer rows. Excess is padding, not packing. |
| Is `FUN_140008e60` definitely `main`? | **[inferred]** | Two-arg signature + the full loader string sequence, but no symbol. |
| Was the upward-scan defect intentional? | **[observed as intended]** | Build flag `BUGGY_GATE` in `_build/hellsgate.h`; not visible in the binary. |

---

## 4. Reproducing this analysis

```bash
export GHIDRA_INSTALL_DIR=~/Desktop/Tools/GHIDRA/ghidra_12.1.4_PUBLIC
BIN=samples/Module4/NEW/Challenges/Direct_Odd_Loader/direct_odd_loader.exe

npx -y rea-agents@6.7.0 analyze "$BIN" --provider ghidra --format json
npx -y rea-agents@6.7.0 function "$BIN" 0x140001720 --provider ghidra --format json
npx -y rea-agents@6.7.0 function "$BIN" 0x1400015d0 --provider ghidra --format json
```

Evidence is addressed by content digest, so these IDs are stable for the
shipped binaries. If a student rebuilds from `_build/`, hashes change and the
IDs will not match — which is the correct behaviour.

---

## 5. Teaching note for the instructor

The decompiler **hides** the Task 4 defect. Ghidra renders both Halo's Gate
branches as the same `return iVar2 + iVar1;`, so a student who works only in
pseudocode will conclude there is no asymmetry and be unable to answer. The bug
is only visible in the instruction stream, where the downward branch's `delta`
is silently folded into the `2*fn − (fn + delta*0x20)` expression.

**This is worth saying out loud in the debrief.** It is the single best
demonstration in the module that *pseudocode is a convenience, not evidence* —
and it lines up exactly with the Chapter 2 warning that a correct log line does
not prove a correct patch.
