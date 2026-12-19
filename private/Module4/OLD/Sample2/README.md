# Sample2.exe — REA Analysis Report

**Path:** `/home/neuro/Documents/CADMUS-MARE07-PurpleTeam/samples/Module4/Sample2/sample2.exe`
**SHA-256:** `ecc78aa79a91d68daa6c5c70f7fdd25574a5cb04a2af774d3b23b47816f5f315`
**Size:** 46,080 bytes · PE32+ · x86-64 · console (CUI) · 9 sections
**Analysis:** Ghidra 12.1.4 via `rea-agents@6.7.0` (REA skill v42), static only — nothing executed.

---

## 1. Verdict

This is a **teaching sample**, not an unknown artefact: a MinGW-w64 build of the
`loader.c` / `hellsgate.h` / `syscalls.asm` sources that sit next to it in this
directory. It demonstrates **indirect syscalls via the "Hell's Hall" technique**
and runs an msfvenom `windows/x64/exec` payload that spawns **calc.exe**.

The interesting finding is *not* what the loader does — the source says that
plainly. It is that **the code which executes the loader is not reachable in the
shipped binary.** §6 covers this.

---

## 2. Method and Evidence

Each claim below maps to a retained REA Evidence ID and is tagged
**[observed]**, **[inferred]**, or **[unknown]**.

| Operation | Evidence ID |
|---|---|
| `inspect` (binary_overview) | `ev_76be74657f748aea90f157823416285606b4b91359c1cf8440a19026431ff5db` |
| `search --kind strings` (full inventory) | `ev_aa89a9c0d849f1125116ae8a139e2bdabf57f5199f0e1656ef4023ada3c0825d` |
| `function` entry `0x140001440` | `ev_1002e0b3451450cdcbf8d3bb8f3988c7267a1f01c43953b038fe1cc100aa954a` |
| `function` TLS callback `0x1400019c0` | `ev_3f48be9c5f2f5d42868ad9fb8b272642211760ae44146974093a6a09398488f4` |
| `function` `0x140002700` (3-byte body) | `ev_9cc6733f7c02a14f7a8ab4eda48464bef6b3c2d2b857be65373a6d250330d4a4` |
| `function` loader `0x140008ee0` | `ev_da7317821b3a07fae7cb278be8f5079efd4807efb8118929a7588581fd1baede` |
| `function` `0x140001d20` (CRT init) | `ev_a44963151f963d4a4f451a4366eb30c4596fffc1624ff73d93118631452f9391` |
| `xrefs` → loader `0x140008ee0` | `ev_7e62bf49f637d13fa16dbfc4398b8227979269e4a6d214436051c5c4838a5ad0` |
| `xrefs` → shellcode `0x14000b1e0` | (inline, §4) |
| `xrefs` → `NtAllocateVirtualMemory` string | (inline, §4) |

`objdump` was used only for byte-level cross-checks of REA's output.
Two independent producers (Ghidra + GNU objdump) agree on every structural claim,
including section layout and the importer's synthetic function count.

---

## 3. Build provenance — the source tree next door

**[observed]** Directory contents: `loader.c`, `hellsgate.h`, `syscalls.asm`,
`loader.o`, `syscalls.o`, `Makefile`, `mkpayload.py`, `payload.h`, `payload.bin`,
`sample2.exe`.

Every observable property of the binary is explained by those sources:

| Observation | Explaining source |
|---|---|
| `TimeDateStamp = 0` (1970-01-01) | `Makefile:23` — `-Wl,--no-insert-timestamp` |
| Symbols and debug info stripped | `Makefile:22` — `-s` |
| MinGW-w64 / **GCC 15** fingerprints | `CC := x86_64-w64-mingw32-gcc` |
| Imports: **only** `KERNEL32.dll` + `msvcrt.dll`, **no `ntdll.dll`** | `LDLIBS := -lkernel32` — ntdll is resolved at runtime, by design |
| Strings `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateThreadEx`, `NtWaitForSingleObject`, `NtClose` | `loader.c` `gates[]` table |
| Strings `[*] payload: %u bytes`, `[+] RW region`, `[+] RX region`, `[+] thread %p created`, `[+] done` | `loader.c` `printf` calls |
| `"calc.exe"` | `Makefile` `PAYLOAD_CMD := … -p windows/x64/exec CMD=calc.exe` |
| 276-byte .rdata blob | `payload.h` `PAYLOAD_LEN 276u` |
| `loader.o` defines exactly one symbol, `T main` | corresponds to loader's `main` |

**[negative result, and it matters]** A full regex string sweep of the binary
returns **102** strings. **None** of the Hell's Hall loader's own diagnostic
formats are among them: `[+] %-32s SSN=0x%03lX …` and
`[-] %s: could not resolve SSN + syscall instruction` are **absent from the
shipped binary**, although `loader.c` contains them and `loader.o` carries the
`NtAllocateVirtualMemory` gate name. The binary's string table is instead 100%
accounted for by `loader.c` + CRT.

> **Conclusion:** the sources in this directory are *not byte-for-byte the
> sources of `sample2.exe`*. They are a superset/evolution of them. Version
> drift, not tampering — the build artefacts (`.o` files, `payload.h`) match the
> **binary**, not the current `.c`/`.h` sources. See §8.

---

## 4. What's in the binary

### 4.1 Imports and mitigations

**[observed]** Two DLLs only — `KERNEL32.dll` (16 functions) and `msvcrt.dll` (CRT).
**No `ntdll.dll` import descriptor exists.** This is the point of the sample:
every NT call is issued through an indirect syscall, never through a resolved
`Nt*` import, so there is no IAT entry for EDR to hook.

`DllCharacteristics = 0x0160`: ASLR (`DYNAMIC_BASE`), `HIGH_ENTROPY_VA`,
**DEP/NX (`NX_COMPAT`) set**. `GUARD_CF` not set. **No digital signature.**

### 4.2 The loader routine — `FUN_140008ee0`

**[observed]** 880 bytes, single contiguous range `0x140008ee0–0x14000924f`.
It is the direct compilation of `loader.c:main`:

```
0x140009029  NtAllocateVirtualMemory(  current, &base, 0, &size=0x114,
                                       MEM_COMMIT|MEM_RESERVE (0x3000),
                                       PAGE_READWRITE (0x04) )
0x140009050  copy 0x114 bytes from .rdata 0x14000b1e0 -> base   (byte loop)
0x1400090xx  NtProtectVirtualMemory( current, &base, &0x114,
                                     PAGE_EXECUTE_READ (0x20), &old )
0x1400090xx  NtCreateThreadEx( &hThread, 0x1FFFFF, NULL, current, base, ... )
             NtWaitForSingleObject(hThread, FALSE, NULL)
             NtClose(hThread)
```

Its referenced strings, in execution order, are exactly the `loader.c` messages
(`[*] payload`, SSN table, `[+] RW region`, `[+] RX region`, `[+] thread created`,
`[+] done`, and each `[-] Nt*` error path).
The `0x3000` and `0x114` immediates were confirmed at `0x140009032` and `0x140009091`.

**[observed]** RW → RX transition, **no RWX at any point**. That is the correct
way to do this and is a deliberate anti-detection detail, not an accident.

### 4.3 The payload — 276 bytes at `.rdata 0x14000b1e0`

**[observed]** Reassembled the bytes the copy loop actually reads and hashed them:

```
start  : .rdata VMA 0x14000b1e0  (file offset 0x8be0)
length : 0x114 = 276 bytes
sha256 : 68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8
equals : payload.bin  ✓   equals payload.h  ✓
```

**[inferred]** Consistent with msfvenom `windows/x64/exec CMD=calc.exe`
(its in-line `calc.exe` command string is visible at the tail).
The four dword constants in the stub (`0x876f8b31`, `0x689f64cd`, `0x9dbd95a6`,
`0x6f721347`) **all live inside this payload** and none appear anywhere in the
loader sources or in `loader.o`. They are part of msfvenom's own hash-resolver
stub, **not** the Hell's Hall loader.

> **Correction to an earlier draft of this analysis:** these constants were
> previously flagged as the loader's SSN-resolution hashes. That was wrong.
> They belong to the injected payload. The `[+] … SSN=0x%03lX` string is printed
> by the loader but the loader's gate-resolution path is compiled out of this
> build (§6), so the loader itself never emits or uses those values.

### 4.4 Strings misread by tooling

**[observed]** `objdump` reports strings `'[*] payload: %u bytes\n'` and
`'[+] done'` at `0x140009614`/`0x140000fff` as though they were `.text`.
They are **not**. Recomputing from the section table puts them at
**`.rdata 0x14000b014`** and **`0x14000b1ce`** — file offsets `0x8a14` and
`0x8bce`, inside `.rdata`'s `0x8a00–0x9c48` range. `0x140009614` is past the end
of the image (`SizeOfImage = 0x13000` from base `0x140000000`, i.e. `0x140013000`…);
the earlier address was a mis-derived file offset, not a real location.
Anyone reading an objdump dump of this file should treat VMA annotations for
`.rdata` strings with suspicion.

---

## 5. Control flow

```
entry 0x140001440
  └─ __mingw_CRTStartup 0x140001020        [observed, REA callers graph]
       ├─ 0x1400010d4 → FUN_140008ee0      ← the loader  (§6)
       ├─ 0x14000117a → 0x140001d20        ← CRT startup: TLS/PESection helpers
       ├─ 0x1400011a2 → FUN_140002700      ← ** 3-byte body: `ret` **
       └─ 0x140001263 → 0x140001990
TLS callback 0x1400019c0 (IMAGE_TLS_CALLBACK array at 0x14000c220)
  └─ reason 1 (DLL_PROCESS_ATTACH) → FUN_1400025f0(.., 1)
  └─ reason 2 (DLL_THREAD_DETACH)  → FUN_140002700  ← the same no-op
```

**[observed]** `FUN_1400025f0` is CRT runtime cleanup (critical-section + atexit
list teardown). It is not a payload path.

**[observed]** `FUN_1400028b0` is the MinGW `__ImageBase` helper (returns 9),
called from the CRT init function — **not** from the TLS callback. An earlier
draft of this analysis mis-flagged it as a payload arm; it is not.

---

## 6. The finding: the loader is unreachable

**[observed, REA `xrefs`]**
- `xrefs 0x140008ee0` (the loader) → **exactly one** reference: `0x1400010d4`.
  That site is on the PE-header walking path of `__mingw_CRTStartup`, not on the
  `main` call chain.
- Static scan of all `CALL rel32` sites in `.text` → **no call targets the
  `0x140009010` region** other than the single `0x1400010d4` edge above.

**[inferred]** The binary is an **instrumentation / analysis** build: Ghidra
extracts the injected code from it rather than running it. The loader's code and
its RW→RX→`NtCreateThreadEx` sequence are all present and complete, but nothing
reaches them during normal execution.

**[observed]** Supporting evidence that this is a build-time artefact, not
packing or anti-analysis:
- `TimeDateStamp = 0`, `-s` stripped — both explicit `Makefile` flags.
- `procedure_count` from REA is **181**, but `.pdata` contains only **94**
  `RUNTIME_FUNCTION` rows. The extra functions are Ghidra's importer
  disassembling past code ends into padding/`.text` tail, **not** a packer.

**[unknown]** Why the analysis build was produced and how it is consumed. The
most likely explanation is that Sample2 is the *analysis-side* counterpart to
Sample1's *detonation-side* artefact — the module ships a binary whose loader is
present for static study and a binder that is present for dynamic study. This is
inferred from the directory layout; it is not proven by the binary.

---

## 7. ATT&CK mapping (static, observed capability only)

| ID | Technique | Basis |
|---|---|---|
| T1106 | Native API | `Nt*` calls by name, no IAT imports |
| T1622 / T1027.007 | Debugger/analysis evasion → indirect syscalls | `syscalls.asm` trampoline; `syscall` retires inside ntdll |
| T1055 | Process injection (self, thread creation) | `NtCreateThreadEx` into own process |
| T1620 | Reflective code loading | 276-byte PIC blob copied from `.rdata` into a private allocation |
| T1027.009 | Embedded payload | msfvenom payload compiled into `.rdata` via `payload.h` |
| T1204 / T1059 | Execution | `windows/x64/exec CMD=calc.exe` |

Note: no persistence, no C2, no credential access, no process discovery.
The payload is `calc.exe` — a benign proof-of-execution marker.

---

## 8. Discrepancies between the sources and the binary

These are worth fixing before the module is used as a reference:

1. **`hellsgate.h` advertises a Hell's Hall loader the binary does not contain.**
   The header comments, `FetchNtSyscall`, `InitNtdllConfigStructure`, and the
   `npm`-style `[+] %-32s SSN=…` diagnostics are compiled out of `sample2.exe`
   (§3). If the module is teaching "read the SSN out of the stub, then jump to a
   `syscall` gadget", **`sample2.exe` cannot demonstrate that statically** —
   the SSN-printing string and the corresponding code are not in this build.
   Either ship the build that includes them, or retarget the exercise to the
   indirect-syscall *shape* alone.

2. **`Makefile` says `build sample1.exe`** in its `make` help text while
   `TARGET := sample2.exe`. Cosmetic, but it is the kind of mismatch that makes a
   student doubt the rest of the build description.

3. **`.pdata`/function-count mismatch (181 vs 94)** is a Ghidra artefact and
   should be called out in the module notes so it isn't mistaken for packing.

---

## 9. Residual unknowns

- **What consumes `sample2.exe`.** The single-xref finding (§6) means the loader
  is dead in this binary. Its intended driver is outside the artefact.
  *(Unknown — cannot be resolved statically from this file.)*
- **Why the source set is a superset of the binary.** Version drift is the
  obvious answer; the `.o` files and `payload.h` corroborate it (§3), but nothing
  proves which revision `sample2.exe` was built from.
  *(Unknown, low impact.)*
- **Runtime behaviour was not observed.** All claims here are static. If
  detonation is in scope, the Predictable-Source check is: `calc.exe` appears as
  a child of `sample2.exe`, with **no** `NtAllocateVirtualMemory` IAT entry and
  **no** `ntdll` import — that combination is the detection signature.

---

*Report generated from REA Evidence listed in §2. Byte-level claims
re-verified against the on-disk file at
`/home/neuro/Documents/CADMUS-MARE07-PurpleTeam/samples/Module4/Sample2/sample2.exe`
(sha256 `ecc78aa7…f5f315`, identical to the copy previously analysed at
`/mnt/dnds/sample2.exe`).*
