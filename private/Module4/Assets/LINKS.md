# Module 4 — Source material and further reading

> **Verification note.** Every URL in this file was HTTP-checked during
> authoring (Dec 2026). Links that returned 4xx/5xx were **removed**, not
> guessed at. Where a canonical source could not be re-confirmed, the entry
> names the paper/repo without a link — you can find it by title.
>
> If a link rots later, the *title* is the stable identifier.

---

## 1. Primary research — the syscall-bypass techniques

| Technique | Source | Link |
|---|---|---|
| **Hell's Gate** | am0nsec & smelly__vx — reference implementation | https://github.com/am0nsec/HellsGate |
| **Hell's Gate** | the original whitepaper (PDF) | https://github.com/am0nsec/HellsGate/blob/master/hells-gate.pdf |
| **Halo's Gate** | sektor7 — "Halo's Gate: I know God's gate below" | https://blog.sektor7.net/#!res/2021/halosgate.md |
| **FreshyCalls** | crummie5 — SSN sorting instead of neighbour walking | https://github.com/crummie5/FreshyCalls |
| **Tartarus Gate** | trickster0 — layered Hell's/Halo's Gate variant | https://github.com/trickster0/TartarusGate |
| **SysWhispers2** | jthuraisamy — the generator that popularised this class | https://github.com/jthuraisamy/SysWhispers2 |
| **SysWhispers3** | klezVirus — adds indirect syscalls (jumper/randomized), egg hunting, x86/WoW64 | https://github.com/klezVirus/SysWhispers3 |
| **SysWhispers3** | the author's write-up: *SysWhispers is dead, long live SysWhispers!* | https://klezvirus.github.io/posts/NoSysWhispers/ |
| **SysWhispers (v1)** | jthuraisamy — original | https://github.com/jthuraisamy/SysWhispers |

**Hell's Hall** (NUL0x4C) is the basis for Challenge C3. Its repository was not
resolvable at authoring time; search for `NUL0x4C "Hell's Hall"` or
`indirect syscall jmp ntdll gadget` and the technique is described in numerous
independent write-ups. The *technique* is what matters and it is documented in
full in `Theory/03_Indirect_Calls/theory.md`.

**RecycledGate** (trickster0) — syscall-number recycling against hooked
neighbours. Repository not resolvable at authoring time; the technique is
described in the Tartarus Gate README above.

---

## 2. Background theory

| Topic | Source | Link |
|---|---|---|
| Windows internals | Russinovich, Ionescu, Solomon, Russinovich — *Windows Internals, 7th ed.*, Part 1 | https://learn.microsoft.com/sysinternals/resources/windows-internals |
| PE/COFF format | Microsoft PE specification | https://learn.microsoft.com/windows/win32/debug/pe-format |
| x64 calling convention | Microsoft — register usage and the shadow space | https://learn.microsoft.com/cpp/build/x64-calling-convention |
| Native API / ntdll | Geoff Chappell — ntdll internals reference | https://www.geoffchappell.com/studies/windows/win32/ntdll/ |
| Undocumented NT API | undocumented.ntinternals.net | http://undocumented.ntinternals.net/ |
| Syscall numbers per build | j00ru — Windows x64 syscall table | https://github.com/j00ru/windows-syscalls |
| SYSCALL / SYSRET semantics | AMD64 Architecture Programmer's Manual, Vol. 2 | https://www.amd.com/system/files/TechDocs/24593.pdf |

---

## 3. Detection and defence

| Topic | Source | Link |
|---|---|---|
| ETW overview | Microsoft — About Event Tracing | https://learn.microsoft.com/windows/win32/etw/about-event-tracing |
| ETW enablement | `EnableTraceEx2` — the call that turns a provider on | https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-enabletraceex2 |
| Kernel thread callbacks | `PsSetCreateThreadNotifyRoutine` | https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine |
| Sysmon | Microsoft Sysinternals — event schema (note Event ID 8) | https://learn.microsoft.com/sysinternals/downloads/sysmon |
| Threat hunting queries | Splunk Threat Research Team — detection content | https://research.splunk.com/ |

> **On ETW-TI specifically:** the `Microsoft-Windows-Threat-Intelligence`
> provider is *not* a public documented provider. It requires an
> anti-malware-signed caller and is documented principally in EDR vendor
> write-ups and by reverse-engineering the provider manifest. Treat any claim
> that it "raises event X" as vendor-specific. What *is* reliable and
> documented is the set of kernel callbacks listed above.

---

## 4. Tools used in the labs

| Tool | Purpose | Link |
|---|---|---|
| Ghidra | Disassembly / decompilation (primary tool for all labs) | https://ghidra-sre.org/ |
| radare2 | Fast CLI triage, `px`/`pdf`, scriptable | https://rada.re/n/ |
| PE-bear | PE structure inspection | https://github.com/hasherezade/pe-bear |
| Detect It Easy (DIE) | Packer/compiler detection, entropy | https://github.com/horsicq/Detect-It-Easy |
| x64dbg | Dynamic stepping / breakpoints | https://x64dbg.com/ |
| System Informer | Process/memory inspection (Process Hacker successor) | https://systeminformer.sourceforge.io/ |
| Sysinternals | Procmon, Process Explorer, TCPView, Autoruns | https://learn.microsoft.com/sysinternals/ |
| YARA | Pattern scanning — you will write one rule | https://virustotal.github.io/yara/ |
| CAPA | Capability detection over disassembly | https://github.com/mandiant/capa |

---

## 5. ATT&CK references

| ID | Technique |
|---|---|
| T1106 | Native API |
| T1055 | Process Injection |
| T1027 | Obfuscated Files or Information |
| T1620 | Reflective Code Loading |
| T1562.001 | Impair Defenses: Disable or Modify Tools |
