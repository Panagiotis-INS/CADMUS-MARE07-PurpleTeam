# Writeup — Challenge 5 · `evasive.exe` · "5l33p3r"

**Module 8 · Final CTF · Instructor copy — contains the flag.**

| | |
|---|---|
| Target | `samples/Module8/C5_AntiAnalysis/evasive.exe` |
| Size | 45,568 bytes |
| SHA-256 | `f9bab3f158cdfb617a8fd382428274027fd59d2e53b461a3190bd034e4a96e1d` |
| Format | PE32+ console, x86-64, stripped |
| Method | Static primary. Dynamic observation optional and non-essential. |
| Flag | `CTF{3v451v3_4_b17_h4rd3r_7h4n_4_b17}` |
| Build src | `private/Module8/Challenges/C5_AntiAnalysis/src/evasive.c` |

---

## 0. What this challenge is testing

**Anti-analysis checks are branches.** The skill is to find the branch, see what
it decides, and reason about *why the author wrote it* — not to "defeat" it.

Four real checks each set a bit in one `g_evasion_mask`. All four query live host
state, so their **results differ between hosts**. Their **structure does not**,
and the flag depends on none of them. That is deliberate: the exercise is to
identify the checks, which is a purely static (or observational) skill.

> **Instructor note:** do not let a student claim a check "doesn't work" because
> their box returns different bits. The question is never "what does it return
> here" — it is "what does it look for, and what does it do with the answer."

---

## 1. Answer key

| # | Question | Answer | Pts |
|---|---|---|---|
| 1 | How many anti-analysis checks, and which API anchors the first? | **4**, `IsDebuggerPresent` | 15 |
| 2 | The timing check and its two thresholds | **rdtsc delta**, `< 0x100000` (and `≠ 0`) | 15 |
| 3 | What single variable holds all results, and its width | **`g_evasion_mask`, 32-bit DWORD** | 10 |
| 4 | The VM-marker strings | **`vmware`, `vbox`, `sandbox`, `maltest`, `vboxhook.dll`, `SbieDll.dll`** | 15 |
| 5 | The bit that gates payload staging | **`0x00` — i.e. *no* bits set** | 20 |
| 6 | The flag | **`CTF{3v451v3_4_b17_h4rd3r_7h4n_4_b17}`** | 25 |

**Total: 100.**

---

## 2. Task 1 — four checks, first anchored on `IsDebuggerPresent`

> **Question** (15 pts)
>
> How many distinct anti-analysis checks does the binary perform, and which API anchors the first one?

```bash
objdump -p evasive.exe | grep -iE "IsDebuggerPresent|GetTickCount64|Sleep|GetComputerNameA|GetModuleHandleA"
```

```
0000f228  <none>  01fc  GetComputerNameA
0000f238  <none>  029e  GetModuleHandleA
0000f248  <none>  033a  GetTickCount64
0000f258  <none>  03b2  IsDebuggerPresent
0000f278  <none>  05a9  Sleep
```

Five imports, mapping to **four** checks:

| # | Check | Anchoring API | Bit |
|---|---|---|---|
| 1 | Debugger present | `IsDebuggerPresent` | `0x01` |
| 2 | Sleep-time dilation | `GetTickCount64` + `Sleep` | `0x02` |
| 3 | rdtsc delta | inline `rdtsc` (no import) | `0x04` |
| 4 | VM artefacts | `GetComputerNameA` + `GetModuleHandleA` | `0x08` |

**Answer: 4**, anchored on **`IsDebuggerPresent`**.

### Which check is reached how, at instruction level

Each check is a separate call from `main`; the four results are OR'd together
and stored once. The call sites are unambiguous:

```asm
140008d80  call QWORD PTR [rip+0x64d2]   # 0x14000f258  -> IsDebuggerPresent
140008d86  mov  rbx,QWORD PTR [rip+0x64bb] # 0x14000f248 -> GetTickCount64 (cached)
140008d99  call QWORD PTR [rip+0x64d9]   # 0x14000f278  -> Sleep(200)
140008da4  rdtsc
140008da9  rdtsc
140008dba  cmp  rdi,0x100000             -> EV_RDTSC_FAST
140008dec  mov  DWORD PTR [rip+0x523e],eax # 0x14000e030 -> g_evasion_mask
```

Note `0x14000f248` is loaded into `rbx` **once** and then `call rbx`'d twice —
the compiler hoisted the `GetTickCount64` pointer, which is why it looks like a
single import but serves both the "before" and "after" reads.

**The import-to-check mapping is a one-to-many problem, not a one-to-one one:**

| Import | Serves | Check |
|---|---|---|
| `IsDebuggerPresent` (`0xf258`) | 1 call | Check 1 |
| `GetTickCount64` (`0xf248`) | 2 calls (before/after sleep) | Check 2 |
| `Sleep` (`0xf278`) | 1 call, `ecx=0xc8` (200 ms) | Check 2 |
| `GetComputerNameA` (`0xf228`) | 1 call | Check 4 |
| `GetModuleHandleA` (`0xf238`) | 1 call | Check 4 |
| *(none)* | `rdtsc` inline | **Check 3** |

Five imports serve **four** checks — two imports each feed one check, and one
check has no import at all. Counting imports and calling that the answer gives
`5`, which is wrong.

> **The `rdtsc` check imports nothing** — that is the point of using it. A
> student who only reads the import table finds three checks and misses the
> timing one. It must be found in the disassembly.

---

## 3. Task 2 — the timing check: `rdtsc` and `0x100000`

> **Question** (15 pts)
>
> One check measures elapsed CPU cycles. Which instruction pair implements it, and what threshold value does it compare against?

```bash
objdump -d -M intel evasive.exe | grep -E "rdtsc"
```

```
140008da4: 0f 31   rdtsc
140008da9: 0f 31   rdtsc
```

Two reads, back to back, with a compiler memory barrier between them. The delta
is then compared:

```bash
objdump -d -M intel evasive.exe | grep -E "cmp.*0x100000"
```

```
140008dba: 48 81 ff 00 00 10 00   cmp rdi,0x100000
```

**Threshold `0x100000` (1,048,576 cycles).** The check treats a delta **greater**
than that as anomalous — an emulated or heavily instrumented CPU takes orders of
magnitude longer between two adjacent `rdtsc` reads than real silicon does.

There is a second guard on the sleep check:

```bash
objdump -d -M intel evasive.exe | grep -E "sub.*0x96"
```

```
140008dce: 48 81 eb 96 00 00 00   sub rbx,0x96
```

`0x96` = **150**. That is the lower bound of the acceptable `GetTickCount64`
delta — a box that returns *too fast* (time-accelerated sandbox) is caught.

The upper bound is the very next comparison:

```bash
objdump -d -M intel evasive.exe | grep -E "cmp.*0x73a"
```

```
140008dde: 48 81 fb 3a 07 00 00   cmp rbx,0x73a
140008de5: 0f 97 c2               seta dl
```

`0x73a` = **1850**. So the accepted window is **150 ≤ delta ≤ 1850 ms**; a delta
outside it (debugger single-stepping, or a slowed emulator) sets the bit.

**Answer:** rdtsc delta, threshold **`0x100000`**, with **`0`** treated as
"TSC not exposed" and explicitly excluded.

> **Why exclude 0?** Some hypervisors and some CPUs under instrumentation return
> a TSC that does not advance, or is not accessible. Treating `0` as a hit would
> be a false positive on legitimate hardware. The `&& dt != 0` in the source is
> a deliberate correctness fix, and a good student will notice it.

---

## 4. Task 3 — the mask

> **Question** (10 pts)
>
> All four checks write their result into one shared variable. What is it called, and how wide is it?

All four checks OR into a single variable:

```
g_evasion_mask = check_debugger() | check_sleep() | check_rdtsc() | check_vm();
```

It is a **`DWORD`** (32-bit), and only the low nibble is used. The bits are:

| Bit | Constant | Trigger |
|---|---|---|
| `0x01` | `EV_DBG_PRESENT` | `IsDebuggerPresent()` true |
| `0x02` | `EV_SLEEP_SKIPPED` | sleep delta outside `[150, 1850]` ms |
| `0x04` | `EV_RDTSC_FAST` | rdtsc delta `> 0x100000` and `≠ 0` |
| `0x08` | `EV_VM_ARTEFACT` | hostname or DLL matches |

**Answer: `g_evasion_mask`, 32-bit (`DWORD`).**

---

## 5. Task 4 — VM markers

> **Question** (15 pts)
>
> Which hostname markers and which loaded-DLL names does the VM check test for?

```bash
strings -n 4 evasive.exe | grep -iE "vmware|vbox|sandbox|maltest|SbieDll"
```

```
vboxhook.dll
vmware
vbox
sandbox
maltest
SbieDll.dll
```

Two detection vectors:

1. **Hostname substring match** (case-insensitive, via `_strlwr`): `vmware`,
   `vbox`, `sandbox`, `maltest`.
2. **Loaded-module check** via `GetModuleHandleA`: `vboxhook.dll` (VirtualBox),
   `SbieDll.dll` (**Sandboxie**).

**Answer:** all six strings.

> **The `SbieDll.dll` check is the interesting one.** It is one of the
> best-known anti-sandbox tells in the wild — Sandboxie injects that DLL into
> every sandboxed process, so its mere presence is decisive. A `GetModuleHandleA`
> on it needs no privilege and leaves no trace.

**Honest caveat for the writeup:** `GetModuleHandleA("vboxhook.dll")` only
returns non-NULL if that DLL is *already loaded in this process*. It does not
enumerate drivers or scan the filesystem. Real-world implementations go much
further (registry keys, WMI, driver names, MAC prefixes, timing). Four checks
is enough to teach the shape, not to defeat a competent analyst.

---

## 6. Task 5 — the gate: **no bits set**

> **Question** (20 pts)
>
> The payload is staged only under one specific mask value. What is it?

The branch that controls whether the payload is staged:

```
if (g_evasion_mask) {
    printf("[-] analysis environment suspected; payload not staged\n");
    return 0;
}
... VirtualAlloc ... copy payload ...
```

**The payload is staged only when the mask is exactly `0x00`** — that is, when
*no* check fired.

| Mask value | Meaning | Outcome |
|---|---|---|
| `0x00` | nothing detected | **payload staged** |
| `0x01` / `0x02` / `0x04` / `0x08` | any single hit | **payload withheld** |
| `0x0F` | everything fired | **payload withheld** |

**Answer: no bits set (`0x00`)** — the payload runs on a host that looks
completely clean.

> **This is the finding the challenge is built around.** The evasion is one
> branch on one variable. An analyst who sees `[!] evasion mask: 0x…` during a
> dynamic run has already learned the sample's entire decision surface, for
> free — because the author left the error message in. Real malware usually
> does not announce its checks; this one does, deliberately, so the lesson is
> visible.

---

## 7. Task 6 — the flag

> **Question** (25 pts)
>
> What is the flag?

Derived from the answers:

```
CTF{3v451v3_4_b17_h4rd3r_7h4n_4_b17}
```

("evasive a bit harder than a bit" — the author's opinion of check-stacking.)

---

## 8. Marking guide

| Wrong answer | Diagnosis |
|---|---|
| T1 = `3` | Missed the `rdtsc` check because it imports nothing. **This is the most valuable wrong answer** — it proves the student read imports only. |
| T1 anchored on `Sleep` | Reached the timing check but identified it by an import, not the instruction. Half marks. |
| T2 threshold `0x100` or `100000` | Misread hex vs decimal. `0x100000` = 1048576. |
| T2 missed the `≠ 0` guard | Subtle, worth credit if noticed and explained — no penalty if missed. |
| T5 = "all four bits" | Misread `if (mask)` as `if (mask == 0x0F)`. Walk them through the C. |
| T5 = `0x08` | Picked one check's bit rather than the *condition*. |

---

## 9. Reproduce

```bash
cd private/Module8/Challenges/C5_AntiAnalysis/build
make clean check
```

`make check` prints the hash, the five anti-analysis imports, the `rdtsc` count
(2), the VM-marker strings and the evasion message strings.
