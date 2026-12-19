# Chapter 2 — Identifying Direct Syscalls by Static Analysis

**Module 4, Part 2 of 3** · Reading ≈ 30 min · then **Lab 2** (~90 min)

> Prerequisite: Chapter 1. You should already be able to read an `ntdll` stub
> and explain why the SSN, not the address, selects the kernel function.

---

## Learning objectives

1. Recognise a direct-syscall loader from static evidence alone.
2. Explain the two failure modes that force the "copy to RW, patch, flip to RX"
   design.
3. Trace Hell's Gate and Halo's Gate resolution in decompiled code.
4. Find the **exact offset** where an SSN is patched — and prove it's right.
5. Write a YARA rule that catches this class without false-positives.

---

## 2.1 What "direct" means, precisely

A **direct syscall** is one where the `0F 05` instruction executes from memory
that the attacker controls — not from `ntdll`.

```
Normal:     your code → ntdll!NtXxx → [0F 05 in ntdll] → kernel
Direct:     your code → your stub   → [0F 05 in YOUR buffer] → kernel
```

The `syscall` still does its job. The kernel doesn't care where the instruction
was. But the EDR's user-mode hook — which lives at `ntdll!NtXxx`'s entry —
never fires.

![Direct syscall flow](../img/03_direct_syscall_flow.png)

### What the loader must therefore do

1. **Get a valid SSN** for each `Nt*` function it wants. It cannot hard-code it
   (§1.2).
2. **Put that SSN into an instruction** it controls.
3. **Execute it.**

Steps 1–3 are the whole of the technique. Everything else in these samples is
engineering around Windows' refusal to make steps 2–3 easy.

---

## 2.2 Step 1 — Hell's Gate: reading the SSN from ntdll

The loader needs the base of `ntdll` **without calling `LoadLibrary` or
`GetModuleHandle`** (both are hooked or at least visible). It walks the PEB:

```
gs:[0x60]  ──► PEB
                └── Ldr ──► InMemoryOrderModuleList
                              ├── exe
                              ├── ntdll.dll   ← find by name
                              ├── KERNEL32.dll
                              └── ...
```

Then parse `ntdll`'s PE export directory to find the named function's RVA, and
read its stub:

```
fn = ntdll_base + export_rva("NtAllocateVirtualMemory")

if (fn[0..3] == 4C 8B D1 B8)        // mov r10,rcx ; mov eax,imm32
    ssn = *(uint32_t*)(fn + 4)      // ← Hell's Gate
```

**That's it.** Four bytes of signature check and a 4-byte read. The "hard part"
is the PEB walk and export parsing, both of which are mechanical.

### Halo's Gate — when the stub is hooked

If the prologue has been patched (first byte `E9` = `jmp rel32`, or `FF 25` =
`jmp [rip+disp]`), the read above returns garbage. But SSNs are **assigned in
address order**, so the stub's neighbours are still clean:

```
              ... 4C 8B D1 B8 3C 00 00 00 0F 05 C3   NtXxx-2   (SSN 0x3C)
              ... 4C 8B D1 B8 3D 00 00 00 0F 05 C3   NtXxx-1   (SSN 0x3D)
 hook:  E9 xx xx xx xx  ...   0F 05 C3                 NtXxx     (SSN 0x3E) HOOKED
              ... 4C 8B D1 B8 3F 00 00 00 0F 05 C3   NtXxx+1   (SSN 0x3F)
```

Neighbours sit at a **`0x20` stride** (the stub block is padded). Scan outward:

```
for delta in 1..N:
    if clean(fn - delta*0x20):  return ssn_of(fn - delta*0x20) + delta   // downwards ⇒ ADD
    if clean(fn + delta*0x20):  return ssn_of(fn + delta*0x20) - delta   // upwards   ⇒ SUBTRACT
```

**Memorise the sign convention.** Walking *down* the address space means a
*lower* address, and SSNs ascend with address — so a stub found at
`fn - delta*0x20` has `ssn = found - delta`, meaning the *target's* SSN is
`found + delta`. Getting this backwards yields a valid-looking number that
calls the wrong syscall. **Challenge C2 plants exactly this bug.**

---

## 2.3 Step 2 — where the SSN has to be written

The stub encoding is fixed:

```
offset  bytes            instruction
  +0    4C 8B D1         mov r10, rcx      (3 bytes)
  +3    B8               mov eax, imm32    (1 byte opcode)
  +4    xx xx xx xx      imm32              ← SSN GOES HERE
  +8    0F 05            syscall
  +10   C3               ret
```

The imm32 starts at **`+4`**, immediately after the `B8` opcode. Writing at
`+5` leaves the low byte of the SSN where it was, shifts everything one byte
right, and **overwrites the `0x0F` of `syscall`**. The CPU executes a corrupt
instruction at `+8`.

> **The trap that catches everyone:** the *read* path (`ssn_from_stub`) correctly
> reads `+4`. So a tool that logs "SSN resolved: 0x18" is reporting a correct
> *read* even while the *write* is corrupting the code. **A successful log line
> is not proof of a correct patch.** Verify the bytes.

You can see this failure live in Challenge `C2` if you build it with
`-DBUGGY_PATCH`.

---

## 2.4 Step 2b — why the stub lives in a heap buffer

Two obvious implementations both fail:

| Approach | Result |
|---|---|
| Patch the SSNs **in place** in `.text` | `.text` is RX → write faults `0xC0000005` |
| Put the stubs in an **RWX section** of the PE | Many Windows configs **refuse to load** the image: *"not a valid application for this OS platform"* |

The working design, used by both Sample1 and Challenge C2:

```
VirtualAlloc(55 bytes, RW)          ← 5 stubs × 11 bytes
memcpy(stubs, StubBlockStart, 55)   ← templates are read-only in .text
patch_stub(stub[i], ssn[i])         ← write to the COPY
VirtualProtect(stubs, 55, RX)       ← flip W^X
call through the copies
```

**Analyst fingerprint:** a `VirtualAlloc` of a *tiny* size (55 bytes here, or
`0x37`) followed immediately by `memcpy` from `.text`, then `VirtualProtect` to
RX. Real payload staging is bigger and comes later. This one is the stubs.

---

## 2.5 Static tells, in priority order

When you open a suspect binary, check these **in this order**. Stop at the
first one that fires.

### Tell 1 — the import table is missing `ntdll` but the code does NT work

```bash
x86_64-w64-mingw32-objdump -p sample.exe | grep "DLL Name"
```

| Sees | Meaning |
|---|---|
| `ntdll.dll` present | normal; calls go through the hook |
| only `KERNEL32.dll` + `msvcrt.dll` | **suspicious** — where do `Nt*` calls come from? |

### Tell 2 — `4C 8B D1 B8` appears more than a handful of times

In a normal binary this sequence appears roughly once per imported `Nt*`
function, **in `.text` as part of the CRT/import thunks — or not at all**. In a
direct-syscall binary it appears in a **contiguous, evenly-spaced block**:

```bash
python3 - <<'EOF'
d = open('sample.exe','rb').read()
sig = bytes.fromhex('4c8bd1b8')
i, hits = 0, []
while (i := d.find(sig, i)) != -1:
    hits.append(i); i += 1
print("hits:", len(hits))
print("gaps:", [b-a for a,b in zip(hits, hits[1:])])
EOF
```

A run of `11 11 11 11` gaps is a **stub block** — five 11-byte stubs in a row.
That is the signature.

### Tell 3 — count `0F 05`

```bash
python3 -c "print(open('sample.exe','rb').read().count(bytes.fromhex('0f05')))"
```

A CUI binary that never calls `Nt*` explicitly should have **very few or zero**
`0F 05` occurrences in its own image. Five, clustered with the stub block, is a
direct-syscall loader.

### Tell 4 — the tiny `VirtualAlloc(0x37)`

In the decompiler, look for `VirtualAlloc(NULL, 0x37, 0x3000, 0x04)`. `0x37` =
55 = 5 × 11. Unmistakable.

### Tell 5 — PEB walk without imports

`gs:[0x60]` in the disassembly, followed by a linked-list walk and a PE export
parse, with **no** `GetModuleHandle`/`LoadLibrary` import. That's `resolve_ssn`.

---

## 2.6 A YARA rule that does not false-positive

```yara
rule DirectSyscallStubBlock_x64
{
    meta:
        author      = "CADMUS-MARE07 Module 4"
        description = "Contiguous x64 direct-syscall stub templates (SSN==0)"
        reference   = "https://github.com/am0nsec/HellsGate"
    strings:
        /* 11-byte stub with an unpatched (zero) SSN. Templates are read-only,
           so they stay zeroed even after a run. */
        $stub = { 4C 8B D1 B8 00 00 00 00 0F 05 C3 }
    condition:
        uint16(0) == 0x5A4D and
        #stub >= 3
}
```

**Why `#stub >= 3` and not `>= 1`:** a single occurrence could be an ntdll copy
or a coincidence. A *block* of three or more at `0x20` stride is deliberate.

**Why the SSN must be `00000000`:** you are matching the **templates in
`.text`**, which are never patched. If you match the patched heap copies you
will only see them at runtime, at a random address, after `VirtualProtect` — not
something a file scanner can see.

> **Exercise:** the rule above will *not* fire on Challenge `C3`
> (`indirect_payload.exe`), because that sample has no inline `0F 05` at all.
> Write a second rule for the trampoline
> (`mov r10, rcx; mov eax, [rip+x]; jmp [rip+y]`) and check it against both.

---

## 2.7 Reporting template

For Lab 2 you will fill this in for Challenge `C2`:

```
Sample:       direct_odd_loader.exe
SHA-256:      <you compute it>
Technique:    direct syscalls (Hell's Gate + Halo's Gate)
Stub buffer:  <size>, <VA at runtime>, RW->RX
SSN source:   ntdll export parse via PEB walk
Patch offset: +<n>   (correct answer: 4)
Planted bug:  <describe>
Flag:         <CTF{...}>
```

---

## → Lab 2

**[Open Lab 2 →](../../Challenges/Direct_Odd_Loader/CHALLENGE.md)**

The lab gives you a purpose-built sample with a **real planted defect** and an
embedded flag. You will find both statically, before running anything.

---

## Further reading

See [`Assets/LINKS.md`](../../Assets/LINKS.md) §1 for Hell's Gate, Halo's Gate,
FreshyCalls and SysWhispers.
