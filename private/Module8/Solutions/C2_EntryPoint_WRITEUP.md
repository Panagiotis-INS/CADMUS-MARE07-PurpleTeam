# Writeup — Challenge 2 · `dropper.exe` · "3N7RY"

**Module 8 · Final CTF · Instructor copy — contains the flag.**

| | |
|---|---|
| Target | `samples/Module8/C2_EntryPoint/dropper.exe` |
| Size | 43,520 bytes |
| SHA-256 | `69436589f23406a69a163abe201569107ac07a9dc7bde4eb056bd6c2f07788af` |
| Format | PE32+ console, x86-64, 9 sections, stripped |
| Image base | `0x140000000` |
| Method | Static only. **Nothing executed.** |
| Flag | `CTF{3n7ry_1440_840_9_5ec7}` |
| Build src | `private/Module8/Challenges/C2_EntryPoint/src/dropper.c` |

---

## 0. What this challenge is really testing

**File offset ≠ RVA ≠ VA.** Students routinely stop at the first conversion, or
skip it entirely, and write a number into a report that sends the reader to the
wrong place. Every task here is a conversion, and Task 4 exists purely to make
the student *verify* the arithmetic against the bytes.

---

## 1. Baseline + section table

```bash
sha256sum dropper.exe
# 69436589f23406a69a163abe201569107ac07a9dc7bde4eb056bd6c2f07788af
objdump -h dropper.exe
```

```
Idx Name    Size      VMA               File off
 0  .text   00007c00  0x140001000      0x000400
 1  .data   00000120  0x140009000      0x008000
 2  .rdata  00001128  0x14000a000      0x008200
 3  .pdata  00000468  0x14000c000      0x009400
 4  .xdata  000003e8  0x14000d000      0x009a00
 5  .bss    00000b90  0x14000e000      0x000000
 6  .idata  0000073c  0x14000f000      0x009e00
 7  .tls    00000010  0x140010000      0x00a600
 8  .reloc  00000080  0x140011000      0x00a800
```

---

## 2. Answer key

| # | Question | Answer | Pts |
|---|---|---|---|
| 1 | Section count; any RWX? | **9, no** | 10 |
| 2 | Entry point RVA | **`0x1440`** | 10 |
| 3 | Entry point file offset | **`0x840`** | 15 |
| 4 | First 4 bytes there | **`4883ec28`** | 15 |
| 5 | VA of `stage1:drop` | **`0x14000a0c0`** | 15 |
| 6 | File offset of `stage1:drop` | **`0x82c0`** | 15 |
| 7 | Flag | **`CTF{3n7ry_1440_840_9_5ec7}`** | 20 |

**Total: 100.**

---

## 3. Task 1 — sections and RWX

> **Question** (10 pts)
>
> How many sections does the PE have, and is any of them both writable and executable (RWX)?

```bash
objdump -h dropper.exe
```

Nine sections. The code section flags are:

```
.text ... CONTENTS, ALLOC, LOAD, READONLY, CODE
```

No section carries both `DATA`/writable **and** `CODE`. **No RWX.**

> **Why it matters:** Module 4 used the *absence* of an RWX section as evidence
> that a loader copies to RW then flips to RX with `VirtualProtect`, rather than
> allocating RWX. This binary shows the same profile.

---

## 4. Task 2 — entry point RVA

> **Question** (10 pts)
>
> What is the entry point's RVA?

```bash
objdump -f dropper.exe | grep -i "start address"
```

```
start address 0x0000000140001440
```

`objdump` prints a **VA**. The image base is `0x140000000` (PE32+ default for this
toolchain). So:

```
RVA = 0x140001440 − 0x140000000 = 0x1440
```

**Answer: `0x1440`.**

---

### Independent corroboration from the raw PE headers

`objdump -f` is a convenience — a claim in a report should survive without it.
Parsing the headers directly confirms every figure:

```python
import struct
d  = open('dropper.exe','rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]          # e_lfanew
print("PE header offset :", hex(pe))                # 0x80
print("Opt magic        :", hex(struct.unpack_from('<H', d, pe+24)[0]))  # 0x20b = PE32+
print("EP RVA           :", hex(struct.unpack_from('<I', d, pe+24+16)[0]))
print("ImageBase        :", hex(struct.unpack_from('<Q', d, pe+24+24)[0]))
print("NumberOfSections :",     struct.unpack_from('<H', d, pe+6)[0])
```

Output:

```
PE header offset : 0x80
Opt magic        : 0x20b        <- PE32+ (64-bit), hence the 8-byte ImageBase
EP RVA           : 0x1440
ImageBase        : 0x140000000
NumberOfSections : 9
```

Three answers come straight from the header, with no tool in between:

| Header field | Offset (from PE sig) | Value | Answer |
|---|---|---|---|
| `NumberOfSections` | `+6` | `9` | **Task 1** |
| `AddressOfEntryPoint` | `+24+16` | `0x1440` | **Task 2** |
| `ImageBase` | `+24+24` | `0x140000000` | (Task 5 basis) |

> **Why `0x20b` matters.** The optional-header magic being `0x20b` (not `0x10b`)
> is what makes `ImageBase` and this EP parsing 64-bit. A PE32 file would have a
> 4-byte `ImageBase` at `+24+28` instead. Reading `ImageBase` at the PE32 offset
> in a PE32+ file silently yields the wrong base — a real bug worth knowing.

## 5. Task 3 — entry point file offset

> **Question** (15 pts)
>
> At what **file offset** does the entry point begin?

The conversion, done properly:

```
file_off = section.File off + (RVA − section.VMA + image_base)
```

For `.text`: `File off = 0x400`, `VMA = 0x140001000`.

```
file_off = 0x400 + (0x1440 − 0x1000)
         = 0x400 + 0x440
         = 0x840
```

**Answer: `0x840`.**

### The same conversion, tabulated for every section

The formula is only safe if you apply it per-section. Here it is for all nine,
so you can see immediately which one `0x1440` and `0x82c0` land in:

| Section | File off | VMA | VMA as RVA | File-off formula | Result |
|---|---|---|---|---|---|
| `.text` | `0x400` | `0x140001000` | `0x1000` | `0x400 + (0x1440-0x1000)` | **`0x840`** <- EP |
| `.data` | `0x8000` | `0x140009000` | `0x9000` | (n/a) | (n/a) |
| `.rdata` | `0x8200` | `0x14000a000` | `0xa000` | `0x8200 + (0xa0c0-0xa000)` | **`0x82c0`** <- string |
| `.pdata` | `0x9400` | `0x14000c000` | `0xc000` | (n/a) | (n/a) |
| `.xdata` | `0x9a00` | `0x14000d000` | `0xd000` | (n/a) | (n/a) |
| `.bss` | `0x0` | `0x14000e000` | `0xe000` | *(uninitialised, no file bytes)* | n/a |
| `.idata` | `0x9e00` | `0x14000f000` | `0xf000` | (n/a) | (n/a) |
| `.tls` | `0xa600` | `0x140010000` | `0x10000` | (n/a) | (n/a) |
| `.reloc` | `0xa800` | `0x140011000` | `0x11000` | (n/a) | (n/a) |

> **`.bss` is the trap in this table.** It has `File off 0x0` and no file
> contents, because it is allocated zeroed at load time. A student who blindly
> applies the formula to `.bss` gets a nonsense offset. Reading the flags column
> (`ALLOC` only, no `CONTENTS`) is how you know it is not addressable on disk.


> **The trap:** answering `0x1440` — the RVA — as a file offset. A section does
> not start at file offset 0; `.text` starts at `0x400`. Students who skip that
> offset are off by `0x400` and their Task 4 check fails.

---

## 6. Task 4 — verify against the bytes

> **Question** (15 pts)
>
> What are the first 4 bytes at the file offset from Task 3?

```bash
xxd -s 0x840 -l 8 dropper.exe
```

```
00000840: 4883 ec28 488b 0565  ...H..
```

**First four bytes: `48 83 ec 28`.**

Decoded: `sub rsp, 0x28` — the standard x64 function prologue that reserves
32 bytes of shadow space plus alignment. **That is exactly what should be at a
function entry point.** The arithmetic in Task 3 is confirmed.

> **Now compare the wrong answer.** Reading at the RVA-as-offset:

```bash
xxd -s 0x1440 -l 4 dropper.exe
```

```
00001440: 00b9 0b00
```

`00 b9 0b 00` is PE header residue, not code. **A student who answers Task 3
with `0x1440` will fail Task 4 and can see it immediately.** The verification
step is not decoration — it is the difference between a guess and a finding.

---

## 7. Task 5 + 6 — `stage1:drop`

> **Question** (30 pts)
>
> **Task 5:** What is the **virtual address** (image base `0x140000000`) of the string `stage1:drop`?
>
> **Task 6:** At what file offset does `stage1:drop` begin?

```bash
strings -t x dropper.exe | grep "stage1:drop"
```

```
82c0 stage1:drop
```

**File offset = `0x82c0`** → that is the answer to **Task 6**.

Now map it. `0x82c0` falls in `.rdata` (`File off 0x8200`, `VMA 0x14000a000`):

```
RVA = 0xa000 + (0x82c0 − 0x8200) = 0xa000 + 0xc0 = 0xa0c0
VA  = 0x140000000 + 0xa0c0      = 0x14000a0c0
```

**Task 5 answer: `0x14000a0c0`.** **Task 6 answer: `0x82c0`.**

Reverse check (the justification the task asks for):

```
Task6 − .rdata.File off + .rdata.VMA − image_base
0x82c0 − 0x8200 + 0xa000        = 0xa0c0   (RVA)   ✓
0xa0c0 + 0x140000000            = 0x14000a0c0 (VA) ✓
```

All three sibling strings confirm the pattern:

| String | File off | VA |
|---|---|---|
| `M8-Challenge2` | `0x82a0` | `0x14000a0a0` |
| `stage2:run` | `0x82b0` | `0x14000a0b0` |
| `stage1:drop` | `0x82c0` | `0x14000a0c0` |

Uniform 16-byte stride, all in `.rdata`. Consistent.

---

## 8. Task 7 — the flag

> **Question** (20 pts)
>
> What is the flag?

Rule from the brief:

```
part_a = entry point RVA,    4 hex, no 0x  -> 1440
part_b = entry point offset, 3 hex, no 0x  -> 840
part_c = section count                    -> 9

flag = CTF{3n7ry_1440_840_9_5ec7}
```

**`CTF{3n7ry_1440_840_9_5ec7}`**

---

## 9. Marking guide

| Wrong answer | What it tells you |
|---|---|
| T3 = `0x1440` | Student skipped the section offset. **They also fail T4 if they actually ran the check** — so if T4 is right and T3 is wrong, they got the flag by luck. Probe it. |
| T5 = `0x1400082c0` | Used the file offset as an RVA. Classic. |
| T5 = `0xa0c0` | Gave the RVA but calls it a VA. Half marks — the conversion is right, the label is wrong, and in a report the label is what matters. |
| T1 says "yes, RWX" | They read flags loosely. Discuss why `.text` being `READONLY, CODE` contradicts that. |
| T7 wrong but T2/T3/T1 right | Check the hex formatting: `0x1440` or `1440` in the slot, or 4 digits vs padded. |

---

## 10. Reproduce

```bash
cd private/Module8/Challenges/C2_EntryPoint/build
make clean map
```

`make map` prints the section table and the entry point — everything needed to
re-derive all seven answers.
