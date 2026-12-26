# Writeup — Challenge 1 · `stager.exe` · "TR1AG3"

**Module 8 · Final CTF · Instructor copy — contains the flag.**
**Do not distribute to students.**

| | |
|---|---|
| Target | `samples/Module8/C1_Triage/stager.exe` |
| Size | 44,032 bytes |
| SHA-256 | `8675ee641e7b4d5f537e818e4d9f00543b206c207e3bc6824262d83bac0f5fbf` |
| Format | PE32+ console, x86-64, 9 sections, stripped |
| Method | Static only. **Nothing executed.** |
| Flag | `CTF{5tr1ng5_15_n07_4_v3rd1c7_0r_15_17}` |
| Build src | `private/Module8/Challenges/C1_Triage/src/stager.c` |

---

## 0. What this challenge is really testing

One lesson: **`strings` is a triage tool, not a verdict.** The binary carries two
flag-shaped strings:

- a **decoy** in plaintext, which `strings` finds immediately
- the **real flag**, XOR-masked so `strings` cannot see it

A student who greps `CTF{`, submits the first hit, and stops gets zero. The
marks are for locating the unmask loop and doing the arithmetic.

---

## 1. Baseline

```bash
sha256sum stager.exe
# 8675ee641e7b4d5f537e818e4d9f00543b206c207e3bc6824262d83bac0f5fbf
file stager.exe
# PE32+ executable for MS Windows 5.02 (console), x86-64, 9 sections
```

```
Idx Name     Size     VMA                File off
 0  .text    00007d10 0x140001000       0x000400
 1  .data    00000130 0x140009000       0x008200
 2  .rdata   00001188 0x14000a000       0x008400
 3  .pdata   00000468 0x14000c000       0x009600
 4  .xdata   000003e8 0x14000d000       0x009c00
 6  .idata   00000758 0x14000f000       0x00a000
```

No RWX section. Imports are only `KERNEL32.dll` and `msvcrt.dll`.

---

## 2. Answer key

| # | Question | Answer | Pts |
|---|---|---|---|
| 1 | How many `CTF{...}` strings does `strings` report; printable? | **1, printable** | 10 |
| 2 | File offset of the plaintext flag string | **`0x84e0`** | 10 |
| 3 | Section containing it | **`.rdata`** | 10 |
| 4 | Masked blob length + file offset | **38 bytes @ `0x8500`** | 15 |
| 5 | 8-byte XOR key | **`0x9f680c2db1f53923`** | 15 |
| 6 | VA where the key is loaded | **`0x140008c74`** | 10 |
| 7 | Flag | **`CTF{5tr1ng5_15_n07_4_v3rd1c7_0r_15_17}`** | 30 |

**Total: 100.**

---

## 3. Task 1 — what `strings` sees

> **Question** (10 pts)
>
> How many `CTF{...}`-shaped strings does `strings` report for this binary, and is it printable?

```bash
strings -n 6 stager.exe | grep 'CTF{'
```

```
CTF{57r1n65_15_n07_4_v3rd1c7}
```

Exactly **one**, and it is plaintext/printable.

> **This is the decoy.** It is a complete, well-formed, stage-appropriate-looking
> flag string. It is also dead data: no code path reads it for meaning. It exists
> only in `.rdata` so that `strings` finds it.

**Evidence:** the only `CTF{` occurrence in the raw file:

```bash
python3 -c "d=open('stager.exe','rb').read(); print([hex(i) for i in range(len(d)) if d.startswith(b'CTF{',i)])"
```

```
['0x84e0']
```

**One** hit. Good — confirms the real flag is not reachable via `strings`.

---

## 4. Task 2 + 3 — offset and section

> **Question** (20 pts)
>
> **Task 2:** At what file offset does the plaintext flag-shaped string begin?
>
> **Task 3:** Which section holds that string?

```bash
python3 -c "d=open('stager.exe','rb').read(); print(hex(d.find(b'CTF{')))"
```

```
0x84e0
```

`.rdata` spans file offsets:

```
File off 0x8400 .. 0x8400 + 0x1188 = 0x9588
```

`0x84e0` is inside `[0x8400, 0x9588)` ⇒ **`.rdata`**. Confirmed.

---

## 5. Task 4 — the masked blob

> **Question** (15 pts)
>
> The **real** flag is stored XOR-masked, so it is not printable. How long is that blob, and at what file offset does it begin?

The blob is non-printable, so `strings` never shows it. Find it by its known
first 8 bytes after locating the key (Task 5), or by hunting the high-entropy run
next to the decoy:

```bash
python3 - <<'EOF'
d = open('stager.exe','rb').read()
blob = bytes([0x60,0x6d,0xb3,0xca,0x18,0x78,0x1a,0xae])
i = d.find(blob)
print("blob @", hex(i), "->", d[i:i+38].hex())
EOF
```

```
blob @ 0x8500 -> 606db3ca18781aae4d5ec0ee1c3937f1130eaa85727a5bed47089686 723c1ac0120caa801a71
```

**38 bytes at `0x8500`.** Length `38` is also `FLAG_LEN` in the generated header —
which is the cross-check a student should use.

> **Note the offset relationship:** decoy at `0x84e0`, blob at `0x8500`. They are
> 32 bytes apart, in the same section. The decoy was placed to be found *first*.

---

## 6. Task 5 + 6 — the key and where it loads

> **Question** (25 pts)
>
> **Task 5:** What is the 8-byte XOR key?
>
> **Task 6:** At which virtual address is the key loaded?

```bash
objdump -d -M intel stager.exe | grep -i movabs
```

```
140001bd7: movabs r11,0xffffffff00000000     <- mask, reject
140001d2e: movabs rax,0x120ffffff            <- alignment const, reject
140002da2: movabs r14,0x8000000000000003     <- range limit, reject
140002db2: movabs r10,0xcccccccccccccccd     <- division magic, reject
1400074e6: movabs rax,0x7fffffff8            <- size const, reject
140007565: movabs rdx,0x7fffffff8            <- size const, reject
140007ad9: movabs rax,0x27100000001          <- CRT const, reject
140008c74: movabs r9,0x9f680c2db1f53923      <- THE KEY
```

**Answer:** key = `0x9f680c2db1f53923`, loaded at **`0x140008c74`** into `r9`.

### Justifying each rejection

Marking requires the rejections to be argued, not just the key to be named.
Every `movabs` in the image and the specific reason it is not the key:

| Address | Value | Why it is not the key |
|---|---|---|
| `0x140001bd7` | `0xffffffff00000000` | all-ones upper half — sign/zero-extension idiom |
| `0x140001d2e` | `0x120ffffff` | page-rounding mask (`| 0xfff` shape) |
| `0x140002da2` | `0x8000000000000003` | 128-bit multiply overflow idiom |
| `0x140002db2` | `0xcccccccccccccccd` | divide-by-10 magic (recognisable on sight) |
| `0x1400074e6` | `0x7fffffff8` | stack/size round-down constant |
| `0x140007565` | `0x7fffffff8` | duplicate of the above, different register |
| `0x140007ad9` | `0x27100000001` | CRT string length+capacity packed field |
| **`0x140008c74`** | **`0x9f680c2db1f53923`** | **none — see below** |

**The discriminator is the neighbourhood, not the value.** The key is the only
`movabs` in the image that is (a) immediately preceded by a `lea` into `.rdata`,
and (b) inside a loop that XORs a byte array with `shr`/`xor dl`. A student who
finds it by eyeballing 16 hex digits has guessed; a student who finds it by
following the `lea` has reasoned.

> **Note on `FLAG_ANCHOR`.** The generated header also defines
> `FLAG_ANCHOR 0x9f680c2d` — the **upper** 32 bits of the key. A student who
> answers `0x9f680c2d` has used half the key and will get 4 good bytes then
> garbage. This is a deliberately planted near-miss.

The instruction immediately before it is the pointer to the blob:

```
140008c6d: lea r10,[rip+0x148c]        # 0x14000a100
140008c74: movabs r9,0x9f680c2db1f53923
```

`0x14000a100` is an RVA of `0xa100` → file offset `0xa100 − 0xa000 + 0x8400 =
0x8500`. **Matches Task 4 exactly.** That is the intended cross-check: the `lea`
tells you where the blob is; you do not have to guess.

### The unmask loop, instruction by instruction

This is the part a report has to get right, so here is the whole loop with every
operand explained. It was recovered at `0x140008c6d–0x140008ca2`:

```asm
140008c6d  lea  r10,[rip+0x148c]      ; r10 = &blob  (RVA 0xa100)
140008c74  movabs r9,0x9f680c2db1f53923 ; r9 = KEY
140008c7e  xchg ax,ax                 ; alignment nop (loop head follows)
140008c80  mov  ecx,eax               ; ecx = i
140008c82  mov  rdx,r9                ; rdx = KEY            (fresh copy per byte)
140008c85  add  r8,0x1                ; out ptr++
140008c89  and  ecx,0x7               ; ecx = i % 8          <-- key index
140008c8c  shl  ecx,0x3               ; ecx = (i % 8) * 8    <-- bit offset
140008c8f  shr  rdx,cl                ; rdx >>= (i%8)*8
140008c92  xor  dl,[r10+rax]          ; dl ^= blob[i]        <-- LOW BYTE of rdx
140008c96  add  rax,0x1               ; i++
140008c9a  mov  [r8-0x1],dl           ; out[i] = plaintext
140008c9e  cmp  rax,0x26              ; loop while i != 38   <-- FLAG_LEN
140008ca2  jne  0x140008c80
140008ca4  mov  BYTE PTR [rsp+0x46],0x0 ; NUL-terminate (38+1 = 0x27)
140008cb5  call 0x140008a68           ; printf
```

Four facts fall straight out of this listing, and each one is an answer:

| Observation | Proves |
|---|---|
| `and ecx,0x7` + `shl ecx,0x3` + `shr rdx,cl` then **`xor dl`** | key byte = **lowest** 8 bits of the shifted key ⇒ **low byte first** |
| `mov rdx,r9` **inside** the loop | the key is restored every iteration — no state carried |
| `cmp rax,0x26` | loop runs **0x26 = 38** times ⇒ blob length **38** |
| `xor dl,[r10+rax]` | `r10` is the blob base ⇒ blob at RVA `0xa100` ⇒ file `0x8500` |

> **Why `xor dl` and not `xor rdx` matters.** `dl` is the low byte of `rdx`, so
> after `shr rdx,cl` the code XORs exactly *one* byte — the one selected by
> `cl`. A student who reverses the shift direction gets a key byte from the
> wrong end and the output is scrambled, not garbage. That distinction is stated
> in the challenge brief and it is visible here at instruction level.

---

### Where the flag is actually reachable from

The flag is not printed unconditionally. `reveal_if_asked()` gates it on the
first two characters of `argv[1]` being `z`, `z`:

```asm
140008b62  80 38 7a              cmp  BYTE PTR [rax],0x7a      ; argv[1][0] == 'z'
...
140008c5c  80 78 01 7a           cmp  BYTE PTR [rax+0x1],0x7a  ; argv[1][1] == 'z'
140008c60  0f 85 05 ff ff ff     jne  0x140008b6b             ; no match -> skip
140008c6d  lea  r10,[rip+0x148c]  ; ...unmask loop reached only on match
```

Two `cmp …,0x7a` (`0x7a` = `'z'`) followed by the conditional jump into the
unmask loop. **This is why a static-only answer is required** and why running
`stager.exe` with no arguments produces no flag: the reveal path is
`argc >= 2 && argv[1] == "zz…"`.

> **Instructor note:** this gate is *not* the challenge. It exists so the sample
> never leaks its own flag during a casual dynamic run. Students who discover
> `.\stager.exe zz` can confirm their static answer — that is a legitimate and
> encouraged cross-check, not a shortcut, because they still had to decode the
> blob.

## 7. Task 7 — decode

> **Question** (30 pts)
>
> What is the flag?

```python
key  = 0x9f680c2db1f53923
d    = open('stager.exe','rb').read()
blob = d[0x8500:0x8500+38]
print(bytes(b ^ ((key >> (8*(i % 8))) & 0xFF)
            for i, b in enumerate(blob)).decode())
```

```
CTF{5tr1ng5_15_n07_4_v3rd1c7_0r_15_17}
```

> **Low byte first.** Using `(key >> (8*(7-(i%8))))` produces garbage. The key
> doubles as a decoy: `0x9f680c2d…` reads as *almost* the decoy's sense — the
> author wanted you to notice the wordplay in the flag only *after* decoding.

---

## 8. Marking guide

| Answer submitted | Verdict |
|---|---|
| `CTF{57r1n65_15_n07_4_v3rd1c7}` | **0 pts for T7.** This is the decoy. Award T1–T3 only. |
| Correct flag, no decoder shown | Half marks for T7 — the reasoning is the deliverable. |
| `0x14000a100` given for T4 | Accept **if** they show RVA→offset conversion. Full marks. |
| `0x9f680c2d` (key truncated to 32 bits) | Wrong T5. `FLAG_ANCHOR` is the 32-bit half — it is *not* the key. |

The single most common wrong answer is the decoy. Expect it from a large
fraction of any cohort; it is the point of the challenge.

---

## 9. Reproduce

```bash
cd private/Module8/Challenges/C1_Triage/build
FLAG='CTF{5tr1ng5_15_n07_4_v3rd1c7_0r_15_17}' make clean verify
```

`make verify` asserts three things:

1. the decoy **is** visible to `strings`
2. the real flag is **not** visible to `strings` (`grep -c` → 0)
3. the real flag **is** recoverable from `flag_blob.h`

If all three pass, the challenge is sound.
