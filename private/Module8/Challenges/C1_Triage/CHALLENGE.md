# Challenge 1 — `stager.exe` · "TR1AG3"

**Module 8 · Final CTF · Category: Static Analysis · Difficulty: ⭐**

> ⚠️ **Detonation sandbox exercise.** Do all static work on `xavm`.
> If you run it at all, run it on `wvvm` **after taking a snapshot**. Never on
> the analyst workstation. The embedded payload is the standard benign
> `calc.exe` blob — see Module 4 `Assets/Docs/BENIGN_PAYLOAD.md`.

---

## Brief

You have been handed `stager.exe`, pulled from a phishing attachment. It is a
64-bit Windows console binary. The previous analyst ran `strings`, found a flag,
submitted it, and was marked wrong.

**Your job:** work out why the obvious answer is wrong, and recover the flag
that `strings` cannot see. Every answer must be **derivable from the binary
alone** — you have no source.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | How many `CTF{...}`-shaped strings does `strings` report, and are they printable? | one number + one word | 10 | ⭐ |
| 2 | At what file offset does the *plaintext* flag-shaped string begin? | `0x` hex | 10 | ⭐ |
| 3 | Which section contains it? | section name | 10 | ⭐ |
| 4 | How many bytes are in the masked flag blob, and what is its file offset? | number + `0x` hex | 15 | ⭐⭐ |
| 5 | What is the 8-byte XOR key? | `0x` + 16 hex | 15 | ⭐⭐ |
| 6 | At which virtual address is that key loaded? | `0x` + 9 hex | 10 | ⭐⭐ |
| 7 | What is the flag? | `CTF{...}` | 30 | ⭐⭐⭐ |

**Total: 100 points.**

---

## Rules of engagement

- ✅ Static analysis: `objdump`, `strings`, `xxd`, `python3`, Ghidra, PE-bear, DIE, `yara`
- ❌ Do **not** run the binary on `xavm`
- ❌ You do **not** receive source. Only `stager.exe` is provided.
- ⚠️ **Submitting the plaintext string you find with `strings` scores 0.** That
  is the point of the challenge.

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module8/C1_Triage
ls -l                     # stager.exe
mkdir -p ~/ctf/c1 && cd ~/ctf/c1
cp /home/LocalAdmin/Desktop/samples/Module8/C1_Triage/stager.exe .
```

Baseline first:

```bash
sha256sum stager.exe > baseline.txt
file stager.exe >> baseline.txt
cat baseline.txt
```

---

## Task 1 — What `strings` sees (10 pts)

**Question:** How many `CTF{...}`-shaped strings does `strings` report for this
binary, and is it printable?

**Answer with:** a number, then `printable` or `masked`

```bash
strings -n 6 stager.exe | grep 'CTF{'
```

**Justify it:** state exactly what you found. This is your **trap warning** —
read Task 7 before you submit anything.

---

## Task 2 — Locate the plaintext (10 pts)

**Question:** At what file offset does the plaintext flag-shaped string begin?

**Answer with:** hex, e.g. `0x1234`

```bash
python3 -c "d=open('stager.exe','rb').read(); \
print(hex(d.find(b'CTF{')))"
```

**Justify it:** confirm the offset is inside the section you name in Task 3 by
subtracting the section's `File off` from the section table.

---

## Task 3 — Which section (10 pts)

**Question:** Which section holds that string?

**Answer with:** a section name, e.g. `.text`

```bash
objdump -h stager.exe
```

**Justify it:** quote the `File off` and `Size` columns for the section you
chose and show your Task 2 offset falls inside that window.

---

## Task 4 — Find the masked blob (15 pts)

**Question:** The **real** flag is stored XOR-masked, so it is not printable.
How long is that blob, and at what file offset does it begin?

**Answer with:** a length in bytes and a `0x` hex offset

The blob is not findable by `strings`. Two routes:

1. **Cheat-free but slow:** look for a run of high-entropy, non-printable bytes
   in the same section as Task 3.
2. **The intended route:** find the unmask loop first (Task 5/6), then read the
   pointer it uses.

```bash
objdump -d -M intel stager.exe | grep -i movabs | grep -v -E '0x(f{8,}|120f|8000|cccc|7fff|2710)'
```

**Justify it:** paste the block of bytes you identified, up to the point it
stops looking masked, and say how you decided where it ends.

> **Hint:** the blob's length in bytes is the same number you will need in
> Task 7 to decode it. It is longer than 16.

---

## Task 5 — The key (15 pts)

**Question:** What is the 8-byte XOR key?

**Answer with:** `0x` followed by exactly 16 hex digits

The key is a `movabs` immediate in the unmask loop. It is **not** in `.rdata`;
it is an instruction operand in `.text`.

```bash
objdump -d -M intel stager.exe | grep -i movabs
```

Most `movabs` hits are compiler-generated constants (`0xffffffff00000000`,
`0xcccccccccccccccd`, …). The key is the one that is *neither* a mask *nor* a
power-of-two boundary.

**Justify it:** list every `movabs` you rejected and the reason for rejecting
it. Rejecting correctly is worth as much as finding the right one.

---

## Task 6 — Where the key loads (10 pts)

**Question:** At which virtual address is the key loaded?

**Answer with:** `0x` followed by 9 hex digits (image base `0x140000000`)

```bash
objdump -d -M intel stager.exe | grep -B3 -A1 'movabs r9,0x<your key>'
```

**Justify it:** name the destination register and the `lea` immediately before
it. What is that `lea` loading? (This tells you where the blob is without
guessing in Task 4.)

---

## Task 7 — The flag (30 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

Decode the blob with the key. Byte `i` uses key byte `i % 8`, **lowest byte
first** — the same scheme as Module 4:

```python
key  = 0x                # Task 5
blob = bytes.fromhex("") # Task 4
print(bytes(b ^ ((key >> (8 * (i % 8))) & 0xFF)
            for i, b in enumerate(blob)).decode())
```

**Justify it:** paste your decoder and its output. If the output is scrambled
rather than garbage, your key byte order is reversed. If it is garbage, the
blob offset or length is wrong.

---

## Submission

```
c1/
├── baseline.txt
└── ANSWERS.md
```

```
1. one / printable   - strings finds one CTF{...}, it is plaintext
2. 0x????            - d.find(b'CTF{')
3. .????             - inside that section's File off..Size window
4. ?? bytes @ 0x???? - high-entropy run; length = flag length
5. 0x????????????????- the non-mask movabs
6. 0x1????????       - movabs into r9, lea r10 before it
7. CTF{...}          - rolling XOR, low byte first
```

---

## Why this challenge exists

This is the single most common real-world triage error: **treating a `strings`
hit as a finding**. `strings` tells you what text is *present*. It does not tell
you what text is *reachable*, *meaningful*, or *true*.

A binary that wants to mislead you will put an obvious string where `strings`
looks. The flag you can find easily is the flag someone wanted you to find.
