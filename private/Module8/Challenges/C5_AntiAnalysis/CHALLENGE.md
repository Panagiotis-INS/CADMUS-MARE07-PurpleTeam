# Challenge 5 — `evasive.exe` · "5l33p3r"

**Module 8 · Final CTF · Category: Static Analysis / Anti-Analysis · Difficulty: ⭐⭐⭐⭐**

> ⚠️ **Static primary.** No detonation required for any task. If you do run it,
> use `wvvm` after a snapshot. The payload is the standard benign `calc.exe`
> blob and is only staged when no evasion bit fires.

---

## Brief

`evasive.exe` does nothing malicious. What it does is **refuse to run** on a
machine that looks like an analyst's.

It carries four classic anti-analysis checks. Each is real: each queries live
host state and sets a bit in a single control variable. **Your job is to find
all four, work out what each one looks for, and identify the condition under
which the payload is finally staged.**

> 🔑 **Do not waste time "defeating" the checks.** They are not protecting a
> flag — the flag comes from your answers. The skill being marked is *reading
> the branch*, not bypassing it.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | How many anti-analysis checks, and which API anchors the first? | number + API name | 15 | ⭐⭐ |
| 2 | The timing check: which instruction pair, and what is its threshold? | mnemonic + `0x` hex | 15 | ⭐⭐⭐ |
| 3 | What single variable holds all results, and how wide is it? | name + width | 10 | ⭐⭐ |
| 4 | Which VM-marker strings does it test for? | list | 15 | ⭐⭐ |
| 5 | Under what mask value is the payload staged? | `0x` hex | 20 | ⭐⭐⭐⭐ |
| 6 | What is the flag? | `CTF{...}` | 25 | ⭐⭐⭐ |

**Total: 100 points.**

---

## Rules of engagement

- ✅ `objdump`, `strings`, `xxd`, `python3`, Ghidra, PE-bear, DIE
- ✅ You may run it **on `wvvm`** to observe which bits fire — but every answer
  must be justifiable statically
- ❌ Do **not** run it on `xavm`
- ❌ Do **not** assume a check "doesn't work" because your host returns
  different bits than a classmate's. The checks read **live host state**, so
  results legitimately differ between machines. The *structure* does not.

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module8/C5_AntiAnalysis
ls -l                    # evasive.exe
mkdir -p ~/ctf/c5 && cd ~/ctf/c5
cp /home/LocalAdmin/Desktop/samples/Module8/C5_AntiAnalysis/evasive.exe .
sha256sum evasive.exe > baseline.txt
objdump -h evasive.exe >> baseline.txt
```

---

## Task 1 — Count the checks (15 pts)

**Question:** How many distinct anti-analysis checks does the binary perform, and
which API anchors the first one?

**Answer with:** a number, then an API name

Start from the import table — anti-analysis is import-hungry:

```bash
objdump -p evasive.exe | grep -iE "IsDebuggerPresent|GetTickCount64|Sleep|GetComputerNameA|GetModuleHandleA"
```

**Justify it:** map each import to the check it serves. Then explain **why the
number of checks is not equal to the number of suspicious imports.**

> **Hint:** one of the four checks imports *nothing at all*. You will not find
> it in `.idata`. If your count matches your import count exactly, you have
> missed it — and that is the single most diagnostic wrong answer on this
> challenge.

---

## Task 2 — The timing check (15 pts)

**Question:** One check measures elapsed CPU cycles. Which instruction pair
implements it, and what threshold value does it compare against?

**Answer with:** a mnemonic, then a `0x` hex threshold

```bash
objdump -d -M intel evasive.exe | grep -E "rdtsc"
objdump -d -M intel evasive.exe | grep -E "cmp.*0x100000"
```

**Justify it:** state what the delta between the two reads measures, and why a
value **above** the threshold indicates emulation or instrumentation rather
than a fast machine.

> **Second-order detail (worth marks):** there is a guard that excludes one
> specific delta value from being treated as a hit. Find it, and explain what
> real-world condition makes that guard necessary.

---

## Task 3 — The control variable (10 pts)

**Question:** All four checks write their result into one shared variable. What
is it called, and how wide is it?

**Answer with:** a variable name, then a width (e.g. `8-bit`, `32-bit`)

Look at how `main` combines the check results:

```bash
# the mask is written once, right after the checks are OR'd together
objdump -d -M intel evasive.exe | grep -B6 "mov    DWORD PTR \[rip.*# 0x14000e030"
```

You are looking for the `mov DWORD PTR [rip+…],eax  # 0x14000e030` at
`0x140008dec`, immediately preceded by the `or`/`seta` chain that combines the
four check results.

**Justify it:** give the bit value assigned to each check. What is the highest
bit actually used — and does that match the width you answered?

---

## Task 4 — VM markers (15 pts)

**Question:** Which hostname markers and which loaded-DLL names does the VM check
test for?

**Answer with:** the list of strings

```bash
strings -n 4 evasive.exe | grep -iE "vmware|vbox|sandbox|maltest|SbieDll"
```

**Justify it:** separate the markers into the two detection vectors used
(hostname comparison vs module presence), and name the sandbox product one of
the DLLs belongs to.

> **Critical thinking:** is `GetModuleHandleA("vboxhook.dll")` a strong check?
> What would a real, thorough implementation do *instead*? One honest sentence
> here is worth more than a correct list.

---

## Task 5 — The gate (20 pts)

**Question:** The payload is staged only under one specific mask value. What is
it?

**Answer with:** `0x` hex

```bash
objdump -d -M intel evasive.exe | grep -B2 -A2 "not staged"
```

Find the branch that decides whether `VirtualAlloc` is reached. Read the
condition **carefully** — it is not what you might expect.

**Justify it:** write out the C equivalent of the branch, then state in one
sentence what that means for an analyst running this sample for the first time
on a clean host. (Would the payload run? What does that tell you about how the
author thinks about detection?)

> **This is the payoff question.** The whole design collapses to one branch on
> one variable — and the author left the diagnostic message in the binary, so a
> dynamic run tells you the entire decision surface for free.

---

## Task 6 — The flag (25 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

The flag is issued by your instructor once Tasks 1–5 are marked. It is **not**
embedded in the binary, and no amount of `strings` will produce it — the marks
and the flag both come from your *reasoning*.

**Justify it:** explain, in two to three sentences, why an anti-analysis check
is a **branch** and not a capability — and what a defender gains from knowing
where the branch is.

---

## Submission

```
c5/
├── baseline.txt
└── ANSWERS.md
```

`ANSWERS.md` — answer first, then justification. For Tasks 1, 2 and 5 you must
include the **disassembly lines** you relied on (address + bytes), not your
interpretation alone.

---

## Why this challenge exists

Anti-analysis code is often treated as a black box to be defeated. It is not.
It is ordinary code that makes an ordinary decision:

```
if (looks_like_an_analyst_box) { do_nothing(); }
```

Everything an analyst needs to know is in that one condition. Finding it tells
you **what the author is afraid of** — which is far more useful than defeating
it:

- If they check for `SbieDll.dll`, they expect to be run in Sandboxie
- If they check rdtsc deltas, they expect emulation-based sandboxing
- If they check hostnames, they expect a lab VM with a lazy name

Defeating the check gets you one execution. **Understanding the check tells you
the threat model the malware was built against** — and the threat model is
reusable against every sibling sample in the family.

> Every check in this binary is deliberately *harmless*: nothing is destroyed,
> nothing is exfiltrated. That is so you can run it, observe it, and reason
> about it without a snapshot risk. Real samples that contain these checks are
> not so considerate.
