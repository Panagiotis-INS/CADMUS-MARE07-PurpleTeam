# Module 4 — Working with Direct and Indirect Calls

**CADMUS-MARE07 · Malware Analysis & Reverse Engineering**
**Part of the Purple Team course**

---

## What this module is

Malware that talks to the Windows kernel without going through the documented
API is *not* exotic any more. Two techniques dominate:

- **Direct syscalls** — the attacker's own `syscall` instruction, in the
  attacker's own memory.
- **Indirect syscalls** — the attacker's SSN, but `ntdll`'s instruction, so the
  CPU looks legitimate.

This module teaches you to **find both of them statically** — before you run
anything — and gives you two purpose-built samples to practise on.

---

## Structure

| # | Section | Type | Time | Link |
|---|---|---|---|---|
| 1 | How Windows calls work | Theory + **Quiz (10 Q)** | 25 min | [`Theory/01_Windows_Calls/`](Theory/01_Windows_Calls/theory.md) |
| 2 | Identifying direct calls | Theory + **Lab** | 30 + 90 min | [`Theory/02_Direct_Calls/`](Theory/02_Direct_Calls/theory.md) · [`Lab 2`](../../samples/Module4/Sample1/CHALLENGE.md) |
| 3 | Identifying indirect calls | Theory + **Lab** | 30 + 90 min | [`Theory/03_Indirect_Calls/`](Theory/03_Indirect_Calls/theory.md) · [`Lab 3`](../../samples/Module4/Sample2/CHALLENGE.md) |
| 4 | SysWhispers3 — generated stubs | Theory + **Lab** | 35 + 90 min | [`Theory/04_SysWhispers3/`](Theory/04_SysWhispers3/theory.md) · [`Lab 4`](../../samples/Module4/Sample3/CHALLENGE.md) |

**[→ Quiz 1 (questions)](Quiz/Quiz_01_Windows_Calls.md)** ·
answers in [`Quiz/Quiz_01_Windows_Calls_ANSWERS.md`](Quiz/Quiz_01_Windows_Calls_ANSWERS.md) —
**don't open until you've answered all ten.**

---

## The samples you will analyse

Both are 64-bit console binaries that embed a **benign, 276-byte payload whose
only effect is to launch `calc.exe`**. They contain no network capability, no C2
and no persistence. Read
[`Assets/Docs/BENIGN_PAYLOAD.md`](Assets/Docs/BENIGN_PAYLOAD.md) *before* you
touch either one.

| Sample | Technique | What's interesting |
|---|---|---|
| `Challenges/Direct_Odd_Loader/` | direct | Five inline syscall stubs + **a real planted logic bug** |
| `Challenges/Indirect_Payload/` | indirect | `0F 05` is **not in the file at all** — borrowed from ntdll |
| `Sample3/syswhispers3_loader.exe` | SysWhispers3 `jumper` | generated, not hand-written — the Chapter 2 signature **does not match** |

You may also compare against the pre-existing
[`Sample1`](OLD/Sample1/README.md) (direct) and [`Sample2`](OLD/Sample2/README.md) (indirect)
in this repository.

---

## Diagrams

All diagrams are in [`Theory/img/`](Theory/img/) as both `.mmd` source and
rendered `.png`. Re-render after editing:

```bash
npx @mermaid-js/mermaid-cli -i Theory/img/X.mmd -o Theory/img/X.png -w 1600
```

| Diagram | Shows |
|---|---|
| `01_win_api_call_chain` | kernel32 → ntdll → Ring 0 → kernel → back |
| `02_ssn_stub_anatomy` | the 11-byte stub, byte by byte, and where the hook goes |
| `03_direct_syscall_flow` | PEB walk → SSN resolve → patch copy → RX → syscall |
| `04_indirect_syscall_flow` | trampoline → `jmp` into ntdll → syscall retires in ntdll |
| `05_direct_vs_indirect` | side-by-side RIP location |
| `06_detection_surface` | what each technique does and does not evade |

---

## Building the samples yourself

You have everything needed to rebuild both binaries from source.

```bash
cd Challenges/Direct_Odd_Loader && make          # generates payload + flag + exe
cd ../Indirect_Payload           && make
```

Each build **verifies itself** — `postbuild_verify.py` asserts the flag blob is
present in the image and the plaintext flag is *not*. A `RESULT: PASS` line means
the artefact is correct.

> **Note on reproducibility.** Both binaries build byte-identically
> (`-Wl,--no-insert-timestamp`, stripped, deterministic). If your rebuild
> differs from the shipped hash, something changed — that's a real finding, not
> a build quirk.

---

## Flag format

Flags are `CTF{...}` in 1337-speak. They are **XOR-masked**, not plaintext.
`strings` will not find them. Recovery is part of the exercise — see
`Theory/03_Indirect_Calls/theory.md` §3.6 for the technique.

---

## Ground rules

- **Static work on `xavm` only.** Never run the samples on the analyst
  workstation.
- **If you detonate, `wvvm` only, snapshot first.**
- Defender must be off on `wvvm` or your run fails for the wrong reason. Check:
  `Get-MpComputerStatus | select RealTimeProtectionEnabled`.
- The samples are benign *by construction*. That is stated, documented and
  verifiable — see `Assets/Docs/BENIGN_PAYLOAD.md`.

---

## Source material

All references — Hell's Gate, Halo's Gate, Hell's Hall, SysWhispers, ETW-TI,
ATT&CK — are in [`Assets/LINKS.md`](Assets/LINKS.md). Every URL was
HTTP-verified at authoring time; unverifiable ones were removed rather than
guessed at.

---

## Directory layout

**This file and everything outside `_build/` is what students receive.**

```
NEW/
├── README.md                        ← you are here
├── Theory/
│   ├── 01_Windows_Calls/theory.md
│   ├── 02_Direct_Calls/theory.md
│   ├── 03_Indirect_Calls/theory.md
│   └── img/*.mmd + *.png
├── Quiz/
│   ├── Quiz_01_Windows_Calls.md
│   └── Quiz_01_Windows_Calls_ANSWERS.md
├── Challenges/
│   ├── Direct_Odd_Loader/
│   │   ├── direct_odd_loader.exe     ← the sample (no source)
│   │   └── CHALLENGE.md
│   └── Indirect_Payload/
│       ├── indirect_payload.exe      ← the sample (no source)
│       └── CHALLENGE.md
└── Assets/
    ├── LINKS.md
    └── Docs/BENIGN_PAYLOAD.md

_build/                               ← ⚠️ INSTRUCTOR ONLY, DO NOT SHIP
├── hellsgate.h                       shared SSN resolver
├── Direct_Odd_Loader/  loader.c, Makefile, syscall_stubs.asm, flag.secret
├── Indirect_Payload/   loader.c, Makefile, syscall_trampoline.asm, flag.secret
├── Solutions/INSTRUCTOR_GUIDE.md      flags, answers, marking
└── Tools/ -> ../Tools
```

**Students get binaries only.** No C, no assembly, no Makefile, no flag header,
no build tree. If you hand out `_build/` or `Tools/` you give away both flags.

### For instructors rebuilding the samples

```bash
cd _build/Direct_Odd_Loader
echo 'CTF{...}' > flag.secret      # gitignored; build fails loudly without it
make                                # verifies itself: RESULT: PASS
```

The build reproduces the shipped binaries **byte-for-byte**
(`517a036b…` and `aa3d3424…`). If your rebuild differs, something changed.

### Tools reference (`Tools/`, instructor-side)

| Tool | Purpose |
|---|---|
| `embed_flag.py` | mask a flag into `flag_blob.h`; `verify` is gated behind `CADMUS_BUILD=1` |
| `mkpayload.py` | raw shellcode bin → C header |
| `postbuild_verify.py` | assert the flag blob survived the link and plaintext did not |
| `triage.py` | byte-signature / import triage helper (safe to give students) |
