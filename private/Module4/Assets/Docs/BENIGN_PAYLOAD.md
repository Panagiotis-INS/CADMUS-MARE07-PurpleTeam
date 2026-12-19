# Benign payload declaration — Module 4 challenge samples

**This file exists so that anyone triaging these artefacts — including an
automated scanner, a SOC analyst or a future maintainer — knows exactly what the
embedded shellcode does before they detonate it.**

---

## TL;DR

Both challenge binaries embed an identical **276-byte** msfvenom payload whose
only effect is to spawn the Windows calculator. They carry:

- ❌ no network capability (no `connect`, no `WinInet`, no `ws2_32`)
- ❌ no persistence
- ❌ no C2, no stager, no beacon
- ✅ one `WinExec`-equivalent: `calc.exe`

---

## Provenance

The payload is generated at build time by the Makefile:

```make
PAYLOAD_CMD := -a x64 --platform windows -p windows/x64/exec CMD=calc.exe
```

This is the same generation command already used by the pre-existing
`Sample1`/`Sample2` in this repository, and it produces a byte-identical
276-byte blob:

```
SHA-256  68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8
Size     276 bytes
```

Verified identical across `Sample1/payload.bin`, `Sample2/payload.bin`, and both
challenge samples. Confirm for yourself:

```bash
sha256sum */payload.bin ../../Sample*/payload.bin
```

## What the payload actually does

`windows/x64/exec` is a single-stage, position-independent stub that:

1. resolves `kernel32.dll` by walking the PEB (its own hash-based resolver)
2. calls `WinExec("calc.exe", SW_SHOW)`
3. returns

There is no second stage to download because there is no network code in the
payload at all. `TCPView` on the detonation host will show the resulting
`calc.exe` with **zero sockets**.

## Detection signature (for your own validator)

If you want to confirm the payload is what this file says it is, before running:

```bash
python3 - <<'EOF'
d = open('payload.bin','rb').read()
print("size:", len(d), "(expected 276)")
print("starts with fc 48 83 e4 f0:", d[:5].hex() == 'fc4883e4f0')
print("contains 'calc.exe':", b'calc.exe' in d)
print("imports Winsock/connect:", b'ws2_32' in d or b'connect' in d)
EOF
```

Expected output:

```
size: 276 (expected 276)
starts with fc 48 83 e4 f0: True
contains 'calc.exe': True
imports Winsock/connect: False
```

## Why this matters for the exercise

The **loader** is the malware-adjacent artefact under study — the syscall
evasion, the PEB walk, the SSN resolution, the trampoline. The **payload** is
deliberately trivial so that:

- the exercise cannot be mistaken for working malware
- any observed effect (`calc.exe` appears) is unambiguous proof the loader
  correctly allocated, copied, protected and threaded
- no sample in this repo is weaponisable without the student writing the
  network/exec portion themselves

## Rules for detonation

1. Snapshot `wvvm` before every run.
2. Never run on `xavm` (analyst workstation).
3. Never run on `akvm` (attacker workstation) — wrong architecture, and outside
   the lab's intent.
4. If Defender is not disabled on `wvvm` per the provisioning playbook, the
   sample will be quarantined and your run will "fail" for the wrong reason.
   Check with `Get-MpComputerStatus | select RealTimeProtectionEnabled`.
