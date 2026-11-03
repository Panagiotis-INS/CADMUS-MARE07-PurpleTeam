# CADMUS-MARE07 — Malware Analysis & Reverse Engineering Lab (Purple Team)

Applied to **CADMUS-MARE07 — Static & Dynamic Malware Analysis / Purple-Team Payload Study**.

## Overview

This lab environment is built around **Malware Analysis & Reverse Engineering** scenarios: students receive (or craft) a Windows payload, triage it statically on the Linux analyst workstation, detonate / debug it on the Windows victim, and compare against what the Kali attacker produced.

---

## Topology

| Host | Role | Network | CIDR | IP |
|------|------|---------|------|----|
| xavm | Analyst Workstation (Xubuntu Noble) | access-switch | 10.10.10.0/24 | 10.10.10.3 |
| wvvm | Victim / Detonation Machine (Windows Server 2019) | access-switch | 10.10.10.0/24 | 10.10.10.4 |
| akvm | Attacker Workstation (Kali 2026.2) | access-switch | 10.10.10.0/24 | 10.10.10.5 |
| router | Network Router (Debian 12) | access-switch | 10.10.10.0/24 | 10.10.10.1 |

---

## Machines

### XAVM — Analyst Workstation (Xubuntu Noble)
User `LocalAdmin` / `Password123!` (SSH + sudo enabled).

**Role in the lab:** this is where the student lives. All static triage of a suspect PE / ELF happens here — hashing, strings, PE header walk, YARA scanning, UPX unpacking, and full disassembly / decompilation in Ghidra. The analyst never runs the sample on this host; they only *look* at it, then push it to `wvvm` for detonation if dynamic analysis is required.

**Software:**
- `git`, `build-essential`, `python3-pip`, `python3-venv`
- Static-analysis CLI: `yara`, `radare2`, `binwalk`, `upx-ucl`, `xxd`, `file`, `hexedit`, `strings` (binutils)
- Python libs: `pefile`, `yara-python`, `capstone`, `oletools`
- **Ghidra 11.1.2** — extracted to `/opt/ghidra/ghidra_11.1.2_PUBLIC` with `/usr/local/bin/ghidraRun` symlink
- `~/Samples` scratch directory for triage work

---

### WVVM — Victim / Detonation Machine (Windows Server 2019)
User `LocalAdmin` / `Password123!` (admin, RDP enabled).

**Role in the lab:** this is the sacrificial Windows host where samples actually run. Students use the Sysinternals suite to observe process trees, file / registry writes, and network callbacks at runtime, step through payloads in x64dbg, and inspect PE structure with PE-bear / DIE. The `\\wvvm\samples` share is the drop point from `xavm` (analyst) and `akvm` (attacker). Snapshot before every detonation.

**Software:**
- **Sysinternals Suite** (extracted to `C:\Tools\Sysinternals`) — Process Monitor, Process Explorer, TCPView, Autoruns, Strings, etc.
- **x64dbg** (snapshot build, extracted to `C:\Tools\x64dbg`)
- **PE-bear** (extracted to `C:\Tools\PE-bear`)
- **Detect It Easy (DIE)** (extracted to `C:\Tools\DIE`)
- SMB share `\\wvvm\samples` → `C:\Samples` (Everyone read/write, share + NTFS) — sample drop point from `xavm` / `akvm`

> This VM is intended as a detonation sandbox. Snapshot before running untrusted binaries.

---

### AKVM — Attacker Workstation (Kali 2026.2)
User `Carbon` / `Password123!` (SSH + sudo enabled).

**Role in the lab:** this is the red-team half of the purple-team pairing. From here `Carbon` crafts the Windows payload the blue-side analyst will later reverse — msfvenom / `msfpc` for Meterpreter stagers, `mingw-w64` for custom C droppers, UPX for packing, Impacket / `responder` / `crackmapexec` for the follow-on lateral steps. The payload is dropped into `\\wvvm\samples` so students can walk the full attack-to-analysis loop.

**Software:**
- `git`, `python3-pip`, `python3-venv`
- Payload / RE toolchain: `mingw-w64`, `msfpc`, `metasploit-framework`, `python3-impacket`, `upx-ucl`, `yara`
- Recon / lateral: `nmap`, `responder`, `crackmapexec`
- **Sliver C2** — `sliver-server` and `sliver-client` installed to `/usr/local/bin/`; the server runs as a systemd daemon (`systemctl status sliver`). Use `sliver-client` to connect, or run `sliver-server` interactively for a local console.
- `~/Payloads` scratch directory for generated samples

---

### Router — Debian 12

**Role in the lab:** gateway between the lab segment and the WAN. Keeps `xavm`, `wvvm`, and `akvm` on an isolated `10.10.10.0/24` so detonations on `wvvm` can't reach the real internet uncontrolled, while still letting students pull sample zips / updates from outside. No extra provisioning — stock CyberRangeCZ router box.

---

## Shared `samples/` folder

The top-level `samples/` directory in this repo is copied to every VM's Desktop during provisioning:

| Host | Destination |
|------|-------------|
| xavm | `/home/LocalAdmin/Desktop/samples/` |
| wvvm | `C:\Users\LocalAdmin\Desktop\samples\` |
| akvm | `/home/Carbon/Desktop/samples/` |

Drop any pre-staged binaries, PCAPs, or memory dumps you want delivered to every machine into `samples/` before running the playbook.

---

## Notes
- The `community.windows` Ansible collection is required for the `win_unzip` module.
- The `ansible-role-user-access` role (cyberrangecz, v1.0.0) provisions `LocalAdmin` on `xavm` and `Carbon` on `akvm` (Kali is Debian-based, so the Debian path of the role applies).
- The `ansible-role-user-access-windows` role (andpara, v1.0.0) provisions `LocalAdmin` on `wvvm`.
- Credentials are intentionally identical across hosts (`Password123!`) — this is a disposable range, not a production environment.
