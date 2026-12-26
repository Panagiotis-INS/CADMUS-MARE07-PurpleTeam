# Challenge 3 — "L0G_H0UND"

**Module 8 · Final CTF · Category: Blue Team / Threat Hunting · Difficulty: ⭐⭐⭐**

> ✅ **No detonation.** This challenge is entirely artefact analysis. You do not
> run anything. All three artefacts fit in a few kilobytes.

---

## Brief

At 09:12 UTC on 2026-03-14, `wvvm` (`10.10.10.4`) — the lab's detonation host —
ran a document from `C:\Users\LocalAdmin\Downloads\`. Twelve minutes later the
host was exfiltrating data to an external server, and nobody noticed.

You are the blue-team analyst coming on shift at 09:30. You have three artefacts:

| File | What it is |
|---|---|
| `artefacts/sysmon_events.xml` | Sysmon events (EventID 1, 8, 10, 11, 22), exported |
| `artefacts/dns_client.log` | Windows DNS Client log merged with a Zeek `dns.log` |
| `artefacts/http_proxy.log` | Blue Coat-style HTTP proxy log excerpt |

**Your job:** reconstruct the intrusion, identify the malicious infrastructure,
and produce the flag from the evidence.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | Which process is the **root** of the malicious process tree? | image name | 10 | ⭐ |
| 2 | What is the full path of the dropped loader? | full path | 15 | ⭐ |
| 3 | What is the loader's PID? | number | 10 | ⭐ |
| 4 | Which Sysmon events prove the loader injects or accesses its own memory? | comma list of EventIDs | 15 | ⭐⭐ |
| 5 | What is the exfiltration domain (no leading subdomain)? | domain | 15 | ⭐⭐ |
| 6 | How many DNS queries were sent to that domain, and what rcode closes the tunnel? | number + code | 15 | ⭐⭐ |
| 7 | What is the total number of bytes exfiltrated over HTTP? | number (decimal) | 10 | ⭐⭐ |
| 8 | What is the flag? | `CTF{...}` | 15 | ⭐⭐⭐ |

**Total: 105 points.**

---

## Rules of engagement

- ✅ `grep`, `awk`, `python3`, `jq`, CyberChef, Zeek, your own parsers
- ✅ Sysmon EventID reference (EventID 1 = ProcessCreate, 8 = CreateRemoteThread,
  10 = ProcessAccess, 11 = FileCreate, 22 = DNSQuery)
- ❌ Do **not** run the loader. It is named in the logs; do not "remediate" the
  scenario by executing anything.
- ❌ No internet access to the exfil domain. **Do not resolve it.**

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module8/C3_LogHunt
ls -l artefacts/
mkdir -p ~/ctf/c3 && cd ~/ctf/c3
cp -r /home/LocalAdmin/Desktop/samples/Module8/C3_LogHunt/artefacts .
```

Establish provenance before analysis:

```bash
sha256sum artefacts/* | tee provenance.txt
wc -l artefacts/*
```

---

## Task 1 — Root of the tree (10 pts)

**Question:** Which process is the root of the malicious process tree?

**Answer with:** an image name, e.g. `notepad.exe`

```bash
grep -o '<Data Name="Image">[^<]*' artefacts/sysmon_events.xml | sed 's/.*>//'
```

**Justify it:** draw the parent/child chain from `ParentImage` →
`ParentProcessId`. Name the process whose `ParentImage` is the only *benign*
entry in the chain.

> **Why this matters:** the root process is the one a user opened. It is the
> phish delivery mechanism, and it is where containment must start. Marking it
> also tells you the attack vector for the report's "initial access" line.

---

## Task 2 — The dropped loader (15 pts)

**Question:** What is the full path of the dropped loader?

**Answer with:** a Windows path, e.g. `C:\Users\X\Desktop\evil.exe`

```bash
grep -E 'svc_|\.exe' artefacts/sysmon_events.xml | grep -i 'AppData\|Temp'
```

**Justify it:** quote the EventID 11 (FileCreate) record that created it and
name the process that performed the write.

> **Note the directory.** `AppData\Roaming` is writable by a standard user and
> is rarely scanned by endpoint tooling. That is not an accident.

---

## Task 3 — Identity (10 pts)

**Question:** What is the loader's PID?

**Answer with:** a number

The loader's PID is the one that **runs** it, not the one that **wrote** it.
Those are two different processes, and `grep` alone will give you both:

```bash
# every record mentioning the loader, with its PID and EventID
grep -B6 -A6 'svc_upd.exe' artefacts/sysmon_events.xml \
  | grep -E 'EventID|ProcessId'
```

You will see **two** PIDs. Resolve which is which:

- the EventID **11** (FileCreate) record names the process that **performed the
  write** — that is the dropper, not the loader
- the EventID **1** record creates the loader — *that* `ProcessId` is the
  loader's own PID

**Justify it:** quote the EventID 1 record and state its `ProcessId`. Then
confirm the same PID appears in the EventID 8, 10 and 22 records. A PID seen in
only one record is a different process that reused the ID — Windows recycles
PIDs aggressively, and this is the single most common cause of a wrong
attribution in real triage.

---

## Task 4 — Injection evidence (15 pts)

**Question:** Which two Sysmon events prove the loader creates a thread in, or
accesses, a process with full access rights?

**Answer with:** two EventIDs, comma-separated, ascending, e.g. `3,5`

**Justify it:** for each, quote the `GrantedAccess` or `TargetImage` that
supports your claim. Specifically: what does `GrantedAccess=0x1FFFFF`
correspond to, and why is that value suspicious for a process accessing
**itself**?

> **Link to Module 4.** `NtAllocateVirtualMemory` + `NtCreateThreadEx` through
> hand-resolved syscalls is exactly the pattern that produces these two events.
> This is the detection surface for the technique you analysed statically.

---

## Task 5 — Exfiltration domain (15 pts)

**Question:** What is the exfiltration domain, with the leading machine-generated
label removed?

**Answer with:** a bare domain, e.g. `example.com`

Every tunnelled query uses a **unique** first label, so grouping on the full
name tells you nothing. Group on the **suffix** instead:

```bash
awk '$4!="" && $4!="query" {n=split($4,a,"."); if(n>2) print a[2]"."a[3]}' \
    artefacts/dns_client.log | sort | uniq -c | sort -rn | head
```

```
     13 cdn-metrics.sync-update
      1 windowsupdate.com
      1 windows.com
```

One suffix dominates with 13 hits; every other domain appears once.

**Justify it:** list the first label of three query names. What do they have in
common? (Length, character set, and hex-ish pattern.) Explain in one sentence
why a `content.cdn.example.com` style host would be a *poor* tunneling design.

---

## Task 6 — Query volume and tunnel close (15 pts)

**Question:** How many DNS queries were sent to the exfil domain, and what rcode
value closes the tunnel?

**Answer with:** a number, then the rcode value

```bash
grep -c 'sync-update' artefacts/dns_client.log
tail -3 artefacts/dns_client.log
```

**Justify it:** state the **mean interval** between tunnelled queries. Is it
regular? What does a tight, regular interval across many queries suggest about
whether this is automated exfiltration or human browsing?

> **The rcode matters.** `0` = NOERROR. `9003` is the Windows DNS Client's
> `DNS_INFO_NO_RECORDS`. The tunnel "closes" when the resolver can no longer
> reach the authoritative server — which is itself a clue that the C2 was live
> and is now gone.

---

## Task 7 — Volume exfiltrated (10 pts)

**Question:** What is the total number of bytes exfiltrated over HTTP (all
`POST`s summed)?

**Answer with:** a decimal number, no commas or units

```bash
awk '/POST/ {s+=$4} END {print s}' artefacts/http_proxy.log
```

**Justify it:** compare the size of the first POST to the rest. What does the
difference suggest about the staging behaviour of the tool? (Hint: catalogue
first, archive later.)

---

## Task 8 — The flag (15 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

Derive it from your answers:

```
flag = CTF{l0g_h0und_<root>_<pid>_<qcount>_<eids>}
```

| Component | From | Format |
|---|---|---|
| `root` | Task 1 | lowercase, **extension removed** (so `WINWORD.EXE` → `winword`) |
| `pid` | Task 3 | decimal |
| `qcount` | Task 6 | decimal |
| `eids` | Task 4 | two EventIDs joined with `_`, ascending |

Worked shape (fake values, **not** the answer):

```
CTF{l0g_h0und_notepad_1234_7_8_10}
```

**Justify it:** show the four components and the assembled string.

---

## Submission

```
c3/
├── provenance.txt
├── artefacts/
└── ANSWERS.md
```

`ANSWERS.md` — answer first, then justification. Include the **evidence quote**
(timestamp + the specific `<Data Name=…>` field) for every claim.

---

## Why this challenge exists

Modules 4–7 gave you the attacker's side: syscalls, IOCs, exfiltration shapes,
macro delivery. This is the other half of purple team.

Everything the attacker did left a record. None of the individual records is
dramatic — a document opened, a file created, a DNS lookup, a POST. **The
finding is the sequence**, and the sequence is only visible if you correlate
across three log sources with three different shapes.

A defender who reads only Sysmon sees a process. Only DNS sees queries. Only
the proxy sees volume. The attack is in the join.
