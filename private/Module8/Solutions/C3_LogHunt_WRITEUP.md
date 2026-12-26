# Writeup — Challenge 3 · "L0G_H0UND"

**Module 8 · Final CTF · Instructor copy — contains the flag.**

| | |
|---|---|
| Artefacts | `samples/Module8/C3_LogHunt/artefacts/` (`sysmon_events.xml`, `dns_client.log`, `http_proxy.log`) |
| Host | `wvvm` `10.10.10.4` |
| Scenario date | 2026-03-14, 09:12:04Z – 09:15:08Z |
| Method | Artefact analysis only. **Nothing executed.** |
| Flag | `CTF{l0g_h0und_winword_6108_13_8_10}` |
| Generator | `private/Module8/Tools/mkartefacts.py` |
| Facts | `samples/Module8/C3_LogHunt/_facts.json` |

---

## 0. What this challenge is testing

Correlating **three log sources with three different shapes** into one incident.
No single artefact is damning. The finding is the *join*:

- Sysmon gives you the process chain
- DNS gives you the destination and the tunnel shape
- the proxy gives you the volume

A student who reads one file gets a fraction of the story.

---

## 1. Answer key

| # | Question | Answer | Pts |
|---|---|---|---|
| 1 | Root of the malicious process tree | **`WINWORD.EXE`** | 10 |
| 2 | Full path of the dropped loader | **`C:\Users\LocalAdmin\AppData\Roaming\svc_upd.exe`** | 15 |
| 3 | Loader PID | **`6108`** | 10 |
| 4 | Events proving injection/memory access | **`8, 10`** | 15 |
| 5 | Exfiltration domain | **`cdn-metrics.sync-update.services`** | 15 |
| 6 | Query count + closing rcode | **`13`, `9003`** | 15 |
| 7 | Total bytes exfiltrated over HTTP | **`339968`** | 10 |
| 8 | Flag | **`CTF{l0g_h0und_winword_6108_13_8_10}`** | 15 |

**Total: 105.**

---

## 2. Task 1 — root of the tree

> **Question** (10 pts)
>
> Which process is the root of the malicious process tree?

```bash
grep -o '<Data Name="Image">[^<]*' artefacts/sysmon_events.xml | sed 's/.*>//'
```

Reconstructing the parent/child chain:

| Time | Parent | Child |
|---|---|---|
| 09:12:04 | `explorer.exe` | `WINWORD.EXE` |
| 09:12:13 | `WINWORD.EXE` | `cmd.exe` |
| 09:12:15 | `cmd.exe` | `powershell.exe` |
| 09:12:23 | `powershell.exe` | `svc_upd.exe` |

**The root is `WINWORD.EXE`** — the only process in the chain whose parent
(`explorer.exe`) is benign. That is the user having opened
`Invoice_2026-03.docm` from `Downloads`.

> **Delivery:** the EventID 11 record at 09:12:10 shows `WINWORD.EXE` writing
> `~tmp4F2A.tmp` into `AppData\Local\Temp`. That is the macro's first stage —
> a temp payload dropped by Office itself.

**The `cmd.exe` hop matters.** `WINWORD → powershell` directly is common enough
to have its own detections; inserting `cmd.exe /c` is a deliberate link-breaker
that defeats naive parent-based rules. Worth pointing out in debrief.

---

## 3. Task 2 — the dropped loader

> **Question** (15 pts)
>
> What is the full path of the dropped loader?

```bash
grep -B2 -A2 'svc_upd' artefacts/sysmon_events.xml
```

The EventID 11 (FileCreate) at **09:12:18**, written by the `powershell.exe`
process (PID 5336):

```
C:\Users\LocalAdmin\AppData\Roaming\svc_upd.exe
```

**Answer:** that full path.

> `AppData\Roaming` is user-writable, survives logoff, and is not where an
> executable belongs for any legitimate product called `svc_upd`. The directory
> choice is itself an IOC.

---

## 4. Task 3 — the loader's PID (`6108`, not `5336`)

> **Question** (10 pts)
>
> What is the loader's PID?

This is the discriminating task. `grep` alone gives **two** PIDs:

| Event | PID | Meaning |
|---|---|---|
| EventID 11 (09:12:18) | **5336** | the process that **wrote the file** = PowerShell |
| EventID 1 (09:12:23) | **6108** | the process **created from** the image = the loader |

The loader's PID is the one in its **own** EventID 1 record: **`6108`**.

Confirm across the chain — `6108` appears in four records:

```
EID  1 | PID=6108 | 09:12:23 | svc_upd.exe   <- created
EID  8 | PID=6108 | 09:12:26 | svc_upd.exe   <- CreateRemoteThread
EID 10 | PID=6108 | 09:12:26 | svc_upd.exe   <- ProcessAccess 0x1FFFFF
EID 22 | PID=6108 | 09:12:44 | svc_upd.exe   <- DNS query
```

Three independent events for one PID is what makes this a chain rather than a
coincidence.

> **Marking:** answering `5336` is a **conceptual** error, not a typo — it is
> the write-side/run-side confusion that misattributes findings in real triage.
> Zero for T3; the rest of their answers may still be correct.

---

## 5. Task 4 — injection evidence: `8, 10`

> **Question** (15 pts)
>
> Which two Sysmon events prove the loader creates a thread in, or accesses, a process with full access rights?

| EventID | Sysmon name | What it shows here |
|---|---|---|
| **8** | CreateRemoteThread | `SourceImage=svc_upd.exe`, PID 6108 |
| **10** | ProcessAccess | `SourceImage=svc_upd.exe`, `GrantedAccess=0x1FFFFF` |

**`0x1FFFFF`** is `PROCESS_ALL_ACCESS` — every right a process can hold,
including `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION` and `PROCESS_CREATE_THREAD`.

Two honest readings, and a good student may raise both:

1. **The intended reading:** full-access + create-thread is the classic
   `NtAllocateVirtualMemory` → write → `NtCreateThreadEx` injection shape from
   Module 4.
2. **The caveat:** here source and target are the *same* process (6108 → 6108).
   A process opening *itself* with `PROCESS_ALL_ACCESS` is not injection across
   process boundaries — it is a self-injecting loader, or noise.

> **Debrief point:** the correct answer is `8, 10` because those are the two
> events that evidence the *pattern*. Whether it is true remote injection
> requires the target PID — and that is exactly why `TargetProcessId` must be
> read, not assumed. Award full marks for `8, 10` with either reading, provided
> the student names `GrantedAccess=0x1FFFFF`.

---

## 6. Task 5 — the exfiltration domain

> **Question** (15 pts)
>
> What is the exfiltration domain, with the leading machine-generated label removed?

```bash
awk '{print $4}' artefacts/dns_client.log | grep -v '^#' | sort | uniq -c | sort -rn
```

Query names at 8-second intervals, all sharing one suffix:

```
a1b2c3d4e5f60718.cdn-metrics.sync-update.services
9f8e7d6c5b4a3928.cdn-metrics.sync-update.services
0011223344556677.cdn-metrics.sync-update.services
...
```

**Answer: `cdn-metrics.sync-update.services`**

The commonalities the task asks for:

1. Every leading label is **exactly 16 hex characters** — fixed-size encoded
   chunks, which is what a tunnel emits and what no human/browser lookup looks
   like.
2. Every query resolves to **the same A record** (`185.199.110.153`) — the
   authoritative server is answering each encoded label itself, i.e. the server
   is *decoding*, not caching.
3. Intervals are a **tight 7–8 s** (see Task 6).

> **Why `content.cdn.example.com` would be a poor tunnel:** that label is
> human-readable and realistically could exist. A tunnel wants each label to be
> *unique*, *opaque* and *self-describing* — it is a carrier for bytes, not a
> name. Readable labels defeat the purpose.

---

## 7. Task 6 — query count and tunnel close: `13`, `9003`

> **Question** (15 pts)
>
> How many DNS queries were sent to the exfil domain, and what rcode value closes the tunnel?

```bash
grep -c 'sync-update' artefacts/dns_client.log
# 13
tail -2 artefacts/dns_client.log
```

```
14 2026-03-14T09:15:01.000Z       0 655f746f6e696768.cdn-metrics.sync-update.services   185.199.110.153
15 2026-03-14T09:15:08.000Z    9003 end.cdn-metrics.sync-update.services                0.0.0.0
```

**13 queries. rcode `9003`.**

> `9003` is the Windows DNS Client's `DNS_INFO_NO_RECORDS`. It is not a
> standard DNS rcode (unlike `0` = NOERROR / `3` = NXDOMAIN) — it is Windows'
> synthetic "the resolver got nothing usable back". The clean `end.` label with
> a no-records response marks the tunnel being torn down: the C2 was live and
> is now gone.

**Mean interval:** the 13 tunnel queries run from 09:13:44 to 09:15:01 — 12
gaps over 84 s. **Every single gap is exactly 7.0 s.** No jitter, no stalls:

```
gaps: [7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0, 7.0]
```

Perfect regularity is itself the finding: a sleep-loop with a fixed interval.
Real user traffic — and even most legitimate telemetry clients — has jitter.

A tight, regular interval across many queries says **automated**, not human.
Humans do not issue 16-hex-character lookups every 7 seconds for a minute.

---

## 8. Task 7 — bytes exfiltrated: `339968`

> **Question** (10 pts)
>
> What is the total number of bytes exfiltrated over HTTP (all `POST`s summed)?

```bash
awk '/POST/ {s+=$4} END {print s}' artefacts/http_proxy.log
```

```
339968
```

Breakdown:

| Time | Method | Bytes |
|---|---|---|
| 09:12:52 | GET (`p.png?h=wvvm`) | 0 |
| 09:12:59 | POST | 12,288 |
| 09:13:16 | POST | 65,536 |
| 09:13:33 | POST | 65,536 |
| 09:13:50 | POST | 65,536 |
| 09:14:06 | POST | 131,072 |

`12288 + 65536×3 + 131072 = 339968`.

**The first POST is 12,288 — 6× smaller than every later one.** That is
**catalogue-then-archive**: a small initial POST to register the host, then
bulk archive chunks. The doubling on the last POST suggests a final combined
archive being pushed before the channel closed.

---

## 9. Task 8 — the flag

> **Question** (15 pts)
>
> What is the flag?

```
root   = WINWORD.EXE -> lowercase, extension removed -> winword
pid    = 6108
qcount = 13
eids   = 8_10

CTF{l0g_h0und_winword_6108_13_8_10}
```

---

## 10. Marking guide

| Wrong answer | Diagnosis |
|---|---|
| T1 = `explorer.exe` | Went one level too high. `explorer` is present but benign — the question asks for the **root of the malicious** tree. |
| T3 = `5336` | Write-side/run-side confusion. **Conceptual.** Zero, with feedback. |
| T4 = `8, 22` | Confused DNS querying with injection. |
| T4 = `8, 10, 11` | Included FileCreate — that's the *dropper*, not the loader, and it is PID 5336. |
| T6 = `12` | Off-by-one: excluded the closing `9003` record. `grep -c` is 13 because the terminal record still matches the domain. |
| T6 rcode = `3` | Guessed NXDOMAIN. The artefact says `9003` — read it. |
| T7 = `327680` | Omitted the 12,288 first POST (summed only the 65,536s and 131,072). |

---

## 11. Reproduce

```bash
cd private/Module8/Tools
python3 mkartefacts.py --outdir ../../../samples/Module8/C3_LogHunt/artefacts
```

Output is deterministic (fixed base timestamp). `_facts.json` records the
scenario's ground truth for grading automation.
