# Challenge 4 — "10C_M4Z3"

**Module 8 · Final CTF · Category: Blue Team / Detection Engineering · Difficulty: ⭐⭐⭐⭐**

> ✅ **No detonation.** Artefact analysis only. Nothing in this challenge is
> executable, and the malicious domain must **not** be resolved.

---

## Brief

You are handed a one-hour slice of telemetry from `wvvm` (`10.10.10.4`) on
2026-03-21. It contains **six** activities that a keyword-based SIEM rule would
flag. **Exactly one is malicious.** The other five are real software doing real,
documented, legitimate things.

You have three artefacts:

| File | What it is |
|---|---|
| `artefacts/sysmon_events.xml` | Sysmon EventID 1, 3, 11, 22 |
| `artefacts/dns_client.log` | DNS Client operational log |
| `artefacts/http_proxy.log` | HTTP proxy excerpt |

**Your job:** find the one malicious chain, and explain — with evidence — why
each of the others is a false positive.

> ⚠️ **This challenge is graded on the negatives.** 40 of 110 points are awarded
> for correctly *dismissing* the decoys. An analyst who flags all six scores
> badly even if they find the right one, because in a real SOC that analyst
> generates five wasted investigations and loses trust in their rule.

---

## Challenge map

| # | Question | Answer format | Pts | Diff |
|---|---|---|---|---|
| 1 | Which LOLBin is the malicious process, and to which LOLBAS technique does it belong? | name + technique ID | 15 | ⭐⭐ |
| 2 | What is the malicious process's PID? | number | 10 | ⭐ |
| 3 | What is the C2 domain and IP? | domain + IP | 15 | ⭐⭐ |
| 4 | Name **three** decoys and the benign software each belongs to | 3 × (image → product) | 30 | ⭐⭐⭐ |
| 5 | What single artefact is **absent** from the malicious chain, and why is its absence the strongest signal? | one sentence + evidence | 20 | ⭐⭐⭐⭐ |
| 6 | What is the flag? | `CTF{...}` | 20 | ⭐⭐⭐ |

**Total: 110 points.**

---

## Rules of engagement

- ✅ `grep`, `awk`, `python3`, `jq`, CyberChef, LOLBAS project docs, MITRE ATT&CK
- ✅ You **may** look up the LOLBin's documented abuse technique
- ❌ Do **not** visit or resolve `update.microsoft-sync.net` or any domain in the logs
- ❌ Do **not** assume "powershell" or "AppData" means malicious

---

## Setup

```bash
cd /home/LocalAdmin/Desktop/samples/Module8/C4_IOC_Maze
mkdir -p ~/ctf/c4 && cd ~/ctf/c4
cp -r /home/LocalAdmin/Desktop/samples/Module8/C4_IOC_Maze/artefacts .
sha256sum artefacts/* | tee provenance.txt
```

Build the process table first — every later claim hangs off it:

```bash
python3 - <<'EOF'
import xml.etree.ElementTree as ET
for e in ET.parse('artefacts/sysmon_events.xml').getroot().findall('Event'):
    kv = {x.get('Name'): x.text for x in e.find('EventData')}
    if kv['EventID'] == '1':
        print(f"{kv['UtcTime']}  {kv.get('ParentImage','-').split(chr(92))[-1]:<20}"
              f" -> {kv['Image'].split(chr(92))[-1]:<16} pid={kv['ProcessId']}")
EOF
```

You should see **five** process creations. Four have a parent you can name as a
real product. **Look at what is the same across all of them before you look at
what is different.**

---

## Task 1 — The malicious LOLBin (15 pts)

**Question:** Which process is malicious, and which LOLBAS technique does it use?

**Answer with:** an image name, then a technique ID like `T1234.567`

The malicious command line has three interesting features: an **unsigned
scriptlet** fetched over **HTTP**, invoked through a **signed Microsoft system
binary**, with `regsvr32`'s own silent/don't-register flags. Search for it:

```bash
grep -o 'CommandLine">[^<]*' artefacts/sysmon_events.xml | grep -i 'http'
```

> **Justify it:** name the technique by its common name **and** its ATT&CK ID.
> State which argument makes this *abuse* rather than normal COM registration.

---

## Task 2 — Identity (10 pts)

**Question:** What is the malicious process's PID?

**Answer with:** a number

```bash
grep -A10 'regsvr32' artefacts/sysmon_events.xml | grep -o 'ProcessId">[0-9]*'
```

**Justify it:** confirm the PID appears in the EventID 1, 22 **and** 3 records.
Three events for one PID is what makes this a chain rather than a coincidence.

---

## Task 3 — Infrastructure (15 pts)

**Question:** What is the C2 domain and its resolved IP?

**Answer with:** the domain, then the IPv4 address

```bash
grep 'microsoft-sync' artefacts/dns_client.log artefacts/http_proxy.log
```

**Justify it:** the domain is designed to look like Microsoft. List **exactly
two** ways it fails that test (hint: one is a registry-owned suffix, the other
is about what a real Microsoft update host actually looks like).

---

## Task 4 — Dismiss three decoys (30 pts)

**Question:** Name **three** of the five benign-but-suspicious activities, and
the legitimate software each belongs to.

**Answer with:** three lines of `<image> → <product/role>`

Work through the process table from Setup. For each candidate:

1. Who is its **parent**? A real product spawns its own children.
2. Is the **command line** consistent with the product's documented job?
3. Does it write a **file** that the product would legitimately write?

```bash
# every file-write, with the writing process
grep -B2 -A2 'TargetFilename' artefacts/sysmon_events.xml
```

**Justify it:** for each decoy, one sentence: *"this is legitimate because ___"*
naming the parent and the product. A decoy dismissed without naming its parent
scores half.

> **The five decoys** are: a PowerShell `Invoke-WebRequest` to a bare IP, a
> `rundll32` DLL invocation, a scheduled-task creation, an `AppData\Roaming`
> write, and a random-looking CDN domain. All five are real behaviour.

---

## Task 5 — The absence (20 pts)

**Question:** What single artefact is **absent** from the malicious chain — even
though the loudest decoys have it, and the malicious process downloads its
payload over the network — and why is its absence the strongest signal you have?

**Answer with:** the name of the missing EventID/artefact, then a one-sentence
explanation

Compare what each process **did**:

```bash
python3 - <<'EOF'
import xml.etree.ElementTree as ET
from collections import defaultdict
seen = defaultdict(list)
for e in ET.parse('artefacts/sysmon_events.xml').getroot().findall('Event'):
    kv = {x.get('Name'): x.text for x in e.find('EventData')}
    seen[kv.get('Image', '?')].append(kv['EventID'])
for img, eids in seen.items():
    print(f"{img.split(chr(92))[-1]:<20} {eids}")
EOF
```

The malicious process produces EventIDs **1, 22, 3** — and nothing else. The
two loudest decoys, by contrast, each produce an EventID **11** (file write):
the PowerShell downloader and the Slack updater. **The malicious process
downloads a payload and writes nothing.**

**Justify it:** explain why "a process that never writes to disk but *does*
make an outbound connection" is the highest-signal pattern in this whole data
set, and why a file-write based detection rule can never catch it.

> **This is the lesson.** Detection that keys on *files* is structurally blind
> to fileless execution. The technique in Task 1 was chosen *because* it leaves
> no file.

---

## Task 6 — The flag (20 pts)

**Question:** What is the flag?

**Answer with:** `CTF{...}`

```
flag = CTF{m4z3_<lolbin>_<technique>_<pid>_<nofile>}
```

| Component | From | Format |
|---|---|---|
| `lolbin` | Task 1 | image name, lowercase, **extension kept** (`regsvr32.exe`) |
| `technique` | Task 1 | ATT&CK ID, lowercase, `.` → `_` (`t1218_010`) |
| `pid` | Task 2 | decimal |
| `nofile` | Task 5 | literal `n0_f1l3` |

Worked shape (fake values, **not** the answer):

```
CTF{m4z3_notepad.exe_t1059_001_1234_n0_f1l3}
```

**Justify it:** show the four components. If your flag is rejected, re-check
Task 1 — the technique ID is the component most often wrong, usually because
the parent technique was used instead of the sub-technique.

---

## Submission

```
c4/
├── provenance.txt
├── artefacts/
└── ANSWERS.md
```

Your `ANSWERS.md` must include a **decoy table**:

| Candidate | Parent | Product | Real behaviour? | Malicious? |
|---|---|---|---|---|
| `…` | `…` | `…` | ✅/❌ | ✅/❌ |

---

## Why this challenge exists

Modules 4–7 taught you what attacks look like. This challenge is about what
**normal** looks like — and how thin the line is.

- `powershell -enc` is used by attackers *and* by every enterprise management
  tool on the planet.
- `rundll32` is a LOLBin *and* how Windows has loaded DLL entry points since
  1995.
- `AppData\Roaming` is where malware lives *and* where Slack, Discord, Teams
  and VS Code keep their state.

A detection engineer who cannot say **why a hit is legitimate** cannot defend a
rule in a tuning meeting. The negative analysis is not a formality — it is the
job.

> **Instructor note:** the malicious chain here deliberately uses none of the
> loud techniques. Every decoy is louder than the real attack. If a student's
> answer is "all of these are malicious", that is a useful conversation about
> alert fatigue and why it loses engagements.
