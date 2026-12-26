#!/usr/bin/env python3
"""
mkartefacts.py - Module 8 / Challenge 3 "L0G_H0UND" artefact generator.

INSTRUCTOR / BUILD TOOL. Generates the student-facing artefact set in
../../../../samples/Module8/C3_LogHunt/artefacts/ deterministically, so the
scenario is internally consistent (timestamps, IPs and IOCs line up across
all three files).

The scenario models a Sysmon-instrumented Windows detonation host (wvvm)
compromised via a macro-bearing document delivered from a phishing site,
followed by DNS/HTTP exfiltration. It ties together:

  Module 4  - a loader using Nt* calls, observed in Sysmon EventID 8/10
  Module 5  - process ancestry, image loads, network connections
  Module 6  - DNS tunnelling and HTTP POST exfil shapes
  Module 7  - macro execution chain (WINWORD -> payload)

Run:  python3 mkartefacts.py --outdir ../../../../samples/Module8/C3_LogHunt/artefacts
"""
import argparse
import json
import os
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 3, 14, 9, 12, 4, tzinfo=timezone.utc)

VICTIM = "10.10.10.4"
EXFIL_DOMAIN = "cdn-metrics.sync-update.services"
EXFIL_IP = "185.199.110.153"

def t(sec):
    return (BASE + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sysmon_events():
    """Sysmon XML-ish events, as `Get-WinEvent` would render them."""
    ev = []
    def add(eid, sec, **kw):
        ev.append((eid, t(sec), kw))

    # --- Module 7: macro execution chain -------------------------------
    add(1, 0, Image="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        ProcessId=4472,
        CommandLine='"WINWORD.EXE" /n "C:\\Users\\LocalAdmin\\Downloads\\Invoice_2026-03.docm"',
        User="WVVM\\LocalAdmin",
        ParentImage="C:\\Windows\\explorer.exe", ParentProcessId=3900)
    add(11, 6, Image="C:\\Users\\LocalAdmin\\AppData\\Local\\Temp\\~tmp4F2A.tmp",
        TargetFilename="C:\\Users\\LocalAdmin\\AppData\\Local\\Temp\\~tmp4F2A.tmp",
        ProcessId=4472)
    # child of WINWORD -> cmd -> powershell
    add(1, 9, Image="C:\\Windows\\System32\\cmd.exe", ProcessId=5204,
        CommandLine='cmd.exe /c powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA',
        User="WVVM\\LocalAdmin",
        ParentImage="C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        ParentProcessId=4472)
    add(1, 11, Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ProcessId=5336,
        CommandLine='powershell  -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA',
        User="WVVM\\LocalAdmin",
        ParentImage="C:\\Windows\\System32\\cmd.exe", ParentProcessId=5204)
    # powershell drops the loader
    add(11, 14, Image="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        TargetFilename="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        ProcessId=5336)

    # --- Module 4: the loader, and its syscall behaviour -----------------
    add(1, 19, Image="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        ProcessId=6108,
        CommandLine='"C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe"',
        User="WVVM\\LocalAdmin",
        ParentImage="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        ParentProcessId=5336)
    # EventID 8 = CreateRemoteThread (here: thread into its own child)
    add(8, 22, SourceImage="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        SourceProcessId=6108,
        TargetImage="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        TargetProcessId=6108)
    # EventID 10 = ProcessAccess - the NtOpenProcess/NtAllocateVirtualMemory shape
    add(10, 22, SourceImage="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        SourceProcessId=6108,
        TargetImage="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        TargetProcessId=6108, GrantedAccess="0x1FFFFF")

    # --- Module 6: exfiltration -----------------------------------------
    add(22, 40, Image="C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        ProcessId=6108, QueryName=EXFIL_DOMAIN, QueryStatus="0",
        QueryResults=f"{EXFIL_IP};")

    return ev


def sysmon_xml(events):
    out = []
    for eid, ts, kw in events:
        lines = [f"<Event>", f"  <EventData>",
                 f"    <Data Name=\"UtcTime\">{ts}</Data>",
                 f"    <Data Name=\"EventID\">{eid}</Data>"]
        for k, v in kw.items():
            lines.append(f"    <Data Name=\"{k}\">{v}</Data>")
        lines.append("  </EventData>")
        lines.append("</Event>")
        out.append("\n".join(lines))
    return "<Events>\n" + "\n".join(out) + "\n</Events>"


def dns_lines():
    """Windows DNS Client log + Zeek-shaped dns.log, showing tunnelling."""
    rows = []
    # baseline lookups
    rows.append(("0", t(30), "ctldl.windowsupdate.com", "13.107.4.50"))
    rows.append(("0", t(95), "time.windows.com", "20.112.250.133"))
    # tunnel: many long, high-entropy labels to one domain
    payloads = [
        "a1b2c3d4e5f60718", "9f8e7d6c5b4a3928", "00112233445566 77".replace(" ", ""),
        "deadbeefcafebabe", "f0e1d2c3b4a59687", "c0ffee00b16b00b5",
        "1234567890abcdef", "abcdef0123456789", "5a5a5a5a5a5a5a5a",
        "77686f5f6172655f", "796f755f616c6f6e", "655f746f6e696768",
    ]
    sec = 100
    for p in payloads:
        q = f"{p}.{EXFIL_DOMAIN}"
        rows.append(("0", t(sec), q, EXFIL_IP)); sec += 7
    # NXDOMAIN tail (tunnel closing)
    rows.append(("9003", t(sec), f"end.{EXFIL_DOMAIN}", "0.0.0.0"))
    return rows


def dns_text(rows):
    hdr = f"{'#':>3} {'timestamp':<26} {'rcode':>5} {'query':<52} {'answer'}"
    out = ["# Windows DNS Client operational log (filtered) + Zeek dns.log merge",
           "# host: wvvm (10.10.10.4)", hdr,
           "-" * len(hdr)]
    for i, (rc, ts, q, ans) in enumerate(rows, 1):
        out.append(f"{i:>3} {ts:<26} {rc:>5} {q:<52} {ans}")
    return "\n".join(out)


def http_lines():
    """HTTP proxy log showing POST exfil sizes and C2 beacon interval."""
    rows = [
        (t(48), "GET", "http://cdn-metrics.sync-update.services/p.png?h=wvvm", 0, "200"),
        (t(55), "POST", "http://cdn-metrics.sync-update.services/u.php", 12_288, "200"),
        (t(72), "POST", "http://cdn-metrics.sync-update.services/u.php", 65_536, "200"),
        (t(89), "POST", "http://cdn-metrics.sync-update.services/u.php", 65_536, "200"),
        (t(106), "POST", "http://cdn-metrics.sync-update.services/u.php", 65_536, "200"),
        (t(123), "POST", "http://cdn-metrics.sync-update.services/u.php", 131_072, "200"),
    ]
    hdr = f"{'timestamp':<26} {'method':<6} {'url':<62} {'bytes_out':>9} {'status'}"
    out = ["# Blue Coat-style HTTP proxy log excerpt",
           "# client: 10.10.10.4 (wvvm)", hdr, "-" * len(hdr)]
    for ts, m, url, b, st in rows:
        out.append(f"{ts:<26} {m:<6} {url:<62} {b:>9} {st}")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", required=True)
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)

    ev = sysmon_events()
    open(os.path.join(a.outdir, "sysmon_events.xml"), "w").write(sysmon_xml(ev) + "\n")
    rows = dns_lines()
    open(os.path.join(a.outdir, "dns_client.log"), "w").write(dns_text(rows) + "\n")
    open(os.path.join(a.outdir, "http_proxy.log"), "w").write(http_lines() + "\n")

    # Evidence JSON used by postbuild_verify.py to grade the answer key
    facts = {
        "exfil_domain": EXFIL_DOMAIN,
        "exfil_ip": EXFIL_IP,
        "dns_query_count": len([r for r in rows if EXFIL_DOMAIN in r[2]]),
        "dns_nxdomain": len([r for r in rows if r[0] == "9003"]),
        "http_post_count": 5,
        "http_total_bytes": 12288 + 65536 * 3 + 131072,
        "loader_path": "C:\\Users\\LocalAdmin\\AppData\\Roaming\\svc_upd.exe",
        "loader_pid": 6108,
        "macro_parent": "WINWORD.EXE",
    }
    open(os.path.join(a.outdir, "..", "_facts.json"), "w").write(json.dumps(facts, indent=2))
    print(json.dumps(facts, indent=2))


if __name__ == "__main__":
    main()
