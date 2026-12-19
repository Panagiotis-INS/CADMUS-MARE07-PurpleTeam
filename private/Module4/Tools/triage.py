#!/usr/bin/env python3
"""
triage.py - Module 4 static triage helper.

This tool does NOT tell you the answer. It reports raw evidence only, so that
you can form and defend your own conclusion. Running it and pasting the output
is not an analysis - the marks are for explaining what the numbers mean.

    ./triage.py <sample.exe>
"""
import sys

SIGNATURES = [
    ("stub prologue 4C 8B D1 B8  (ntdll/MS form)",  "4c8bd1b8"),
    ("mov r10,rcx  49 89 CA      (GNU-as form)",    "4989ca"),
    ("syscall     0F 05",                            "0f05"),
    ("mov eax,[rip] 8B 05        (SSN from memory)", "8b05"),
    ("jmp [rip]   FF 25          (indirect jump)",   "ff25"),
    ("zero-stub template (all 11 bytes)",            "4c8bd1b800000000" + "0f05c3"),
]


def find_all(data, sig):
    i, hits = 0, []
    while True:
        i = data.find(sig, i)
        if i < 0:
            return hits
        hits.append(i)
        i += 1


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2

    path = sys.argv[1]
    try:
        data = open(path, "rb").read()
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    print(f"file      : {path}")
    print(f"size      : {len(data)} bytes")
    print(f"MZ header : {'yes' if data[:2] == b'MZ' else 'NO - not a PE'}")
    print()

    print("signature counts")
    print("-" * 60)
    for label, hexsig in SIGNATURES:
        hits = find_all(data, bytes.fromhex(hexsig))
        print(f"  {len(hits):4d}  {label}")
        if hits and "prologue" in label:
            gaps = [b - a for a, b in zip(hits, hits[1:])]
            print(f"        offsets: {[hex(h) for h in hits[:8]]}")
            if len(hits) > 1:
                print(f"        gaps   : {gaps[:8]}")
                if len(set(gaps)) == 1:
                    print(f"        NOTE: uniform {gaps[0]}-byte stride "
                          f"= possible contiguous stub block")
    print()

    print("import table DLLs")
    print("-" * 60)
    # Cheap PE parse - enough to list imported DLL names.
    try:
        import struct
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] == b"PE\0\0":
            nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
            opt = e_lfanew + 24
            magic = struct.unpack_from("<H", data, opt)[0]
            dd = opt + (112 if magic == 0x20B else 96)
            imp_rva, imp_sz = struct.unpack_from("<II", data, dd + 8)
            sec = opt + struct.unpack_from("<H", data,
                                           e_lfanew + 20)[0]
            sections = []
            for i in range(nsec):
                o = sec + i * 40
                name = data[o:o + 8].rstrip(b"\0").decode(errors="replace")
                vsz, va, rsz, ro = struct.unpack_from("<IIII", data, o + 8)
                sections.append((name, va, vsz, ro, rsz))

            def rva_to_off(rva):
                for _, va, vsz, ro, rsz in sections:
                    if va <= rva < va + max(vsz, rsz):
                        return ro + (rva - va)
                return None

            off = rva_to_off(imp_rva)
            seen = []
            if off:
                while True:
                    entry = data[off:off + 20]
                    if len(entry) < 20 or entry == b"\0" * 20:
                        break
                    name_rva = struct.unpack_from("<I", entry, 12)[0]
                    if not name_rva:
                        break
                    no = rva_to_off(name_rva)
                    if no is None:
                        break
                    end = data.find(b"\0", no)
                    seen.append(data[no:end].decode(errors="replace"))
                    off += 20
            for d_ in seen:
                print(f"  {d_}")
            if not seen:
                print("  (none resolved)")
        else:
            print("  (PE signature not found)")
    except Exception as e:                       # noqa: BLE001
        print(f"  (import parse skipped: {e})")
    print()

    print("reminder: these are observations, not conclusions.")
    print("          your marks come from explaining them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
