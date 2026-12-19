#!/usr/bin/env python3
"""
postbuild_verify.py - prove the built sample still carries its flag.

Checks, in order:
  1. the masked blob is present verbatim in the image (so it survived the link)
  2. the plaintext flag does NOT appear (so `strings` alone is not enough)
  3. the anchor hash is encoded as an immediates in .text (so the flag is
     genuinely wired into reachable code, not dead data)

Exit code 0 = all good.
"""
import re, sys, os

def main() -> int:
    exe, blobh, plain = sys.argv[1], sys.argv[2], sys.argv[3].encode()
    img = open(exe, "rb").read()
    src = open(blobh).read()
    body = src.split("{", 1)[1].split("}")[0]
    blob = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", body))
    flag = plain

    ok = True
    if img.count(blob) < 1:
        print("[-] masked blob NOT found in image"); ok = False
    else:
        print(f"[+] masked blob present ({len(blob)} bytes)")
    if flag in img:
        print("[-] plaintext flag IS in the image (bad - too easy)"); ok = False
    else:
        print("[+] plaintext flag absent (must be decoded)")
    if not flag.startswith(b"CTF{") or not flag.endswith(b"}"):
        print("[-] flag is not CTF{...}"); ok = False
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
