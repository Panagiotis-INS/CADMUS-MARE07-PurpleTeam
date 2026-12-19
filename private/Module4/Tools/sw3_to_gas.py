#!/usr/bin/env python3
"""
sw3_to_gas.py - make SysWhispers3's --compiler mingw output assemble with GNU as

WHY THIS EXISTS
---------------
SysWhispers3's `-c mingw` mode emits `__declspec(naked)` functions whose bodies
are `asm("...")` strings written in **MASM/Intel dialect**:

    "mov [rsp +8], rcx \\n"
    "mov ecx, 0x1ACDEC9D \\n"
    "jmp r11 \\n"

GNU as on mingw-w64 does not accept that: it wants AT&T operand order, `%`-
prefixed registers, indirect memory as `(%rsp)`, and C-style numeric literals
(no `h` suffix, no bare hex). Compiling the generator's output directly fails
with "operand type mismatch for `mov'".

So rather than fight the generator, we translate the two things that are
actually dialect-specific:

  1. every `__declspec(naked)` function body  -> a real GNU asm() block with
     AT&T operand order, and
  2. the few MASM immediates in `base.c` (`0C0h`, `30h`) -> C literals.

Everything else (the PEB walk, the hash routine, the syscall-list populater,
the resolver functions) is ordinary portable C and is left untouched.

WHAT IS DELIBERATELY NOT DONE
-----------------------------
We do not "fix" the stub's semantics. The generated instruction sequence,
instruction for instruction, is what the analyst is meant to reverse. The
translation is operand-order only: same opcodes, same immediates, same operands.

Usage:
    sw3_to_gas.py <generated.c> <output.c>

Instructor-side only. Students receive the built .exe, never this tree.
"""
import re
import sys

# AT&T source/destination order for the instructions SysWhispers3 emits.
# `call`/`jmp`/`ret`/`int3` are direction-neutral and handled separately.
TWO_OPERAND = {
    "mov", "movabs", "add", "sub", "and", "or", "xor", "lea",
    "cmp", "test", "xchg",
}


def _reg(tok: str) -> str:
    """MASM register -> AT&T register. 8-bit splits need care."""
    t = tok.lower()
    # 8-bit registers with legacy names map to the x86-64 %*l names.
    eight = {
        "al": "%al", "bl": "%bl", "cl": "%cl", "dl": "%dl",
        "ah": "%ah", "bh": "%bh", "ch": "%ch", "dh": "%dh",
        "sil": "%sil", "dil": "%dil", "spl": "%spl", "bpl": "%bpl",
        "r8b": "%r8b", "r9b": "%r9b", "r10b": "%r10b", "r11b": "%r11b",
    }
    if t in eight:
        return eight[t]
    return "%" + t


def _mem(tok: str) -> str:
    """`[rsp +8]` -> `8(%rsp)`. Handles `[rsp]`, `[rax+rcx*4+8]`, `fs:[0xc0]`."""
    seg = None
    if ":" in tok:
        seg, tok = tok.split(":", 1)
        seg = seg.strip().lower()
    inner = tok.strip().lstrip("[").rstrip("]")
    # Split on +/- at top level (no nested brackets in SysWhispers3 output).
    parts = re.split(r"(?=[+-])", inner.replace(" ", ""))
    disp = ""
    terms = []
    for p in parts:
        if not p:
            continue
        if re.fullmatch(r"[+-]?0[xX][0-9a-fA-F]+", p) or re.fullmatch(r"[+-]?\d+", p):
            disp += p
        else:
            terms.append(p)
    base, index = "", ""
    for t in terms:
        if "*" in t:
            index = t
        else:
            base = t
    out = ""
    if disp:
        out += disp
    if base:
        out += "(" + _reg(base)
        if index:
            r, _, scale = index.partition("*")
            out += "," + _reg(r) + "," + scale
        out += ")"
    elif index:
        # index-only addressing, e.g. [rax*4]
        r, _, scale = index.partition("*")
        out += "(,%s,%s)" % (_reg(r), scale)
    if seg:
        out = "%" + seg + ":" + out
    return out


def _imm(tok: str) -> str:
    """MASM immediate -> AT&T immediate.

    GNU as requires a `$` prefix on immediates; without it, `mov 0x1AC9, %ecx`
    is parsed as a memory reference and fails to assemble. Hex/dec only - a
    bare symbol is a label or function name and must NOT get a `$`.
    """
    t = tok.strip()
    m = re.fullmatch(r"([0-9][0-9a-fA-F]*)h", t, re.IGNORECASE)
    if m:
        t = "0x" + m.group(1)
    if re.fullmatch(r"[+-]?(0[xX][0-9a-fA-F]+|\d+)", t):
        return "$" + t
    return t


# Every register name GNU as accepts with a % prefix. Checked BEFORE the
# immediate/label branch, otherwise `rsp` is mistaken for a symbol.
REGISTERS = set("""
rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15
eax ebx ecx edx esi edi ebp esp r8d r9d r10d r11d r12d r13d r14d r15d
ax bx cx dx si di bp sp r8w r9w r10w r11w r12w r13w r14w r15w
al bl cl dl ah bh ch dh sil dil bpl spl r8b r9b r10b r11b r12b r13b r14b r15b
rip eip cs ds es fs gs ss cr0 cr2 cr3 cr4 dr0 dr1 dr2 dr3 dr6 dr7
xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7
""".split())


def _is_register(tok: str) -> bool:
    return tok.lower() in REGISTERS


def _operand(tok: str) -> str:
    tok = tok.strip()
    if not tok:
        return tok
    if _is_register(tok):
        return _reg(tok)
    if tok.startswith("[") or re.match(r"^[a-z]+:\[", tok, re.I):
        return _mem(tok)
    return _imm(tok)


def translate_line(line: str) -> str:
    """Translate one MASM instruction string into AT&T, preserving indentation."""
    raw = line
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", ";", "//")):
        return raw
    # Drop trailing MASM comment
    stripped = re.split(r"\s;", stripped, maxsplit=1)[0].strip()
    parts = stripped.split(None, 1)
    mnemonic = parts[0].lower()
    ops = []
    if len(parts) > 1:
        # split operands on commas that are not inside brackets
        depth, cur = 0, ""
        for ch in parts[1]:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            if ch == "," and depth == 0:
                ops.append(cur)
                cur = ""
            else:
                cur += ch
        if cur.strip():
            ops.append(cur)

    translated = [_operand(o) for o in ops]

    if mnemonic in TWO_OPERAND and len(translated) == 2:
        # MASM is dst, src  ->  AT&T is src, dst
        translated = [translated[1], translated[0]]

    # `jmp reg` / `jmp [mem]` / `call reg` are INDIRECT in AT&T and need `*`.
    if mnemonic in ("jmp", "call") and len(translated) == 1:
        t = translated[0]
        if t.startswith("%") or t.startswith("(") or re.match(r"^[-+]?\d*\(", t):
            translated[0] = "*" + t

    out = "\t\t" + mnemonic
    if translated:
        out += "\t" + ", ".join(translated)
    return out + " \\n"


def find_naked_bodies(src: str):
    """Yield (start, end, body) for each `__declspec(naked) ... { asm( ... ); }`."""
    for m in re.finditer(r"__declspec\(naked\)[^\{]*\{", src):
        open_brace = m.end() - 1
        # find `asm(` inside this function
        am = re.compile(r"asm\(").search(src, open_brace)
        if not am:
            continue
        # body ends at the matching `);` before the function's closing brace
        close = src.find(");", am.end())
        if close == -1:
            continue
        yield am.end(), close, src[am.end():close]


def convert(src: str) -> str:
    # 1. MASM immediates in portable C: 0C0h / 30h / 0c0h
    src = re.sub(r"\b(0[0-9a-fA-F]+)h\b", lambda m: "0x" + m.group(1), src)

    # 2. naked asm bodies -> AT&T
    out, last = [], 0
    for start, end, body in find_naked_bodies(src):
        out.append(src[last:start])
        lines = [ln for ln in body.split("\n")]
        new = []
        for ln in lines:
            if not ln.strip():
                continue
            # each generated line is already a quoted C string "..." \n
            inner = re.match(r'\s*"([^"]*)"', ln)
            payload = inner.group(1) if inner else ln
            payload = payload.rstrip("\\n").rstrip()
            if not payload:
                continue
            new.append('        "' + translate_line(payload).rstrip(" \\n") + ' \\n"')
        out.append(", \n".join(new) if False else "\n" + "\n".join(new) + "\n    ")
        last = end
    out.append(src[last:])
    return "".join(out)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    src = open(sys.argv[1]).read()
    converted = convert(src)
    open(sys.argv[2], "w").write(converted)
    print(f"[sw3_to_gas] {sys.argv[1]} -> {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
