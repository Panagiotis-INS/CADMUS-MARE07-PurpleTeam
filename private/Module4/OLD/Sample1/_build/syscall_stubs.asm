# ============================================================================
# syscall_stubs.asm - x64 DIRECT syscall stubs (GAS / mingw-w64)
# ----------------------------------------------------------------------------
# Used by Direct_Odd_Loader.
#
# Each stub is a naked marker function:
#
#   4C 8B D1          mov r10, rcx
#   B8 xx xx xx xx    mov eax, <SSN>     <- patched at runtime
#   0F 05             syscall
#   C3                ret
#
# The templates are READ-ONLY prototypes. The loader never executes them and
# never patches them in place: it copies the whole block into a private RW
# allocation, patches the SSN into the COPY, flips that allocation to RX, and
# jumps into the copy.
#
# Why not patch in place: .text is RX, so writing [stub+4] faults 0xC0000005.
# Why not put them in an RWX section: Windows frequently refuses to load an
# RWX-sectioned PE at all ("not a valid application for this OS platform").
# ============================================================================

    .text

.macro SYSCALL_STUB name
    .global \name
\name:
    .byte   0x4c, 0x8b, 0xd1        # mov r10, rcx (canonical encoding)
    .byte   0xb8                    # mov eax, imm32
    .long   0x00000000              # SSN placeholder - patched at runtime
    .byte   0x0f, 0x05              # syscall
    .byte   0xc3                    # ret
.endm

    .global StubBlockStart
    .global StubBlockEnd
StubBlockStart:
    SYSCALL_STUB SysNtAllocateVirtualMemory
    SYSCALL_STUB SysNtProtectVirtualMemory
    SYSCALL_STUB SysNtCreateThreadEx
    SYSCALL_STUB SysNtWaitForSingleObject
    SYSCALL_STUB SysNtClose
StubBlockEnd:
