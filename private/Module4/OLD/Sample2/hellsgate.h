/* ===========================================================================
 * hellsgate.h - SSN resolution + Hell's Hall gadget discovery
 * ---------------------------------------------------------------------------
 * Modelled on NUL0x4C / mrd0x "Hell's Hall".
 *
 *  1. Walk PEB->Ldr to find ntdll (skip the local image in the list).
 *  2. Cache the export directory arrays once.
 *  3. For each Nt* name: find its export, read the SSN, with Halo's Gate
 *     neighbour scanning when the prologue is hooked.
 *  4. Find a `syscall` instruction ANYWHERE inside ntdll - Hell's Hall starts
 *     0xFF bytes past the anchor and scans forward. It does not require the
 *     instruction to sit at the tail of a canonical stub.
 *
 * WHY STEP 4 IS LOOSE ON PURPOSE
 *   `syscall` reads its index from EAX, not from the instruction's location.
 *   Any `0F 05` in ntdll therefore works, and the earlier strict "must be a
 *   canonical Nt* stub tail" rule made the finder fail outright on Windows 11
 *   24H2 where the layout differs.
 * ======================================================================== */
#ifndef HELLSGATE_H
#define HELLSGATE_H

#include <windows.h>
#include <winternl.h>

typedef struct _PEB_LDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID   DllBase;
    PVOID   EntryPoint;
    ULONG   SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} PEB_LDR_ENTRY, *PPEB_LDR_ENTRY;

#if defined(_MSC_VER)
  #define NOINLINE __declspec(noinline)
#else
  #define NOINLINE __attribute__((noinline))
#endif

/* ---- exported by syscalls.asm ------------------------------------------ */
extern VOID SetSSn(DWORD dwSsn, PVOID pSyscallInstAddress);
extern PVOID RunSyscall();   /* variadic in practice: args pass through */

/* Result of resolving one gate. */
typedef struct _NT_SYSCALL {
    DWORD dwSSn;                 /* syscall number                        */
    PVOID pSyscallAddress;       /* ntdll export address (for reporting)  */
    PVOID pSyscallInstAddress;   /* address of a `syscall` inside ntdll   */
} NT_SYSCALL, *PNT_SYSCALL;

/* ---- cached ntdll export tables, built once ---------------------------- */
typedef struct _NTDLL_CONFIG {
    PDWORD    pdwArrayOfAddresses;
    PDWORD    pdwArrayOfNames;
    PWORD     pwArrayOfOrdinals;
    DWORD     dwNumberOfNames;
    PVOID     uModule;
} NTDLL_CONFIG, *PNTDLL_CONFIG;

static NTDLL_CONFIG g_NtdllConf = { 0 };

/* Read TEB->ProcessEnvironmentBlock (gs:[0x60]).
 * Must RETURN the value: writing it to a local the optimizer can elide makes
 * GCC emit the STORE form `mov gs:[0x60], rax`, corrupting the PEB pointer.
 * See Sample1's README for the full story. */
static NOINLINE void *read_peb(void)
{
#if defined(_MSC_VER)
    return (void *)__readgsqword(0x60);
#else
    void *p;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(p));
    return p;
#endif
}

static NOINLINE BOOL InitNtdllConfigStructure(void)
{
    unsigned long long peb_addr = (unsigned long long)read_peb();
    /* Plausibility gate: a corrupted gs:0x60 makes every deref below fatal. */
    if (peb_addr < 0x10000ULL || peb_addr > 0x7FFFFFFFFFFFULL) return FALSE;

    PPEB pPeb = (PPEB)peb_addr;
    if (!pPeb || !pPeb->Ldr) return FALSE;

    /* Walk the loader list for ntdll.dll by name. Hell's Hall indexes the list
     * positionally (Flink->Flink), which assumes a fixed load order; matching
     * on BaseDllName is more robust across Windows builds. */
    LIST_ENTRY *head = &pPeb->Ldr->InMemoryOrderModuleList;
    PVOID uModule = NULL;
    for (LIST_ENTRY *e = head->Flink; e != head; e = e->Flink) {
        PPEB_LDR_ENTRY ent = CONTAINING_RECORD(e, PEB_LDR_ENTRY, InMemoryOrderLinks);
        if (!ent->BaseDllName.Buffer) continue;
        const wchar_t *a = ent->BaseDllName.Buffer;
        const wchar_t *b = L"ntdll.dll";
        BOOL same = TRUE;
        while (*a && *b) {
            wchar_t ca = (*a >= L'A' && *a <= L'Z') ? *a + 32 : *a;
            wchar_t cb = (*b >= L'A' && *b <= L'Z') ? *b + 32 : *b;
            if (ca != cb) { same = FALSE; break; }
            a++; b++;
        }
        if (same && *a == 0 && *b == 0) { uModule = ent->DllBase; break; }
    }
    if (!uModule) return FALSE;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)uModule;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;

    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)((BYTE *)uModule + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return FALSE;

    IMAGE_DATA_DIRECTORY ed = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!ed.VirtualAddress) return FALSE;

    PIMAGE_EXPORT_DIRECTORY pExp = (PIMAGE_EXPORT_DIRECTORY)((BYTE *)uModule + ed.VirtualAddress);

    g_NtdllConf.uModule            = uModule;
    g_NtdllConf.dwNumberOfNames    = pExp->NumberOfNames;
    g_NtdllConf.pdwArrayOfNames    = (PDWORD)((BYTE *)uModule + pExp->AddressOfNames);
    g_NtdllConf.pdwArrayOfAddresses= (PDWORD)((BYTE *)uModule + pExp->AddressOfFunctions);
    g_NtdllConf.pwArrayOfOrdinals  = (PWORD )((BYTE *)uModule + pExp->AddressOfNameOrdinals);

    return g_NtdllConf.dwNumberOfNames && g_NtdllConf.pdwArrayOfNames &&
           g_NtdllConf.pdwArrayOfAddresses && g_NtdllConf.pwArrayOfOrdinals;
}

/* TRUE if `fn` starts with the canonical unhooked syscall prologue. */
static NOINLINE BOOL is_canonical_prologue(PBYTE fn)
{
    return fn[0] == 0x4C && fn[1] == 0x8B && fn[2] == 0xD1 && fn[3] == 0xB8;
}

/* Read the SSN from a canonical stub: imm32 at +4. */
static NOINLINE DWORD ssn_from_canonical(PBYTE fn)
{
    return *(DWORD *)(fn + 4);
}

/* Halo's Gate: walk 0x20-strided neighbours in both directions and derive the
 * SSN from the distance to the nearest clean stub. */
static NOINLINE BOOL ssn_from_neighbours(PBYTE fn, PDWORD out)
{
    for (DWORD idx = 1; idx <= 0xFF; idx++) {
        PBYTE down = fn - (idx * 0x20);
        if (is_canonical_prologue(down)) { *out = ssn_from_canonical(down) + idx; return TRUE; }

        PBYTE up = fn + (idx * 0x20);
        if (is_canonical_prologue(up))   { *out = ssn_from_canonical(up) - idx;   return TRUE; }
    }
    return FALSE;
}

/* Locate a `syscall` instruction inside ntdll.
 *
 * Hell's Hall starts 0xFF bytes past the anchor function and scans forward.
 * We deliberately do NOT require a canonical prologue here: `syscall` takes its
 * index from EAX, so any 0F 05 inside ntdll is a valid trampoline target. */
static NOINLINE PBYTE find_syscall_instruction(PBYTE anchor, PVOID ntdll)
{
    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)ntdll;
    PIMAGE_NT_HEADERS pNt  = (PIMAGE_NT_HEADERS)((BYTE *)ntdll + pDos->e_lfanew);
    PBYTE img_end = (PBYTE)ntdll + pNt->OptionalHeader.SizeOfImage;

    PBYTE start = anchor + 0xFF;
    for (DWORD z = 0; z < 0x1000; z++) {
        PBYTE p = start + z;
        if (p + 1 >= img_end) break;          /* never read past the image */
        if (p[0] == 0x0F && p[1] == 0x05) return p;
    }

    /* Second chance: scan backwards from the anchor, in case the forward
     * window ran past the end of .text. */
    for (DWORD z = 1; z < 0x1000; z++) {
        PBYTE p = anchor - z;
        if (p < (PBYTE)ntdll) break;
        if (p[0] == 0x0F && p[1] == 0x05) return p;
    }
    return NULL;
}

/* Resolve one gate: SSN + a `syscall` instruction address. */
static NOINLINE BOOL FetchNtSyscall(const char *nt_name, PNT_SYSCALL out)
{
    if (!g_NtdllConf.uModule && !InitNtdllConfigStructure())
        return FALSE;

    PVOID ntdll = g_NtdllConf.uModule;

    /* Find the export by name. */
    PBYTE fn = NULL;
    for (DWORD i = 0; i < g_NtdllConf.dwNumberOfNames; i++) {
        const char *pcFuncName = (const char *)ntdll + g_NtdllConf.pdwArrayOfNames[i];
        const char *p = pcFuncName, *q = nt_name;
        while (*p && *q && *p == *q) { p++; q++; }
        if (*p == 0 && *q == 0) {
            DWORD rva = g_NtdllConf.pdwArrayOfAddresses[g_NtdllConf.pwArrayOfOrdinals[i]];
            fn = (PBYTE)ntdll + rva;
            break;
        }
    }
    if (!fn) return FALSE;

    /* SSN: exact when clean, derived when hooked. */
    DWORD ssn = 0;
    if (is_canonical_prologue(fn)) {
        ssn = ssn_from_canonical(fn);
    } else {
        if (!ssn_from_neighbours(fn, &ssn)) return FALSE;
    }

    /* Trampoline target: any `syscall` inside ntdll. */
    PBYTE inst = find_syscall_instruction(fn, ntdll);
    if (!inst) return FALSE;

    out->dwSSn              = ssn;
    out->pSyscallAddress    = fn;
    out->pSyscallInstAddress= inst;
    return TRUE;
}

#endif /* HELLSGATE_H */
