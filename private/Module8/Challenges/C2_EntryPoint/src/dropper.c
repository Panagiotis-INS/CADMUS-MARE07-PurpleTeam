/* ===========================================================================
 * dropper.c - Module 8 / Challenge 2 "3N7RY"  (x64 Windows, mingw-w64)
 * ---------------------------------------------------------------------------
 * Teaching objective:
 *
 *        File offset != RVA != VA.   Stopping at the first is why
 *        analysts report the wrong address in a report.
 *
 * The binary is a deliberately ordinary PE the student must map by hand:
 * section table -> file offset -> RVA -> virtual address at image base
 * 0x140000000. The flag is NOT embedded here; it is derived from the
 * arithmetic and stated in the challenge doc so the mapping itself is the
 * exercise. (This is the one challenge with no masked blob - the lesson is
 * structural, not cryptographic.)
 *
 * BENIGN BY CONSTRUCTION: the payload is the standard 276-byte calc.exe blob.
 * No network, no persistence, no C2. See Assets/Docs/BENIGN_PAYLOAD.md.
 * ======================================================================== */
#include <windows.h>
#include <stdio.h>
#include "payload.h"

/* A handful of named globals so the student has real symbols-to-locate work
 * in .data / .rdata with unambiguous contents. */
const char sz_stage1_tag[] = "stage1:drop";
const char sz_stage2_tag[] = "stage2:run";
const char sz_family[]     = "M8-Challenge2";

static DWORD g_build_id      = 0x0000000Au;   /* .data */
static DWORD g_flags_bitmask = 0x00000000u;   /* .data, never set */

int main(void)
{
    printf("[*] family: %s\n", sz_family);
    printf("[*] stage1: %s\n", sz_stage1_tag);
    printf("[*] stage2: %s\n", sz_stage2_tag);
    printf("[*] build id: %lu\n", (unsigned long)g_build_id);

    /* One ordinary allocation so .idata has a real NT-adjacent import.
     * The payload is staged and never executed - static exercise. */
    LPVOID buf = VirtualAlloc(NULL, PAYLOAD_LEN,
                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        printf("[-] VirtualAlloc failed: 0x%08lX\n", (unsigned long)GetLastError());
        return 1;
    }
    for (unsigned i = 0; i < PAYLOAD_LEN; i++)
        ((PBYTE)buf)[i] = payload[i];

    printf("[+] staged %u bytes @ %p (not executed)\n",
           (unsigned)PAYLOAD_LEN, buf);
    (void)g_flags_bitmask;
    return 0;
}
