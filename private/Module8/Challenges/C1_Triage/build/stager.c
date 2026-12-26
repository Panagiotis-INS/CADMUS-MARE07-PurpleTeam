/* ===========================================================================
 * stager.c - Module 8 / Challenge 1 "TR1AG3"  (x64 Windows, mingw-w64)
 * ---------------------------------------------------------------------------
 * Teaching objective (the ONE thing this sample exists to prove):
 *
 *        `strings` is a TRIAGE tool. It is not a verdict.
 *
 * The binary contains TWO flag-shaped strings, and a student who greps for
 * `CTF{` and submits the first hit gets marked wrong:
 *
 *   * DECOY_FLAG - plaintext, printable, obvious, at .rdata. Bait.
 *   * g_flag_blob - masked by embed_flag.py. Not printable. The real flag.
 *
 * The real flag is only obtainable by locating the `movabs` key load in
 * materialise_flag() and XOR-unmasking the blob. That is the actual exercise.
 *
 * BENIGN BY CONSTRUCTION
 * ----------------------
 * The embedded payload is the same 276-byte windows/x64/exec CMD=calc.exe
 * blob used by every sample in this course (see Assets/Docs/BENIGN_PAYLOAD.md).
 * No network capability, no persistence, no C2. The single NT memory operation
 * is a VirtualAlloc, so students can practise API triage on a real import.
 *
 * Lab use only: CADMUS-MARE07 analyst host (xavm) / detonation host (wvvm).
 * ======================================================================== */
#include <windows.h>
#include <stdio.h>
#include "payload.h"
#include "flag_blob.h"

/* ---- the decoy ----------------------------------------------------------
 * Deliberately NOT used by any code path. It lives in .rdata only so that
 * `strings` finds it. Keeping it as a separate static means it survives -O2
 * (it is const, __attribute__((used)), and genuinely read in main()).
 * ---------------------------------------------------------------------- */
/* __attribute__((used)) + a real read below, otherwise -O2 elides it. */
static const char DECOY_FLAG[] __attribute__((used)) =
    "CTF{57r1n65_15_n07_4_v3rd1c7}";

static volatile char g_decoy_sink;

/* ---- flag plumbing (identical scheme to Module 4) -----------------------
 * XOR blob in .rdata, 8-byte key as a movabs immediate in the loop, low byte
 * of the key used first.
 * ---------------------------------------------------------------------- */
static volatile unsigned long long g_build_anchor = (unsigned long long)FLAG_ANCHOR;

static void materialise_flag(char *out, const unsigned char *blob, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        out[i] = (char)(blob[i] ^ (unsigned char)((FLAG_KEY >> (8 * (i % 8))) & 0xFF));
}

/* Reachable only with the right argv, same convention as Module 4. */
static void reveal_if_asked(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] != 'z' || argv[1][1] != 'z') return;
    char buf[FLAG_LEN + 1];
    materialise_flag(buf, flag_blob, FLAG_LEN);
    buf[FLAG_LEN] = 0;
    (void)g_build_anchor;
    printf("%s\n", buf);
}

int main(int argc, char **argv)
{
    reveal_if_asked(argc, argv);

    printf("[*] payload: %u bytes\n", (unsigned)PAYLOAD_LEN);
    printf("[*] stage: triage\n");

    /* The single, visible, entirely ordinary NT-adjacent API call. */
    LPVOID buf = VirtualAlloc(NULL, PAYLOAD_LEN,
                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        printf("[-] VirtualAlloc: 0x%08lX\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("[+] RW region @ %p (%u bytes)\n", buf, (unsigned)PAYLOAD_LEN);

    for (unsigned i = 0; i < PAYLOAD_LEN; i++)
        ((PBYTE)buf)[i] = payload[i];

    DWORD old_prot = 0;
    if (!VirtualProtect(buf, PAYLOAD_LEN, PAGE_EXECUTE_READ, &old_prot)) {
        printf("[-] VirtualProtect: 0x%08lX\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("[+] RX region @ %p (old prot 0x%lX)\n", buf, (unsigned long)old_prot);

    /* Deliberately NOT executed. This challenge is static-only; the payload
     * stays staged in memory so a dynamic run shows a copy, never calc.exe.
     * Students who run it should observe "nothing happened" - that is correct
     * and is itself a useful lesson about equating capability with effect. */
    g_decoy_sink = DECOY_FLAG[0];   /* keeps the decoy in .rdata */
    printf("[+] staged, not executed (static-only exercise)\n");
    return 0;
}
