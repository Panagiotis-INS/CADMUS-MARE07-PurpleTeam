/* ===========================================================================
 * evasive.c - Module 8 / Challenge 5 "5l33p3r"  (x64 Windows, mingw-w64)
 * ---------------------------------------------------------------------------
 * Teaching objective:
 *
 *        Anti-analysis checks are BRANCHES. Find the branch, find the
 *        decision, and decide what it tells you about the author.
 *
 * The binary performs four classic anti-analysis checks, each of which sets a
 * bit in a single `g_evasion_mask`. The checks are REAL - they query the live
 * system, they do not merely compute a constant - but their consequences are
 * harmless (they only select which message is printed and whether the payload
 * is staged). A student must identify all four either statically or dynamically.
 *
 * NOTE ON SCOPE: the checks read genuine host state, so their RESULT differs
 * between a bare-metal analyst box and the wvvm VM. The branch STRUCTURE does
 * not differ, and the flag does not depend on any check's outcome. That is
 * deliberate: the exercise is to identify the checks, not to defeat a gate.
 *
 * BENIGN BY CONSTRUCTION: the payload is the standard 276-byte calc.exe blob,
 * staged only when no evasion bit is set. No network, no persistence, no C2.
 * ======================================================================== */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "payload.h"

/* ---- evasion mask bits ------------------------------------------------- */
#define EV_DBG_PRESENT   0x01u   /* IsDebuggerPresent                     */
#define EV_SLEEP_SKIPPED 0x02u   /* clock-delta skew after a short sleep   */
#define EV_RDTSC_FAST    0x04u   /* rdtsc delta below a threshold          */
#define EV_VM_ARTEFACT   0x08u   /* VM-ish driver / hostname marker        */

static volatile DWORD g_evasion_mask = 0;

/* ---- check 1: debugger present ----------------------------------------- */
static DWORD check_debugger(void)
{
    return IsDebuggerPresent() ? EV_DBG_PRESENT : 0u;
}

/* ---- check 2: sleep-time dilation ---------------------------------------
 * A normal run sleeps 200ms and sees ~200ms elapse. A time-accelerating
 * sandbox (or a debugger single-stepping) skews the delta. We treat a delta
 * OUTSIDE [150,2000] ms as anomalous.
 * ---------------------------------------------------------------------- */
static DWORD check_sleep(void)
{
    ULONGLONG t0 = GetTickCount64();
    Sleep(200);
    ULONGLONG dt = GetTickCount64() - t0;
    if (dt < 150ULL || dt > 2000ULL)
        return EV_SLEEP_SKIPPED;
    return 0u;
}

/* ---- check 3: rdtsc delta ----------------------------------------------
 * Reads the timestamp counter around a tiny operation. On an emulated or
 * heavily instrumented CPU the delta is orders of magnitude larger. A
 * threshold of 0x100000 is intentionally generous: a real machine never
 * gets close, an emulator does.
 * ---------------------------------------------------------------------- */
static DWORD check_rdtsc(void)
{
    unsigned long long a, b;
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
    __asm__ __volatile__("rdtsc" : "=A"(a));
    __asm__ __volatile__("" ::: "memory");
    __asm__ __volatile__("rdtsc" : "=A"(b));
#else
    a = b = 0;
#endif
    unsigned long long dt = b - a;
    if (dt > 0x100000ULL && dt != 0)   /* dt==0 => TSC not exposed */
        return EV_RDTSC_FAST;
    return 0u;
}

/* ---- check 4: VM artefacts ---------------------------------------------
 * Hostname / device markers that appear on analytical VMs. Real-world
 * implementations check dozens of these; four is enough to teach the shape.
 * ---------------------------------------------------------------------- */
static DWORD check_vm(void)
{
    char host[256] = {0};
    DWORD n = sizeof(host);
    if (GetComputerNameA(host, &n)) {
        _strlwr(host);
        if (strstr(host, "vmware") || strstr(host, "vbox") ||
            strstr(host, "sandbox") || strstr(host, "maltest"))
            return EV_VM_ARTEFACT;
    }
    /* A very common real check: a driver/handle associated with analysis. */
    if (GetModuleHandleA("vboxhook.dll") || GetModuleHandleA("SbieDll.dll"))
        return EV_VM_ARTEFACT;
    return 0u;
}

static void describe(DWORD mask)
{
    if (!mask) { printf("[*] no evasion indicators\n"); return; }
    printf("[!] evasion mask: 0x%02lX\n", (unsigned long)mask);
    if (mask & EV_DBG_PRESENT)   printf("    - debugger present (IsDebuggerPresent)\n");
    if (mask & EV_SLEEP_SKIPPED) printf("    - sleep delta anomalous (timing)\n");
    if (mask & EV_RDTSC_FAST)    printf("    - rdtsc delta anomalous (emulation)\n");
    if (mask & EV_VM_ARTEFACT)   printf("    - VM artefact matched (hostname/dll)\n");
}

int main(void)
{
    printf("[*] payload: %u bytes\n", (unsigned)PAYLOAD_LEN);

    g_evasion_mask = check_debugger() | check_sleep()
                   | check_rdtsc()    | check_vm();

    describe(g_evasion_mask);

    if (g_evasion_mask) {
        /* Any indicator -> refuse to stage. Harmless: this is the "evade"
         * path, and it is taken on any instrumented host by design. */
        printf("[-] analysis environment suspected; payload not staged\n");
        return 0;
    }

    LPVOID buf = VirtualAlloc(NULL, PAYLOAD_LEN,
                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) {
        printf("[-] VirtualAlloc failed: 0x%08lX\n", (unsigned long)GetLastError());
        return 1;
    }
    for (unsigned i = 0; i < PAYLOAD_LEN; i++)
        ((PBYTE)buf)[i] = payload[i];
    printf("[+] staged %u bytes @ %p (not executed)\n", (unsigned)PAYLOAD_LEN, buf);
    return 0;
}
