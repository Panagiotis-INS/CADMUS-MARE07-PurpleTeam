# ===========================================================================
# Makefile - SysWhispers3 loader (x64, mingw-w64)  Module 4 / Chapter 4
# ---------------------------------------------------------------------------
#   make METHOD=jumper              build  (default: jumper)
#   make METHOD=embedded            inline `syscall` variant
#   make METHOD=egg_hunter          egg-patched variant
#   make METHOD=jumper_randomized   randomised-gadget variant
#   make sw3                        regenerate the SysWhispers3 sources only
#   make verify                     prove the flag survived and is masked
#   make asm                        dump the generated stubs (objdump)
#   make clean
#
# The shipped binary is METHOD=jumper. The other methods must be rebuilt from
# this tree; they are not distributed, because a student who has seen them
# learns the answer key by comparison rather than by analysis.
#
# The SAME source builds every variant, so the only variable between them is
# the generated stub - which is exactly what Lab 4 asks students to identify.
#
# Tools expected on PATH: x86_64-w64-mingw32-gcc, x86_64-w64-mingw32-objdump,
#                         python3, and a SysWhispers3 checkout (SW3_DIR).
# ===========================================================================

TARGET   := syswhispers3_loader.exe
CC       := x86_64-w64-mingw32-gcc
OBJDUMP  := x86_64-w64-mingw32-objdump
PYTHON   := python3

TOOLS    := ../../Tools
SW3_DIR  ?= $(HOME)/SysWhispers3
METHOD   ?= jumper
SW3_OUT  := sw3_syscalls

# embedded -> RECOVERY_EMBEDDED, egg_hunter -> RECOVERY_EGG_HUNTER, ...
RECOVERY_MACRO := RECOVERY_$(shell echo $(METHOD) | tr a-z A-Z)

# The five gates this loader needs - must match loader.c.
FUNCTIONS := NtAllocateVirtualMemory,NtProtectVirtualMemory,NtCreateThreadEx,NtWaitForSingleObject,NtClose

# --- the flag -------------------------------------------------------------
# Never hardcode flags here: this file sits beside the build tree.
#   FLAG='CTF{...}' make        or place it in ./flag.secret (gitignored)
FLAG ?= $(shell cat flag.secret 2>/dev/null)

CFLAGS   := -O2 -Wall -Wextra -Wno-unused-function \
            -fno-stack-protector -fno-asynchronous-unwind-tables \
            -D_WIN32_WINNT=0x0601
LDFLAGS  := -s -Wl,--subsystem,console -Wl,--no-insert-timestamp
LDLIBS   := -lkernel32

OBJS     := loader.o $(SW3_OUT).o
FLAG_HDR := flag_blob.h

.PHONY: all sw3 verify asm clean

all: $(TARGET) verify

# ---- SysWhispers3 generation -------------------------------------------
# mingw emits a single .c with __declspec(naked) stubs and no .asm file.
# The generator writes BOTH .c and .h in one run, so declare the pair as
# products of a single recipe to avoid regenerating for each.
$(SW3_OUT).c $(SW3_OUT).h: $(SW3_DIR)/syswhispers.py
	$(PYTHON) $(SW3_DIR)/syswhispers.py -f $(FUNCTIONS) -o $(SW3_OUT) \
	    -m $(METHOD) -a x64 -c mingw

# SysWhispers3's mingw mode emits MASM-dialect asm() strings, which GNU as
# rejects. sw3_to_gas.py rewrites the naked bodies to AT&T operand order.
$(SW3_OUT)_gas.c: $(SW3_OUT).c $(TOOLS)/sw3_to_gas.py
	$(PYTHON) $(TOOLS)/sw3_to_gas.py $< $@

$(SW3_OUT).o: $(SW3_OUT)_gas.c $(SW3_OUT).h
	$(CC) $(CFLAGS) -c -o $@ $<

sw3:
	rm -f $(SW3_OUT).c $(SW3_OUT).h $(SW3_OUT).o
	$(MAKE) $(SW3_OUT).c

# ---- flag generation ----------------------------------------------------
flag.secret:
	@echo "ERROR: flag.secret is missing."
	@echo "       echo 'CTF{...}' > flag.secret    # gitignored, never shipped"
	@exit 1

$(FLAG_HDR): $(TOOLS)/embed_flag.py flag.secret
	$(PYTHON) $(TOOLS)/embed_flag.py encode --flag "$$(cat flag.secret)" --outdir .

# ---- build --------------------------------------------------------------
$(TARGET): $(OBJS) $(FLAG_HDR)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

loader.o: loader.c payload.h $(FLAG_HDR) $(SW3_OUT).h
	$(CC) $(CFLAGS) -D$(RECOVERY_MACRO) -c -o $@ $<

# ---- helpers ------------------------------------------------------------
verify: $(TARGET)
	$(PYTHON) $(TOOLS)/postbuild_verify.py $(TARGET) $(FLAG_HDR) "$(FLAG)"

asm: $(SW3_OUT).o
	$(OBJDUMP) -d -M intel $<

clean:
	rm -f $(OBJS) $(TARGET) $(SW3_OUT).c $(SW3_OUT).h $(SW3_OUT)_gas.c $(FLAG_HDR)
