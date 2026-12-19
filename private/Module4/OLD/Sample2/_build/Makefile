# ===========================================================================
# Makefile - Indirect_Payload (x64, mingw-w64)   Module 4 / Challenge C3
# ---------------------------------------------------------------------------
#   make            build indirect_payload.exe  (payload + flag generated)
#   make payload    msfvenom -> payload.bin -> payload.h
#   make flag       embed the CTF flag
#   make verify     prove the flag survived the link and is masked
#   make clean      remove objects, binary and generated headers
#   make asm        dump the trampoline (objdump)
#
# Tools expected on PATH: x86_64-w64-mingw32-gcc, x86_64-w64-mingw32-objdump,
#                         python3, msfvenom
# ===========================================================================

TARGET   := indirect_payload.exe
CC       := x86_64-w64-mingw32-gcc
OBJDUMP  := x86_64-w64-mingw32-objdump
MSFVENOM := msfvenom
PYTHON   := python3

TOOLS    := ../../Tools

# --- the flag -------------------------------------------------------------
# NEVER hardcode flags in this file - it ships alongside the build tree.
# Supplied at build time from an untracked file or the environment:
#     FLAG='CTF{...}' make
# or place it in ./flag.secret (gitignored).
FLAG ?= $(shell cat flag.secret 2>/dev/null)

# -DBUGGY_GATE enables the planted defect in hellsgate.h (see CHALLENGE.md)
CFLAGS   := -O2 -Wall -Wextra -Wno-unused-function \
            -fno-stack-protector -fno-asynchronous-unwind-tables \
            -D_WIN32_WINNT=0x0601 -DVARIANT_INDIRECT
LDFLAGS  := -s -Wl,--subsystem,console -Wl,--no-insert-timestamp
LDLIBS   := -lkernel32

SRCS     := loader.c
OBJS     := $(SRCS:.c=.o) syscall_trampoline.o

PAYLOAD_CMD := -a x64 --platform windows -p windows/x64/exec CMD=calc.exe
PAYLOAD_BIN := payload.bin
PAYLOAD_HDR := payload.h
FLAG_HDR    := flag_blob.h

.PHONY: all payload flag verify clean asm

all: $(TARGET) verify

# ---- payload generation chain -------------------------------------------
$(PAYLOAD_BIN):
	$(MSFVENOM) $(PAYLOAD_CMD) -f raw -o $@

$(PAYLOAD_HDR): $(PAYLOAD_BIN) $(TOOLS)/mkpayload.py
	$(PYTHON) $(TOOLS)/mkpayload.py $< $@

payload: $(PAYLOAD_HDR)

# ---- flag generation -----------------------------------------------------
flag.secret:
	@echo "ERROR: flag.secret is missing."
	@echo "       echo 'CTF{...}' > flag.secret    # gitignored, never shipped"
	@exit 1

$(FLAG_HDR): $(TOOLS)/embed_flag.py flag.secret
	$(PYTHON) $(TOOLS)/embed_flag.py encode --flag "$$(cat flag.secret)" --outdir .

flag: $(FLAG_HDR)

# ---- build ---------------------------------------------------------------
$(TARGET): $(OBJS) $(FLAG_HDR)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

loader.o: loader.c hellsgate.h $(PAYLOAD_HDR) $(FLAG_HDR)
	$(CC) $(CFLAGS) -c -o $@ $<

syscall_trampoline.o: syscall_trampoline.asm
	$(CC) -c -x assembler-with-cpp -o $@ $<

# ---- verification --------------------------------------------------------
verify: $(TARGET)
	$(PYTHON) $(TOOLS)/postbuild_verify.py $(TARGET) $(FLAG_HDR) "$(FLAG)"

asm: syscall_trampoline.o
	$(OBJDUMP) -d -M intel $<

clean:
	rm -f $(OBJS) $(TARGET) $(PAYLOAD_HDR) $(PAYLOAD_BIN) $(FLAG_HDR)
