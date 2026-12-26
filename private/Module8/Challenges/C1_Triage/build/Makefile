# ===========================================================================
# Makefile - Module 8 / Challenge 1 "TR1AG3"  (x64, mingw-w64)
# ---------------------------------------------------------------------------
#   make            build stager.exe (flag.secret must exist)
#   make verify     prove the flag survived, is masked, and strings() misses it
#   make clean
#
# Set FLAG inline to override flag.secret (instructor convenience):
#   FLAG='CTF{...}' make clean verify
# ===========================================================================

TARGET   := stager.exe
CC       := x86_64-w64-mingw32-gcc
OBJDUMP  := x86_64-w64-mingw32-objdump
PYTHON   := python3

TOOLS    := ../../../../Module4/Tools
FLAG_HDR := flag_blob.h

FLAG ?= $(shell cat flag.secret 2>/dev/null)

CFLAGS   := -O2 -Wall -Wextra -Wno-unused-function \
            -fno-stack-protector -fno-asynchronous-unwind-tables \
            -D_WIN32_WINNT=0x0601
LDFLAGS  := -s -Wl,--subsystem,console -Wl,--no-insert-timestamp
LDLIBS   := -lkernel32

.PHONY: all verify clean

all: $(TARGET) verify

flag.secret:
	@echo "ERROR: flag.secret is missing (gitignored, never shipped)"
	@exit 1

$(FLAG_HDR): $(TOOLS)/embed_flag.py flag.secret
	$(PYTHON) $(TOOLS)/embed_flag.py encode --flag "$$(cat flag.secret)" --outdir .

$(TARGET): stager.c payload.h $(FLAG_HDR)
	$(CC) $(CFLAGS) -o $@ stager.c $(LDFLAGS) $(LDLIBS)

verify: $(TARGET)
	@echo "=== sha256 ==="; sha256sum $(TARGET)
	@echo "=== decoy is visible to strings (the trap) ==="
	@strings -n 6 $(TARGET) | grep 'CTF{' || echo "  (no plaintext flag)"
	@echo "=== real flag must NOT be visible to strings ==="
	@strings -n 6 $(TARGET) | grep -c "$(FLAG)" || true
	@echo "=== real flag must be recoverable from flag_blob.h ==="
	@CADMUS_BUILD=1 $(PYTHON) $(TOOLS)/embed_flag.py verify --src .

clean:
	rm -f $(TARGET) $(FLAG_HDR)
