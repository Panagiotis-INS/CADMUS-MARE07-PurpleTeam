# ===========================================================================
# Makefile - Module 8 / Challenge 2 "3N7RY"  (x64, mingw-w64)
# ---------------------------------------------------------------------------
#   make        build dropper.exe
#   make map    print the section table + entry point mapping evidence
#   make clean
# ===========================================================================

TARGET  := dropper.exe
CC      := x86_64-w64-mingw32-gcc
OBJDUMP := x86_64-w64-mingw32-objdump
PYTHON  := python3
TOOLS   := ../../../../Module4/Tools

CFLAGS  := -O2 -Wall -Wextra -fno-stack-protector \
           -fno-asynchronous-unwind-tables -D_WIN32_WINNT=0x0601
LDFLAGS := -s -Wl,--subsystem,console -Wl,--no-insert-timestamp
LDLIBS  := -lkernel32

.PHONY: all map clean

all: $(TARGET)

payload.h: payload.bin
	$(PYTHON) $(TOOLS)/mkpayload.py $< $@

$(TARGET): dropper.c payload.h
	$(CC) $(CFLAGS) -o $@ dropper.c $(LDFLAGS) $(LDLIBS)

map: $(TARGET)
	@echo "=== sha256 ==="; sha256sum $(TARGET)
	@echo "=== section table (File off / VMA / Size) ==="
	@$(OBJDUMP) -h $(TARGET) | sed -n '/Sections:/,/^$$/p'
	@echo "=== PE entry point RVA ==="
	@$(OBJDUMP) -f $(TARGET) | grep -i "start address"

clean:
	rm -f $(TARGET) payload.h
