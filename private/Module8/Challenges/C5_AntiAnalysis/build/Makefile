# ===========================================================================
# Makefile - Module 8 / Challenge 5 "5l33p3r"  (x64, mingw-w64)
#   make        build evasive.exe
#   make check  show the anti-analysis evidence (imports, xor, strings)
#   make clean
# ===========================================================================
TARGET  := evasive.exe
CC      := x86_64-w64-mingw32-gcc
OBJDUMP := x86_64-w64-mingw32-objdump
PYTHON  := python3
TOOLS   := ../../../../Module4/Tools

CFLAGS  := -O2 -Wall -Wextra -fno-stack-protector \
           -fno-asynchronous-unwind-tables -D_WIN32_WINNT=0x0601
LDFLAGS := -s -Wl,--subsystem,console -Wl,--no-insert-timestamp
LDLIBS  := -lkernel32

.PHONY: all check clean

all: $(TARGET)

payload.h: payload.bin
	$(PYTHON) $(TOOLS)/mkpayload.py $< $@

$(TARGET): evasive.c payload.h
	$(CC) $(CFLAGS) -o $@ evasive.c $(LDFLAGS) $(LDLIBS)

check: $(TARGET)
	@echo "=== sha256 ==="; sha256sum $(TARGET)
	@echo "=== anti-analysis imports ==="
	@$(OBJDUMP) -p $(TARGET) | grep -iE "IsDebuggerPresent|GetTickCount64|Sleep|GetComputerNameA|GetModuleHandleA"
	@echo "=== timing instructions ==="
	@$(OBJDUMP) -d -M intel $(TARGET) | grep -cE "rdtsc"
	@echo "=== vm marker strings ==="
	@strings -n 4 $(TARGET) | grep -iE "vmware|vbox|sandbox|maltest|SbieDll"
	@echo "=== evasion message strings ==="
	@strings -n 8 $(TARGET) | grep -iE "evasion|debugger present|rdtsc|VM artefact"

clean:
	rm -f $(TARGET) payload.h
