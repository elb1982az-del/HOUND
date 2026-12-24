CC ?= gcc
CLANG ?= $(shell if [ -x /usr/lib/llvm-21/bin/clang ]; then echo /usr/lib/llvm-21/bin/clang; else command -v clang; fi)
ARCH := $(shell uname -m)
BIN_DIR := ../bin
BPF_OBJ := $(BIN_DIR)/hound.bpf.o
TARGET := $(BIN_DIR)/hound-ebpf
BPF_CFLAGS := -target bpf -mcpu=v1 -O2 -g0 -Wall -c
ifeq ($(ARCH),x86_64)
  ARCH_DEF := -DHOUND_ARCH_X86_64
else
  ARCH_DEF :=
endif
CFLAGS ?= -O2 -Wall -Wextra

all: $(TARGET)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BPF_OBJ): hound.bpf.c | $(BIN_DIR)
	$(CLANG) $(BPF_CFLAGS) $(ARCH_DEF) $< -o $@

$(TARGET): hound.c $(BPF_OBJ) | $(BIN_DIR)
	$(CC) $(CFLAGS) $(ARCH_DEF) hound.c -o $@

clean:
	rm -f $(TARGET) $(BPF_OBJ)

.PHONY: all clean
