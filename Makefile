# DrOzzy — Production Ring -1 AMD SVM Kernel Surgeon Makefile
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
CC   ?= gcc
PYTHON ?= python3
LLVM ?= 1
KBUILD_ARGS := LLVM=$(LLVM)

BUILD_DIR := build
UNIT_BIN  := $(BUILD_DIR)/test_unit
CTL_BIN   := $(BUILD_DIR)/surgeonctl
DAEMON_BIN := $(BUILD_DIR)/surgeond
AVX_BIN   := $(BUILD_DIR)/avx_check
BENCH_BIN := $(BUILD_DIR)/r1_bench
TINY_R1M  := $(BUILD_DIR)/tiny_test.r1m
COMMON_CFLAGS := -O2 -Wall -Wextra -Werror -Iinclude

.PHONY: all unit test-unit tools module guest-mods test-nested bench-nested clean

all: unit tools module guest-mods

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(TINY_R1M): tools/make_tiny_r1m.py | $(BUILD_DIR)
	$(PYTHON) tools/make_tiny_r1m.py --out $(TINY_R1M)

$(BUILD_DIR)/r1_llm_engine.host.o: common/r1_llm_engine.c include/r1_llm_engine.h include/r1_compat.h | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) -mavx2 -mfma -mf16c -c $< -o $@

$(UNIT_BIN): tests/unit/test_all.c \
             common/r1_x86_decode.c common/r1_validator.c common/r1_policy.c common/r1_npt_core.c \
             $(BUILD_DIR)/r1_llm_engine.host.o | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) -pthread $^ -o $@

unit: $(UNIT_BIN) $(TINY_R1M)

test-unit: unit
	./$(UNIT_BIN) $(TINY_R1M)

tools: $(CTL_BIN) $(DAEMON_BIN) $(AVX_BIN) $(BENCH_BIN)

$(CTL_BIN): tools/surgeonctl.c include/r1_uapi.h | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) $< -o $@

$(DAEMON_BIN): tools/surgeond.c include/r1_uapi.h | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) $< -o $@

$(AVX_BIN): tests/guest_bench/avx_check.c | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) -mavx512f -pthread $< -o $@

$(BENCH_BIN): tests/guest_bench/r1_bench.c include/r1_uapi.h | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) -pthread $< -o $@

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel $(KBUILD_ARGS) modules

guest-mods:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/tests/guest_mods $(KBUILD_ARGS) modules

test-nested: unit module guest-mods tools
	$(PYTHON) tests/scripts/run_nested_tests.py --suite all --smp 8 --mem 6

bench-nested: module tools
	$(PYTHON) tests/scripts/run_nested_benchmarks.py --smp 8 --mem 6 --write-doc

clean:
	rm -rf $(BUILD_DIR)
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel $(KBUILD_ARGS) clean || true
	$(MAKE) -C $(KDIR) M=$(CURDIR)/tests/guest_mods $(KBUILD_ARGS) clean || true
