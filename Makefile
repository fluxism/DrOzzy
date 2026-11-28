# DrOzzy — Production Ring -1 AMD SVM Kernel Surgeon Makefile
KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
CC   ?= gcc
PYTHON ?= python3

BUILD_DIR := build
UNIT_BIN  := $(BUILD_DIR)/test_unit
TINY_R1M  := $(BUILD_DIR)/tiny_test.r1m
COMMON_CFLAGS := -O2 -Wall -Wextra -Werror -Iinclude

.PHONY: all unit test-unit module tools guest-mods test-nested bench-nested clean

all: unit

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

clean:
	rm -rf $(BUILD_DIR)
