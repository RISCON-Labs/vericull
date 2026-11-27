# Makefile - Build libvericull_core shared library & run C11 ABI + ASan/UBSan smoke tests
# SPDX-License-Identifier: MIT OR Apache-2.0

ifeq ($(origin CXX),default)
CXX := c++
endif
ifeq ($(origin CC),default)
CC := cc
endif
INC_FLAGS := -I../include
WERROR    ?=
CXXFLAGS  ?= -O3
CFLAGS    ?= -O2
# Mandatory determinism, warning, assertion & ABI flags (cannot be silently dropped via environment CXXFLAGS/CFLAGS).
override CXXFLAGS += -Wall -Wextra $(WERROR) -std=c++17 -ffp-contract=off -fPIC
override CFLAGS   += -Wall -Wextra $(WERROR) -std=c11 -ffp-contract=off -UNDEBUG
# R4-16: UBSan findings are fatal. -fno-sanitize-recover makes the first diagnostic abort the
# process, and the run below also sets halt_on_error, so a printed finding can never exit 0.
SAN_FLAGS := -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -O1 -g
SAN_ENV   := UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ASAN_OPTIONS=halt_on_error=1

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    SHARED_EXT := dylib
    SHARED_FLAGS := -dynamiclib -Wl,-install_name,@rpath/libvericull_core.dylib
    RPATH_FLAGS := -Wl,-rpath,@loader_path
else
    SHARED_EXT := so
    SHARED_FLAGS := -shared
    RPATH_FLAGS := -Wl,-rpath,'$$ORIGIN' -lm
endif

HEADER_DEP := ../include/vericull_core.h
LIB_TARGET := libvericull_core.$(SHARED_EXT)
SMOKE_BIN  := example_c_smoke
ASAN_BIN   := example_c_smoke_asan

.DEFAULT_GOAL := all
.PHONY: all smoke asan clean check-no-rogue-header

all: check-no-rogue-header $(LIB_TARGET)

check-no-rogue-header:
	@if [ -e vericull_core.h ] || [ -L vericull_core.h ]; then \
		echo "FAIL-CLOSED: rogue sibling header native/vericull_core.h must not exist (canonical header is ../include/vericull_core.h)" >&2; \
		exit 1; \
	fi

$(LIB_TARGET): vericull_core.cpp $(HEADER_DEP) | check-no-rogue-header
	$(CXX) $(CXXFLAGS) $(INC_FLAGS) $(SHARED_FLAGS) vericull_core.cpp -o $(LIB_TARGET)

smoke: check-no-rogue-header $(LIB_TARGET) example_c_smoke.c
	$(CC) $(CFLAGS) $(INC_FLAGS) example_c_smoke.c -L. -lvericull_core $(RPATH_FLAGS) -o $(SMOKE_BIN)
	./$(SMOKE_BIN)
	rm -f $(SMOKE_BIN)

asan: check-no-rogue-header vericull_core.cpp example_c_smoke.c $(HEADER_DEP)
	$(CXX) -std=c++17 -ffp-contract=off -Wall -Wextra $(WERROR) $(SAN_FLAGS) $(INC_FLAGS) -c vericull_core.cpp -o vericull_core_asan.o
	$(CC) -std=c11 -ffp-contract=off -Wall -Wextra $(WERROR) -UNDEBUG $(SAN_FLAGS) $(INC_FLAGS) -c example_c_smoke.c -o example_c_smoke_asan.o
	$(CXX) $(SAN_FLAGS) vericull_core_asan.o example_c_smoke_asan.o -o $(ASAN_BIN)
	$(SAN_ENV) ./$(ASAN_BIN)
	@echo "OK  vericull_core v4.0.0 ASan/UBSan smoke passed"
	rm -f vericull_core_asan.o example_c_smoke_asan.o $(ASAN_BIN)
	rm -rf $(ASAN_BIN).dSYM

clean:
	rm -f libvericull_core.dylib libvericull_core.so *.o $(SMOKE_BIN) $(ASAN_BIN)
	rm -rf $(SMOKE_BIN).dSYM $(ASAN_BIN).dSYM
