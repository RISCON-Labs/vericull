# Makefile - Build libvericull_core shared library & run C11 ABI + ASan/UBSan smoke tests
# SPDX-License-Identifier: MIT OR Apache-2.0

CXX       ?= c++
CC        ?= cc
INC_FLAGS := -I. -I../include
CXXFLAGS  ?= -std=c++17 -O3 -ffp-contract=off -Wall -Wextra -Werror -fPIC
CFLAGS    ?= -std=c11 -O2 -Wall -Wextra -Werror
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

HEADER_DEP := $(wildcard ../include/vericull_core.h vericull_core.h)
LIB_TARGET := libvericull_core.$(SHARED_EXT)
SMOKE_BIN  := example_c_smoke
ASAN_BIN   := example_c_smoke_asan

# v5.0 (ABI 500): one pure ISO C11 translation unit. No C++, no <math.h>, no -lm.
# Phase 19 (LIM-03): deterministic bit-identical build flags (path-independent prefix maps,
# no compiler ident banner, no random UUID / build-id).
SOURCE_DATE_EPOCH ?= 1794355200
V5_REPRO_FLAGS := -fno-ident "-ffile-prefix-map=$(CURDIR)=/vc_src" "-fdebug-prefix-map=$(CURDIR)=/vc_src" "-fmacro-prefix-map=$(CURDIR)=/vc_src"
V5_CFLAGS     := -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror -fPIC $(V5_REPRO_FLAGS)
V5_SRCS       := vericull_core_v5.c vericull_v5_math.inc vericull_v5_lexutil.inc vericull_v5_lexidx.inc vericull_v5_lexaux.inc \
                 vericull_v5_lex.inc \
                 vericull_v5_ac.inc vericull_v5_gbdt_recall.inc
V5_HEADER_DEP := $(wildcard ../include/vericull_core_v5.h vericull_core_v5.h)
V5_LIB_TARGET := libvericull_core_v5.$(SHARED_EXT)
V5_SMOKE_BIN  := example_c_smoke_v5
V5_ASAN_BIN   := example_c_smoke_v5_asan
ifeq ($(UNAME_S),Darwin)
    V5_SHARED_FLAGS := -dynamiclib -Wl,-install_name,@rpath/libvericull_core_v5.dylib -Wl,-reproducible
    V5_RPATH_FLAGS  := -Wl,-rpath,@loader_path
    V5_SMOKE_LIBS   :=
else
    V5_SHARED_FLAGS := -shared -Wl,--build-id=none
    V5_RPATH_FLAGS  := -Wl,-rpath,'$$ORIGIN'
    V5_SMOKE_LIBS   := -lm
endif

.PHONY: all smoke asan clean smoke-v4 asan-v4 smoke-v5 asan-v5

# The v5 targets join `all`, `smoke` and `asan` only when the v5 translation unit is in this
# directory. An isolated v4 signing build (tools/make_dossiers.py copies vericull_core.cpp,
# vericull_core.h and this Makefile only) then builds ABI 402 alone and says so. The explicit
# `smoke-v5` / `asan-v5` targets are never guarded: without the source they fail.
ifneq ($(wildcard vericull_core_v5.c),)
all: $(LIB_TARGET) $(V5_LIB_TARGET)
else
$(info vericull_core_v5.c is not in this directory: building the ABI 402 (v4) targets only)
all: $(LIB_TARGET)
endif

$(V5_LIB_TARGET): $(V5_SRCS) $(V5_HEADER_DEP)
	$(CC) $(V5_CFLAGS) $(INC_FLAGS) $(V5_SHARED_FLAGS) vericull_core_v5.c -o $(V5_LIB_TARGET)

ifneq ($(wildcard vericull_core_v5.c),)
smoke: smoke-v4 smoke-v5
else
smoke: smoke-v4
endif

ifneq ($(wildcard vericull_core_v5.c),)
asan: asan-v4 asan-v5
else
asan: asan-v4
endif

smoke-v5: $(V5_LIB_TARGET) example_c_smoke_v5.c
	$(CC) $(CFLAGS) $(INC_FLAGS) example_c_smoke_v5.c -L. -lvericull_core_v5 $(V5_RPATH_FLAGS) $(V5_SMOKE_LIBS) -o $(V5_SMOKE_BIN)
	./$(V5_SMOKE_BIN)
	rm -f $(V5_SMOKE_BIN)

asan-v5: $(V5_SRCS) example_c_smoke_v5.c $(V5_HEADER_DEP)
	$(CC) -std=c11 -ffp-contract=off -Wall -Wextra -Werror $(SAN_FLAGS) $(INC_FLAGS) vericull_core_v5.c example_c_smoke_v5.c $(V5_SMOKE_LIBS) -o $(V5_ASAN_BIN)
	$(SAN_ENV) ./$(V5_ASAN_BIN)
	rm -f $(V5_ASAN_BIN)
	rm -rf $(V5_ASAN_BIN).dSYM

$(LIB_TARGET): vericull_core.cpp $(HEADER_DEP)
	$(CXX) $(CXXFLAGS) $(INC_FLAGS) $(SHARED_FLAGS) vericull_core.cpp -o $(LIB_TARGET)

smoke-v4: $(LIB_TARGET) example_c_smoke.c
	$(CC) $(CFLAGS) $(INC_FLAGS) example_c_smoke.c -L. -lvericull_core $(RPATH_FLAGS) -o $(SMOKE_BIN)
	./$(SMOKE_BIN)
	rm -f $(SMOKE_BIN)

asan-v4: vericull_core.cpp example_c_smoke.c $(HEADER_DEP)
	$(CXX) -std=c++17 -ffp-contract=off -Wall -Wextra -Werror $(SAN_FLAGS) $(INC_FLAGS) -c vericull_core.cpp -o vericull_core_asan.o
	$(CC) -std=c11 -Wall -Wextra -Werror $(SAN_FLAGS) $(INC_FLAGS) -c example_c_smoke.c -o example_c_smoke_asan.o
	$(CXX) $(SAN_FLAGS) vericull_core_asan.o example_c_smoke_asan.o -o $(ASAN_BIN)
	$(SAN_ENV) ./$(ASAN_BIN)
	rm -f vericull_core_asan.o example_c_smoke_asan.o $(ASAN_BIN)
	rm -rf $(ASAN_BIN).dSYM

clean:
	rm -f libvericull_core.dylib libvericull_core.so *.o $(SMOKE_BIN) $(ASAN_BIN)
	rm -f libvericull_core_v5.dylib libvericull_core_v5.so $(V5_SMOKE_BIN) $(V5_ASAN_BIN)
	rm -rf $(SMOKE_BIN).dSYM $(ASAN_BIN).dSYM $(V5_SMOKE_BIN).dSYM $(V5_ASAN_BIN).dSYM
