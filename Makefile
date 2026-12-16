# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
# seedhunt - build: `make` (Linux, or MSYS2/MinGW on Windows), `make windows` (cross-build of seedhunt.exe),
# `make test`, `make asan` (address + undefined-behaviour sanitizers, for the memory checks).

CC      ?= gcc
CFLAGS  ?= -O3 -g0
WARN     = -Wall -Wextra
# the dialect everything is tested in; gcc 15 would pick C23, for which glibc calls functions of its version 2.38
STD      = -std=gnu17
ARCH     = -mbmi2 -madx
# src/ecmul8.c is the only file built for AVX-512 IFMA; it runs only on a CPU that has it
IFMA     = -mavx512f -mavx512dq -mavx512vl -mavx512bw -mavx512ifma
INC      = -Isrc -Ilib/pzcore
SRC      = src/main.c src/run.c src/model.c src/pattern.c src/plan.c src/enumerate.c src/gpu.c src/core.c src/hash16.c \
           src/weakgen.c src/sha512.c src/unicode.c src/ui.c \
           lib/pzcore/address.c lib/pzcore/cpu.c lib/pzcore/ec.c lib/pzcore/fe.c lib/pzcore/hash.c lib/pzcore/u256.c
HDR      = $(wildcard src/*.h lib/pzcore/*.h lib/pzcore/pzcore/*.h lib/pzcore/pzcore/impl/*.h lib/pzcore/pzcore/impl/*.inc)
MINGW   ?= x86_64-w64-mingw32-gcc
# gcc for Windows does not promise a stack aligned for 256- and 512-bit vectors: have the assembler use unaligned moves
WINALIGN = -Wa,-muse-unaligned-vector-move

ifeq ($(OS),Windows_NT)
  EXE  = seedhunt.exe
  LIBS = -static -lpthread -lwinmm
else
  EXE  = seedhunt
  LIBS = -lpthread -ldl -lm
endif

all: $(EXE)

$(EXE): $(SRC) src/ecmul8.c $(HDR)
	$(CC) $(CFLAGS) $(STD) $(WARN) $(ARCH) $(IFMA) $(INC) -c -o ecmul8.o src/ecmul8.c
	$(CC) $(CFLAGS) $(STD) $(WARN) $(ARCH) $(INC) -o $@ $(SRC) ecmul8.o $(LIBS)

windows: seedhunt.exe
ifneq ($(OS),Windows_NT)
seedhunt.exe: $(SRC) src/ecmul8.c $(HDR)
	$(MINGW) $(CFLAGS) $(STD) $(WARN) $(ARCH) $(IFMA) $(INC) $(WINALIGN) -c -o ecmul8.obj src/ecmul8.c
	$(MINGW) $(CFLAGS) $(STD) $(WARN) $(ARCH) $(INC) $(WINALIGN) -o $@ $(SRC) ecmul8.obj -static -lpthread -lwinmm
endif

# -Wno-stringop-overflow: with the sanitizers gcc takes a row of a two-dimensional array for a region of size 0
SAN      = -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(WARN) -Wno-stringop-overflow
asan: $(SRC) src/ecmul8.c $(HDR)
	$(CC) $(SAN) $(STD) $(ARCH) $(IFMA) $(INC) -c -o ecmul8_asan.o src/ecmul8.c
	$(CC) $(SAN) $(STD) $(ARCH) $(INC) -o seedhunt_asan $(SRC) ecmul8_asan.o $(LIBS)

# The two kernel headers (src/kernel_cl.h, src/kernel_ptx.h) are kept in the repository and are NOT rebuilt by `make`:
# a fresh checkout gives files arbitrary dates, and the PTX depends on the version of clang.  After changing a kernel:
kernels:
	python3 tools/embed_kernel.py

test: $(EXE)
	./$(EXE) selftest --gpu off
	python3 tests/test_seedhunt.py ./$(EXE)
	python3 tests/test_examples.py ./$(EXE)
	python3 tests/test_robustness.py ./$(EXE)
	python3 tests/test_docs.py ./$(EXE)

clean:
	rm -f seedhunt seedhunt.exe seedhunt_asan *.o *.obj

.PHONY: all windows test clean asan kernels
