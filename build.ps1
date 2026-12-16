# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Leonardo Boulay
# build.ps1 - build seedhunt.exe on Windows with a MinGW-w64 gcc on the PATH (w64devkit or MSYS2).
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = "Stop"
$inc  = @("-Isrc", "-Ilib/pzcore")
$arch = @("-O3", "-std=gnu17", "-mbmi2", "-madx", "-Wall", "-Wextra")
$ifma = @("-mavx512f", "-mavx512dq", "-mavx512vl", "-mavx512bw", "-mavx512ifma")
# gcc for Windows does not promise a stack aligned for 256- and 512-bit vectors: have the assembler use unaligned moves
$win  = @("-Wa,-muse-unaligned-vector-move")
$src  = @("src/main.c", "src/run.c", "src/model.c", "src/pattern.c", "src/plan.c", "src/enumerate.c", "src/gpu.c",
          "src/core.c", "src/hash16.c", "src/weakgen.c", "src/sha512.c", "src/unicode.c", "src/ui.c",
          "lib/pzcore/address.c", "lib/pzcore/cpu.c", "lib/pzcore/ec.c", "lib/pzcore/fe.c", "lib/pzcore/hash.c", "lib/pzcore/u256.c")
# the only file built for AVX-512 IFMA; it runs only on a CPU that has it
& gcc @arch @ifma @inc @win -c -o ecmul8.obj src/ecmul8.c
if ($LASTEXITCODE -ne 0) { throw "compilation of src/ecmul8.c failed" }
& gcc @arch @inc @win -o seedhunt.exe @src ecmul8.obj -static -lpthread -lwinmm
if ($LASTEXITCODE -ne 0) { throw "compilation failed" }
Write-Host "seedhunt.exe built; now run:  .\seedhunt.exe selftest"
