#!/usr/bin/env bash
# mayhem/build.sh — build VOLK (sanitized, static) + the fuzz harnesses, and the upstream
# test suite (normal flags) that mayhem/test.sh runs. Idempotent and offline: every dependency
# (mako, cpu_features, fmt, googletest) comes from apt in the image.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

COMMON_CMAKE=(-DENABLE_ORC=OFF -DENABLE_MODTOOL=OFF -DENABLE_PROFILING=OFF
              -DFETCHCONTENT_FULLY_DISCONNECTED=ON)

# 1) Upstream test suite, normal flags (build-test/ is covered by upstream's `*build*/` ignore).
cmake -S . -B build-test -DCMAKE_BUILD_TYPE=Release "${COMMON_CMAKE[@]}" \
      -DENABLE_TESTING=ON -DENABLE_UTILITY_APPS=OFF \
      -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build-test -j"$MAYHEM_JOBS" --target volk_tests

# 2) The library itself with the sanitizers + SanCov (static archive for the harnesses).
#    -fno-sanitize=array-bounds: volk_8u_x4_conv_k7_r2_8u's generic BFLY() writes decisions as
#    d->w[i/16 + s*2] through a pointer to the first decision_t (a union with unsigned int w[2]),
#    i.e. it indexes deliberately across consecutive array elements; UBSan's static array-bounds
#    check fires on every non-trivial input there. ASan still checks the real heap bounds of
#    every buffer; all other UBSan checks stay on and halting.
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -fno-sanitize=array-bounds"
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=Debug "${COMMON_CMAKE[@]}" \
      -DENABLE_TESTING=OFF -DENABLE_UTILITY_APPS=OFF -DENABLE_STATIC_LIBS=ON \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS"
cmake --build build-fuzz -j"$MAYHEM_JOBS" --target volk_static

LIBVOLK=build-fuzz/lib/libvolk.a
CPUF=$(find /usr/lib -name 'libcpu_features.a' | head -n1)
INC=(-Iinclude -Ibuild-fuzz/include -Imayhem/harnesses)

# 3) Harnesses: libFuzzer binary + standalone reproducer each.
OBJ=build-fuzz/mayhem-obj
mkdir -p "$OBJ"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
for src in mayhem/harnesses/fuzz_*.c; do
  name=$(basename "$src" .c)
  $CC $FUZZ_CFLAGS -Wno-deprecated-declarations "${INC[@]}" -c "$src" -o "$OBJ/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$name.o" "$OBJ/lsan_off.o" \
       "$LIBVOLK" "$CPUF" -lm -o "/mayhem/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link "$OBJ/$name.o" "$OBJ/standalone_main.o" "$OBJ/lsan_off.o" \
       "$LIBVOLK" "$CPUF" -lm -o "/mayhem/$name-standalone"
done
