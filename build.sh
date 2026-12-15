#!/bin/sh
set -e
mkdir -p bin
FLAGS="-std=c99 -O2 -fopenmp -Wall -Wextra -DPLATFORM_LINUX -Isrc -Ithird_party -Ithird_party/secp256k1/include -Wno-unused-function"
VENDOR="third_party/yyjson.c third_party/secp256k1/src/secp256k1.c third_party/secp256k1/src/precomputed_ecmult.c third_party/secp256k1/src/precomputed_ecmult_gen.c"
gcc $FLAGS -o bin/balance src/balance.c $VENDOR -lcrypto
gcc $FLAGS -o bin/spend src/spend.c $VENDOR -lcrypto
