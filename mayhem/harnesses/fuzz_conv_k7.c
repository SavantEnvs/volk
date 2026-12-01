// Fuzzes VOLK's K=7 rate-1/2 Viterbi butterfly kernel volk_8u_x4_conv_k7_r2_8u through the public
// dispatcher / _manual API. Buffer sizes follow the kernel's contract (see the upstream
// volk_8u_conv_k7_r2puppet_8u usage): 64 path metrics in X and Y, a 64-byte branch table,
// 2 soft symbols per step and 8 decision bytes per step for framebits+excess steps.
// Layout: [align][impl][framebits][excess][Branchtab 64][X 64][syms...].
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fz_t f = { data, size };
    bool aligned = fz_u8(&f) & 1;
    const char* impl = PICK(volk_8u_x4_conv_k7_r2_8u);
    unsigned int framebits = fz_u8(&f) | ((unsigned int)(fz_u8(&f) & 0x0F) << 8);
    unsigned int excess = fz_u8(&f) % 16;
    unsigned int steps = framebits + excess;

    BUF(branch, unsigned char, 32 * 2, 1);
    BUF(x, unsigned char, 64, 1);
    BUF(y, unsigned char, 64, 0);
    BUF(syms, unsigned char, 2 * steps, 1);
    BUF(dec, unsigned char, 8 * steps, 0);
    CALL(volk_8u_x4_conv_k7_r2_8u, (unsigned char*)y.ptr, (unsigned char*)x.ptr,
         (unsigned char*)syms.ptr, (unsigned char*)dec.ptr, framebits, excess,
         (unsigned char*)branch.ptr);
    fz_free(&branch);
    fz_free(&x);
    fz_free(&y);
    fz_free(&syms);
    fz_free(&dec);
    return 0;
}
