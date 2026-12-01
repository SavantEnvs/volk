// Fuzzes VOLK's polar-code kernels through the public dispatcher / _manual API:
// volk_8u_x3_encodepolar_8u_x2 (frozen/info bit interleave + encode), volk_8u_x2_encodeframepolar_8u
// (in-place frame encode) and volk_32f_8u_polarbutterfly_32f (successive-cancellation decoder
// butterfly). Frame sizes are powers of two and buffers follow the documented contracts.
// Layout: [kernel][align][impl][frame_exp][...].
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FZ_PROLOGUE;
    switch (sel % 3) {
    case 0: {
        impl = PICK(volk_8u_x3_encodepolar_8u_x2);
        unsigned int frame_size = 1u << (fz_u8(&f) % 13);
        BUF(mask, unsigned char, frame_size, 1);
        unsigned int nfrozen = 0;
        for (unsigned int i = 0; i < frame_size; i++) {
            unsigned char* m = (unsigned char*)mask.ptr + i;
            *m = (*m & 1) ? 0xFF : 0x00; // documented values: 0xFF frozen, 0x00 info
            nfrozen += *m ? 1 : 0;
        }
        BUF(frozen, unsigned char, nfrozen, 1);
        BUF(info, unsigned char, frame_size - nfrozen, 1);
        BUF(frame, unsigned char, frame_size, 0);
        BUF(temp, unsigned char, frame_size, 0);
        CALL(volk_8u_x3_encodepolar_8u_x2, (unsigned char*)frame.ptr, (unsigned char*)temp.ptr,
             (unsigned char*)mask.ptr, (unsigned char*)frozen.ptr, (unsigned char*)info.ptr,
             frame_size);
        fz_free(&mask);
        fz_free(&frozen);
        fz_free(&info);
        fz_free(&frame);
        fz_free(&temp);
        break;
    }
    case 1: {
        impl = PICK(volk_8u_x2_encodeframepolar_8u);
        unsigned int frame_size = 1u << (fz_u8(&f) % 13);
        BUF(frame, unsigned char, frame_size, 1);
        BUF(temp, unsigned char, frame_size, 0);
        CALL(volk_8u_x2_encodeframepolar_8u, (unsigned char*)frame.ptr, (unsigned char*)temp.ptr,
             frame_size);
        fz_free(&frame);
        fz_free(&temp);
        break;
    }
    case 2: {
        // Decoder: llrs and u hold frame_size * (frame_exp + 1) entries; the received LLRs sit in
        // the last row. Decode every bit in order, as the documented usage loop does; bits whose
        // fuzz "frozen" flag is set take a fuzz-chosen value instead of the hard decision.
        impl = PICK(volk_32f_8u_polarbutterfly_32f);
        int frame_exp = 1 + fz_u8(&f) % 10;
        unsigned int frame_size = 1u << frame_exp;
        size_t total = (size_t)frame_size * (frame_exp + 1);
        BUF(llrs, float, total, 0);
        BUF(u, unsigned char, total, 0);
        BUF(frz, unsigned char, frame_size, 1);
        {
            float* last = (float*)llrs.ptr + (size_t)frame_size * frame_exp;
            size_t k = frame_size * sizeof(float) < f.n ? frame_size * sizeof(float) : f.n;
            memcpy(last, f.p, k);
            f.p += k;
            f.n -= k;
        }
        float* l = (float*)llrs.ptr;
        unsigned char* ub = (unsigned char*)u.ptr;
        const unsigned char* fr = (const unsigned char*)frz.ptr;
        for (unsigned int u_num = 0; u_num < frame_size; u_num++) {
            CALL(volk_32f_8u_polarbutterfly_32f, l, ub, frame_exp, 0, u_num, u_num);
            ub[u_num] = (fr[u_num] & 0x80) ? (fr[u_num] & 1) : (l[u_num] > 0 ? 0 : 1);
        }
        fz_free(&llrs);
        fz_free(&u);
        fz_free(&frz);
        break;
    }
    }
    return 0;
}
