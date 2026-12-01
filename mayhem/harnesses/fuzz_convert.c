// Fuzzes VOLK's sample-format conversion kernels (float<->int, complex<->int, (de)interleave,
// slicers) through the public dispatcher / _manual API. These hold the saturation, rounding and
// float->int cast code. Layout: [kernel][align][impl][scalars...][samples...].
#include "fuzz_common.h"

#define DEINT2(k, OT, IT)                                      \
    {                                                          \
        impl = PICK(k);                                        \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(o1, OT, n, 0);                                     \
        BUF(o2, OT, n, 0);                                     \
        CALL(k, (OT*)o1.ptr, (OT*)o2.ptr, (IT*)in.ptr, n);     \
        fz_free(&in);                                          \
        fz_free(&o1);                                          \
        fz_free(&o2);                                          \
    }                                                          \
    break

#define DEINT2_S(k, OT, IT)                                    \
    {                                                          \
        impl = PICK(k);                                        \
        float s0 = fz_f32(&f);                                 \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(o1, OT, n, 0);                                     \
        BUF(o2, OT, n, 0);                                     \
        CALL(k, (OT*)o1.ptr, (OT*)o2.ptr, (IT*)in.ptr, s0, n); \
        fz_free(&in);                                          \
        fz_free(&o1);                                          \
        fz_free(&o2);                                          \
    }                                                          \
    break

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FZ_PROLOGUE;
    switch (sel % 33) {
    case 0: UNARY_S(volk_32f_s32f_convert_8i, int8_t, float);
    case 1: UNARY_S(volk_32f_s32f_convert_16i, int16_t, float);
    case 2: UNARY_S(volk_32f_s32f_convert_32i, int32_t, float);
    case 3: {
        impl = PICK(volk_32f_s32f_x2_convert_8u);
        float scale = fz_f32(&f), bias = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(out, uint8_t, n, 0);
        CALL(volk_32f_s32f_x2_convert_8u, (uint8_t*)out.ptr, (float*)in.ptr, scale, bias, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 4: UNARY(volk_32fc_convert_16ic, lv_16sc_t, lv_32fc_t);
    case 5: UNARY_S(volk_32fc_s32f_magnitude_16i, int16_t, lv_32fc_t);
    case 6: UNARY(volk_32f_binary_slicer_32i, int, float);
    case 7: UNARY(volk_32f_binary_slicer_8i, int8_t, float);
    case 8: UNARY_S(volk_32fc_s32f_deinterleave_real_16i, int16_t, lv_32fc_t);
    case 9: {
        impl = PICK(volk_32f_x2_s32f_interleave_16ic);
        float s0 = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / (2 * sizeof(float)));
        BUF(i, float, n, 1);
        BUF(q, float, n, 1);
        BUF(out, lv_16sc_t, n, 0);
        CALL(volk_32f_x2_s32f_interleave_16ic, (lv_16sc_t*)out.ptr, (float*)i.ptr, (float*)q.ptr, s0, n);
        fz_free(&i);
        fz_free(&q);
        fz_free(&out);
        break;
    }
    case 10: UNARY(volk_16ic_magnitude_16i, int16_t, lv_16sc_t);
    case 11: UNARY(volk_16i_convert_8i, int8_t, int16_t);
    case 12: UNARY_S(volk_16i_s32f_convert_32f, float, int16_t);
    case 13: UNARY_S(volk_32i_s32f_convert_32f, float, int32_t);
    case 14: UNARY_S(volk_8i_s32f_convert_32f, float, int8_t);
    case 15: UNARY(volk_8i_convert_16i, int16_t, int8_t);
    case 16: UNARY(volk_64f_convert_32f, float, double);
    case 17: UNARY(volk_32f_convert_64f, double, float);
    case 18: UNARY(volk_16ic_convert_32fc, lv_32fc_t, lv_16sc_t);
    case 19: UNARY(volk_16ic_deinterleave_real_8i, int8_t, lv_16sc_t);
    case 20: UNARY(volk_16ic_deinterleave_real_16i, int16_t, lv_16sc_t);
    case 21: UNARY_S(volk_16ic_s32f_magnitude_32f, float, lv_16sc_t);
    case 22: UNARY(volk_8ic_deinterleave_real_16i, int16_t, lv_8sc_t);
    case 23: UNARY(volk_8ic_deinterleave_real_8i, int8_t, lv_8sc_t);
    case 24: UNARY_S(volk_8ic_s32f_deinterleave_real_32f, float, lv_8sc_t);
    case 25: UNARY_S(volk_16ic_s32f_deinterleave_real_32f, float, lv_16sc_t);
    case 26: DEINT2(volk_8ic_deinterleave_16i_x2, int16_t, lv_8sc_t);
    case 27: DEINT2(volk_16ic_deinterleave_16i_x2, int16_t, lv_16sc_t);
    case 28: DEINT2_S(volk_8ic_s32f_deinterleave_32f_x2, float, lv_8sc_t);
    case 29: DEINT2_S(volk_16ic_s32f_deinterleave_32f_x2, float, lv_16sc_t);
    case 30: DEINT2(volk_32fc_deinterleave_32f_x2, float, lv_32fc_t);
    case 31: DEINT2(volk_32fc_deinterleave_64f_x2, double, lv_32fc_t);
    case 32: UNARY(volk_32fc_deinterleave_real_64f, double, lv_32fc_t);
    }
    return 0;
}
