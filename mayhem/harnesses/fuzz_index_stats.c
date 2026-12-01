// Fuzzes VOLK's reduction kernels: arg-max/arg-min index search, statistics (stddev/mean,
// spectral noise floor, polynomial sum, accumulators) and dot products, through the public
// dispatcher / _manual API. Layout: [kernel][align][impl][scalars...][samples...].
#include "fuzz_common.h"

#define REDUCE1_S(k, RT, IT)                                   \
    {                                                          \
        impl = PICK(k);                                        \
        float s0 = fz_f32(&f);                                 \
        unsigned int n = (unsigned int)(f.n / sizeof(IT));     \
        BUF(in, IT, n, 1);                                     \
        BUF(out, RT, 1, 0);                                    \
        CALL(k, (RT*)out.ptr, (IT*)in.ptr, s0, n);             \
        fz_free(&in);                                          \
        fz_free(&out);                                         \
    }                                                          \
    break

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FZ_PROLOGUE;
    switch (sel % 22) {
    case 0: REDUCE1_NZ(volk_32f_index_max_16u, uint16_t, float);
    case 1: REDUCE1_NZ(volk_32f_index_min_16u, uint16_t, float);
    case 2: REDUCE1_NZ(volk_32f_index_max_32u, uint32_t, float);
    case 3: REDUCE1_NZ(volk_32f_index_min_32u, uint32_t, float);
    case 4: REDUCE1_NZ(volk_32fc_index_max_16u, uint16_t, lv_32fc_t);
    case 5: REDUCE1_NZ(volk_32fc_index_min_16u, uint16_t, lv_32fc_t);
    case 6: REDUCE1_NZ(volk_32fc_index_max_32u, uint32_t, lv_32fc_t);
    case 7: REDUCE1_NZ(volk_32fc_index_min_32u, uint32_t, lv_32fc_t);
    case 8: REDUCE1_S(volk_32f_s32f_calc_spectral_noise_floor_32f, float, float);
    case 9: {
        impl = PICK(volk_32f_stddev_and_mean_32f_x2);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(sd, float, 1, 0);
        BUF(mean, float, 1, 0);
        CALL(volk_32f_stddev_and_mean_32f_x2, (float*)sd.ptr, (float*)mean.ptr, (float*)in.ptr, n);
        fz_free(&in);
        fz_free(&sd);
        fz_free(&mean);
        break;
    }
    case 10: REDUCE1_S(volk_32f_s32f_stddev_32f, float, float);
    case 11: {
        // center_point_array holds the 5 polynomial coefficients; cutoff is one float.
        impl = PICK(volk_32f_x3_sum_of_poly_32f);
        BUF(center, float, 5, 1);
        BUF(cutoff, float, 1, 1);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(out, float, 1, 0);
        CALL(volk_32f_x3_sum_of_poly_32f, (float*)out.ptr, (float*)in.ptr, (float*)center.ptr,
             (float*)cutoff.ptr, n);
        fz_free(&center);
        fz_free(&cutoff);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 12: REDUCE1(volk_32f_accumulator_s32f, float, float);
    case 13: REDUCE1(volk_32fc_accumulator_s32fc, lv_32fc_t, lv_32fc_t);
    case 14: REDUCE2(volk_32f_x2_dot_prod_32f, float, float, float);
    case 15: REDUCE2(volk_32f_x2_dot_prod_16i, int16_t, float, float);
    case 16: REDUCE2(volk_16i_32fc_dot_prod_32fc, lv_32fc_t, short, lv_32fc_t);
    case 17: REDUCE2(volk_32fc_32f_dot_prod_32fc, lv_32fc_t, lv_32fc_t, float);
    case 18: REDUCE2(volk_32fc_x2_dot_prod_32fc, lv_32fc_t, lv_32fc_t, lv_32fc_t);
    case 19: REDUCE2(volk_32fc_x2_conjugate_dot_prod_32fc, lv_32fc_t, lv_32fc_t, lv_32fc_t);
    case 20: REDUCE2(volk_64f_x2_dot_prod_64f, double, double, double);
    case 21: REDUCE2(volk_16ic_x2_dot_prod_16ic, lv_16sc_t, lv_16sc_t, lv_16sc_t);
    }
    return 0;
}
