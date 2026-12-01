// Fuzzes VOLK's floating-point math and stream kernels (polynomial sin/cos/tan/atan/exp/log2
// approximations, pow, atan2, rotator, mod_range, FM detector, power spectra, normalize, clamp,
// complex arithmetic) through the public dispatcher / _manual API, with raw IEEE-754 samples
// (NaN, Inf, denormals included). Layout: [kernel][align][impl][scalars...][samples...].
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FZ_PROLOGUE;
    switch (sel % 34) {
    case 0: UNARY(volk_32f_sin_32f, float, float);
    case 1: UNARY(volk_32f_cos_32f, float, float);
    case 2: UNARY(volk_32f_tan_32f, float, float);
    case 3: UNARY(volk_32f_asin_32f, float, float);
    case 4: UNARY(volk_32f_acos_32f, float, float);
    case 5: UNARY(volk_32f_atan_32f, float, float);
    case 6: UNARY(volk_32f_exp_32f, float, float);
    case 7: UNARY(volk_32f_expfast_32f, float, float);
    case 8: UNARY(volk_32f_log2_32f, float, float);
    case 9: UNARY(volk_32f_tanh_32f, float, float);
    case 10: UNARY(volk_32f_invsqrt_32f, float, float);
    case 11: UNARY(volk_32f_sqrt_32f, float, float);
    case 12: UNARY(volk_32f_reciprocal_32f, float, float);
    case 13: {
        impl = PICK(volk_32f_sincos_32f_x2);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(s, float, n, 0);
        BUF(c, float, n, 0);
        CALL(volk_32f_sincos_32f_x2, (float*)s.ptr, (float*)c.ptr, (float*)in.ptr, n);
        fz_free(&in);
        fz_free(&s);
        fz_free(&c);
        break;
    }
    case 14: BINARY(volk_32f_x2_pow_32f, float, float, float);
    case 15: BINARY(volk_32f_x2_divide_32f, float, float, float);
    case 16: UNARY_S(volk_32fc_s32f_atan2_32f, float, lv_32fc_t);
    case 17: {
        impl = PICK(volk_32fc_s32fc_x2_rotator2_32fc);
        lv_32fc_t inc, phase;
        float v[4] = { fz_f32(&f), fz_f32(&f), fz_f32(&f), fz_f32(&f) };
        memcpy(&inc, v, sizeof inc);
        memcpy(&phase, v + 2, sizeof phase);
        unsigned int n = (unsigned int)(f.n / sizeof(lv_32fc_t));
        BUF(in, lv_32fc_t, n, 1);
        BUF(out, lv_32fc_t, n, 0);
        CALL(volk_32fc_s32fc_x2_rotator2_32fc, (lv_32fc_t*)out.ptr, (lv_32fc_t*)in.ptr, &inc,
             &phase, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 18: {
        impl = PICK(volk_32f_s32f_s32f_mod_range_32f);
        float lo = fz_f32(&f), hi = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32f_s32f_s32f_mod_range_32f, (float*)out.ptr, (float*)in.ptr, lo, hi, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 19: {
        impl = PICK(volk_32f_s32f_32f_fm_detect_32f);
        float bound = fz_f32(&f), save = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32f_s32f_32f_fm_detect_32f, (float*)out.ptr, (float*)in.ptr, bound, &save, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 20: UNARY_S(volk_32fc_s32f_power_spectrum_32f, float, lv_32fc_t);
    case 21: {
        impl = PICK(volk_32fc_s32f_x2_power_spectral_density_32f);
        float norm = fz_f32(&f), rbw = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(lv_32fc_t));
        BUF(in, lv_32fc_t, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32fc_s32f_x2_power_spectral_density_32f, (float*)out.ptr, (lv_32fc_t*)in.ptr,
             norm, rbw, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 22: {
        impl = PICK(volk_32f_s32f_normalize);
        float s0 = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(buf, float, n, 1);
        CALL(volk_32f_s32f_normalize, (float*)buf.ptr, s0, n);
        fz_free(&buf);
        break;
    }
    case 23: UNARY_S(volk_32f_s32f_power_32f, float, float);
    case 24: UNARY_S(volk_32fc_s32f_power_32fc, lv_32fc_t, lv_32fc_t);
    case 25: UNARY(volk_32fc_magnitude_32f, float, lv_32fc_t);
    case 26: UNARY(volk_32fc_magnitude_squared_32f, float, lv_32fc_t);
    case 27: {
        impl = PICK(volk_32f_s32f_x2_clamp_32f);
        float lo = fz_f32(&f), hi = fz_f32(&f);
        unsigned int n = (unsigned int)(f.n / sizeof(float));
        BUF(in, float, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32f_s32f_x2_clamp_32f, (float*)out.ptr, (float*)in.ptr, lo, hi, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 28: BINARY(volk_32fc_x2_divide_32fc, lv_32fc_t, lv_32fc_t, lv_32fc_t);
    case 29: BINARY(volk_32fc_x2_multiply_32fc, lv_32fc_t, lv_32fc_t, lv_32fc_t);
    case 30: BINARY(volk_32fc_x2_multiply_conjugate_32fc, lv_32fc_t, lv_32fc_t, lv_32fc_t);
    case 31: {
        // src0[0] is the reference point; points[] has num_points entries. The SSE/AVX impls load
        // two complex values from src0 (and upstream QA passes a full vector), so give it two.
        impl = PICK(volk_32fc_x2_square_dist_32f);
        BUF(ref, lv_32fc_t, 2, 1);
        unsigned int n = (unsigned int)(f.n / sizeof(lv_32fc_t));
        BUF(pts, lv_32fc_t, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32fc_x2_square_dist_32f, (float*)out.ptr, (lv_32fc_t*)ref.ptr,
             (lv_32fc_t*)pts.ptr, n);
        fz_free(&ref);
        fz_free(&pts);
        fz_free(&out);
        break;
    }
    case 32: {
        impl = PICK(volk_32fc_x2_s32f_square_dist_scalar_mult_32f);
        float s0 = fz_f32(&f);
        BUF(ref, lv_32fc_t, 2, 1); // see the square_dist case above
        unsigned int n = (unsigned int)(f.n / sizeof(lv_32fc_t));
        BUF(pts, lv_32fc_t, n, 1);
        BUF(out, float, n, 0);
        CALL(volk_32fc_x2_s32f_square_dist_scalar_mult_32f, (float*)out.ptr, (lv_32fc_t*)ref.ptr,
             (lv_32fc_t*)pts.ptr, s0, n);
        fz_free(&ref);
        fz_free(&pts);
        fz_free(&out);
        break;
    }
    case 33: UNARY_S(volk_32f_s32f_multiply_32f, float, float);
    }
    return 0;
}
