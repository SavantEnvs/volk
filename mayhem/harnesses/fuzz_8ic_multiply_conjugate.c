// Fuzzes the complex int8 conjugate-multiply kernels (volk_8ic_x2_multiply_conjugate_16ic and
// volk_8ic_x2_s32f_multiply_conjugate_32fc) through their public dispatch/_manual API.
// Layout: [mode][impl][scalar f32][a bytes | b bytes]; num_points = remaining / 4.
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fz_t f = { data, size };
    uint8_t mode = fz_u8(&f);
    bool aligned = mode & 2;
    bool which = mode & 1;
    const char* impl = which
        ? fz_impl(&f, volk_8ic_x2_s32f_multiply_conjugate_32fc_get_func_desc(), aligned)
        : fz_impl(&f, volk_8ic_x2_multiply_conjugate_16ic_get_func_desc(), aligned);
    float scalar = fz_f32(&f);
    unsigned int n = (unsigned int)(f.n / (2 * sizeof(lv_8sc_t)));

    fz_buf_t a = fz_buf(n * sizeof(lv_8sc_t), aligned);
    fz_buf_t b = fz_buf(n * sizeof(lv_8sc_t), aligned);
    fz_fill(&a, &f, n * sizeof(lv_8sc_t));
    fz_fill(&b, &f, n * sizeof(lv_8sc_t));
    if (!which) {
        fz_buf_t c = fz_buf(n * sizeof(lv_16sc_t), aligned);
        if (impl)
            volk_8ic_x2_multiply_conjugate_16ic_manual(c.ptr, a.ptr, b.ptr, n, impl);
        else
            volk_8ic_x2_multiply_conjugate_16ic(c.ptr, a.ptr, b.ptr, n);
        fz_free(&c);
    } else {
        fz_buf_t c = fz_buf(n * sizeof(lv_32fc_t), aligned);
        if (impl)
            volk_8ic_x2_s32f_multiply_conjugate_32fc_manual(c.ptr, a.ptr, b.ptr, scalar, n, impl);
        else
            volk_8ic_x2_s32f_multiply_conjugate_32fc(c.ptr, a.ptr, b.ptr, scalar, n);
        fz_free(&c);
    }
    fz_free(&a);
    fz_free(&b);
    return 0;
}
