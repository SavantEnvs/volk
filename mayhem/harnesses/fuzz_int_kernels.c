// Fuzzes VOLK's integer/bit kernels (Viterbi helper add/max-star/permute kernels, saturating
// adds, byteswap, bit reverse, popcount, complex int16 multiply) through the public dispatcher /
// _manual API. Layout: [kernel][align][impl][params...][samples...].
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    FZ_PROLOGUE;
    switch (sel % 19) {
    case 0: {
        // Contract: permute_indexes index src0, so each lies in [0, num_points).
        impl = PICK(volk_16i_permute_and_scalar_add);
        BUF(scalars, short, 4, 1);
        unsigned int n = (unsigned int)(f.n / (6 * sizeof(short)));
        BUF(src0, short, n, 1);
        BUF(idx, short, n, 1);
        BUF(c0, short, n, 1);
        BUF(c1, short, n, 1);
        BUF(c2, short, n, 1);
        BUF(c3, short, n, 1);
        BUF(out, short, n, 0);
        for (unsigned int i = 0; i < n; i++)
            ((short*)idx.ptr)[i] = (short)((uint16_t)((short*)idx.ptr)[i] % n);
        CALL(volk_16i_permute_and_scalar_add, (short*)out.ptr, (short*)src0.ptr, (short*)idx.ptr,
             (short*)c0.ptr, (short*)c1.ptr, (short*)c2.ptr, (short*)c3.ptr,
             (short*)scalars.ptr, n);
        fz_free(&scalars);
        fz_free(&src0);
        fz_free(&idx);
        fz_free(&c0);
        fz_free(&c1);
        fz_free(&c2);
        fz_free(&c3);
        fz_free(&out);
        break;
    }
    case 1: {
        impl = PICK(volk_16i_x5_add_quad_16i_x4);
        unsigned int n = (unsigned int)(f.n / (5 * sizeof(short)));
        BUF(s0, short, n, 1);
        BUF(s1, short, n, 1);
        BUF(s2, short, n, 1);
        BUF(s3, short, n, 1);
        BUF(s4, short, n, 1);
        BUF(t0, short, n, 0);
        BUF(t1, short, n, 0);
        BUF(t2, short, n, 0);
        BUF(t3, short, n, 0);
        CALL(volk_16i_x5_add_quad_16i_x4, (short*)t0.ptr, (short*)t1.ptr, (short*)t2.ptr,
             (short*)t3.ptr, (short*)s0.ptr, (short*)s1.ptr, (short*)s2.ptr, (short*)s3.ptr,
             (short*)s4.ptr, n);
        fz_free(&s0); fz_free(&s1); fz_free(&s2); fz_free(&s3); fz_free(&s4);
        fz_free(&t0); fz_free(&t1); fz_free(&t2); fz_free(&t3);
        break;
    }
    case 2: {
        impl = PICK(volk_16i_x4_quad_max_star_16i);
        unsigned int n = (unsigned int)(f.n / (4 * sizeof(short)));
        BUF(s0, short, n, 1);
        BUF(s1, short, n, 1);
        BUF(s2, short, n, 1);
        BUF(s3, short, n, 1);
        BUF(t, short, n, 0);
        CALL(volk_16i_x4_quad_max_star_16i, (short*)t.ptr, (short*)s0.ptr, (short*)s1.ptr,
             (short*)s2.ptr, (short*)s3.ptr, n);
        fz_free(&s0); fz_free(&s1); fz_free(&s2); fz_free(&s3); fz_free(&t);
        break;
    }
    case 3: {
        // Fixed-size kernel: 4 permuters of 16 shuffle bytes (0..15, i.e. indexes into the 8
        // shorts of src0), 32 outputs, 32-entry control vectors, 4 scalars.
        impl = PICK(volk_16i_branch_4_state_8);
        BUF(src0, short, 8, 1);
        BUF(c2, short, 32, 1);
        BUF(c3, short, 32, 1);
        BUF(scalars, short, 4, 1);
        BUF(perm, char, 64, 1);
        BUF(t, short, 32, 0);
        char* pm[4];
        for (int i = 0; i < 64; i++)
            ((char*)perm.ptr)[i] &= 0x0F;
        for (int i = 0; i < 4; i++)
            pm[i] = (char*)perm.ptr + 16 * i;
        CALL(volk_16i_branch_4_state_8, (short*)t.ptr, (short*)src0.ptr, pm, (short*)c2.ptr,
             (short*)c3.ptr, (short*)scalars.ptr);
        fz_free(&src0); fz_free(&c2); fz_free(&c3); fz_free(&scalars); fz_free(&perm);
        fz_free(&t);
        break;
    }
    case 4: UNARY(volk_32u_reverse_32u, uint32_t, uint32_t);
    case 5: BINARY(volk_16ic_x2_multiply_16ic, lv_16sc_t, lv_16sc_t, lv_16sc_t);
    case 6: REDUCE1_NZ(volk_16i_max_star_16i, short, short);
    case 7: {
        // Pairs of inputs -> one output each: num_points is even by construction.
        impl = PICK(volk_16i_max_star_horizontal_16i);
        unsigned int n = (unsigned int)(f.n / sizeof(int16_t)) & ~1u;
        BUF(in, int16_t, n, 1);
        BUF(out, int16_t, n / 2, 0);
        CALL(volk_16i_max_star_horizontal_16i, (int16_t*)out.ptr, (int16_t*)in.ptr, n);
        fz_free(&in);
        fz_free(&out);
        break;
    }
    case 8: INPLACE(volk_16u_byteswap, uint16_t);
    case 9: INPLACE(volk_32u_byteswap, uint32_t);
    case 10: INPLACE(volk_64u_byteswap, uint64_t);
    case 11: {
        impl = PICK(volk_32u_popcnt);
        uint32_t v = fz_u32(&f), r = 0;
        CALL(volk_32u_popcnt, &r, v);
        if (r != (uint32_t)__builtin_popcount(v))
            abort();
        break;
    }
    case 12: {
        impl = PICK(volk_64u_popcnt);
        uint64_t v = fz_u32(&f) | ((uint64_t)fz_u32(&f) << 32), r = 0;
        CALL(volk_64u_popcnt, &r, v);
        if (r != (uint64_t)__builtin_popcountll(v))
            abort();
        break;
    }
    case 13: BINARY(volk_16i_x2_add_saturated_16i, int16_t, int16_t, int16_t);
    case 14: BINARY(volk_16u_x2_add_saturated_16u, uint16_t, uint16_t, uint16_t);
    case 15: BINARY(volk_8i_x2_add_saturated_8i, int8_t, int8_t, int8_t);
    case 16: BINARY(volk_8u_x2_add_saturated_8u, uint8_t, uint8_t, uint8_t);
    case 17: BINARY(volk_32i_x2_and_32i, int32_t, int32_t, int32_t);
    case 18: BINARY(volk_32i_x2_or_32i, int32_t, int32_t, int32_t);
    }
    return 0;
}
